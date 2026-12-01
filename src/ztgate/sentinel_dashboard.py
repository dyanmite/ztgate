"""Real-time SOC dashboard for the Sentinel broker (bonus feature).

Served on ZTG_DASHBOARD_PORT (default 8300) from a background thread so it never
touches the MCP request path. Shows live decisions with full explanations,
per-session adaptive trust, latency, audit-chain verification, and a policy
editor that hot-reloads the policy (validated, versioned and logged).
"""
from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

LONG = {"ALLOW": "ALLOW", "MONITOR": "ALLOW_WITH_MONITORING", "STEP_UP": "STEP_UP_VALIDATION", "BLOCK": "BLOCK"}


def _view(r: dict) -> dict:
    """Map a contract-format audit record to the dashboard's view model."""
    if r.get("event_type") != "tool_call":
        return r
    lat = r.get("latency_ms")
    return {**r, "decision": LONG.get(r.get("decision"), r.get("decision")), "agent_id": r.get("agent"),
            "policies": r.get("policy_ids", []), "risk": r.get("risk_score") or 0,
            "trust_before": r.get("trust_score"), "trust_after": r.get("trust_score"),
            "resource_classification": r.get("classification"), "latency_ms": {"broker": lat},
            "explanation": r.get("explanation") or r.get("reason")}


def start_dashboard(core, port: int, host: str = "0.0.0.0") -> None:
    from .audit.verify import verify_log
    from .policy.engine import compile_policy

    app = FastAPI(title="ZTGate SOC")
    subscribers: set[asyncio.Queue] = set()
    loop_holder: dict = {}

    def fanout(rec: dict) -> None:
        loop = loop_holder.get("loop")
        if loop is None:
            return
        v = _view({k: x for k, x in rec.items() if k != "sig"})
        for q in list(subscribers):
            try:
                loop.call_soon_threadsafe(q.put_nowait, v)
            except Exception:
                pass

    core.audit.subscribe(fanout)
    core.system.subscribe(fanout)

    @app.on_event("startup")
    async def _startup() -> None:
        loop_holder["loop"] = asyncio.get_running_loop()

    @app.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        return HTMLResponse((Path(__file__).parent / "dashboard" / "index.html").read_text(encoding="utf-8"))

    @app.get("/api/state")
    async def state() -> dict:
        recent = [r for r in core.recent if r.get("event_type") == "tool_call"]
        counts = {v: 0 for v in LONG.values()}
        lat = []
        for r in recent:
            counts[LONG.get(r.get("decision"), "BLOCK")] += 1
            if isinstance(r.get("latency_ms"), (int, float)):
                lat.append(r["latency_ms"])
        lat.sort()

        def pct(p: float) -> float:
            return round(lat[min(len(lat) - 1, int(p * len(lat)))], 3) if lat else 0.0
        return {"policy_version": core.policy.snapshot.version, "counts": counts,
                "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "n": len(lat)},
                "trust": core.trust.snapshot()[-40:], "stepups": [], "audit_head": core.audit.head,
                "recent": [_view(r) for r in core.recent[-150:]]}

    @app.get("/api/events")
    async def events(req: Request) -> StreamingResponse:
        q: asyncio.Queue = asyncio.Queue(maxsize=2000)
        subscribers.add(q)

        async def gen():
            try:
                yield "retry: 2000\n\n"
                while not await req.is_disconnected():
                    try:
                        rec = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {json.dumps(rec, default=str)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                subscribers.discard(q)
        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/api/audit/verify")
    async def verify() -> dict:
        r = verify_log(core.audit.path, core.audit.pubkey_b64)
        return {"ok": r.ok, "records": r.records, "summary": r.summary(), "findings": [f.__dict__ for f in r.findings[:50]]}

    @app.post("/api/trust/release")
    async def release(req: Request) -> JSONResponse:
        key = (await req.json()).get("key", "")
        ok = core.trust.release(key)
        if ok:
            core.system.append("quarantine_released", {"session_key": key})
        return JSONResponse({"ok": ok})

    @app.get("/admin/policy")
    async def get_policy() -> Response:
        return Response(Path(core.policy_path).read_text(encoding="utf-8"), media_type="text/yaml")

    @app.put("/admin/policy")
    async def put_policy(req: Request) -> JSONResponse:
        text = (await req.body()).decode("utf-8")
        try:
            snap = compile_policy(text, "dashboard")
        except Exception as e:  # noqa: BLE001
            core.system.append("policy_reload_failed", {"error": str(e)[:500], "source": "dashboard"})
            return JSONResponse({"ok": False, "error": str(e)}, status_code=422)
        p = Path(core.policy_path)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(p)
        core.policy.swap(snap)
        return JSONResponse({"ok": True, "policy_version": snap.version})

    def run() -> None:
        uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)

    threading.Thread(target=run, daemon=True, name="ztgate-dashboard").start()
