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
import yaml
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
        r = verify_log(core.audit.path)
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

    def _apply_text(text: str, source: str) -> JSONResponse:
        """Validate, write atomically and hot-swap a policy text (same path for the editor and the controls)."""
        try:
            snap = compile_policy(text, source)
        except Exception as e:  # noqa: BLE001
            core.system.append("policy_reload_failed", {"error": str(e)[:500], "source": source})
            return JSONResponse({"ok": False, "error": str(e)}, status_code=422)
        p = Path(core.policy_path)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(p)
        core.policy.swap(snap)
        return JSONResponse({"ok": True, "policy_version": snap.version})

    @app.put("/admin/policy")
    async def put_policy(req: Request) -> JSONResponse:
        return _apply_text((await req.body()).decode("utf-8"), "dashboard")

    # ---- bank controls: "payments above X need a human" (maker-checker), applied live
    PAY_TOOL, PAY_ARG = "create_payment", "amount"

    def _pay_limits(text: str) -> dict:
        doc = yaml.safe_load(text) or {}
        out = {}
        for a, ap in (doc.get("agents") or {}).items():
            g = ((ap or {}).get("tools") or {}).get(PAY_TOOL)
            if a == "_default" or g is None:
                continue
            out[a] = (g.get("step_up_above") or {}).get(PAY_ARG) if isinstance(g, dict) else None
        return out

    @app.get("/api/controls")
    async def get_controls() -> dict:
        lim = _pay_limits(Path(core.policy_path).read_text(encoding="utf-8"))
        vals = [v for v in lim.values() if v is not None]
        return {"payment_limit": min(vals) if vals else None, "agents": sorted(lim)}

    @app.post("/api/controls/payment-limit")
    async def set_payment_limit(req: Request) -> JSONResponse:
        from .adapt import AdaptError, current_grant, set_grant, set_threshold
        body = await req.json()
        amount = body.get("amount")
        text = Path(core.policy_path).read_text(encoding="utf-8")
        try:
            if amount is None:
                for a in _pay_limits(text):
                    g = current_grant(text, a, PAY_TOOL)
                    if not isinstance(g, dict) or PAY_ARG not in (g.get("step_up_above") or {}):
                        continue
                    new = dict(g)
                    rest = {k: v for k, v in (g.get("step_up_above") or {}).items() if k != PAY_ARG}
                    if rest:
                        new["step_up_above"] = rest
                    else:
                        new.pop("step_up_above", None)
                    if str(new.get("note", "")).startswith(f"{PAY_ARG} above"):
                        new.pop("note", None)
                    text = set_grant(text, a, PAY_TOOL, new["decision"] if set(new) == {"decision"} else new)
            else:
                amount = float(amount)
                if not 0 < amount < 1e12:
                    raise AdaptError("amount must be a positive number")
                text, _ = set_threshold(text, PAY_TOOL, PAY_ARG, amount)
        except (AdaptError, ValueError, TypeError) as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=422)
        r = _apply_text(text, "dashboard-controls")
        if r.status_code == 200:
            core.system.append("control_changed", {"control": "payment_approval_limit", "amount": amount})
        return r

    # ---- one-click auditor report (printable; every number read from the signed audit log)
    @app.get("/report", response_class=HTMLResponse)
    async def report() -> HTMLResponse:
        from .report import build_report
        v = verify_log(core.audit.path)
        return HTMLResponse(build_report(core.audit.path, v, core.policy.snapshot.version))

    def run() -> None:
        uvicorn.run(app, host=host, port=port, log_level="warning", access_log=False)

    threading.Thread(target=run, daemon=True, name="ztgate-dashboard").start()
