"""Inline MCP proxy (Streamable HTTP / JSON-RPC 2.0).

Agents talk MCP to ZTGate; ZTGate enforces and forwards to the upstream MCP
server. tools/call is the enforcement point; tools/list is filtered to the
agent's grants (least privilege also hides capability); everything else is
passed through transparently.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import sys
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from . import __version__
from .audit.chain import AuditLog, load_or_create_key
from .audit.verify import verify_log
from .broker import Broker, CallContext
from .config import Settings, load_settings
from .detectors import dlp
from .detectors.classifier import load_classifier
from .detectors.taint import TaintStore
from .identity import IdentityVerifier
from .models import Identity, Outcome, ToolCall
from .policy.engine import PolicyEngine, PolicyWatcher, compile_policy, load_policy_file
from .stepup import StepUpService, call_digest
from .trust import TrustStore

log = logging.getLogger("ztgate")
_HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "upgrade", "accept-encoding"}


def _redact_args(args: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "…"
    if isinstance(args, dict):
        return {k: _redact_args(v, depth + 1) for k, v in args.items()}
    if isinstance(args, list):
        return [_redact_args(v, depth + 1) for v in args[:50]]
    if isinstance(args, str):
        s = args
        for h in dlp.scan(s, entropy=True):
            s = s.replace(h.value, f"[{h.kind}:{h.redacted}]")
        return s if len(s) <= 500 else s[:500] + f"…(+{len(s) - 500} chars)"
    return args


def _parse_sse(text: str) -> list[dict]:
    out, buf = [], []
    for line in text.splitlines():
        if line.startswith("data:"):
            buf.append(line[5:].lstrip())
        elif not line.strip() and buf:
            try:
                out.append(json.loads("\n".join(buf)))
            except ValueError:
                pass
            buf = []
    if buf:
        try:
            out.append(json.loads("\n".join(buf)))
        except ValueError:
            pass
    return out


class App:
    def __init__(self, settings: Settings | None = None) -> None:
        self.s = settings or load_settings()
        audit_dir = Path(self.s.audit_dir)
        audit_dir.mkdir(parents=True, exist_ok=True)
        key = load_or_create_key(self.s.audit_signing_key, self.s.audit_signing_key_path, audit_dir)
        mirror = self._siem_mirror if self.s.audit_stdout else None
        self.audit = AuditLog(audit_dir / self.s.audit_file, key, fsync=self.s.audit_fsync, mirror=mirror)
        self.policy = PolicyEngine(load_policy_file(self.s.policy_path))
        self.policy.on_reload(self._on_reload)
        self.identity = IdentityVerifier(self.s)
        self.taint = TaintStore()
        self.trust = TrustStore()
        self.stepup = StepUpService(self.s.stepup_mode, self.s.stepup_approver_url, self.s.stepup_wait_s, self.s.stepup_ttl_s)
        self.ml = load_classifier(self.s.ml_model_dir)
        self.broker = Broker(self.policy, self.identity, self.taint, self.trust, self.stepup, self.ml)
        self.client: httpx.AsyncClient | None = None
        self.watcher = PolicyWatcher(self.policy, self.s.policy_path, self.s.policy_poll_ms)
        self.recent: list[dict] = []
        self.counts = {o.value: 0 for o in Outcome}
        self.latencies: list[float] = []
        self._subscribers: set[asyncio.Queue] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self.audit.subscribe(self._fanout)
        self.audit.append("broker_start", {"version": __version__, "policy_version": self.policy.snapshot.version,
                                           "policy_sha256": self.policy.snapshot.sha256, "audit_pubkey": self.audit.pubkey_b64,
                                           "upstream": self.s.upstream_url, "ml_enabled": self.ml is not None})

    # -- audit fan-out --------------------------------------------------
    def _siem_mirror(self, rec: dict) -> None:
        ecs = {"@timestamp": rec["ts"], "event": {"kind": "event", "category": ["iam", "network"], "action": rec["event_type"],
                                                  "outcome": rec.get("decision", "unknown")},
               "agent": {"id": rec.get("agent_id")}, "ztgate": rec, "log": {"chain_head": rec["hash"]}}
        sys.stdout.write(json.dumps(ecs, default=str) + "\n")
        sys.stdout.flush()

    def _fanout(self, rec: dict) -> None:
        slim = {k: v for k, v in rec.items() if k not in ("sig",)}
        self.recent.append(slim)
        del self.recent[:-300]
        if self._loop is None:
            return
        for q in list(self._subscribers):
            try:
                self._loop.call_soon_threadsafe(q.put_nowait, slim)
            except Exception:
                pass

    def _on_reload(self, new, old, error) -> None:
        if error:
            self.audit.append("policy_reload_failed", {"error": error[:500], "policy_version": new.version, "policy_sha256": new.sha256})
            log.warning("policy reload rejected: %s", error)
        else:
            self.audit.append("policy_reload", {"policy_version": new.version, "policy_sha256": new.sha256,
                                                "previous_version": old.version if old else None})
            log.info("policy reloaded -> %s", new.version)

    # -- identity -------------------------------------------------------
    async def verify_identity(self, headers: dict[str, str], meta: dict | None) -> Identity:
        token = IdentityVerifier.extract_token(headers, meta, self.s.token_headers)
        agents = self.policy.snapshot.agents
        if self.s.identity_mode == "introspect" and self.s.identity_introspect_url:
            return await self.identity.introspect(token, self.s.identity_introspect_url, self.client, agents)
        return self.identity.verify(token, agents)

    # -- upstream -------------------------------------------------------
    async def forward(self, body: Any, headers: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
        assert self.client is not None
        fh = {k: v for k, v in headers.items() if k.lower() not in _HOP}
        fh["accept"] = "application/json, text/event-stream"
        fh["content-type"] = "application/json"
        r = await self.client.post(self.s.upstream_url, content=json.dumps(body), headers=fh)
        out_h = {k: v for k, v in r.headers.items() if k.lower() in ("mcp-session-id", "mcp-protocol-version")}
        if r.status_code == 202 or not r.content:
            return r.status_code, None, out_h
        ctype = r.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            msgs = _parse_sse(r.text)
            if isinstance(body, dict):
                rid = body.get("id")
                match = [m for m in msgs if isinstance(m, dict) and m.get("id") == rid]
                return r.status_code, (match[-1] if match else (msgs[-1] if msgs else None)), out_h
            return r.status_code, msgs, out_h
        try:
            return r.status_code, r.json(), out_h
        except ValueError:
            return r.status_code, {"jsonrpc": "2.0", "id": body.get("id") if isinstance(body, dict) else None,
                                   "error": {"code": -32603, "message": f"upstream returned non-JSON ({r.status_code})"}}, out_h

    # -- tools/call -----------------------------------------------------
    def _deny_result(self, msg: dict, ctx: CallContext) -> dict:
        v = ctx.verdict
        text = f"[ZTGate {v.outcome.value}] {v.explanation}"
        if v.remediation:
            text += " Remediation: " + " ".join(v.remediation)
        if v.challenge_id:
            text += f" (challenge_id={v.challenge_id})"
        return {"jsonrpc": "2.0", "id": msg.get("id"),
                "result": {"content": [{"type": "text", "text": text}], "isError": True,
                           "_meta": {"ztgate": {"decision": v.outcome.value, "challenge_id": v.challenge_id,
                                                "risk": round(v.risk, 3), "signals": [s.id for s in v.signals]}}}}

    async def handle_tool_call(self, msg: dict, headers: dict[str, str]) -> tuple[Any, dict[str, str]]:
        t0 = time.perf_counter()
        params = msg.get("params") or {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else None
        call = ToolCall(tool=str(params.get("name", "")), arguments=params.get("arguments") or {}, request_id=msg.get("id"),
                        intent=(meta or {}).get("intent") or (meta or {}).get("task"))
        ident = await self.verify_identity(headers, meta)
        tsess = headers.get("mcp-session-id")
        ctx = self.broker.pre_call(ident, call, tsess)
        v = ctx.verdict
        out_h: dict[str, str] = {}

        if v.outcome == Outcome.STEP_UP_VALIDATION:
            digest = call_digest(ident.agent_id or "", call.tool, call.arguments)
            ch = await self.stepup.request(ident.agent_id or "", ident.session_id, call.tool, digest,
                                           v.explanation, self.client, {"signals": [s.id for s in v.signals]})
            v.challenge_id = ch.id
            if ch.status == "approved":
                ch.status = "consumed"
                v.policies.append(f"stepup:{ch.id}:approved_by:{ch.decided_by}")
                v.explanation += f" Step-up approved by {ch.decided_by}; executed with monitoring."
                v.outcome = Outcome.ALLOW_WITH_MONITORING
                v.remediation = []
            elif ch.status == "denied":
                v.policies.append(f"stepup:{ch.id}:denied_by:{ch.decided_by}")
                v.explanation += f" Step-up denied by {ch.decided_by}."

        upstream_status = None
        post_signals = []
        post_info: dict[str, Any] = {}
        upstream_ms = 0.0
        if v.outcome in (Outcome.ALLOW, Outcome.ALLOW_WITH_MONITORING):
            t_up = time.perf_counter()
            try:
                upstream_status, resp, out_h = await self.forward(msg, headers)
                upstream_ms = (time.perf_counter() - t_up) * 1000
            except httpx.TimeoutException:
                resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32001, "message": "upstream tool timed out"}}
                upstream_status = 504
            except httpx.HTTPError as e:
                resp = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32002, "message": f"upstream unavailable: {type(e).__name__}"}}
                upstream_status = 502
            if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
                try:
                    new_result, post_signals, post_info = self.broker.post_call(ctx, resp["result"])
                    resp["result"] = new_result
                except Exception as e:  # noqa: BLE001
                    log.exception("post-call inspection failed")
                    if ctx.policy and ctx.policy.fail_mode == "closed":
                        resp = {"jsonrpc": "2.0", "id": msg.get("id"),
                                "result": {"content": [{"type": "text", "text": "[ZTGate BLOCK] Response inspection failed; tool is fail-closed."}],
                                           "isError": True}}
                        post_info["fail_mode_applied"] = "closed"
                    post_info["post_error"] = type(e).__name__
                if isinstance(resp.get("result"), dict):
                    resp["result"].setdefault("_meta", {})
                    if isinstance(resp["result"]["_meta"], dict):
                        resp["result"]["_meta"]["ztgate"] = {"decision": v.outcome.value, "risk": round(v.risk, 3)}
        else:
            resp = self._deny_result(msg, ctx)

        total_ms = (time.perf_counter() - t0) * 1000
        if upstream_status in (504, 502) and not upstream_ms:
            upstream_ms = (time.perf_counter() - t_up) * 1000
        broker_ms = max(0.0, total_ms - upstream_ms)
        self.counts[v.outcome.value] += 1
        self.latencies.append(broker_ms)
        del self.latencies[:-5000]
        snap = self.policy.snapshot
        self.audit.append("tool_call", {
            "request_id": msg.get("id"),
            "agent_id": ident.agent_id,
            "session_id": ident.session_id or tsess,
            "identity_verified": ident.verified,
            "token_fp": ident.token_fingerprint,
            "tool": call.tool,
            "args_digest": hashlib.sha256(json.dumps(call.arguments, sort_keys=True, default=str).encode()).hexdigest(),
            "args": _redact_args(call.arguments) if self.s.audit_redact_args else call.arguments,
            "decision": v.outcome.value,
            "risk": round(v.risk, 3),
            "signals": [s.to_dict() for s in v.signals] + [s.to_dict() for s in post_signals],
            "policies": v.policies,
            "explanation": v.explanation,
            "remediation": v.remediation,
            "challenge_id": v.challenge_id,
            "trust_before": round(v.trust_before, 1),
            "trust_after": round(v.trust_after, 1),
            "resource_classification": ["Public", "Internal", "Confidential", "Restricted"][ctx.policy.resource_class] if ctx.policy else None,
            "fail_mode": ctx.policy.fail_mode if ctx.policy else "closed",
            "fail_mode_applied": v.fail_mode_applied or post_info.get("fail_mode_applied"),
            "upstream_status": upstream_status,
            "response": post_info,
            "policy_version": snap.version,
            "policy_sha256": snap.sha256,
            "latency_ms": {"broker": round(broker_ms, 3), "upstream": round(upstream_ms, 3), "total": round(total_ms, 3),
                           **{k: round(x, 3) for k, x in ctx.stages.items()}},
        })
        return resp, out_h

    # -- tools/list filtering ------------------------------------------
    async def filter_tools(self, resp: Any, headers: dict[str, str], meta: dict | None) -> Any:
        if not (isinstance(resp, dict) and isinstance(resp.get("result"), dict)):
            return resp
        ident = await self.verify_identity(headers, meta)
        if not ident.verified:
            return resp
        ap = self.policy.snapshot.doc.agents.get(ident.agent_id)
        if not ap:
            return resp
        tools = resp["result"].get("tools")
        if isinstance(tools, list):
            resp["result"]["tools"] = [t for t in tools if isinstance(t, dict) and (g := ap.grant(t.get("name", ""))) and g.decision != "deny"]
        return resp

    async def handle_message(self, msg: Any, headers: dict[str, str]) -> tuple[Any, dict[str, str], int | None]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid JSON-RPC request"}}, {}, None
        method = msg.get("method")
        if method == "tools/call":
            resp, h = await self.handle_tool_call(msg, headers)
            return resp, h, None
        try:
            status, resp, h = await self.forward(msg, headers)
        except httpx.HTTPError as e:
            return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32002, "message": f"upstream unavailable: {type(e).__name__}"}}, {}, None
        if method == "tools/list":
            params = msg.get("params") or {}
            resp = await self.filter_tools(resp, headers, params.get("_meta") if isinstance(params.get("_meta"), dict) else None)
        return resp, h, status


def create_app(settings: Settings | None = None) -> FastAPI:
    core = App(settings)
    s = core.s
    api = FastAPI(title="ZTGate", version=__version__)
    api.state.core = core

    @api.on_event("startup")
    async def _startup() -> None:
        core._loop = asyncio.get_running_loop()
        core.client = httpx.AsyncClient(timeout=httpx.Timeout(s.upstream_timeout_s, connect=5.0),
                                        limits=httpx.Limits(max_connections=200, max_keepalive_connections=50))
        core.watcher.start()

    @api.on_event("shutdown")
    async def _shutdown() -> None:
        core.watcher.stop()
        if core.client:
            await core.client.aclose()

    def _admin_ok(req: Request) -> bool:
        if not s.admin_token:
            return True
        return req.headers.get("x-admin-token") == s.admin_token or req.headers.get("authorization") == f"Bearer {s.admin_token}"

    @api.post("/mcp")
    async def mcp(req: Request) -> Response:
        headers = dict(req.headers)
        try:
            body = await req.json()
        except ValueError:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}, status_code=400)
        if isinstance(body, list):
            results, out_h = [], {}
            for m in body:
                r, h, _ = await core.handle_message(m, headers)
                out_h.update(h)
                if r is not None and isinstance(m, dict) and "id" in m:
                    results.append(r)
            return JSONResponse(results, headers=out_h) if results else Response(status_code=202, headers=out_h)
        resp, out_h, status = await core.handle_message(body, headers)
        if resp is None:
            return Response(status_code=status or 202, headers=out_h)
        return JSONResponse(resp, headers=out_h)

    @api.get("/mcp")
    async def mcp_get() -> Response:
        return Response(status_code=405, headers={"allow": "POST, DELETE"})

    @api.delete("/mcp")
    async def mcp_delete(req: Request) -> Response:
        assert core.client is not None
        h = {k: v for k, v in req.headers.items() if k.lower() not in _HOP}
        try:
            r = await core.client.delete(s.upstream_url, headers=h)
            return Response(status_code=r.status_code)
        except httpx.HTTPError:
            return Response(status_code=502)

    # -- direct decision API (testing / integration) ---------------------
    @api.post("/v1/evaluate")
    async def evaluate(req: Request) -> JSONResponse:
        """Dry-run a decision without executing the tool (no state change to taint store beyond call counter)."""
        body = await req.json()
        headers = dict(req.headers)
        if body.get("token"):
            headers["authorization"] = "Bearer " + body["token"]
        ident = await core.verify_identity(headers, None)
        ctx = core.broker.pre_call(ident, ToolCall(body.get("tool", ""), body.get("arguments") or {}, intent=body.get("intent")))
        return JSONResponse({"agent": ident.agent_id, **ctx.verdict.to_dict(), "policy_version": core.policy.snapshot.version})

    # -- health / admin --------------------------------------------------
    @api.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok", "version": __version__, "policy_version": core.policy.snapshot.version,
                "audit_head": core.audit.head, "ml_enabled": core.ml is not None}

    @api.post("/admin/policy/reload")
    async def reload(req: Request) -> JSONResponse:
        if not _admin_ok(req):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        ok, msg = core.policy.reload_from_file(s.policy_path)
        return JSONResponse({"ok": ok, "message": msg, "policy_version": core.policy.snapshot.version}, status_code=200 if ok else 422)

    @api.put("/admin/policy")
    async def put_policy(req: Request) -> JSONResponse:
        if not _admin_ok(req):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        text = (await req.body()).decode("utf-8")
        try:
            snap = compile_policy(text, "api")
        except Exception as e:  # noqa: BLE001
            core.audit.append("policy_reload_failed", {"error": str(e)[:500], "source": "api"})
            return JSONResponse({"ok": False, "error": str(e)}, status_code=422)
        p = Path(s.policy_path)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(p)
        core.policy.swap(snap)
        return JSONResponse({"ok": True, "policy_version": snap.version})

    @api.get("/admin/policy")
    async def get_policy() -> Response:
        return Response(Path(s.policy_path).read_text(encoding="utf-8"), media_type="text/yaml")

    # -- SOC dashboard API -----------------------------------------------
    @api.get("/api/state")
    async def state() -> dict:
        lat = sorted(core.latencies)
        def pct(p: float) -> float:
            return round(lat[min(len(lat) - 1, int(p * len(lat)))], 3) if lat else 0.0
        sessions = []
        for st in core.taint.sessions()[-50:]:
            sessions.append({"key": st.key, "agent": st.agent, "calls": st.call_no, "max_class": st.max_class_seen,
                             "exposed": bool(st.exposure), "untrusted_reads": st.untrusted_reads})
        return {"version": __version__, "policy_version": core.policy.snapshot.version, "counts": core.counts,
                "latency_ms": {"p50": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "n": len(lat)},
                "trust": core.trust.snapshot(), "sessions": sessions, "stepups": core.stepup.pending(),
                "audit_head": core.audit.head, "recent": core.recent[-100:]}

    @api.get("/api/events")
    async def events(req: Request) -> StreamingResponse:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        core._subscribers.add(q)

        async def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    if await req.is_disconnected():
                        break
                    try:
                        rec = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {json.dumps(rec, default=str)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keepalive\n\n"
            finally:
                core._subscribers.discard(q)
        return StreamingResponse(gen(), media_type="text/event-stream")

    @api.post("/api/stepup/{cid}/{action}")
    async def stepup_decide(cid: str, action: str, req: Request) -> JSONResponse:
        if not _admin_ok(req):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        if action not in ("approve", "deny"):
            return JSONResponse({"error": "action must be approve|deny"}, status_code=400)
        c = core.stepup.decide(cid, action == "approve", req.headers.get("x-analyst", "soc-analyst"))
        if not c:
            return JSONResponse({"error": "no pending challenge"}, status_code=404)
        core.audit.append("step_up_decision", {"challenge_id": cid, "agent_id": c.agent, "tool": c.tool,
                                               "decision": c.status, "decided_by": c.decided_by})
        return JSONResponse(c.public())

    @api.post("/api/trust/release")
    async def trust_release(req: Request) -> JSONResponse:
        if not _admin_ok(req):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        key = (await req.json()).get("key", "")
        ok = core.trust.release(key)
        if ok:
            core.audit.append("quarantine_released", {"session_key": key, "by": req.headers.get("x-analyst", "soc-analyst")})
        return JSONResponse({"ok": ok})

    @api.post("/api/audit/verify")
    async def audit_verify() -> dict:
        r = verify_log(core.audit.path, core.audit.pubkey_b64)
        return {"ok": r.ok, "records": r.records, "summary": r.summary(),
                "findings": [f.__dict__ for f in r.findings[:50]]}

    @api.get("/", response_class=HTMLResponse)
    async def dashboard() -> HTMLResponse:
        if not s.dashboard:
            return HTMLResponse("ZTGate", status_code=200)
        html = (Path(__file__).parent / "dashboard" / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(html)

    return api
