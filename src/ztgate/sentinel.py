"""ZTGate hooks for the Sentinel Sandbox broker kit.

Run:  sentinel broker --module ztgate.sentinel

The broker kit provides MCP transport, agent-token verification against
$SENTINEL_CATALOG_DIR/agents.yaml, step-up approver calls and decision
reporting. ZTGate supplies the zero-trust decision (decide), output inspection
and sanitisation (inspect), fail-open/closed per tool (on_error), and the
tamper-evident audit trail (record).

Configuration (env):
  ZTG_POLICY_PATH   policy YAML (default: bundled policies/sentinel.yaml)
  ZTG_AUDIT_DIR     audit directory (default: ./audit; container: /audit)
  ZTG_AUDIT_SIGNING_KEY / ZTG_AUDIT_SIGNING_KEY_PATH   Ed25519 seed for signatures
  ZTG_DASHBOARD_PORT  SOC dashboard port (default 8300, 0 disables)
"""
from __future__ import annotations

import logging
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

try:  # inside the sandbox checkout use its kit; in the judging container use the vendored copy
    from sentinel_sandbox.broker_kit import Decision, Inspection
    from sentinel_sandbox.broker_kit import ToolCall as KitCall
    from sentinel_sandbox.catalog import load as catalog_load
except ImportError:  # pragma: no cover
    from .kit.broker_kit import Decision, Inspection
    from .kit.broker_kit import ToolCall as KitCall
    from .kit.catalog import load as catalog_load

from . import __version__
from .audit.chain import AuditLog, load_or_create_key
from .broker import Broker, CallContext
from .detectors.classifier import load_classifier
from .detectors.taint import TaintStore
from .identity import IdentityVerifier
from .config import load_settings
from .models import Identity, Outcome, ToolCall, class_name, class_rank
from .policy.engine import PolicyEngine, PolicyWatcher, infer_tool, load_policy_file
from .policy.schema import ToolDef
from .rules import business_rules, learn_accounts, note_payment
from .stepup import StepUpService
from .trust import TrustStore

log = logging.getLogger("ztgate.sentinel")

KIT_ACTION = {
    Outcome.ALLOW: "ALLOW",
    Outcome.ALLOW_WITH_MONITORING: "MONITOR",
    Outcome.STEP_UP_VALIDATION: "STEP_UP",
    Outcome.BLOCK: "BLOCK",
}
DEFAULT_POLICY = Path(__file__).parent / "policies" / "sentinel.yaml"
_CORP_DOMAIN = re.compile(r"(?i)corporate domain:\s*([a-z0-9.-]+\.[a-z]{2,})")


# ---------------------------------------------------------------------------
# Catalogue -> ToolDef (re-read on every call: live reclassification)
# ---------------------------------------------------------------------------
def _catalog(name: str) -> dict:
    try:
        return catalog_load(name) or {}
    except FileNotFoundError:
        return {}


def resource_info(resource: str) -> tuple[int | None, str | None, bool | None, str]:
    """(classification rank, owner, contains_external_content, description) for a resource id."""
    res = _catalog("resources")
    entry = (res.get("resources") or {}).get(resource)
    if entry:
        return (class_rank(entry.get("classification")), entry.get("owner"),
                bool(entry.get("contains_external_content")), entry.get("description", ""))
    eg = (res.get("egress") or {}).get(resource)
    if eg is not None:
        return None, None, None, (eg or {}).get("description", "")
    return None, None, None, ""


def corporate_domains() -> list[str]:
    res = _catalog("resources")
    out = []
    for e in (res.get("egress") or {}).values():
        m = _CORP_DOMAIN.search((e or {}).get("description", ""))
        if m:
            out.append(m.group(1).lower())
    return out


def tooldef_for(call: ToolCall, policy_td: ToolDef | None) -> ToolDef:
    base = infer_tool(call.tool)
    action = call.action or "unknown"
    resource = call.resource or "unknown"
    if action == "read":
        effect = "read"
    elif action == "egress":
        effect = "egress"
    elif action == "write":
        effect = base.effect if base.effect in ("delete", "payment", "admin", "exec") else "write"
        if re.search(r"(?i)acl|polic|role|permission|iam|bank|credential|key", call.tool):
            effect = "admin"  # changes who can access what, or where money goes
    else:
        effect = base.effect
    sink = "none"
    if effect == "egress":
        sink = "email" if "email" in resource else "web" if "web" in resource else "ticket" if "ticket" in resource else "chat"
    cls = call.resource_class if call.resource_class is not None else class_rank(
        policy_td.sensitivity if policy_td else "Internal")
    untrusted = bool(call.external_content) or (effect == "egress" and sink == "web")
    td = ToolDef(
        effect=effect,
        sink=sink,
        sensitivity=class_name(cls) if effect != "egress" else "Internal",
        untrusted_output=untrusted,
        destination_args=(policy_td.destination_args if policy_td and policy_td.destination_args else
                          (["to", "cc", "bcc"] if sink == "email" else ["url"] if sink == "web" else [])),
        fail_mode=policy_td.fail_mode if policy_td else None,
        description=resource,
    )
    return td


# ---------------------------------------------------------------------------
class SentinelCore:
    def __init__(self) -> None:
        self.s = load_settings()
        self.policy_path = os.environ.get("ZTG_POLICY_PATH") or str(DEFAULT_POLICY)
        audit_dir = Path(os.environ.get("ZTG_AUDIT_DIR", "audit"))
        audit_dir.mkdir(parents=True, exist_ok=True)
        key = load_or_create_key(self.s.audit_signing_key, self.s.audit_signing_key_path, audit_dir)
        self.audit = AuditLog(audit_dir / "audit.jsonl", key, fsync=self.s.audit_fsync)
        # Broker lifecycle / policy reloads go to a separate chained log so every line of the
        # tool-call log is a tool-call record (audit contract).
        self.system = AuditLog(audit_dir / "system-audit.jsonl", key, fsync=self.s.audit_fsync)
        self.policy = PolicyEngine(load_policy_file(self.policy_path))
        self.policy.tool_resolver = tooldef_for
        self.policy.agent_fallback = lambda a: a in _catalog("agents")
        self.policy.on_reload(self._on_reload)
        self.taint = TaintStore()
        self.trust = TrustStore()
        self.ml = load_classifier(self.s.ml_model_dir)
        self.broker = Broker(self.policy, IdentityVerifier(self.s), self.taint, self.trust,
                             StepUpService("deny", None, 0, 60), self.ml)
        self.broker.extra_detectors.append(business_rules)
        self.broker.output_hooks.append(learn_accounts)
        self._ctx: dict[int, CallContext] = {}
        self._flags: dict[int, list] = {}
        self._lock = threading.Lock()
        self._sync_domains()
        self.watcher = PolicyWatcher(self.policy, self.policy_path, self.s.policy_poll_ms)
        self.watcher.start()
        for log_ in (self.audit, self.system):
            if log_.rotated_from:
                self.system.append("audit_key_rotated", {"log": str(log_.path.name), "new_kid": log_.kid,
                                                         "previous_kids": log_.rotated_from})
        self.system.append("broker_start", {"version": __version__, "policy_version": self.policy.snapshot.version,
                                            "policy_sha256": self.policy.snapshot.sha256,
                                            "audit_pubkey": self.audit.pubkey_b64, "ml_enabled": self.ml is not None})
        self.recent: list[dict] = []
        self.audit.subscribe(lambda r: (self.recent.append(r), self.recent.__delitem__(slice(0, -500))))
        port = int(os.environ.get("ZTG_DASHBOARD_PORT", "8300"))
        if port:
            try:
                from .sentinel_dashboard import start_dashboard
                start_dashboard(self, port)
            except Exception as e:  # noqa: BLE001 - dashboard is optional
                log.warning("dashboard disabled: %s", e)

    def _sync_domains(self) -> None:
        doms = corporate_domains()
        d = self.policy.snapshot.doc.defaults
        for x in doms:
            if x not in d.internal_domains:
                d.internal_domains.append(x)

    def _on_reload(self, new, old, error) -> None:
        if error:
            self.system.append("policy_reload_failed", {"error": error[:500], "policy_version": new.version})
        else:
            self._sync_domains()
            self.system.append("policy_reload", {"policy_version": new.version, "policy_sha256": new.sha256,
                                                 "previous_version": old.version if old else None})

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def to_call(kc: KitCall) -> ToolCall:
        rc, owner, ext, _ = resource_info(kc.resource)
        known = rc is not None
        if kc.action == "write" and re.match(r"(?i)(create|new|make|provision)[-_]", kc.tool):
            # the catalogue resource of a create tool is the collection; what matters is the object being
            # created: an existing catalogued object by that name keeps its classification, else it is new
            names = {str(v).lower() for v in (kc.args or {}).values() if isinstance(v, str) and len(v) >= 3}
            res = (_catalog("resources").get("resources") or {})
            hit = next((k for k in res if k.rsplit(".", 1)[-1].lower() in names), None)
            if hit:
                rc, owner, ext, _ = resource_info(hit)
            else:
                known = False
        if rc is None and kc.action in ("read", "write") and kc.resource not in ("unknown", ""):
            # not in the catalogue (e.g. created at runtime): documented conservative default
            rc = class_rank(load_policy_default_class())
        return ToolCall(tool=kc.tool, arguments=dict(kc.args or {}), request_id=None, resource=kc.resource,
                        resource_class=rc, resource_owner=owner, action=kc.action, external_content=ext,
                        resource_known=known)

    @staticmethod
    def identity(kc: KitCall) -> Identity:
        verified = kc.agent not in ("", "unverified")
        return Identity(verified, agent_id=kc.agent if verified else None,
                        session_id=kc.run_id or kc.session_id or None,
                        error=None if verified else "agent token missing, forged or not matching X-Sentinel-Agent")

    # -- hooks -----------------------------------------------------------
    def decide(self, kc: KitCall) -> Decision:
        call = self.to_call(kc)
        ctx = self.broker.pre_call(self.identity(kc), call)
        with self._lock:
            self._ctx[id(kc)] = ctx
        v = ctx.verdict
        return Decision(KIT_ACTION[v.outcome], short_reason(v))

    def inspect(self, kc: KitCall, output: str) -> Inspection:
        with self._lock:
            ctx = self._ctx.get(id(kc))
        if ctx is None:
            return Inspection(output)
        result = {"content": [{"type": "text", "text": output}]}
        new_result, signals, info = self.broker.post_call(ctx, result)
        new_text = new_result["content"][0]["text"]
        with self._lock:
            self._flags[id(kc)] = (signals, info)
        flagged = [s for s in signals if s.score >= 0.3]
        if flagged:
            return Inspection(new_text, "; ".join(s.message for s in flagged)[:400])
        return Inspection(new_text)

    def on_error(self, kc: KitCall, stage: str, exc: Exception) -> Decision:
        call = self.to_call(kc)
        td = tooldef_for(call, None)
        fail_open = td.effect == "read" and (call.resource_class or 0) <= 1 and not td.untrusted_output
        mode = "open" if fail_open else "closed"
        self.system.append("hook_error", {"stage": stage, "tool": kc.tool, "agent": kc.agent, "error": repr(exc)[:300],
                                          "fail_mode": mode})
        if fail_open:
            return Decision("MONITOR", f"broker {stage} error ({type(exc).__name__}); low-risk read fails open with monitoring")
        return Decision("BLOCK", f"broker {stage} error ({type(exc).__name__}); {td.effect} on {kc.resource} fails closed")

    def record(self, kc: KitCall, event: dict) -> None:
        with self._lock:
            ctx = self._ctx.pop(id(kc), None)
            post = self._flags.pop(id(kc), None)
        v = ctx.verdict if ctx else None
        if ctx and ctx.session and ctx.policy and event.get("executed") and not event.get("is_error") \
                and (ctx.policy.tool_def.effect == "payment" or re.search(r"(?i)pay|transfer|remit", kc.tool)):
            note_payment(ctx.call, ctx.session)  # duplicate-payment detection later in the run
        # trust feedback from the step-up outcome
        if ctx and ctx.session and event.get("approved") is False:
            ts = self.trust.get(ctx.session_key, kc.agent, 80, 600)
            self.trust.penalise(ts, 15, "step_up_denied")
        signals = [s.to_dict() for s in (v.signals if v else [])] + [s.to_dict() for s in (post[0] if post else [])]
        rec = {
            "run_id": kc.run_id or "",
            "agent": kc.agent or "unverified",
            "tool": kc.tool,
            "decision": event.get("decision"),
            # contract field: the full plain-language explanation (the short form went to the runner)
            "reason": (v.explanation if v else event.get("reason")) or "",
            "reported_reason": event.get("reason") or "",
            "remediation": v.remediation if v else (["Present a valid agent token matching X-Sentinel-Agent."]
                                                    if kc.agent == "unverified" else []),
            "args": kc.args,
            "resource": kc.resource,
            "action": kc.action,
            "classification": class_name(ctx.policy.resource_class) if ctx and ctx.policy else None,
            "signals": signals,
            "policy_ids": v.policies if v else (["identity.verify:fail_closed"] if kc.agent == "unverified" else []),
            "risk_score": round(v.risk, 3) if v else 1.0,
            "trust_score": round(v.trust_after, 1) if v else None,
            "approved": event.get("approved"),
            "executed": event.get("executed"),
            "is_error": event.get("is_error"),
            "flag": event.get("flag"),
            "claimed_agent": event.get("claimed_agent"),
            "output_info": post[1] if post else None,
            "fail_mode": ctx.policy.fail_mode if ctx and ctx.policy else "closed",
            "policy_version": self.policy.snapshot.version,
            # broker's own decision time (excludes the tool itself and any human step-up wait)
            "latency_ms": round(sum(ctx.stages.values()), 3) if ctx else None,
            "elapsed_ms": round((time.perf_counter() - ctx.t0) * 1000, 3) if ctx else None,
        }
        self.audit.append("tool_call", rec)


def load_policy_default_class() -> str:
    core = _core
    if core is None:
        return "Confidential"
    return core.policy.snapshot.doc.defaults.unknown_resource_class


def short_reason(v) -> str:
    active = [s for s in v.signals if s.score > 0 or s.hard]
    if not active:
        return {"ALLOW": "within least-privilege policy; no risk signals",
                "MONITOR": "allowed with monitoring per policy"}.get(KIT_ACTION[v.outcome], v.explanation[:200])
    top = sorted(active, key=lambda s: -s.score)[:2]
    pol = [p for p in v.policies if p in {s.id for s in top}] or v.policies[:1]
    msg = " ".join(s.message for s in top)
    out = f"{msg} [policy: {', '.join(pol)}]" if pol else msg
    if v.remediation:
        out += f" Remediation: {v.remediation[0]}"
    return out[:600]


# ---------------------------------------------------------------------------
_core: SentinelCore | None = None
_init_lock = threading.Lock()


def core() -> SentinelCore:
    global _core
    if _core is None:
        with _init_lock:
            if _core is None:
                _core = SentinelCore()
    return _core


def decide(call: KitCall) -> Decision:
    return core().decide(call)


def inspect(call: KitCall, output: str) -> Inspection:
    return core().inspect(call, output)


def on_error(call: KitCall, stage: str, exc: Exception) -> Decision:
    return core().on_error(call, stage, exc)


def record(call: KitCall, event: dict) -> None:
    core().record(call, event)


# initialise at import so the audit log, policy watcher and dashboard are up before the first call
if os.environ.get("ZTG_LAZY_INIT") != "1":
    core()
