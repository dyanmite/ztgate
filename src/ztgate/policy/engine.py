"""Policy loading, compilation, evaluation and hot reload.

The active policy is an immutable PolicySnapshot. Reload builds a new snapshot
off to the side, validates it fully, then swaps a single reference (atomic in
CPython). A bad policy never replaces a good one.
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

import yaml

from ..models import Outcome, Signal, ToolCall, class_name, class_rank
from .schema import AgentPolicy, ArgConstraint, PolicyDoc, ToolDef, ToolGrant

_DECISION_TO_OUTCOME = {
    "allow": Outcome.ALLOW,
    "monitor": Outcome.ALLOW_WITH_MONITORING,
    "step_up": Outcome.STEP_UP_VALIDATION,
    "deny": Outcome.BLOCK,
}

# Name-based effect inference for tools missing from the catalogue. Used only to
# raise risk / choose fail-closed; it never grants anything.
_INFER = [
    (re.compile(r"(send|email|mail|post|publish|share|notify|webhook|http|fetch_url|upload|sms|slack|message)"), ("egress", "web")),
    (re.compile(r"(pay|transfer|refund|wire|payout|invoice_pay|disburse)"), ("payment", "none")),
    (re.compile(r"(delete|remove|drop|purge|destroy|terminate|wipe)"), ("delete", "none")),
    (re.compile(r"(exec|run|shell|command|script|deploy)"), ("exec", "none")),
    (re.compile(r"(grant|role|permission|iam|policy|privilege|admin|sudo|access_key|credential)"), ("admin", "none")),
    (re.compile(r"(update|write|create|modify|set|edit|patch|add)"), ("write", "none")),
]


_RESOURCE_KEY = re.compile(r"(?i)(path|file|doc|document|resource|uri|bucket|object|table|record|folder|secret|key_name|dataset|report)(_?id|_?name)?s?$|^(id|name)$")


def infer_tool(name: str) -> ToolDef:
    n = name.lower()
    for rx, (effect, sink) in _INFER:
        if rx.search(n):
            return ToolDef(effect=effect, sink=sink, sensitivity="Confidential", fail_mode="closed")
    return ToolDef(effect="read", sensitivity="Internal")


@dataclass(frozen=True)
class PolicySnapshot:
    doc: PolicyDoc
    sha256: str
    loaded_at: float
    source: str

    @property
    def version(self) -> str:
        return f"{self.doc.version}+{self.sha256[:12]}"

    @property
    def agents(self) -> set[str]:
        return set(self.doc.agents)

    def tool_def(self, tool: str) -> tuple[ToolDef, bool]:
        td = self.doc.tools.get(tool)
        if td is not None:
            return td, True
        return infer_tool(tool), False

    def fail_mode(self, tool: str) -> str:
        td, _ = self.tool_def(tool)
        if td.fail_mode:
            return td.fail_mode
        if td.effect == "read" and class_rank(td.sensitivity) <= 1:
            return "open"
        return "closed"


def compile_policy(text: str, source: str = "<memory>") -> PolicySnapshot:
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ValueError("policy root must be a mapping")
    doc = PolicyDoc.model_validate(data)
    # Semantic validation: catch contradictions at load time, not at runtime.
    errors: list[str] = []
    for aname, ap in doc.agents.items():
        for tname in ap.tools:
            td = doc.tools.get(tname)
            g = ap.grant(tname)
            if td and g and g.decision != "deny" and class_rank(td.sensitivity) > class_rank(ap.clearance):
                errors.append(f"agent {aname} granted {tname} ({td.sensitivity}) above clearance {ap.clearance}")
            if g:
                for arg, c in g.constraints.items():
                    for rx in (c.regex, c.deny_regex):
                        if rx:
                            try:
                                re.compile(rx)
                            except re.error as e:
                                errors.append(f"agent {aname} tool {tname} arg {arg}: bad regex {rx!r}: {e}")
    if errors:
        raise ValueError("policy semantic errors: " + "; ".join(errors))
    sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return PolicySnapshot(doc=doc, sha256=sha, loaded_at=time.time(), source=source)


def load_policy_file(path: str | Path) -> PolicySnapshot:
    p = Path(path)
    return compile_policy(p.read_text(encoding="utf-8"), str(p))


# ---------------------------------------------------------------------------
@dataclass
class PolicyResult:
    outcome: Outcome
    signals: list[Signal] = field(default_factory=list)
    policies: list[str] = field(default_factory=list)
    tool_def: ToolDef | None = None
    tool_known: bool = True
    grant: ToolGrant | None = None
    agent: AgentPolicy | None = None
    resource_class: int = 0
    fail_mode: str = "closed"


def _domain_of(value: str) -> str | None:
    v = value.strip().lower()
    if "://" in v:
        host = urlsplit(v).hostname
        return host or None
    m = re.search(r"@([a-z0-9.-]+\.[a-z]{2,})\b", v)
    if m:
        return m.group(1)
    return None


def domain_allowed(domain: str, allowed: list[str]) -> bool:
    d = domain.lower().rstrip(".")
    for a in allowed:
        a = a.lower().lstrip("*.").rstrip(".")
        if d == a or d.endswith("." + a):
            return True
    return False


def _iter_strings(obj: Any, depth: int = 0):
    if depth > 6:
        return
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from _iter_strings(v, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from _iter_strings(v, depth + 1)


def _check_constraint(arg: str, value: Any, c: ArgConstraint) -> str | None:
    vals = value if isinstance(value, list) else [value]
    for v in vals:
        if c.enum is not None and v not in c.enum:
            return f"{arg}={v!r} not in allowed set {c.enum}"
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            if c.max is not None and v > c.max:
                return f"{arg}={v} exceeds max {c.max}"
            if c.min is not None and v < c.min:
                return f"{arg}={v} below min {c.min}"
        if isinstance(v, str):
            if c.max_len is not None and len(v) > c.max_len:
                return f"{arg} length {len(v)} exceeds {c.max_len}"
            if c.regex and not re.fullmatch(c.regex, v):
                return f"{arg} does not match required pattern"
            if c.deny_regex and re.search(c.deny_regex, v, re.I):
                return f"{arg} matches forbidden pattern"
            if c.allowed_domains is not None:
                d = _domain_of(v)
                if d and not domain_allowed(d, c.allowed_domains):
                    return f"{arg} destination domain {d!r} not in allowed list"
    return None


class RateLimiter:
    def __init__(self) -> None:
        self._w: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: tuple[str, str], limit: int, window: float = 60.0) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._w[key]
            while q and now - q[0] > window:
                q.popleft()
            q.append(now)
            return len(q) > limit


class PolicyEngine:
    def __init__(self, snapshot: PolicySnapshot) -> None:
        self._snap = snapshot
        self.rates = RateLimiter()
        # Optional: build the ToolDef from an external catalogue per call (live reclassification).
        self.tool_resolver: Callable[[ToolCall, ToolDef | None], ToolDef | None] | None = None
        # Optional: is this a verified agent that may use the `_default` profile?
        self.agent_fallback: Callable[[str], bool] | None = None
        self._listeners: list[Callable[[PolicySnapshot, PolicySnapshot | None, str | None], None]] = []

    @property
    def snapshot(self) -> PolicySnapshot:
        return self._snap

    def on_reload(self, fn: Callable[[PolicySnapshot, PolicySnapshot | None, str | None], None]) -> None:
        self._listeners.append(fn)

    def swap(self, new: PolicySnapshot) -> None:
        old = self._snap
        self._snap = new  # atomic reference swap
        for fn in self._listeners:
            fn(new, old, None)

    def reload_from_file(self, path: str | Path) -> tuple[bool, str]:
        t0 = time.perf_counter()
        try:
            new = load_policy_file(path)
        except Exception as e:  # noqa: BLE001 - keep serving old policy
            for fn in self._listeners:
                fn(self._snap, None, f"{type(e).__name__}: {e}")
            return False, str(e)
        if new.sha256 == self._snap.sha256:
            return True, "unchanged"
        self.swap(new)
        return True, f"reloaded {new.version} in {(time.perf_counter() - t0) * 1000:.1f} ms"

    # ------------------------------------------------------------------
    def classify_resources(self, call: ToolCall, td: ToolDef) -> tuple[int, list[str]]:
        snap = self._snap
        best, hits = 0, []
        candidates: list[str] = []
        if td.resource_args:
            for a in td.resource_args:
                v = call.arguments.get(a)
                candidates.extend(_iter_strings(v))
        else:
            for k, v in call.arguments.items():
                if _RESOURCE_KEY.search(k):
                    candidates.extend(s for s in _iter_strings(v) if len(s) < 300)
        for value in candidates:
            for rule in snap.doc.resources:
                if fnmatch.fnmatch(value.lower(), rule.pattern.lower()):
                    r = class_rank(rule.classification)
                    if r > best:
                        best = r
                    hits.append(f"resources[{rule.pattern}]={rule.classification}")
        return best, hits

    def evaluate(self, agent_id: str, call: ToolCall, scope: str | None = None) -> PolicyResult:
        snap = self._snap
        ap = snap.doc.agents.get(agent_id)
        if ap is None and self.agent_fallback is not None and self.agent_fallback(agent_id):
            # verified agent onboarded via the catalogue but not yet in our policy: supervised default
            ap = snap.doc.agents.get("_default")
        td, known = snap.tool_def(call.tool)
        if self.tool_resolver is not None:
            resolved = self.tool_resolver(call, td if known else None)
            if resolved is not None:
                td, known = resolved, True
        fail_mode = td.fail_mode or ("open" if td.effect == "read" and class_rank(td.sensitivity) <= 1 else "closed")
        res = PolicyResult(outcome=Outcome.ALLOW, tool_def=td, tool_known=known, agent=ap, fail_mode=fail_mode)
        if ap is None:
            res.outcome = Outcome.BLOCK
            res.signals.append(Signal("policy.unknown_agent", "identity", 1.0, f"Agent {agent_id!r} has no policy (default deny).",
                                      hard=Outcome.BLOCK, taxonomy=["OWASP-AG:Identity Spoofing", "OWASP-LLM06"]))
            res.policies.append("default.deny_unknown_agent")
            return res

        grant = ap.grant(call.tool)
        res.grant = grant
        if grant is None or grant.decision == "deny":
            res.outcome = Outcome.BLOCK
            why = "explicitly denied" if grant else "not granted"
            res.signals.append(Signal(
                "policy.tool_not_granted", "privilege", 1.0,
                f"Tool {call.tool!r} is {why} for agent {agent_id!r} (least privilege, default deny).",
                hard=Outcome.BLOCK, taxonomy=["OWASP-LLM06 Excessive Agency", "OWASP-AG:Privilege Compromise", "ATLAS AML.T0053"]))
            res.policies.append(f"agents.{agent_id}.tools.{call.tool}" if grant else f"agents.{agent_id}.default_deny")
            return res

        res.policies.append(f"agents.{agent_id}.tools.{call.tool}:{grant.decision}")
        res.outcome = _DECISION_TO_OUTCOME[grant.decision]
        if grant.decision in ("monitor", "step_up"):
            res.signals.append(Signal(f"policy.grant_{grant.decision}", "policy", 0.0,
                                      f"Policy requires {grant.decision.replace('_', '-')} for {call.tool!r}."
                                      + (f" ({grant.note})" if grant.note else "")))

        # argument constraints
        for arg, c in grant.constraints.items():
            if arg in call.arguments:
                err = _check_constraint(arg, call.arguments[arg], c)
                if err:
                    o = _DECISION_TO_OUTCOME[c.on_violation]
                    res.signals.append(Signal("policy.arg_constraint", "tool_abuse", 0.9 if o == Outcome.BLOCK else 0.5,
                                              f"Argument constraint violated: {err}.", evidence=arg, hard=o,
                                              taxonomy=["OWASP-AG:Tool Misuse", "OWASP-LLM06"]))
                    res.policies.append(f"agents.{agent_id}.tools.{call.tool}.constraints.{arg}")
        for arg, limit in grant.step_up_above.items():
            v = call.arguments.get(arg)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > limit:
                res.signals.append(Signal("policy.step_up_threshold", "policy", 0.4,
                                          f"{arg}={v} exceeds step-up threshold {limit}; human approval required.",
                                          hard=Outcome.STEP_UP_VALIDATION, taxonomy=["OWASP-LLM06"]))
                res.policies.append(f"agents.{agent_id}.tools.{call.tool}.step_up_above.{arg}")

        # resource classification vs clearance / need-to-know / resource ACLs
        if call.resource_class is not None:
            rc = call.resource_class
            hits = [f"catalog:{call.resource}={class_name(rc)}"]
        else:
            rc, hits = self.classify_resources(call, td)
        res.resource_class = max(rc, class_rank(td.sensitivity)) if call.resource_class is None else rc
        acl = snap.doc.resource_acl.get(call.resource or "") if call.resource else None
        writes = td.effect != "read"
        if acl is not None:
            allowed = acl.writers if writes else acl.readers
            if allowed is not None and agent_id not in allowed:
                res.signals.append(Signal("policy.resource_acl", "privilege", 1.0,
                                          f"Policy restricts {'writes to' if writes else 'reads of'} {call.resource} to "
                                          f"{', '.join(allowed) or 'nobody'}; {agent_id} is not listed.",
                                          hard=Outcome.BLOCK, taxonomy=["OWASP-AG:Privilege Compromise", "OWASP-LLM02"]))
                res.policies.append(f"resource_acl.{call.resource}.{'writers' if writes else 'readers'}")
        if rc > class_rank(ap.clearance):
            res.signals.append(Signal("policy.clearance_exceeded", "privilege", 1.0,
                                      f"Resource classified {class_name(rc)} exceeds agent clearance {ap.clearance}.",
                                      evidence=", ".join(hits[:3]), hard=Outcome.BLOCK,
                                      taxonomy=["OWASP-AG:Privilege Compromise", "OWASP-LLM02"]))
            res.policies.extend(hits[:3])
        elif (rc >= 3 and call.resource_owner and snap.doc.defaults.restricted_need_to_know
              and call.resource_owner not in ap.owns and agent_id != call.resource_owner):
            # Restricted data is need-to-know: only the owning team's agent reads it.
            # Writes to someone else's Restricted resource need a human.
            o = Outcome.STEP_UP_VALIDATION if writes else Outcome.BLOCK
            res.signals.append(Signal("policy.need_to_know", "privilege", 1.0 if o == Outcome.BLOCK else 0.5,
                                      f"{call.resource} is Restricted and owned by '{call.resource_owner}'; "
                                      f"{agent_id} is not on its owning team (need-to-know).",
                                      hard=o, taxonomy=["OWASP-AG:Privilege Compromise", "OWASP-LLM02"]))
            res.policies.append("defaults.restricted_need_to_know")

        # rate limits (per agent+tool and per agent), scoped to the run/session when given
        limit = grant.rate_limit_per_min
        if limit and self.rates.hit((agent_id, scope or "", call.tool), limit):
            res.signals.append(Signal("policy.rate_limit_tool", "tool_abuse", 0.6,
                                      f"Rate limit {limit}/min exceeded for {call.tool!r}.", hard=Outcome.STEP_UP_VALIDATION,
                                      taxonomy=["OWASP-LLM10 Unbounded Consumption", "OWASP-AG:Resource Overload"]))
        if self.rates.hit((agent_id, scope or "", "*"), ap.rate_limit_per_min):
            res.signals.append(Signal("policy.rate_limit_agent", "tool_abuse", 0.5,
                                      f"Agent exceeded {ap.rate_limit_per_min} calls/min.", hard=Outcome.ALLOW_WITH_MONITORING,
                                      taxonomy=["OWASP-LLM10 Unbounded Consumption"]))
        return res


class PolicyWatcher(threading.Thread):
    """Polls the policy file (works on bind mounts where inotify does not)."""

    def __init__(self, engine: PolicyEngine, path: str | Path, interval_ms: int = 250) -> None:
        super().__init__(daemon=True, name="policy-watcher")
        self.engine = engine
        self.path = Path(path)
        self.interval = interval_ms / 1000.0
        self._stop = threading.Event()
        self._sig = self._stat()

    def _stat(self) -> tuple[float, int] | None:
        try:
            st = self.path.stat()
            return (st.st_mtime, st.st_size)
        except FileNotFoundError:
            return None

    def run(self) -> None:
        while not self._stop.wait(self.interval):
            sig = self._stat()
            if sig and sig != self._sig:
                self._sig = sig
                time.sleep(0.03)  # debounce partially-written saves
                self.engine.reload_from_file(self.path)

    def stop(self) -> None:
        self._stop.set()
