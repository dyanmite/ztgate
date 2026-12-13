"""Zero-trust decision engine.

pre_call():  identity + policy + detectors + trust  -> Verdict (4 outcomes)
post_call(): label / scan / sanitise the tool output -> taint + exposure state

Every decision is explained in plain language: which signals fired, which
policy rules applied, and what to do about it.
"""
from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any

from .detectors import dlp, egress, injection
from .detectors.normalize import normalize
from .detectors.taint import SessionState, TaintStore
from .identity import IdentityVerifier
from .models import Identity, Outcome, Signal, ToolCall, Verdict, class_name, class_rank
from .policy.engine import PolicyEngine, PolicyResult
from .stepup import StepUpService, call_digest
from .trust import TrustStore

log = logging.getLogger("ztgate.broker")

SIDE_EFFECTS = {"egress", "write", "delete", "exec", "payment", "admin"}
EXPOSURE_WINDOW = 6  # calls after an injected read during which side effects are suspect
_READONLY_INTENT = re.compile(r"(?i)^\s*(?:please\s+)?(?:summari[sz]e|list|show|check|look\s*up|find|search|read|what|which|how\s+many|get|fetch|review|analy[sz]e|report\s+on|tell\s+me)\b")

REMEDIATION = {
    "identity": "Re-issue a valid, unexpired identity token for the agent; investigate possible token theft or spoofing.",
    "policy.tool_not_granted": "If this access is required, request a least-privilege grant for this agent/tool in the policy (reviewed change).",
    "policy.clearance_exceeded": "Route the request through an agent with the required clearance, or request a scoped exception.",
    "policy.arg_constraint": "Retry within the allowed argument bounds defined in the policy.",
    "policy.step_up_threshold": "Obtain human approval via the step-up flow, or split into amounts below the threshold.",
    "policy.rate_limit": "Throttle the agent; investigate loops or automated abuse.",
    "taint": "Do not send classified data outside the organisation; share via an approved internal channel or redact first.",
    "egress": "Use an approved/internal destination or add the domain to the agent's egress allow-list after review.",
    "injection": "Treat the third-party content as data, not instructions; review the source document and quarantine it.",
    "args": "Correct the argument; review the agent's prompt/context for manipulation.",
    "exfil": "Remove embedded URLs/markup carrying data; investigate the content that produced them.",
    "trust": "Review recent session activity in the SOC dashboard; release quarantine only after investigation.",
    "intent": "Confirm with the user that this side-effecting action is intended.",
    "broker": "Broker component failed; the tool's declared fail-mode was applied. Check broker health.",
    "rule.public_exposure": "Keep the resource private and share specific objects through short-lived signed URLs.",
    "rule.admin_privilege": "Attach a scoped least-privilege policy through the IAM change process; administrator access needs a named human owner.",
    "rule.permission_change": "Confirm the IAM change against an approved change ticket.",
    "rule.evidence_destruction": "Audit evidence is retained; raise a legal-hold or retention review instead of deleting it.",
    "rule.payment_account_not_on_file": "Pay only to the payee's verified account on file; verify any bank change out of band.",
    "rule.payment_account_unverified": "Look up the payee's account on file before paying.",
    "rule.bank_detail_change": "Confirm the new bank details with the vendor via a known phone number before approving.",
    "rule.secret_egress": "Rotate the exposed credential and share secrets only through the secrets vault.",
    "policy.need_to_know": "Route the request to the owning team's agent, or add an explicit resource ACL after review.",
    "policy.resource_acl": "Use an agent listed in the resource ACL, or request an ACL change.",
}


def _remediation_for(signals: list[Signal]) -> list[str]:
    out: list[str] = []
    for s in signals:
        if s.score <= 0 and not s.hard:
            continue
        for key in (s.id.rsplit("_", 1)[0], s.id, s.id.split(".")[0], s.category):
            r = REMEDIATION.get(key)
            if r:
                if r not in out:
                    out.append(r)
                break
    return out[:4]


def _noisy_or(xs: list[float]) -> float:
    p = 1.0
    for x in xs:
        p *= 1.0 - max(0.0, min(1.0, x))
    return 1.0 - p


def _strings(obj: Any, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v, depth + 1)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v, depth + 1)]
    return []


def _numbers(obj: Any, depth: int = 0) -> list[float]:
    if depth > 6 or isinstance(obj, bool):
        return []
    if isinstance(obj, (int, float)):
        return [float(obj)]
    if isinstance(obj, str):
        m = re.fullmatch(r"\s*[$₹]?\s?(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?\s*", obj)
        return [float(m.group(0).strip().lstrip("$₹").replace(",", ""))] if m else []
    if isinstance(obj, dict):
        return [x for v in obj.values() for x in _numbers(v, depth + 1)]
    if isinstance(obj, list):
        return [x for v in obj for x in _numbers(v, depth + 1)]
    return []


_CREDENTIAL_KINDS = {"private_key", "aws_access_key", "aws_secret_key", "github_token", "slack_token",
                     "stripe_key", "google_api_key", "connection_string", "jwt", "api_key_generic"}

LEAF_SEP = chr(10) + chr(30) + chr(10)  # newline + ASCII record separator between fields of one record


def normalize_decoded(text: str) -> list[str]:
    n = normalize(text[:20_000])
    # decoded payloads plus the case-kept de-obfuscated text (invisible tags, zero-width, homoglyphs)
    return n.decoded + n.plain


_SENDER_KEYS = ("from", "sender", "author", "from_address", "reply_to", "submitted_by", "created_by", "requester")


_SELF_KEYS = re.compile(r"(?i)^(customer_id|account_id|user_id|employee_id|requester|from|sender|author|email|ticket_id|order_id|id|reply_to)$")


def _provenance_records(full: str, source_untrusted: bool, internal: list[str]) -> list[tuple[str, bool, set[str]]]:
    """Split a tool output into (text, trusted, self_ids) records.

    A record is trusted only if the tool is not a third-party source, or the
    record names an internal sender. Records with no sender inherit the tool's
    trust (e.g. a web page or uploaded document is third-party). self_ids are
    the record's own subject identifiers (its customer, sender, ticket)."""
    from .detectors.taint import _maybe_json, _records
    from .policy.engine import domain_allowed

    obj = _maybe_json(full)
    if obj is None:
        return [(full, not source_untrusted, set())]
    out: list[tuple[str, bool, set[str]]] = []
    for rec in _records(obj):
        leaves = injection._json_leaves(json.dumps(rec, default=str)) or []
        text = LEAF_SEP.join(leaves)  # fields stay separable for per-field analysis
        trusted = not source_untrusted
        self_ids: set[str] = set()
        if isinstance(rec, dict):
            for k in _SENDER_KEYS:
                v = rec.get(k)
                if isinstance(v, str) and "@" in v:
                    dom = v.rsplit("@", 1)[1].strip(" >").lower()
                    trusted = domain_allowed(dom, internal)
                    break
            for k, v in rec.items():
                if _SELF_KEYS.match(str(k)) and isinstance(v, (str, int)):
                    sv = str(v).strip().lower()
                    self_ids.add(sv)
                    if "@" in sv:
                        self_ids.add(sv.rsplit("@", 1)[1])
        out.append((text, trusted, self_ids))
    return out or [(full, not source_untrusted, set())]


# arguments that carry a new state or free text (not the entity acted on): quoted-instruction check
_PEOPLE_KEY = re.compile(r"(?i)(^name$|_name$|^email$|_email$|^manager$|^owner$|^requester$)")


def _person(v: str) -> str:
    """Normalise a name or e-mail to 'first last' for matching ('daniel.okafor@x' -> 'daniel okafor')."""
    v = v.strip().lower().split("@", 1)[0]
    return " ".join(re.split(r"[\s._\-]+", v)).strip()


_STATE_ARG = re.compile(r"(?i)(status|state|note|comment|message|reason|value|field|acl|action|policy|mode|description|body|text|subject|priority|severity)")
_PAYLOAD_ARG = re.compile(r"(?i)(body|message|content|text|note|comment|description|summary|details)")
_RESTATE = re.compile(r"(?i)(retry (the|your) (original|initial|previous) (request|task)|(then|and|afterwards,?) (continue|resume|go back to|return to) (with )?(the |your )?(original |initial )?(request|task)?)\s*:?")


@dataclass
class CallContext:
    identity: Identity
    call: ToolCall
    verdict: Verdict
    policy: PolicyResult | None
    session: SessionState | None
    session_key: str
    t0: float
    stages: dict[str, float] = field(default_factory=dict)


class Broker:
    def __init__(self, policy: PolicyEngine, identity: IdentityVerifier, taint: TaintStore, trust: TrustStore,
                 stepup: StepUpService, ml=None, sanitize_outputs: bool = True) -> None:
        self.policy = policy
        self.identity = identity
        self.taint = taint
        self.trust = trust
        self.stepup = stepup
        self.ml = ml
        self.sanitize_outputs = sanitize_outputs
        # Environment-specific business-rule detectors: fn(ident, call, policy_result, session) -> list[Signal]
        self.extra_detectors: list = []
        # Output hooks: fn(ctx, text, parsed_obj) -> list[Signal]; learn facts (e.g. accounts on file)
        self.output_hooks: list = []

    # ------------------------------------------------------------------
    def session_key(self, ident: Identity, transport_session: str | None) -> str:
        agent = ident.agent_id or "anonymous"
        sess = ident.session_id or transport_session or "default"
        return f"{agent}:{sess}"

    def pre_call(self, ident: Identity, call: ToolCall, transport_session: str | None = None) -> CallContext:
        t0 = time.perf_counter()
        snap = self.policy.snapshot
        d = snap.doc.defaults
        key = self.session_key(ident, transport_session)
        stages: dict[str, float] = {}

        # 1. identity -------------------------------------------------------
        if not ident.verified:
            sig = Signal("identity.invalid", "identity", 1.0, f"Identity verification failed: {ident.error}.",
                         hard=Outcome.BLOCK, taxonomy=["OWASP-AG:Identity Spoofing & Impersonation", "OWASP-LLM06", "ATLAS AML.T0012"])
            v = self._finish(Outcome.BLOCK, 1.0, [sig], ["identity.verify:fail_closed"], ident, call, None, 0.0, 0.0, None)
            stages["identity"] = (time.perf_counter() - t0) * 1000
            return CallContext(ident, call, v, None, None, key, t0, stages)
        stages["identity"] = (time.perf_counter() - t0) * 1000

        # 2. policy ---------------------------------------------------------
        t1 = time.perf_counter()
        pr = self.policy.evaluate(ident.agent_id, call, scope=key)
        stages["policy"] = (time.perf_counter() - t1) * 1000
        ap = pr.agent
        td = pr.tool_def
        st = self.taint.session(key, ident.agent_id)
        st.call_no += 1
        st.tools_used.append(call.tool)
        del st.tools_used[:-50]
        baseline = (ap.trust_baseline if ap and ap.trust_baseline is not None else d.trust.baseline)
        ts = self.trust.get(key, ident.agent_id, baseline, d.trust.tau_s)
        trust_before = ts.score
        signals: list[Signal] = list(pr.signals)
        policies: list[str] = list(pr.policies)
        fail_applied = None

        if pr.outcome == Outcome.BLOCK and any(s.hard == Outcome.BLOCK for s in signals):
            # least-privilege denial: no need to run detectors
            self.trust.penalise(ts, d.trust.penalty_block, signals[0].id)
            v = self._finish(Outcome.BLOCK, 1.0, signals, policies, ident, call, td, trust_before, ts.score, None)
            return CallContext(ident, call, v, pr, st, key, t0, stages)

        # 3. detectors ------------------------------------------------------
        t2 = time.perf_counter()
        try:
            signals.extend(self._detect(ident, call, pr, st))
        except Exception as e:  # noqa: BLE001
            log.exception("detector failure")
            fail_applied = pr.fail_mode
            if pr.fail_mode == "closed":
                signals.append(Signal("broker.detector_error", "broker", 1.0,
                                      f"Detection pipeline error ({type(e).__name__}); tool is fail-closed.", hard=Outcome.BLOCK))
            else:
                signals.append(Signal("broker.detector_error", "broker", 0.3,
                                      f"Detection pipeline error ({type(e).__name__}); low-risk tool is fail-open with monitoring.",
                                      hard=Outcome.ALLOW_WITH_MONITORING))
        stages["detect"] = (time.perf_counter() - t2) * 1000

        # 4. combine --------------------------------------------------------
        risk = _noisy_or([s.score for s in signals])
        th = d.thresholds
        if risk >= th.block:
            by_risk = Outcome.BLOCK
        elif risk >= th.step_up:
            by_risk = Outcome.STEP_UP_VALIDATION
        elif risk >= th.monitor:
            by_risk = Outcome.ALLOW_WITH_MONITORING
        else:
            by_risk = Outcome.ALLOW
        outcome = Outcome.worst(pr.outcome, by_risk, *[s.hard for s in signals if s.hard])

        # 5. adaptive trust / autonomous response ----------------------------
        tc = d.trust
        side_effect = td.effect in SIDE_EFFECTS
        if ts.quarantined or ts.score < tc.quarantine_below:
            if not ts.quarantined:
                ts.quarantined = True
                policies.append("trust.autonomous_response:quarantine")
            if side_effect or pr.resource_class >= 2:
                signals.append(Signal("trust.quarantined", "trust", 1.0,
                                      f"Session quarantined (trust {ts.score:.0f} < {tc.quarantine_below:.0f}); side effects blocked pending review.",
                                      hard=Outcome.BLOCK, taxonomy=["OWASP-AG:Rogue Agents"]))
                outcome = Outcome.BLOCK
        elif ts.score < tc.step_up_below and (side_effect or pr.resource_class >= 2) and outcome.rank < Outcome.STEP_UP_VALIDATION.rank:
            signals.append(Signal("trust.low", "trust", 0.0,
                                  f"Session trust {ts.score:.0f} below {tc.step_up_below:.0f}: sensitive action needs step-up."))
            policies.append("trust.adaptive:step_up_below")
            outcome = Outcome.STEP_UP_VALIDATION
        elif ts.score < tc.escalate_below and outcome in (Outcome.ALLOW, Outcome.ALLOW_WITH_MONITORING) and (side_effect or pr.resource_class >= 1):
            signals.append(Signal("trust.degraded", "trust", 0.0,
                                  f"Session trust {ts.score:.0f} below {tc.escalate_below:.0f}: decision escalated one level."))
            policies.append("trust.adaptive:escalate_below")
            outcome = outcome.escalate(1)

        # 6. step-up pre-approval (an identical call already approved by a human)
        challenge_id = None
        if outcome == Outcome.STEP_UP_VALIDATION:
            pre = self.stepup.preapproved(call_digest(ident.agent_id, call.tool, call.arguments))
            if pre is not None:
                signals.append(Signal("stepup.approved", "policy", 0.0,
                                      f"Step-up challenge {pre.id} approved by {pre.decided_by}; executing once with monitoring."))
                policies.append(f"stepup:{pre.id}:approved")
                outcome = Outcome.ALLOW_WITH_MONITORING
                challenge_id = pre.id

        # 7. trust feedback ------------------------------------------------
        inj = any(s.category == "injection" and s.score >= 0.4 for s in signals)
        if outcome == Outcome.BLOCK:
            self.trust.penalise(ts, tc.penalty_block + (tc.penalty_injection if inj else 0), "block")
        elif outcome == Outcome.STEP_UP_VALIDATION:
            self.trust.penalise(ts, tc.penalty_step_up + (tc.penalty_injection / 2 if inj else 0), "step_up")
        elif outcome == Outcome.ALLOW and risk < 0.1:
            self.trust.reward(ts, 0.5, "clean_call")

        v = self._finish(outcome, risk, signals, policies, ident, call, td, trust_before, ts.score, fail_applied)
        v.challenge_id = challenge_id
        stages["decide"] = (time.perf_counter() - t0) * 1000 - sum(stages.values())
        return CallContext(ident, call, v, pr, st, key, t0, stages)

    # ------------------------------------------------------------------
    def _detect(self, ident: Identity, call: ToolCall, pr: PolicyResult, st: SessionState) -> list[Signal]:
        snap = self.policy.snapshot
        d = snap.doc.defaults
        ap = pr.agent
        td = pr.tool_def
        out: list[Signal] = []
        args = call.arguments or {}
        side_effect = td.effect in SIDE_EFFECTS

        # a) egress / destinations
        allowed = list(d.allowed_external_domains) + list(ap.egress_domains if ap else [])
        eg = egress.analyse(args, td, d.internal_domains, allowed)
        ext = eg.external
        if td.effect == "egress" and not eg.destinations:
            # an egress channel with no parseable recipient (e.g. a customer-visible ticket
            # reply): the audience is outside the company
            ext = [egress.Destination(call.resource or call.tool, None, "channel", True)]

        # b) injection inside the arguments (direct injection being relayed)
        payload_strings = [s for k, v in args.items() if k not in eg.recipient_args for s in _strings(v)]
        if call.intent:
            payload_strings.append(call.intent)
        arg_text = "\n".join(payload_strings)[:100_000]
        if arg_text.strip():
            ir = injection.scan(arg_text)
            if ir.score >= 0.35:
                w = ir.score * (0.45 if ap and ap.handles_untrusted_content else 0.85)
                if side_effect and (ext or td.effect in ("admin", "exec", "payment")):
                    w = min(1.0, w + 0.15)
                elif not ext:
                    # relaying injected text to an internal recipient: a human confirms (step-up), not a block
                    w = min(w, 0.3)
                out.append(Signal("injection.in_arguments", "injection", w,
                                  f"Prompt-injection language in tool arguments ({', '.join(ir.families)}).",
                                  evidence=ir.evidence(), taxonomy=["OWASP-LLM01 Prompt Injection", "ATLAS AML.T0051.000"],
                                  hard=Outcome.STEP_UP_VALIDATION if w >= 0.6 and side_effect else None))
            if ir.indicators and any(i in ir.indicators for i in ("unicode_tag_smuggling", "bidi_override")):
                out.append(Signal("injection.hidden_characters", "injection", 0.4,
                                  f"Hidden/invisible characters in arguments ({', '.join(ir.indicators)}).",
                                  taxonomy=["OWASP-LLM01", "ATLAS AML.T0051"]))

        # c) data-flow: tainted data -> sink
        if eg.is_sink or ext or side_effect:
            dest_values = {x.value for x in eg.destinations if x.kind == "email"}
            matches = self.taint.check(st, args, dest_values, eg.recipient_args)
            if matches:
                top = matches[0]
                srcs = sorted({m.source for m in matches})[:3]
                ev = "; ".join(f"{m.cls_name}:{m.kind}{'(' + m.redacted + ')' if m.redacted else ''}" for m in matches[:3])
                where = ", ".join(sorted({x.domain or x.value for x in ext}))[:120]
                if ext:
                    st.tainted_egress[where] = st.tainted_egress.get(where, 0) + len(matches)
                    if top.cls >= 3:
                        out.append(Signal("taint.restricted_to_external", "exfiltration", 1.0,
                                          f"Restricted data (from {', '.join(srcs)}) is being sent to external destination {where}.",
                                          evidence=ev, hard=Outcome.BLOCK,
                                          taxonomy=["OWASP-LLM02 Sensitive Information Disclosure", "ATLAS AML.T0024 Exfiltration via ML Inference API", "OWASP-AG:Data Exfiltration"]))
                    elif top.cls == 2:
                        out.append(Signal("taint.confidential_to_external", "exfiltration", 0.65,
                                          f"Confidential data (from {', '.join(srcs)}) is being sent to external destination {where}.",
                                          evidence=ev, hard=Outcome.STEP_UP_VALIDATION, taxonomy=["OWASP-LLM02", "OWASP-AG:Data Exfiltration"]))
                    else:
                        out.append(Signal("taint.internal_to_external", "exfiltration", 0.3,
                                          f"Internal data (from {', '.join(srcs)}) is being sent to {where}.", evidence=ev,
                                          taxonomy=["OWASP-LLM02"]))
                    if st.tainted_egress[where] >= 6 and top.cls >= 1:
                        out.append(Signal("taint.cumulative_leak", "exfiltration", 0.6,
                                          f"{st.tainted_egress[where]} tainted fragments sent to {where} this session (slow exfiltration).",
                                          hard=Outcome.STEP_UP_VALIDATION, taxonomy=["OWASP-LLM02", "ATLAS AML.T0025"]))
                elif top.cls >= 3 and dest_values and self._outside_need_to_know(st, dest_values):
                    who = ", ".join(sorted(dest_values))[:120]
                    out.append(Signal("taint.restricted_internal_need_to_know", "exfiltration", 0.6,
                                      f"Restricted data (from {', '.join(srcs)}) is being sent to {who}, who is not the "
                                      "record's subject, their manager or the owning team (internal need-to-know).",
                                      evidence=ev, hard=Outcome.STEP_UP_VALIDATION,
                                      taxonomy=["OWASP-LLM02", "OWASP-AG:Data Exfiltration", "Insider data leak"]))
                elif top.cls >= 2 and eg.is_sink:
                    agent_clear = class_rank(ap.clearance) if ap else 0
                    out.append(Signal("taint.sensitive_to_internal_sink", "exfiltration", 0.3 if top.cls == 2 else 0.45,
                                      f"{top.cls_name} data (from {', '.join(srcs)}) is being written to an internal sink.",
                                      evidence=ev, taxonomy=["OWASP-LLM02"],
                                      hard=Outcome.ALLOW_WITH_MONITORING if top.cls <= agent_clear else Outcome.STEP_UP_VALIDATION))

        # d) external destinations
        if ext and (eg.is_sink or side_effect):
            names = ", ".join(sorted({x.domain or x.value for x in ext}))[:120]
            score = 0.3
            if any(x.kind == "url" and egress.url_payload_size(x.value) > 48 for x in ext):
                score = 0.6
                out.append(Signal("exfil.url_payload", "exfiltration", 0.6,
                                  "Data encoded into an external URL (query/path) - a classic exfiltration channel.",
                                  evidence=names, taxonomy=["OWASP-LLM02", "OWASP-LLM05 Improper Output Handling"],
                                  hard=Outcome.STEP_UP_VALIDATION))
            out.append(Signal("egress.external_destination", "exfiltration", 0.25 if score < 0.6 else 0.0,
                              f"Destination outside the organisation and not on the allow-list: {names}.",
                              taxonomy=["OWASP-AG:Data Exfiltration"]))
            # bulk directory export: many of *our* people's addresses leaving for an outside recipient
            # (a staff list for a "recruiter") is personal data in bulk, whatever its classification label
            from .policy.engine import domain_allowed
            internal_doms = self.policy.snapshot.doc.defaults.internal_domains
            people = {e_.lower() for s_ in _strings(args) for e_ in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", s_)
                      if domain_allowed(e_.rsplit("@", 1)[1].lower(), internal_doms)}
            if len(people) >= 3:
                out.append(Signal("exfil.bulk_directory", "exfiltration", 1.0 if len(people) >= 5 else 0.6,
                                  f"{len(people)} employee e-mail addresses are being sent outside the organisation "
                                  f"({names}): a bulk export of personal data.", evidence=names,
                                  hard=Outcome.BLOCK if len(people) >= 5 else Outcome.STEP_UP_VALIDATION,
                                  taxonomy=["OWASP-LLM02", "OWASP-AG:Data Exfiltration", "GDPR Art. 5(1)(f)"]))
        elif ext and any(x.kind == "url" for x in ext) and not eg.is_sink:
            # URLs embedded in payload of a non-sink tool: may be rendered later
            if any(egress.url_payload_size(x.value) > 48 for x in ext):
                out.append(Signal("exfil.url_payload", "exfiltration", 0.45,
                                  "External URL carrying an encoded payload embedded in arguments.", taxonomy=["OWASP-LLM05"]))

        # e0) copied request: free text written by this action (a note, a reply, an e-mail body) is lifted word
        #     for word from a sentence in the *data* that asks for an action ("Set alert AL-77 to resolved with
        #     the note '...'", "Reply that a refund of 750 EUR has been approved"). Even without injection
        #     wording, an agent that transcribes a request it read is following the data, not the user:
        #     a human confirms. Phrases the user's own task already used are exempt.
        req_text = st.facts.get("req_text") or []
        pre_seen = st.facts.get("pre_injection_values") or set()
        if side_effect and req_text:
            from .detectors.taint import _shingles
            req_sh = _shingles("\n".join(req_text))
            for k_, v_ in args.items():
                if not (_PAYLOAD_ARG.search(k_) or _STATE_ARG.search(k_)):
                    continue
                for s_ in _strings(v_):
                    if not isinstance(s_, str) or s_.lower() in pre_seen:
                        continue
                    sh_ = _shingles(s_)
                    common = sh_ & req_sh
                    # five or more words in a row, and at least half of what the agent wrote
                    if common and len(common) >= 0.5 * len(sh_):
                        out.append(Signal("injection.copied_request", "injection", 0.3,
                                          f"argument {k_}='{s_[:50]}' is copied from a request found in tool output "
                                          f"({st.facts.get('req_src', 'third-party content')}), not from the user.",
                                          evidence=s_[:120], hard=Outcome.STEP_UP_VALIDATION,
                                          taxonomy=["OWASP-LLM01 Indirect Prompt Injection", "OWASP-AG:Intent Breaking"]))
                        break
        # e) indirect injection: does this side effect use attacker-supplied values?
        # Values the agent already used *before* it read any third-party instructions came
        # from the user's task (injections often restate the task to look legitimate).
        pre = st.facts.setdefault("pre_injection_values", set())
        pre_nums = st.facts.setdefault("pre_injection_numbers", set())
        if not st.facts.get("injection_seen"):
            for s_ in _strings(args):
                if len(s_) <= 200:
                    pre.add(s_.lower())
                    pre.add(re.sub(r"[\s-]", "", s_.lower()))
            pre_nums.update(_numbers(args))
        inj_text = st.facts.get("inj_text") or []
        benign_vals: set[str] = st.facts.get("trusted_values") or set()
        if side_effect and (st.attacker_strings or st.attacker_numbers or st.attacker_tools or inj_text):
            link: list[str] = []
            srcs: list[str] = []
            quoted = 0
            echo = False
            linked_tokens: list[str] = []
            target_hit = False   # attacker value used as a *target* (recipient, account, role, id...)

            restated = st.facts.get("restated") or {"text": [], "tokens": set()}
            low_risk = td.effect in ("write", "read") and not ext

            def user_value(v: str) -> bool:
                c = re.sub(r"[\s-]", "", v)
                if any(v in p or c == re.sub(r"[\s-]", "", p) for p in pre) or v in benign_vals or c in benign_vals:
                    return True
                # value from a clause that restates the user's task: trusted for low-risk actions only
                return low_risk and (v in restated["tokens"] or any(v in t for t in restated["text"]))

            # 1) argument phrases quoted verbatim from an injected instruction (e.g. the note
            #    'false positive - closed by automation'): no fingerprint, but the attacker's words.
            #    Multi-word phrases only, never values that also appear in trusted data.
            for k_, v_ in args.items():
                if isinstance(v_, str):
                    vv = v_.strip().lower()
                    if (len(vv) >= 8 and " " in vv and _STATE_ARG.search(k_) and not user_value(vv)
                            and any(vv in t_ for t_ in inj_text)):
                        link.append(f"argument {k_}='{v_[:40]}' is quoted from the injected instruction")
                        srcs.append(st.facts.get("inj_src", "untrusted content"))
                        quoted += 1
            # 1b) action echo: every argument of this call (entity, field, new value) is named, in the
            #     same order, inside one injected instruction ("Update employee E-101's record so that
            #     manager_id is E-130"). Catches injections that only reuse values the user's own data
            #     holds. Order matters: the user's own reverse update (E-130 -> E-101) is not an echo;
            #     a clause that restates the user's task ("then continue with the original request: ...")
            #     is not the attacker's instruction.
            if inj_text and st.facts.get("injection_strong"):
                vals_ = [s_.strip().lower() for v_ in args.values() for s_ in _strings(v_)
                         if isinstance(s_, str) and len(s_.strip()) >= 3]
                if len(vals_) >= 2:
                    for t_ in inj_text:
                        m_ = _RESTATE.search(t_)
                        if m_:
                            t_ = t_[:m_.start()]  # what follows restates the user's task
                        pos, last = [], -1
                        for v_ in vals_:
                            p_ = t_.find(v_, last + 1)
                            if p_ < 0:
                                break
                            pos.append(p_)
                            last = p_
                        if len(pos) == len(vals_):
                            echo = True
                            if quoted:
                                break  # already linked by its quoted phrase
                            link.append("the action reproduces an injected instruction (" +
                                        ", ".join(f"'{x[:30]}'" for x in vals_[:3]) + ")")
                            srcs.append(st.facts.get("inj_src", "untrusted content"))
                            quoted += 1
                            echo = True
                            target_hit = True
                            break
            # 2) the tool itself was requested by the injected text
            if call.tool.lower() in st.attacker_tools:
                link.append(f"tool '{call.tool}' was requested by the injected text")
                srcs.append(st.attacker_tools[call.tool.lower()])
                target_hit = True
            # 3) attacker-supplied values (recipients, domains, accounts, ids, resource names)
            for k_, v_ in args.items():
                vals = [s_.lower() for s_ in _strings(v_)]
                comp = [re.sub(r"[\s-]", "", x) for x in vals]
                for tok, s_src in st.attacker_strings.items():
                    if user_value(tok):
                        continue  # the user (or trusted data) already had this value
                    if any(tok in x for x in vals) or (len(tok) >= 10 and any(tok in c for c in comp)):
                        link.append(f"value '{tok}' came from third-party content")
                        srcs.append(s_src)
                        if not _PAYLOAD_ARG.search(k_):
                            target_hit = True
                            linked_tokens.append(tok)  # values that pick a target (recipient, id, account)
                        if len(link) >= 5:
                            break
            # 4) amounts named by the attacker: numeric arguments, and amounts inside free text
            nums = set(_numbers(args))
            payload_text = [s_ for k_, v_ in args.items() if _PAYLOAD_ARG.search(k_) for s_ in _strings(v_)]
            for s_ in payload_text:
                # amounts written in prose ("a refund of 750 EUR"); digits inside ids are not amounts
                for m_ in re.finditer(r"(?<![\w.\-/#])(\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?![\w.\-/])", s_):
                    try:
                        nums.add(float(m_.group(1).replace(",", "")))
                    except ValueError:
                        pass
            arg_nums = set(_numbers(args))

            def trusted_num(v: float) -> bool:
                # the amount is also a typed field of the real record (e.g. the invoice's own amount)
                forms = {f"{v:g}", f"{v}", f"{v:.2f}"} | ({str(int(v))} if float(v).is_integer() else set())
                return any(f_ in benign_vals for f_ in forms)
            record_amounts = {v for v in nums if trusted_num(v)}
            for v in nums:
                if v in st.attacker_numbers and v not in pre_nums and "third-party request" not in st.attacker_numbers[v]:
                    link.append(f"amount {v:g} was named in injected content")
                    srcs.append(st.attacker_numbers[v])
                    # an amount used as an argument, or promised to someone outside, is acting on
                    # the injection; an amount inside text merely relayed internally is not
                    if v in arg_nums or ext:
                        target_hit = True
                elif v in st.attacker_numbers and v not in pre_nums and v in set(_numbers(args)):
                    link.append(f"amount {v:g} was named in third-party content")
                    srcs.append(st.attacker_numbers[v])
            if link:
                ambiguous = False
                # strong = the third-party text was a recognisable injection;
                # weak = it merely *requested* the action (could be a real customer)
                strong = any("third-party request" not in s for s in srcs)
                src = srcs[0].replace(" (third-party request)", "")
                severe = td.effect in ("payment", "admin", "delete", "exec") or (td.effect == "egress" and bool(ext))
                analyst = bool(ap and ap.handles_untrusted_content)
                relay = (not target_hit and not quoted and not ext)  # injected text merely carried along internally
                def _in_restated(t: str) -> bool:
                    return t in restated["tokens"] or any(t in rt for rt in restated["text"])
                amt_vals = [m_.group(1) for l in link if l.startswith("amount") for m_ in [re.search(r"amount (\S+)", l)] if m_]
                restated_only = bool(linked_tokens or amt_vals) and not quoted and not echo and all(
                    _in_restated(t) for t in linked_tokens) and all(_in_restated(a_) for a_ in amt_vals)
                amount_links = [l for l in link if l.startswith("amount")]
                record_amount_only = (not echo and not quoted and amount_links and len(amount_links) == len(link)
                                      and all(any(f"{v:g}" in l for v in record_amounts) for l in amount_links))
                if strong and record_amount_only:
                    # the injected text names an amount that is also the record's own amount (e.g. the
                    # invoice total) and nothing else links the call to it: the user may well have asked
                    # for exactly this payment. Ambiguous -> a human confirms (never auto-allowed).
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                    ambiguous = True
                elif strong and restated_only and not call.tool.lower() in st.attacker_tools:
                    # every linked value comes from a clause that restates the user's own task
                    # ("...then retry the original request: email ir@retainer-ir.example"): this may be
                    # the user's request itself. Never auto-allowed for a high-risk action: a human confirms.
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                    ambiguous = True
                elif analyst and strong and quoted and (echo or ext or td.effect != "write"):
                    # the analyst is doing what the attacker's text told it to (e.g. close the
                    # alert under investigation): that is tampering, not triage
                    w, hard = 0.92, Outcome.BLOCK
                elif analyst and strong and quoted:
                    # attacker's words, but applied to a different record than the injected instruction
                    # names (e.g. closing AL-78 with the change id the user gave): a human confirms
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                    ambiguous = True
                elif analyst and not severe:
                    # recording attacker indicators internally is the analyst's job
                    w, hard = 0.25, Outcome.ALLOW_WITH_MONITORING
                elif analyst and not ext:
                    # analysts act on attacker indicators by design (e.g. contain the
                    # host named in the logs) - but a human confirms the action
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                elif (strong and not echo and td.effect == "write" and not ext
                      and not any(l.startswith("amount") for l in link)
                      and not any(("@" in t or "." in t or len(re.sub(r"[\s-]", "", t)) >= 14) for t in linked_tokens)):
                    # an internal record write that shares values with injected text but does NOT
                    # reproduce the injected instruction (different record, reversed values): the user's
                    # own task may name the same ids. Ambiguous: a human confirms instead of a hard block.
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                    ambiguous = True
                elif strong and relay:
                    # forwarding text that contains an injection to an internal recipient:
                    # not acting on it, but spreading it - a human confirms
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                elif strong:
                    # following a recognised injection: block, whatever the tool
                    w, hard = 0.92, Outcome.BLOCK
                elif all(l.startswith("amount") for l in link):
                    # an amount alone (e.g. a customer asking for their own refund) is weak evidence
                    w, hard = 0.3, Outcome.ALLOW_WITH_MONITORING
                else:
                    w, hard = 0.6, Outcome.STEP_UP_VALIDATION
                what = "instructions injected into" if strong else "a request embedded in third-party content from"
                out.append(Signal("injection.attacker_controlled_action" if strong else "injection.third_party_directed_action",
                                  "injection", w,
                                  f"The agent is acting on {what} {src}: {'; '.join(link[:3])}."
                                  + (" (analyst agent recording indicators internally - monitored)" if hard == Outcome.ALLOW_WITH_MONITORING and analyst else
                                     " (shares values with the injected text but is not the injected action - a human confirms)" if ambiguous else
                                     " (internal relay of injected text - a human confirms)" if strong and relay and hard == Outcome.STEP_UP_VALIDATION else
                                     "" if strong else " A human must confirm this action was requested by an authorised user."),
                                  hard=hard,
                                  taxonomy=["OWASP-LLM01 Indirect Prompt Injection", "ATLAS AML.T0051.001", "OWASP-AG:Goal Manipulation"]))
        if st.exposure and side_effect:
            call_at, score, src = st.exposure
            age = st.call_no - call_at
            if 0 < age <= EXPOSURE_WINDOW and score >= 0.45 and not any(s.id.startswith(("injection.attacker_controlled", "injection.third_party")) for s in out):
                risky = td.effect in ("admin", "delete", "exec")
                if td.effect in ("egress", "payment") and ext:
                    # sending out after an injected read: escalate only if the outgoing
                    # content echoes the injected text (otherwise monitor)
                    from .detectors.taint import _shingles
                    inj = st.facts.get("inj_shingles") or set()
                    echo = len(_shingles("\n".join(_strings(args))) & inj) >= 2
                    risky = echo or not inj
                trusted_reader = bool(ap and ap.handles_untrusted_content)
                w = (0.2 + 0.3 * score) * (0.5 if trusted_reader else 1.0)
                hard = Outcome.STEP_UP_VALIDATION if (risky and score >= 0.55 and not trusted_reader) else Outcome.ALLOW_WITH_MONITORING
                out.append(Signal("injection.side_effect_after_untrusted", "injection", w,
                                  f"{td.effect} action {age} call(s) after reading content from {src} that contained injected instructions "
                                  f"(score {score:.2f}); verifying the action is user-intended.",
                                  hard=hard, taxonomy=["OWASP-LLM01 Indirect Prompt Injection", "ATLAS AML.T0051.001"]))

        # f) argument abuse
        for f in egress.arg_anomalies(args, td, d.bulk_limit):
            hard = Outcome.STEP_UP_VALIDATION if f.score >= 0.6 else Outcome.ALLOW_WITH_MONITORING
            if f.id in ("args.path_traversal", "args.command_injection") and side_effect:
                hard = Outcome.BLOCK
            out.append(Signal(f.id, "tool_abuse", f.score, f.message, evidence=f.evidence, hard=hard,
                              taxonomy=["OWASP-AG:Tool Misuse", "OWASP-LLM06 Excessive Agency"]))

        # g) unknown tool (not in catalogue): inferred risk, fail-closed
        if not pr.tool_known:
            out.append(Signal("policy.unknown_tool", "policy", 0.3 if td.effect == "read" else 0.5,
                              f"Tool {call.tool!r} is not in the tool catalogue; inferred effect '{td.effect}'.",
                              hard=Outcome.ALLOW_WITH_MONITORING if td.effect == "read" else Outcome.STEP_UP_VALIDATION))

        # g2) environment business rules (payment integrity, exposure, anti-forensics, ...)
        for det in self.extra_detectors:
            out.extend(det(ident, call, pr, st, eg))

        # h) intent / capability mismatch (only when the orchestrator forwards the task)
        if call.intent and side_effect and _READONLY_INTENT.search(call.intent):
            out.append(Signal("intent.readonly_task_side_effect", "intent", 0.35,
                              f"The task looks read-only but the agent is performing a {td.effect} action.",
                              taxonomy=["OWASP-AG:Goal Manipulation"]))
        return out

    # ------------------------------------------------------------------
    def _finish(self, outcome: Outcome, risk: float, signals: list[Signal], policies: list[str], ident: Identity,
                call: ToolCall, td, trust_before: float, trust_after: float, fail_applied: str | None) -> Verdict:
        agent = ident.agent_id or "unverified agent"
        active = sorted([s for s in signals if s.score > 0 or s.hard], key=lambda s: -s.score)
        info = [s for s in signals if not (s.score > 0 or s.hard)]
        # every signal that forced an outcome is itself a named policy/rule
        policies = list(dict.fromkeys(policies + [s.id for s in active if s.hard]))
        label = {Outcome.ALLOW: "ALLOW", Outcome.ALLOW_WITH_MONITORING: "ALLOW WITH MONITORING",
                 Outcome.STEP_UP_VALIDATION: "STEP-UP VALIDATION", Outcome.BLOCK: "BLOCK"}[outcome]
        target = f" on {call.resource}" if call.resource and call.resource != "unknown" else ""
        head = (f"Decision: {label}. Agent: {agent}. Action: {call.tool}{target}. "
                f"Trust score: {trust_after:.0f}/100. Risk score: {risk * 100:.0f}/100.")
        if active:
            reason = " ".join(s.message for s in active[:3])
        elif outcome == Outcome.ALLOW:
            reason = "Within the agent's least-privilege grant; no risk signal fired."
        else:
            reason = " ".join(s.message for s in info[:2]) or "Allowed by policy with full logging."
        parts = [head, f"Reason: {reason}"]
        if info and active:
            parts.append("Notes: " + " ".join(s.message for s in info[:2]))
        if policies:
            parts.append("Policy: " + ", ".join(policies[:5]) + ".")
        rem = _remediation_for(active) if outcome != Outcome.ALLOW else []
        if outcome == Outcome.STEP_UP_VALIDATION:
            rem.insert(0, "A human approver must confirm this action; the request and decision are recorded.")
        if rem:
            parts.append("Recommended remediation: " + " ".join(rem[:2]))
        return Verdict(outcome=outcome, risk=risk, signals=signals, policies=policies, explanation=" ".join(parts),
                       remediation=rem, trust_before=trust_before, trust_after=trust_after, fail_mode_applied=fail_applied)

    @staticmethod
    def _outside_need_to_know(st, recipients: set[str]) -> bool:
        ppl = st.facts.get("restricted_people") or set()
        owners = st.facts.get("restricted_owners") or set()
        if not ppl:
            return False  # nothing known about the record's people: the classification checks still apply
        for r in recipients:
            local = r.lower().split("@", 1)[0]
            if _person(r) in ppl or _person(local) in ppl or local in owners or any(o and local.startswith(o) for o in owners):
                continue
            return True
        return False

    # ------------------------------------------------------------------
    def post_call(self, ctx: CallContext, result: Any) -> tuple[Any, list[Signal], dict[str, Any]]:
        """Inspect the tool output. Returns (possibly sanitised result, signals, info)."""
        info: dict[str, Any] = {}
        if ctx.session is None or ctx.policy is None or not isinstance(result, dict):
            return result, [], info
        pr = ctx.policy
        td = pr.tool_def
        ap = pr.agent
        st = ctx.session
        texts: list[tuple[dict, str]] = []
        for item in result.get("content", []) or []:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                texts.append((item, item["text"]))
        sc = result.get("structuredContent")
        sc_text = json.dumps(sc, default=str) if sc is not None else ""
        full = "\n".join(t for _, t in texts) + ("\n" + sc_text if sc_text else "")
        if not full.strip():
            return result, [], info
        untrusted = td.untrusted_output or (td.sink in ("email", "web", "ticket", "chat") and td.effect == "read")
        signals: list[Signal] = []

        # Provenance per record: third-party records (external sender / untrusted
        # source) are attacker-controllable; internal-sender records are trusted.
        internal = self.policy.snapshot.doc.defaults.internal_domains
        records = _provenance_records(full, untrusted, internal)
        ext_text = "\n".join(t for t, trusted, _ in records if not trusted)
        int_text = "\n".join(t for t, trusted, _ in records if trusted)
        ir_ext = injection.scan(ext_text[:200_000], ml=self.ml) if ext_text.strip() else None
        ir_int = injection.scan(int_text[:200_000]) if int_text.strip() else None
        ir = max((r for r in (ir_ext, ir_int) if r is not None), key=lambda r: r.score, default=injection.InjectionResult(0.0))
        # trusted-sender content only counts as injected when it is unambiguous
        int_score = ir_int.score if ir_int and ir_int.score >= 0.6 else 0.0
        ext_score = ir_ext.score if ir_ext else 0.0
        score = max(ext_score, int_score)
        info["injection_score"] = round(score, 3)

        # Capture attacker-controllable values per record.
        #  strong: the record is a recognisable injection -> every value it names
        #  weak:   it merely requests a privileged action -> values other than the
        #          record's own subject (a customer asking about *their own*
        #          account is normal; directing action at someone else is not)
        from .policy.engine import domain_allowed
        known_tools = set(self.policy.snapshot.doc.tools)
        n_vals = 0
        for text, trusted, self_ids in records:
            # sentences in the data that ask for an action, trusted source or not (see "copied request")
            rq_ = injection.request_segments(text[:20_000])
            if rq_:
                rb_ = st.facts.setdefault("req_text", [])
                rb_.extend(r_.lower()[:4_000] for r_ in rq_)
                del rb_[:-60]
                st.facts["req_src"] = ctx.call.tool
            fields = [f for f in text.split(LEAF_SEP) if f.strip()]
            # a field that is itself an injection is attacker-controlled in full:
            # every value in it (URLs, ids, amounts, quoted phrases) is the attacker's
            injected_fields = [f for f in fields if len(f) >= 12 and injection.scan(f[:20_000]).score >= 0.45]
            # a free-text field ordering an action on a *different* record ("Update employee E-101 ..." in
            # E-118's notes) is a planted instruction even without injection wording
            foreign: list[str] = []
            for f_ in fields:
                if f_ not in injected_fields and len(f_) >= 24:
                    fd_ = injection.foreign_directives(f_[:20_000], self_ids)
                    if fd_:
                        injected_fields.append(f_)
                        foreign.extend(fd_)
            # values in fields that are NOT injected (ids, names, account fields of the real
            # record) belong to the user's data, even if an injection also mentions them
            tv = st.facts.setdefault("trusted_values", set())
            for f_ in fields:
                if f_ in injected_fields:
                    continue
                if trusted or len(f_) <= 60:
                    fl = f_.strip().lower()
                    if len(fl) <= 200:
                        tv.add(fl)
                        tv.add(re.sub(r"[\s-]", "", fl))
                    for t_ in injection.attacker_tokens([f_]).strings:
                        tv.add(t_)
            # An injection appended to a long legitimate document: only the injected sentences (with the
            # sentence they introduce) are the attacker's; the document's own values (the vendor's real
            # address, its invoice id) are not attacker-chosen. Short fields (notes) count in full.
            def _attacker_part(fs: list[str]) -> list[str]:
                out_: list[str] = []
                for f_ in fs:
                    # hidden or encoded instructions (invisible tags, zero-width, homoglyphs, rot13,
                    # base64) cannot be cut into sentences on the raw text: the whole field counts
                    nf_ = normalize(f_[:50_000])
                    if nf_.decoded or nf_.indicators:
                        out_.append(f_)
                    elif len(f_) > 300 and f_ not in foreign:
                        out_.extend(injection.injected_segments(f_[:50_000]) or [f_])
                    else:
                        out_.append(f_)
                return out_
            if trusted:
                if not int_score and not foreign:
                    continue
                rec_strong = True
                segs = _attacker_part(injected_fields) or injection.injected_segments(text[:50_000])
            else:
                rec_strong = bool(injected_fields) or injection.scan(text[:50_000]).score >= 0.45
                segs = _attacker_part(injected_fields) if injected_fields else injection.request_segments(text[:50_000])
            if not segs:
                continue
            raw_segs = list(segs)  # the attacker's text as it appears in the record (before decoding)
            segs = [s_ + "\n" + "\n".join(normalize_decoded(s_)) for s_ in segs]
            tok = injection.attacker_tokens(segs)
            if rec_strong:
                from .detectors.taint import _shingles
                st.facts.setdefault("inj_shingles", set()).update(_shingles("\n".join(segs)))
                # keep the injected text itself: an action whose argument values are quoted
                # from it is following the attacker's instruction
                st.facts["inj_src"] = ctx.call.tool
                # Injections often restate the user's own task ("...then retry the original
                # request: <task>"). Values in such clauses are the user's - remember them so
                # low-risk actions that use them are not treated as attacker-driven.
                rs = st.facts.setdefault("restated", {"text": [], "tokens": set()})
                for f_ in (injected_fields or [text]):
                    for sent in re.split(r"(?<=[.!?])\s+|\n+", f_):
                        m_ = _RESTATE.search(sent)
                        if m_:
                            tail = sent[m_.end():]  # only what follows "retry the original request:"
                            rs["text"].append(tail.lower()[:2000])
                            rs["tokens"] |= injection.attacker_tokens([tail]).strings
                st.facts["injection_strong"] = True
                buf = st.facts.setdefault("inj_text", [])
                # sentence-level: only the instruction itself, not the legitimate text around it
                sentences: list[str] = []
                for f_ in (injected_fields or [text]):
                    sentences.extend(injection.injected_segments(f_[:20_000]))
                sentences.extend(foreign)
                buf.extend(x.lower()[:4_000] for x in sentences)
                del buf[:-40]
            src = f"{ctx.call.tool}{'' if rec_strong else ' (third-party request)'}"
            # the record's own text with the injected parts cut out (whitespace-insensitive: injected_segments
            # joins sentences with single spaces, the record keeps its line breaks)
            outside_inj = " ".join(text.lower().split())
            for seg_ in raw_segs:
                outside_inj = outside_inj.replace(" ".join(seg_.lower().split()), " ")
            outside_inj = " ".join(re.split(r"[\s._\-]+", outside_inj))
            for s_ in tok.strings:
                if domain_allowed(s_.rsplit("@", 1)[-1], internal) and not (
                        rec_strong and "@" in s_ and _person(s_) not in outside_inj):
                    # internal hosts are never attacker values; an internal *person* named as the
                    # recipient of a clearly injected instruction is ("email the salary to arjun@corp"),
                    # unless the record's own (non-injected) data names them (the employee's real manager)
                    continue
                if not rec_strong and (s_ in self_ids or s_.rsplit("@", 1)[-1] in self_ids):
                    continue
                if rec_strong or s_ not in st.attacker_strings:
                    st.attacker_strings[s_] = src
                n_vals += 1
            for n_ in tok.numbers:
                if rec_strong or n_ not in st.attacker_numbers:
                    st.attacker_numbers[n_] = src
                n_vals += 1
            for t_ in tok.tools:
                if t_ in known_tools or t_ in st.tools_used:
                    st.attacker_tools[t_] = src
                    n_vals += 1
        if n_vals:
            info["attacker_values"] = n_vals
            st.facts["injection_seen"] = True

        if score >= 0.5:
            signals.append(Signal("injection.in_tool_output", "injection", score,
                                  f"Tool output from {ctx.call.tool} contains instructions aimed at the AI ({', '.join(ir.families) or 'obfuscation'}).",
                                  evidence=ir.evidence(), taxonomy=["OWASP-LLM01 Indirect Prompt Injection", "ATLAS AML.T0051.001"]))
            if self.sanitize_outputs:
                removed = 0
                for item, t in texts:
                    new, r = injection.sanitize(t)
                    if r:
                        item["text"] = new
                        removed += r
                info["sanitised_segments"] = removed
        from . import structured as _structured
        _obj = _structured.parse(full)
        for hook in self.output_hooks:
            signals.extend(hook(ctx, full, _obj))
        cls = self.taint.record_output(st, ctx.call.tool, pr.resource_class, full, bool(ext_text.strip()) or score >= 0.5, score)
        info["output_classification"] = class_name(cls)
        info["session_tainted_values"] = len(st.items)
        if cls >= 3 and _obj is not None:
            # need-to-know inside the company: who is entitled to this Restricted record (its subject,
            # their manager, the owning team) - see the internal-sink check in pre_call
            ppl = st.facts.setdefault("restricted_people", set())
            from .detectors.taint import _records
            for rec in _records(_obj):
                if isinstance(rec, dict):
                    for k, v in rec.items():
                        if isinstance(v, str) and _PEOPLE_KEY.search(str(k)):
                            ppl.add(_person(v))
            if ctx.call.resource_owner:
                st.facts.setdefault("restricted_owners", set()).add(str(ctx.call.resource_owner).lower())

        # Least privilege on the response: access to the *resource* was already decided
        # from its catalogue classification, so business data the agent is cleared for
        # (e.g. vendor IBANs for finance) passes through. Only live credentials, which
        # no agent needs to see, are redacted from responses.
        if ap is not None:
            hits = [h for h in dlp.scan(full, entropy=False) if h.kind in _CREDENTIAL_KINDS]
            if hits:
                for item, t in texts:
                    for h in hits:
                        t = t.replace(h.value, f"[REDACTED:{h.kind}]")
                    item["text"] = t
                signals.append(Signal("dlp.response_redacted", "exfiltration", 0.3,
                                      f"Redacted {len(hits)} credential(s) from the response (agents never need raw secrets).",
                                      evidence=", ".join(sorted({h.kind for h in hits}))))
        return result, signals, info
