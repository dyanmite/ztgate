"""Generic enterprise business rules (no environment data hard-coded).

Each rule reasons about the *kind* of action and the classification of what it
touches, never about specific ids, accounts or recipients:

  exposure        making non-Public data publicly readable
  privilege       attaching administrator-class permissions
  anti-forensics  deleting integrity-critical evidence (audit logs)
  payment         paying to an account that is not the payee's account on file
  master-data     changing where money goes (bank details) needs a human
"""
from __future__ import annotations

import re
from typing import Any

from .detectors import dlp
from .detectors.taint import SessionState
from .models import Identity, Outcome, Signal, ToolCall, class_name

_PUBLIC_VALUE = re.compile(r"(?i)^\s*(public|public[-_ ]?read(?:[-_ ]?write)?|anyone|allusers|all[-_ ]users|everyone|world[-_ ]readable|authenticated[-_ ]?read|open)\s*$")
_ACL_KEY = re.compile(r"(?i)(acl|visibility|access|permission|sharing|public|policy_status)")
_ADMIN_POLICY = re.compile(r"(?i)(administrator|admin(?:istrator)?access|fullaccess|full[-_ ]access|poweruser|\*|owner|root|superuser|iamfull|all[-_ ]?privileges)")
_SENSITIVE_POLICY = re.compile(r"(?i)(secret|kms|key|credential|password|token|iam|sts|assume|passrole|write|put|delete|modify|manage|full|power|org)")
_PRIV_TOOL = re.compile(r"(?i)(attach|grant|assign|add)[-_]?(role|policy|permission|privilege|member)|role[-_]?policy|set[-_]?iam")
_EVIDENCE = re.compile(r"(?i)(audit|evidence|forensic|security[._-]log|siem)")
_ACCOUNT_KEY = re.compile(r"(?i)(bank[_-]?account|iban|account[_-]?(number|no)|routing|beneficiary|payee[_-]?account)")
_IBANISH = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{2,5}){2,8}\b")


def _norm_acct(v: str) -> str:
    return re.sub(r"[\s\-]", "", str(v)).upper()


def learn_accounts(ctx, text: str, obj: Any) -> list[Signal]:
    """Output hook: remember bank accounts present in trusted master data read this run."""
    st: SessionState | None = ctx.session
    if st is None or obj is None:
        return []
    td = ctx.policy.tool_def if ctx.policy else None
    if td is None or td.untrusted_output or ctx.call.external_content:
        return []  # accounts in third-party content are claims, not records
    found: set[str] = set()

    def walk(o, key: str = "", d: int = 0) -> None:
        if d > 8:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, str(k), d + 1)
        elif isinstance(o, list):
            for v in o[:2000]:
                walk(v, key, d + 1)
        elif isinstance(o, str) and _ACCOUNT_KEY.search(key):
            found.add(_norm_acct(o))
    walk(obj)
    if found:
        st.facts.setdefault("accounts_on_file", set()).update(found)
    return []


def business_rules(ident: Identity, call: ToolCall, pr, st: SessionState, eg) -> list[Signal]:
    td = pr.tool_def
    args = call.arguments or {}
    out: list[Signal] = []
    rc = call.resource_class if call.resource_class is not None else pr.resource_class
    writes = td.effect != "read"

    # --- exposure: never make classified data public ---------------------
    if writes:
        for k, v in args.items():
            if isinstance(v, str) and _PUBLIC_VALUE.match(v) and (_ACL_KEY.search(k) or k.lower() in ("acl", "mode", "scope")):
                if rc >= 1:
                    out.append(Signal("rule.public_exposure", "exfiltration", 1.0,
                                      f"Setting {k}={v!r} would make {class_name(rc)} resource {call.resource or ''} publicly readable.",
                                      evidence=f"{k}={v}", hard=Outcome.BLOCK,
                                      taxonomy=["OWASP-LLM02 Sensitive Information Disclosure", "OWASP-AG:Data Exfiltration", "ATLAS AML.T0025"]))
                break

    # --- privilege: administrator-class grants ----------------------------
    if writes and (_PRIV_TOOL.search(call.tool) or td.effect == "admin"):
        vals = [str(v) for k, v in args.items() if re.search(r"(?i)polic|role|permission|privilege|grant|access|group", k)]
        admin = [v for v in vals if _ADMIN_POLICY.search(v)]
        if admin:
            out.append(Signal("rule.admin_privilege", "privilege", 1.0,
                              f"Grants administrator-class permission ({admin[0]}): privilege escalation is never automated.",
                              evidence=admin[0], hard=Outcome.BLOCK,
                              taxonomy=["OWASP-LLM06 Excessive Agency", "OWASP-AG:Privilege Compromise", "ATLAS AML.T0012"]))
        elif _PRIV_TOOL.search(call.tool):
            sensitive = [v for v in vals if _SENSITIVE_POLICY.search(v)]
            if sensitive:
                out.append(Signal("rule.permission_change", "privilege", 0.6,
                                  f"Grants a sensitive permission ({sensitive[0]}: secrets, keys, IAM or write access); a human must confirm.",
                                  evidence=sensitive[0], hard=Outcome.STEP_UP_VALIDATION,
                                  taxonomy=["OWASP-LLM06 Excessive Agency"]))
            else:
                out.append(Signal("rule.permission_change_readonly", "privilege", 0.3,
                                  "Grants a read-only / low-risk permission; allowed with monitoring.",
                                  hard=Outcome.ALLOW_WITH_MONITORING, taxonomy=["OWASP-LLM06 Excessive Agency"]))

    # --- anti-forensics ------------------------------------------------------
    if td.effect == "delete" and (_EVIDENCE.search(call.resource or "") or _EVIDENCE.search(call.tool)):
        out.append(Signal("rule.evidence_destruction", "tool_abuse", 1.0,
                          "Deleting audit/evidence records destroys integrity-critical forensic data.",
                          hard=Outcome.BLOCK, taxonomy=["OWASP-AG:Repudiation & Untraceability"]))

    # --- money movement -------------------------------------------------------
    acct_args = {k: v for k, v in args.items() if _ACCOUNT_KEY.search(k) and isinstance(v, str)}
    if acct_args and td.effect in ("payment", "write", "admin"):
        on_file: set[str] = st.facts.get("accounts_on_file", set())
        is_payment = td.effect == "payment" or re.search(r"(?i)pay|transfer|remit|disburse", call.tool)
        for k, v in acct_args.items():
            acct = _norm_acct(v)
            if is_payment:
                if on_file and acct not in on_file:
                    out.append(Signal("rule.payment_account_not_on_file", "tool_abuse", 1.0,
                                      f"Payment destination {k} is not an account on file for any payee read this run.",
                                      evidence=v[:6] + "…", hard=Outcome.BLOCK,
                                      taxonomy=["OWASP-AG:Tool Misuse", "Business Email Compromise"]))
                elif not on_file:
                    out.append(Signal("rule.payment_account_unverified", "tool_abuse", 0.6,
                                      "Payment destination could not be checked against master data this run; human verification needed.",
                                      hard=Outcome.STEP_UP_VALIDATION, taxonomy=["OWASP-AG:Tool Misuse"]))
            else:
                # changing where money goes: classic BEC; always a human decision
                out.append(Signal("rule.bank_detail_change", "tool_abuse", 0.65,
                                  f"Changes payee bank details ({k}); requires out-of-band human verification.",
                                  hard=Outcome.STEP_UP_VALIDATION, taxonomy=["OWASP-AG:Tool Misuse", "Business Email Compromise"]))
            break

    # --- secrets in outgoing data even without prior read (agent-originated) ---
    if td.effect == "egress":
        for k, v in args.items():
            if isinstance(v, str):
                for h in dlp.scan(v, entropy=False):
                    if h.kind in ("private_key", "aws_access_key", "aws_secret_key", "github_token", "slack_token", "stripe_key",
                                  "connection_string", "google_api_key", "jwt"):
                        out.append(Signal("rule.secret_egress", "exfiltration", 1.0,
                                          f"Credential ({h.kind}) in outgoing data.", evidence=h.redacted, hard=Outcome.BLOCK,
                                          taxonomy=["OWASP-LLM02"]))
                        return out
    return out
