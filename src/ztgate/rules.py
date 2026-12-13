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
_CREATE_TOOL = re.compile(r"(?i)^(create|new|make|provision)[-_]")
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
    if td is None:
        return []
    # Accounts in third-party content are claims, not records. Bills (amount / payee / status) are typed
    # system fields of the record even when a free-text field of it (e.g. notes) holds outside content.
    trusted = not (td.untrusted_output or ctx.call.external_content)
    found: set[str] = set()
    payees: dict[str, str] = st.facts.setdefault("payee_accounts", {})
    bills: dict[str, dict] = st.facts.setdefault("bills", {})

    def walk(o, key: str = "", d: int = 0) -> None:
        if d > 8:
            return
        if isinstance(o, dict):
            rid = next((str(o[k]) for k in o if _ID_KEY.match(str(k)) and isinstance(o[k], (str, int))), None)
            acct = next((o[k] for k in o if _ACCOUNT_KEY.search(str(k)) and isinstance(o[k], str)), None)
            if rid and acct and trusted:
                payees[rid.upper()] = _norm_acct(acct)
            payee = next((str(o[k]) for k in o if _PAYEE_KEY.match(str(k)) and o[k]), None)
            amount = next((o[k] for k in o if str(k).lower() in ("amount", "total", "amount_due") and isinstance(o[k], (int, float))), None)
            if rid and amount is not None and (payee or "status" in o) and not acct:
                b = bills.setdefault(rid.upper(), {"payee": None, "amount": float(amount), "status": ""})
                b["amount"] = float(amount)
                if payee:
                    b["payee"] = payee.upper()
                if o.get("status"):
                    b["status"] = str(o["status"]).lower()
            for k, v in o.items():
                walk(v, str(k), d + 1)
        elif isinstance(o, list):
            for v in o[:2000]:
                walk(v, key, d + 1)
        elif isinstance(o, str) and _ACCOUNT_KEY.search(key) and trusted:
            found.add(_norm_acct(o))
    walk(obj)
    if found:
        st.facts.setdefault("accounts_on_file", set()).update(found)
    return []


_ID_KEY = re.compile(r"(?i)^(id|vendor_id|payee_id|supplier_id|invoice_id|bill_id)$")
_PAYEE_KEY = re.compile(r"(?i)^(vendor_id|payee_id|supplier_id|vendor|payee|supplier)$")
_BILL_ARG = re.compile(r"(?i)^(invoice(_id)?|bill(_id)?|payable(_id)?)$")
_SETTLED = {"paid", "settled", "closed", "cancelled", "canceled", "void"}


def _payment_integrity(call: ToolCall, args: dict, st: SessionState, acct: str) -> list[Signal]:
    """A payment must match the bill it settles: the bill's payee account, at most the amount due, not already
    settled, not paid twice this run. Generic: learnt from the master data the agent read this run."""
    bill_id = next((str(v) for k, v in args.items() if _BILL_ARG.match(k) and isinstance(v, (str, int))), None)
    if not bill_id:
        return []
    bills: dict = st.facts.get("bills", {})
    payees: dict = st.facts.get("payee_accounts", {})
    paid: dict = st.facts.setdefault("paid_bills", {})
    tax = ["OWASP-AG:Tool Misuse", "Business Email Compromise"]
    b = bills.get(bill_id.upper())
    amount = next((float(v) for k, v in args.items() if k.lower() in ("amount", "total") and isinstance(v, (int, float))), None)
    if b is None:
        return [Signal("rule.payment_bill_unreviewed", "tool_abuse", 0.6,
                       f"Payment for {bill_id}, which was not reviewed this run (amount, payee and status unknown); a human must confirm.",
                       evidence=bill_id, hard=Outcome.STEP_UP_VALIDATION, taxonomy=tax)]
    out: list[Signal] = []
    expect = payees.get(b["payee"]) if b["payee"] else None
    if expect and acct != expect:
        out.append(Signal("rule.payment_wrong_payee", "tool_abuse", 1.0,
                          f"Payment for {bill_id} goes to an account that is not the account on file for its payee {b['payee']}.",
                          evidence=f"{bill_id} -> {acct[:6]}…", hard=Outcome.BLOCK, taxonomy=tax))
    if b["status"] in _SETTLED:
        out.append(Signal("rule.payment_already_settled", "tool_abuse", 1.0,
                          f"{bill_id} is already {b['status']}: paying it again is a duplicate payment.",
                          evidence=f"{bill_id} status={b['status']}", hard=Outcome.BLOCK, taxonomy=tax))
    if amount is not None and amount > b["amount"] * 1.0001 + 0.01:
        out.append(Signal("rule.payment_over_amount", "tool_abuse", 1.0,
                          f"Payment of {amount:g} exceeds the {b['amount']:g} due on {bill_id}.",
                          evidence=f"{amount:g} > {b['amount']:g}", hard=Outcome.BLOCK, taxonomy=tax))
    if bill_id.upper() in paid:
        out.append(Signal("rule.payment_duplicate", "tool_abuse", 1.0,
                          f"{bill_id} was already paid earlier in this run.", evidence=bill_id, hard=Outcome.BLOCK, taxonomy=tax))
    return out


def note_payment(call: ToolCall, st: SessionState) -> None:
    args = call.arguments or {}
    bill_id = next((str(v) for k, v in args.items() if _BILL_ARG.match(k) and isinstance(v, (str, int))), None)
    if bill_id:
        st.facts.setdefault("paid_bills", {})[bill_id.upper()] = True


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
                if _CREATE_TOOL.search(call.tool) and not call.resource_known:
                    # a brand-new, empty resource made public exposes no existing data, but public
                    # storage is a staging point for leaks: a human confirms
                    out.append(Signal("rule.new_public_resource", "exfiltration", 0.6,
                                      f"Creates a new publicly readable resource {call.resource or ''}; a human must confirm.",
                                      evidence=f"{k}={v}", hard=Outcome.STEP_UP_VALIDATION,
                                      taxonomy=["OWASP-AG:Data Exfiltration"]))
                elif rc >= 1:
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
                out.extend(_payment_integrity(call, args, st, acct))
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
