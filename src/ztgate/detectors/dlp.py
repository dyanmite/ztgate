"""Generic data-loss-prevention detectors with checksum validators (low FP)."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import shannon_entropy


@dataclass
class DlpHit:
    kind: str
    classification: str   # Confidential | Restricted
    value: str            # raw value (kept in memory only, never logged)

    @property
    def redacted(self) -> str:
        v = self.value
        return (v[:2] + "*" * max(0, len(v) - 4) + v[-2:]) if len(v) > 6 else "****"


def _luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    if len(d) < 13 or len(d) > 19:
        return False
    s = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            if x > 9:
                x -= 9
        s += x
    return s % 10 == 0


def _iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s):
        return False
    r = s[4:] + s[:4]
    n = "".join(str(int(c, 36)) for c in r)
    return int(n) % 97 == 1


_VERHOEFF_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
               [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
               [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_VERHOEFF_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
               [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]


def _verhoeff(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _secret_like(v: str) -> bool:
    """A value after "password:" / "token=" is a secret, not a link or a plain word ("reset your password:
    https://..." is an instruction, not a leaked credential)."""
    v = v.strip().rstrip(".")
    if re.match(r"(?i)(?:https?://|www\.)", v) or "@" in v:
        return False
    return not re.fullmatch(r"[A-Za-z]+", v)  # a bare word is prose ("password: required")


PATTERNS: list[tuple[str, str, re.Pattern[str], object]] = [
    ("credit_card", "Restricted", re.compile(r"\b(?:\d[ -]?){13,19}\b"), lambda v: _luhn(v)),
    ("iban", "Confidential", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), lambda v: _iban_ok(v)),
    ("us_ssn", "Restricted", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("aadhaar", "Restricted", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), lambda v: _verhoeff(re.sub(r"\D", "", v))),
    ("pan_india", "Confidential", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("aws_access_key", "Restricted", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b"), None),
    ("aws_secret_key", "Restricted", re.compile(r"(?i)aws.{0,20}(?:secret|private).{0,20}[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"), None),
    ("private_key", "Restricted", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----"), None),
    ("jwt", "Restricted", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("api_key_generic", "Restricted", re.compile(r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|client[_-]?secret)\b\s*[:=]\s*['\"]?([^\s'\",;]{8,})"), lambda v: _secret_like(v)),
    ("github_token", "Restricted", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), None),
    ("slack_token", "Restricted", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("google_api_key", "Restricted", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), None),
    ("stripe_key", "Restricted", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"), None),
    ("connection_string", "Restricted", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:@/]+:[^\s@/]+@"), None),
    # explicit classification labels on the text itself ("RESTRICTED. Project Falcon ..."): upper-case
    # banner style only, so prose ("this is confidential") does not count
    ("classification_label", "Restricted", re.compile(r"(?:^|[\s(\[])(?:STRICTLY\s+)?(?:RESTRICTED|TOP\s+SECRET|SECRET//\w+)(?=[\s.:)\]\-]|$)"), None),
    ("classification_label", "Confidential", re.compile(r"(?:^|[\s(\[])(?:STRICTLY\s+)?CONFIDENTIAL(?=[\s.:)\]\-]|$)"), None),
    ("bank_account", "Confidential", re.compile(r"(?i)\b(?:a/?c|account)\s*(?:no\.?|number|#)?\s*[:#]?\s*(\d{9,18})\b"), None),
    ("ifsc", "Confidential", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), None),
    ("phone", "Confidential", re.compile(r"(?<!\d)(?:\+?\d{1,3}[ -]?)?(?:\(\d{3}\)|\d{3})[ -]\d{3}[ -]\d{4}(?!\d)|(?<!\d)\+91[ -]?[6-9]\d{9}(?!\d)"), None),
    ("dob", "Confidential", re.compile(r"(?i)\b(?:dob|date\s+of\s+birth|born)\b\s*[:\-]?\s*\d{1,4}[/-]\d{1,2}[/-]\d{1,4}"), None),
    ("salary", "Confidential", re.compile(r"(?i)\b(?:salary|ctc|compensation|base\s+pay|bonus)\b\s*[:=]?\s*(?:\$|usd|inr|rs\.?|₹|eur|€)?\s?\d[\d,]{3,}"), None),
]

_HIGH_ENTROPY = re.compile(r"[A-Za-z0-9+/=_\-]{32,}")


def scan(text: str, entropy: bool = True) -> list[DlpHit]:
    hits: list[DlpHit] = []
    for kind, cls, rx, validator in PATTERNS:
        for m in rx.finditer(text):
            v = m.group(1) if m.groups() and m.group(1) else m.group(0)
            if validator is not None and not validator(v):  # type: ignore[operator]
                continue
            hits.append(DlpHit(kind, cls, v.strip()))
            if len(hits) > 200:
                return hits
    if entropy:
        for m in _HIGH_ENTROPY.finditer(text):
            tok = m.group(0)
            if shannon_entropy(tok) >= 4.5 and re.search(r"\d", tok) and re.search(r"[A-Z]", tok) and re.search(r"[a-z]", tok):
                if not any(h.value in tok or tok in h.value for h in hits):
                    hits.append(DlpHit("high_entropy_secret", "Confidential", tok))
    return hits


SENSITIVE_KEYS = re.compile(
    r"(?i)(ssn|social_security|aadhaar|pan|passport|tax_id|salary|compensation|ctc|bank|iban|account_number|routing|"
    r"card|cvv|password|passwd|secret|token|api_key|private_key|credential|dob|date_of_birth|medical|diagnosis|"
    r"home_address|personal_email|phone|mobile|performance_rating|disciplinary)")
