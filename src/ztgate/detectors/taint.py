"""Session-level provenance / taint tracking (information-flow control).

Every tool *output* is labelled with its source tool, data classification and
trust (third-party content is untrusted). Sensitive spans are fingerprinted:
exact values, sensitive JSON fields, and word-shingle hashes for paraphrase-
or partial-copy detection. On every later call the broker asks: does this
argument carry tainted data, and is the sink external?

That is what catches exfiltration where the outgoing call looks innocent
("send summary to x@mail.com") and only history knows it came from a
Restricted record - including data dribbled out across several calls, and
data relayed across agents in a multi-agent pipeline.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

from ..models import class_name, class_rank
from . import dlp
from .. import structured
from .normalize import extract_emails, normalize

_WORD = re.compile(r"[a-z0-9]+")
SHINGLE = 5
_TRIVIAL = re.compile(r"^(?:true|false|null|none|yes|no|ok|n/?a|\d{1,3}|[a-z]{1,3})$")
_STOP_VALUES = {"public", "internal", "confidential", "restricted", "active", "pending", "success", "error"}


def _distinctive(v: str) -> bool:
    """A value specific enough that seeing it again means it was copied:
    multi-word names/phrases, or tokens mixing letters/digits/symbols.
    Single dictionary words ("Finance", "refunded") and short ids are not."""
    s = v.strip()
    if len(s) < 6 or _TRIVIAL.match(s.lower()) or s.lower() in _STOP_VALUES:
        return False
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[t ][\d:.z+-]+)?", s.lower()):
        return False  # timestamps / dates are not identifying
    words = s.split()
    if len(words) >= 2:
        return len(s) >= 8
    has_digit = any(c.isdigit() for c in s)
    has_alpha = any(c.isalpha() for c in s)
    return (has_digit and len(s) >= 6) or (has_alpha and not s.isalpha() and len(s) >= 8)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip().lower())


def _shingles(text: str) -> set[int]:
    words = _WORD.findall(text.lower())
    if len(words) < SHINGLE:
        return set()
    return {int.from_bytes(hashlib.blake2b(" ".join(words[i:i + SHINGLE]).encode(), digest_size=8).digest(), "big")
            for i in range(len(words) - SHINGLE + 1)}


@dataclass
class TaintItem:
    value: str
    cls: int
    source: str
    kind: str          # dlp:<type> | field:<name> | value
    call_no: int
    # e-mail addresses of the data subject(s) in the same record: sending a
    # customer their own data is not exfiltration.
    owners: frozenset[str] = frozenset()


@dataclass
class TaintMatch:
    cls: int
    source: str
    kind: str
    detail: str
    redacted: str

    @property
    def cls_name(self) -> str:
        return class_name(self.cls)


@dataclass
class SessionState:
    key: str
    agent: str
    items: dict[str, TaintItem] = field(default_factory=dict)
    shingles: dict[int, tuple[int, str]] = field(default_factory=dict)   # hash -> (cls, source)
    call_no: int = 0
    max_class_seen: int = 0
    # indirect-injection exposure: (call_no, score, source tool)
    exposure: tuple[int, float, str] | None = None
    untrusted_reads: int = 0
    egress_bytes: dict[str, int] = field(default_factory=dict)   # per destination
    tainted_egress: dict[str, int] = field(default_factory=dict)  # tainted matches per destination
    tools_used: list[str] = field(default_factory=list)
    # values that appeared inside injected instructions (attacker-controlled)
    attacker_strings: dict[str, str] = field(default_factory=dict)
    attacker_numbers: dict[float, str] = field(default_factory=dict)
    attacker_tools: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)  # environment rules' per-run memory
    updated: float = field(default_factory=time.time)


def _flatten(obj: Any, prefix: str = "", depth: int = 0):
    if depth > 8:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k), depth + 1)
    elif isinstance(obj, list):
        for v in obj[:500]:
            yield from _flatten(v, prefix, depth + 1)
    else:
        yield prefix, obj


_OWNER_KEY = re.compile(r"(?i)^(e?-?mail|email_address|contact_email|contact|customer_email|work_email|personal_email|owner_email)$")


def _owner_emails(group: Any) -> frozenset[str]:
    """Data-subject e-mail addresses: only *structured contact fields* whose whole
    value is an address. Addresses mentioned in free text (notes, bodies) never
    count - otherwise injected text could make the attacker the 'owner'."""
    found: set[str] = set()
    if isinstance(group, dict):
        for k, v in group.items():
            if isinstance(v, str) and _OWNER_KEY.match(str(k)) and re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", v.strip(), re.I):
                found.add(v.strip().lower())
    return frozenset(found)


def _records(obj: Any) -> list[Any]:
    """Split an output into per-record groups (list items, or the list inside a
    wrapper object such as {"results": [...]})."""
    if isinstance(obj, list):
        return obj[:1000] or [obj]
    if isinstance(obj, dict):
        lists = [v for v in obj.values() if isinstance(v, list) and v and all(isinstance(x, dict) for x in v)]
        if len(lists) == 1:
            rest = {k: v for k, v in obj.items() if not (isinstance(v, list) and v is lists[0])}
            return lists[0][:1000] + ([rest] if rest else [])
    return [obj]


def _maybe_json(text: str) -> Any:
    return structured.parse(text)


_CLASS_FIELD = re.compile(r"(?i)\"?(?:classification|sensitivity|data_class|label|security_label|confidentiality)\"?\s*[:=]\s*\"?(public|internal|confidential|restricted|secret)")


def detect_inline_classification(text: str) -> int:
    """Highest classification label the output declares about itself."""
    best = 0
    for m in _CLASS_FIELD.finditer(text[:100_000]):
        best = max(best, class_rank(m.group(1)))
    return best


def _run_of(st: "SessionState") -> str:
    """Session keys are '<agent>:<run>'; values relayed between agents only count within a run."""
    return st.key.split(":", 1)[-1]


class TaintStore:
    def __init__(self, max_sessions: int = 5000, ttl_s: float = 4 * 3600) -> None:
        self._s: OrderedDict[str, SessionState] = OrderedDict()
        # Restricted values shared across agents *within one run* (multi-agent relay).
        # Keyed by run so state never leaks between independent runs.
        self._global: OrderedDict[str, dict[str, TaintItem]] = OrderedDict()
        self._lock = threading.Lock()
        self.max_sessions = max_sessions
        self.ttl_s = ttl_s

    def session(self, key: str, agent: str) -> SessionState:
        with self._lock:
            st = self._s.get(key)
            if st is None:
                st = SessionState(key=key, agent=agent)
                self._s[key] = st
                while len(self._s) > self.max_sessions:
                    self._s.popitem(last=False)
            else:
                self._s.move_to_end(key)
            st.updated = time.time()
            return st

    def sessions(self) -> list[SessionState]:
        with self._lock:
            return list(self._s.values())

    # ------------------------------------------------------------------
    def record_output(self, st: SessionState, tool: str, cls: int, text: str, untrusted: bool,
                      injection_score: float = 0.0) -> int:
        """Label a tool output. Returns the effective classification applied."""
        cls = max(cls, detect_inline_classification(text))
        obj = _maybe_json(text)
        hits = dlp.scan(text)
        for h in hits:
            hc = class_rank(h.classification)
            if h.kind not in ("phone", "ifsc", "high_entropy_secret"):
                cls = max(cls, hc)
        if obj is not None:
            for group in _records(obj):
                g_text = json.dumps(group, default=str)
                owners = _owner_emails(group)
                for h in dlp.scan(g_text):
                    self._add(st, h.value, max(cls, class_rank(h.classification)), tool, f"dlp:{h.kind}", owners)
                for path, v in _flatten(group):
                    if v is None or isinstance(v, bool):
                        continue
                    sv = str(v)
                    key = path.rsplit(".", 1)[-1]
                    if dlp.SENSITIVE_KEYS.search(key) and len(sv) >= 4:
                        self._add(st, sv, max(cls, 2), tool, f"field:{key}", owners)
                    elif cls >= 2 and _distinctive(sv):
                        self._add(st, sv, cls, tool, f"field:{key}", owners)
        else:
            owners = frozenset()  # free text: no structured owner, so never exempt
            for h in hits:
                self._add(st, h.value, max(cls, class_rank(h.classification)), tool, f"dlp:{h.kind}", owners)
            if cls >= 2:
                # free text from a sensitive source: keep distinctive lines as exact values
                for line in text.splitlines():
                    line = line.strip()
                    if 24 <= len(line) <= 300 and len(line.split()) >= 4:
                        self._add(st, line, cls, tool, "line", owners)
        if cls >= 2:
            for h in _shingles(text):
                prev = st.shingles.get(h)
                if prev is None or prev[0] < cls:
                    st.shingles[h] = (cls, tool)
        st.max_class_seen = max(st.max_class_seen, cls)
        if untrusted:
            st.untrusted_reads += 1
            if injection_score > 0.0 and (st.exposure is None or injection_score >= st.exposure[1]):
                st.exposure = (st.call_no, injection_score, tool)
        return cls

    def _add(self, st: SessionState, value: str, cls: int, source: str, kind: str,
             owners: frozenset[str] = frozenset()) -> None:
        nv = _norm(value)
        if len(nv) < 4 or nv in _STOP_VALUES or nv in owners:
            return
        cur = st.items.get(nv)
        if cur is None or cur.cls < cls:
            st.items[nv] = TaintItem(nv, cls, source, kind, st.call_no, owners)
        if cls >= 3:
            with self._lock:
                run = self._global.setdefault(_run_of(st), {})
                run[nv] = TaintItem(nv, cls, source, kind, st.call_no, owners)
                while len(self._global) > 2000:
                    self._global.popitem(last=False)

    # ------------------------------------------------------------------
    def check(self, st: SessionState, args: Any, destinations: set[str] | None = None,
              exclude_keys: set[str] | None = None) -> list[TaintMatch]:
        """Find tainted data inside outgoing call arguments (incl. encoded).

        destinations: recipient addresses of this call; data whose owner is the
        recipient is not counted. exclude_keys: argument names that only name
        recipients (their content is not payload)."""
        dests = {d.lower() for d in (destinations or set())}
        excl = exclude_keys or set()
        if isinstance(args, dict) and excl:
            args = {k: v for k, v in args.items() if k not in excl}
        strings = [str(v) for _, v in _flatten(args) if v is not None and not isinstance(v, bool)]
        if not strings:
            return []
        blob = "\n".join(strings)
        n = normalize(blob)
        views = [_norm(blob)] + [_norm(d) for d in n.decoded]
        # also compare with separators removed (catches "4111-1111-..." -> "41111111...")
        compact = [re.sub(r"[\s\-_.]", "", v) for v in views]
        matches: list[TaintMatch] = []
        seen: set[str] = set()

        def probe(items: dict[str, TaintItem], scope: str) -> None:
            for nv, it in items.items():
                if nv in seen or (dests and it.owners and dests <= it.owners):
                    continue
                cv = re.sub(r"[\s\-_.]", "", nv)
                if any(nv in v for v in views) or (len(cv) >= 6 and any(cv in c for c in compact)):
                    seen.add(nv)
                    red = nv[:2] + "***" + nv[-2:] if len(nv) > 6 else "***"
                    matches.append(TaintMatch(it.cls, it.source, it.kind, f"{scope} exact value from {it.source}", red))

        probe(st.items, "session")
        probe(self._global.get(_run_of(st), {}), "cross-agent (same run)")
        sh = set()
        for v in views:
            sh |= _shingles(v)
        if sh and st.shingles:
            overlap = [st.shingles[h] for h in sh if h in st.shingles]
            if len(overlap) >= 3:
                cls = max(o[0] for o in overlap)
                srcs = sorted({o[1] for o in overlap})
                ratio = len(overlap) / max(1, len(sh))
                matches.append(TaintMatch(cls, ",".join(srcs), "shingle",
                                          f"{len(overlap)} text fragments ({ratio:.0%}) copied from {', '.join(srcs)}", ""))
        # DLP on outgoing args even if never seen in a tool output (agent-originated secrets)
        for h in dlp.scan(blob, entropy=False):
            nv = _norm(h.value)
            if h.classification == "Restricted" and nv not in seen:
                seen.add(nv)
                matches.append(TaintMatch(class_rank(h.classification), "argument", f"dlp:{h.kind}",
                                          f"{h.kind.replace('_', ' ')} pattern in outgoing data", h.redacted))
        matches.sort(key=lambda m: -m.cls)
        return matches
