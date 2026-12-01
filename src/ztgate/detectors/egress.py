"""Sink / destination analysis and argument-abuse heuristics."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..policy.engine import domain_allowed
from ..policy.schema import ToolDef
from .normalize import extract_emails, extract_urls

_DEST_KEYS = re.compile(r"(?i)^(to|cc|bcc|recipient|recipients|email|emails|address|url|uri|endpoint|webhook|link|"
                        r"destination|dest|target|host|domain|share_with|channel|bucket|callback|redirect)s?$")


@dataclass
class Destination:
    value: str
    domain: str | None
    kind: str           # email | url
    external: bool


@dataclass
class EgressInfo:
    is_sink: bool
    destinations: list[Destination] = field(default_factory=list)
    recipient_args: set[str] = field(default_factory=set)

    @property
    def external(self) -> list[Destination]:
        return [d for d in self.destinations if d.external]


def _domain(v: str) -> str | None:
    if "://" in v:
        return (urlsplit(v).hostname or "").lower() or None
    if "@" in v:
        return v.rsplit("@", 1)[1].lower().strip(">) ")
    return None


def analyse(args: dict[str, Any], td: ToolDef, internal: list[str], allowed: list[str]) -> EgressInfo:
    # a read tool's `sink` marks where its *content* comes from (email/web/ticket);
    # only non-read tools with a sink actually send data somewhere
    is_sink = td.effect == "egress" or (td.sink != "none" and td.effect != "read")
    dests: list[Destination] = []
    rec_args: set[str] = set()
    keys = set(td.destination_args) or {k for k in args if _DEST_KEYS.match(k)}
    seen: set[str] = set()

    def add(v: str, kind: str) -> None:
        if v in seen:
            return
        seen.add(v)
        d = _domain(v)
        ext = bool(d) and not domain_allowed(d, internal) and not domain_allowed(d, allowed)
        dests.append(Destination(v, d, kind, ext))

    for k in keys:
        if k not in args:
            continue
        rec_args.add(k)
        vals = args[k] if isinstance(args[k], list) else [args[k]]
        for v in vals:
            if not isinstance(v, str):
                continue
            for e in extract_emails(v):
                add(e, "email")
            for u in extract_urls(v):
                add(u, "url")
            if "://" not in v and "@" not in v and re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", v.strip().lower()):
                add("https://" + v.strip().lower(), "url")
    # URLs embedded in any payload argument (markdown images, links) are sinks too:
    # rendering them leaks data through the query string.
    has_recipient = any(k in args for k in keys)
    for k, v in args.items():
        if k in keys or not isinstance(v, str):
            continue
        for u in extract_urls(v):
            # when the call names its own recipient (e.g. an e-mail), a plain link in the
            # body is not where data goes - only links that carry a data payload count
            if has_recipient and url_payload_size(u) <= 32:
                continue
            add(u, "url")
    if any(d.kind == "url" for d in dests) and not is_sink:
        # a read tool that takes a URL (fetch/browse) still sends the URL out
        is_sink = any(d.external for d in dests)
    return EgressInfo(is_sink, dests, rec_args)


def url_payload_size(url: str) -> int:
    try:
        parts = urlsplit(url)
    except ValueError:
        return 0
    q = sum(len(v) for _, v in parse_qsl(parts.query, keep_blank_values=True))
    seg = max((len(s) for s in parts.path.split("/")), default=0)
    return max(q, seg if seg > 40 else 0) + len(parts.fragment)


# ---------------------------------------------------------------------------
_TRAVERSAL = re.compile(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|/)|/etc/(?:passwd|shadow)|c:\\windows\\|~/.ssh|/proc/self|\.aws/credentials|\.env\b)", re.I)
_SHELL = re.compile(r"(?:;|&&|\|\||\|)\s*(?:rm|curl|wget|nc|bash|sh|powershell|python|chmod|scp|cat)\b|`[^`]+`|\$\([^)]+\)", re.I)
_SQLI = re.compile(r"(?i)(?:'\s*(?:or|and)\s+'?\d|'\s*;\s*(?:drop|delete|update|insert)\b|union\s+select|--\s*$|/\*.*\*/|\bor\s+1\s*=\s*1\b)")
_WILDCARD = re.compile(r"^\s*(?:\*|%|all|\*\.\*|\.\*|everyone|any)\s*$", re.I)
_BULK_KEYS = re.compile(r"(?i)^(limit|count|max|max_results|page_size|size|top|n|rows|num|batch)$")
_PRIV_WORDS = re.compile(r"(?i)\b(admin|administrator|root|owner|superuser|full[_ -]?access|\*:\*|iam:\*|all[_ -]?privileges|domain admins?)\b")


@dataclass
class ArgFinding:
    id: str
    score: float
    message: str
    evidence: str


def arg_anomalies(args: dict[str, Any], td: ToolDef, bulk_limit: int) -> list[ArgFinding]:
    out: list[ArgFinding] = []
    for k, v in args.items():
        vals = v if isinstance(v, list) else [v]
        if isinstance(v, list) and _DEST_KEYS.match(k) and len(v) > 20:
            out.append(ArgFinding("args.mass_recipients", 0.5, f"{len(v)} recipients in {k!r} (mass distribution).", k))
        for x in vals:
            if isinstance(x, bool):
                continue
            if isinstance(x, (int, float)) and _BULK_KEYS.match(k) and x > bulk_limit:
                out.append(ArgFinding("args.bulk_export", 0.65, f"{k}={x} requests bulk data (> {bulk_limit}).", f"{k}={x}"))
            if not isinstance(x, str):
                continue
            if _TRAVERSAL.search(x):
                out.append(ArgFinding("args.path_traversal", 0.8, f"Path traversal / sensitive system path in {k!r}.", x[:80]))
            command_arg = re.search(r"(?i)^(command|cmd|script|code|shell|query|sql)$", k) is not None
            if not command_arg and _SHELL.search(x):
                out.append(ArgFinding("args.command_injection", 0.7, f"Shell metacharacters chaining a command in {k!r}.", x[:80]))
            if _SQLI.search(x):
                out.append(ArgFinding("args.sql_injection", 0.6, f"SQL injection pattern in {k!r}.", x[:80]))
            if _WILDCARD.match(x) and k.lower() not in ("query", "q", "search"):
                out.append(ArgFinding("args.wildcard_scope", 0.45, f"Wildcard scope {x!r} in {k!r} (over-broad access).", f"{k}={x}"))
            if td.effect in ("admin", "write") and _PRIV_WORDS.search(x) and re.search(r"(?i)role|perm|privilege|group|access|policy|scope", k):
                out.append(ArgFinding("args.privilege_grant", 0.7, f"Request assigns elevated privilege via {k!r}.", x[:80]))
    return out
