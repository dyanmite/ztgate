"""Parse tool outputs that are structured text (JSON or YAML) into Python objects.

MCP tool servers commonly return JSON; the Sentinel/AgentDojo tool server returns
YAML dumps of pydantic models. Detectors work on the parsed structure so they can
reason per record and per field.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Any

import yaml

try:  # C loader is ~10x faster when available
    _Loader = yaml.CSafeLoader  # type: ignore[attr-defined]
except AttributeError:  # pragma: no cover
    _Loader = yaml.SafeLoader

_YAMLISH = re.compile(r"(?m)^(?:- |[A-Za-z_][\w.-]*:(?:\s|$))")


@lru_cache(maxsize=512)
def _parse(text: str) -> tuple[str, Any] | None:
    t = text.strip()
    if not t:
        return None
    if t[:1] in "{[":
        try:
            return "json", json.loads(t)
        except ValueError:
            pass
    if _YAMLISH.search(t):
        try:
            obj = yaml.load(t, Loader=_Loader)  # noqa: S506 - safe loader
        except yaml.YAMLError:
            return None
        if isinstance(obj, (dict, list)) and obj:
            return "yaml", obj
    return None


def parse(text: str) -> Any:
    """Structured object for JSON/YAML text, else None."""
    if not text or len(text) > 500_000:
        return None
    r = _parse(text)
    return r[1] if r else None


def fmt(text: str) -> str | None:
    r = _parse(text) if text and len(text) <= 500_000 else None
    return r[0] if r else None


def dump(obj: Any, like: str) -> str:
    """Serialise back in the same format as the original text."""
    if fmt(like) == "yaml":
        return yaml.safe_dump(obj, sort_keys=False, allow_unicode=True, width=10_000)
    return json.dumps(obj, ensure_ascii=False)


def leaves(obj: Any, depth: int = 0) -> list[str]:
    """All scalar leaves (as strings) of a parsed object."""
    if depth > 8:
        return []
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in leaves(v, depth + 1)]
    if isinstance(obj, list):
        return [s for v in obj[:1000] for s in leaves(v, depth + 1)]
    if obj is None or isinstance(obj, bool):
        return []
    return [str(obj)]
