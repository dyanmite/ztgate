"""Runtime policy adaptation: one command per written requirement, applied to the live files.

    ztgate adapt grant      --agent procurement --tool list_vendors --decision allow [--create --clearance Internal]
    ztgate adapt revoke     --agent support --tool send_email
    ztgate adapt threshold  --tool create_payment --arg amount --above 5000 [--agent finance]
    ztgate adapt acl        --resource doc.DOC-210 --readers hr
    ztgate adapt reclassify --catalog $SENTINEL_CATALOG_DIR --resource doc.DOC-210 --to Restricted

Every change is a small, comment-preserving text edit. The result is validated (the policy is loaded
with the broker's own loader; the catalogue is parsed) and written atomically (temp file + rename),
so a typo can never take the broker down: the broker hot-reloads the new file within
ZTG_POLICY_POLL_MS (default 250 ms), logs the reload with the new version in the signed system audit
log, and keeps the previous policy if anything is wrong. A unified diff of each change is printed.
"""
from __future__ import annotations

import datetime as _dt
import difflib
import os
import re
import tempfile
from pathlib import Path

import yaml

DECISIONS = ("allow", "monitor", "step_up", "deny")
CLASSES = ("Public", "Internal", "Confidential", "Restricted")


class AdaptError(ValueError):
    pass


# ----------------------------------------------------------------------------- text helpers
def _block(lines: list[str], start: int, indent: int) -> int:
    """Index one past the last line of the block whose header is lines[start] (child indent > indent)."""
    i = start + 1
    while i < len(lines):
        s = lines[i]
        if s.strip() and not s.lstrip().startswith("#") and (len(s) - len(s.lstrip())) <= indent:
            break
        i += 1
    # do not swallow trailing blank/comment lines that belong to the next block
    while i - 1 > start and (not lines[i - 1].strip() or lines[i - 1].lstrip().startswith("#")):
        i -= 1
    return i


def _find(lines: list[str], key: str, indent: int, lo: int = 0, hi: int | None = None) -> int | None:
    rx = re.compile(rf"^ {{{indent}}}{re.escape(key)}\s*:")
    for i in range(lo, len(lines) if hi is None else hi):
        if rx.match(lines[i]):
            return i
    return None


def _flow(v) -> str:
    """Inline YAML for a grant value."""
    if isinstance(v, str):
        return v
    return yaml.safe_dump(v, default_flow_style=True, sort_keys=False, width=10_000).strip()


def _bump_version(lines: list[str]) -> None:
    i = _find(lines, "version", 0)
    stamp = _dt.datetime.now().strftime("%Y-%m-%d.%H%M%S")
    if i is None:
        lines.insert(0, f'version: "{stamp}"')
    else:
        lines[i] = f'version: "{stamp}"'


# ----------------------------------------------------------------------------- policy edits
def _agents_section(lines: list[str]) -> tuple[int, int]:
    a = _find(lines, "agents", 0)
    if a is None:
        raise AdaptError("policy has no 'agents:' section")
    return a, _block(lines, a, 0)


def _agent(lines: list[str], agent: str) -> tuple[int, int] | None:
    a, end = _agents_section(lines)
    i = _find(lines, agent, 2, a + 1, end)
    return None if i is None else (i, _block(lines, i, 2))


def current_grant(text: str, agent: str, tool: str):
    doc = yaml.safe_load(text) or {}
    return (((doc.get("agents") or {}).get(agent) or {}).get("tools") or {}).get(tool)


def set_grant(text: str, agent: str, tool: str, value, *, create: bool = False, clearance: str = "Internal",
              description: str | None = None, owns: list[str] | None = None) -> str:
    lines = text.splitlines()
    ag = _agent(lines, agent)
    if ag is None:
        if not create:
            raise AdaptError(f"agent '{agent}' is not in the policy (use --create to onboard it)")
        if clearance not in CLASSES:
            raise AdaptError(f"clearance must be one of {CLASSES}")
        a, end = _agents_section(lines)
        # new agents go before the supervised default (and its comment), else at the end of agents:
        at = _find(lines, "_default", 2, a + 1, end)
        if at is not None:
            while at - 1 > a and lines[at - 1].lstrip().startswith("#"):
                at -= 1
        else:
            at = end
        block = [f"  {agent}:",
                 f"    description: {description or 'Onboarded at runtime via ztgate adapt.'}",
                 f"    clearance: {clearance}"]
        if owns:
            block.append(f"    owns: [{', '.join(owns)}]")
        block += ["    tools:", f"      {tool}: {_flow(value)}", ""]
        lines[at:at] = block
    else:
        s, e = ag
        t = _find(lines, "tools", 4, s + 1, e)
        if t is None:
            lines[e:e] = ["    tools:", f"      {tool}: {_flow(value)}"]
        else:
            te = _block(lines, t, 4)
            k = _find(lines, tool, 6, t + 1, te) if not tool.startswith('"') else None
            if k is None and tool == "*":
                k = _find(lines, '"*"', 6, t + 1, te)
            key = '"*"' if tool == "*" else tool
            if k is None:
                lines.insert(te, f"      {key}: {_flow(value)}")
            else:
                if lines[k].rstrip().endswith((":", "{")):
                    raise AdaptError(f"grant {agent}.{tool} is a multi-line block; edit it by hand")
                m = re.search(r"\s+#.*$", lines[k])  # keep the line's own comment
                lines[k] = f"      {key}: {_flow(value)}" + (m.group(0) if m else "")
    _bump_version(lines)
    return "\n".join(lines) + "\n"


def remove_grant(text: str, agent: str, tool: str) -> str:
    lines = text.splitlines()
    ag = _agent(lines, agent)
    if ag is None:
        raise AdaptError(f"agent '{agent}' is not in the policy")
    s, e = ag
    t = _find(lines, "tools", 4, s + 1, e)
    k = _find(lines, tool, 6, t + 1, _block(lines, t, 4)) if t is not None else None
    if k is None:
        raise AdaptError(f"agent '{agent}' has no grant for '{tool}'")
    del lines[k]
    _bump_version(lines)
    return "\n".join(lines) + "\n"


def set_threshold(text: str, tool: str, arg: str, above: float, agents: list[str] | None = None) -> tuple[str, list[str]]:
    """Amounts of `arg` above `above` need a human for every agent holding `tool` (or the given agents)."""
    doc = yaml.safe_load(text) or {}
    holders = [a for a, ap in (doc.get("agents") or {}).items()
               if a != "_default" and tool in ((ap or {}).get("tools") or {})]
    targets = agents or holders
    if not targets:
        raise AdaptError(f"no agent holds '{tool}'")
    for a in targets:
        cur = current_grant(text, a, tool)
        if cur is None:
            raise AdaptError(f"agent '{a}' has no grant for '{tool}'")
        if isinstance(cur, str):
            cur = {"decision": cur}
        if cur.get("decision") == "deny":
            continue
        new = dict(cur)
        new["step_up_above"] = {**(cur.get("step_up_above") or {}), arg: above}
        new.setdefault("note", f"{arg} above {above:g} needs a human approver")
        text = set_grant(text, a, tool, new)
    return text, targets


def set_acl(text: str, resource: str, readers: list[str], note: str | None = None) -> str:
    lines = text.splitlines()
    r = _find(lines, "resource_acl", 0)
    entry = f"  {resource}: {_flow({'readers': readers, **({'note': note} if note else {})})}"
    if r is None:
        lines += ["", "resource_acl:", entry]
    elif lines[r].rstrip().endswith("{}"):
        lines[r] = "resource_acl:"
        lines.insert(r + 1, entry)
    else:
        e = _block(lines, r, 0)
        k = _find(lines, resource, 2, r + 1, e)
        if k is None:
            lines.insert(e, entry)
        else:
            lines[k] = entry
    _bump_version(lines)
    return "\n".join(lines) + "\n"


def validate_policy_text(text: str) -> str:
    from .policy.engine import load_policy_file
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write(text)
        p = f.name
    try:
        return load_policy_file(p).version
    except Exception as e:  # noqa: BLE001
        raise AdaptError(f"resulting policy is invalid, nothing written: {e}") from e
    finally:
        os.unlink(p)


# ----------------------------------------------------------------------------- catalogue edit
def reclassify(text: str, resource: str, cls: str) -> str:
    if cls not in CLASSES:
        raise AdaptError(f"classification must be one of {CLASSES}")
    lines = text.splitlines()
    sec = _find(lines, "resources", 0)
    if sec is None:
        raise AdaptError("catalogue has no 'resources:' section")
    end = _block(lines, sec, 0)
    i = _find(lines, resource, 2, sec + 1, end)
    if i is None:
        raise AdaptError(f"resource '{resource}' not in the catalogue")
    e = _block(lines, i, 2)
    k = next((j for j in range(i + 1, e) if re.match(r"^ {4}classification\s*:", lines[j])), None)
    if k is None:
        lines.insert(i + 1, f"    classification: {cls}")
    else:
        lines[k] = re.sub(r"(classification\s*:\s*)\S+", rf"\g<1>{cls}", lines[k])
    out = "\n".join(lines) + "\n"
    yaml.safe_load(out)  # must still parse
    return out


# ----------------------------------------------------------------------------- I/O
def write_atomic(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)
    os.utime(path, None)  # make the mtime change visible to pollers even within one tick


def diff(old: str, new: str, name: str) -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), f"a/{name}", f"b/{name}", n=1))
