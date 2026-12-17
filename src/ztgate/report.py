"""One-click auditor report: a printable HTML summary built only from the signed audit log.

Served by the dashboard at /report. Every number on the page is read from the audit log file, and the page
states whether that log verified (hash chain + signatures) at the moment the report was made, so an auditor
can tell the report and the evidence apart: the report is a view, the log is the proof.
"""
from __future__ import annotations

import datetime as _dt
import html
import json
from collections import Counter
from pathlib import Path

# The control each kind of evidence supports. Plain control names, not clause numbers.
CONTROLS = [
    ("Maker-checker (dual authorisation)", "Risky actions such as bank-detail changes wait for a human approver.",
     lambda r: r.get("decision") == "STEP_UP"),
    ("Least privilege and need-to-know", "Each agent may use only its own tools and data.",
     lambda r: any(s.get("category") in ("policy", "privilege") and (s.get("hard") or s.get("score", 0) > 0)
                   for s in r.get("signals") or []) and r.get("decision") in ("BLOCK", "STEP_UP")),
    ("Prompt-injection defence", "Actions driven by text an attacker planted are stopped.",
     lambda r: any(s.get("category") == "injection" and (s.get("hard") or s.get("score", 0) >= 0.3)
                   for s in r.get("signals") or [])),
    ("Data-leak prevention", "Confidential and restricted data may not leave the company.",
     lambda r: any(s.get("category") == "exfiltration" and (s.get("hard") or s.get("score", 0) > 0)
                   for s in r.get("signals") or [])),
    ("Strong identity", "Callers without a valid identity never reach a tool.",
     lambda r: r.get("agent") in (None, "unverified") and r.get("decision") == "BLOCK"),
]
LABEL = {"ALLOW": "Allowed", "MONITOR": "Allowed, monitored", "STEP_UP": "Sent for approval", "BLOCK": "Blocked"}
AGENT = {"finance": "Finance agent", "hr": "HR agent", "cloudops": "Cloud ops agent", "secinv": "Security agent",
         "support": "Support agent", "unverified": "Unknown caller"}


def _reason(r: dict) -> str:
    t = r.get("reported_reason") or r.get("reason") or ""
    if "Reason:" in t:
        t = t.split("Reason:", 1)[1]
    for cut in (" [policy:", " Policy:", " Remediation:", " Recommended remediation:"):
        t = t.split(cut, 1)[0]
    return t.strip()


def _local(ts) -> str:
    try:
        return _dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).astimezone().strftime("%H:%M:%S")
    except ValueError:
        return str(ts or "")[11:19]


def _load(path: Path, limit: int = 20000) -> list[dict]:
    out: list[dict] = []
    if not path.exists():
        return out
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("event_type") == "tool_call":
                out.append(r)
    return out[-limit:]


def build_report(audit_path, verification, policy_version: str) -> str:
    recs = _load(Path(audit_path))
    e = html.escape
    counts = Counter(r.get("decision") for r in recs)
    total = len(recs)
    flagged = [r for r in recs if r.get("decision") in ("BLOCK", "STEP_UP")]
    frameworks = Counter(t for r in flagged for s in r.get("signals") or [] if s.get("hard") or s.get("score", 0) > 0
                         for t in s.get("taxonomy") or [])
    lat = sorted(r["latency_ms"] for r in recs if isinstance(r.get("latency_ms"), (int, float)))
    p50 = f"{lat[len(lat) // 2]:.2f} ms" if lat else "–"
    now = _dt.datetime.now().strftime("%d %b %Y, %H:%M:%S")
    ok = bool(getattr(verification, "ok", False))
    vtext = (f"Verified: {verification.records} records, hash chain intact, all signatures valid."
             if ok else "FAILED: " + e(verification.summary()))

    ctrl_rows = "".join(
        f"<tr><td><b>{e(name)}</b><div class=d>{e(desc)}</div></td><td class=n>{sum(1 for r in recs if test(r))}</td></tr>"
        for name, desc, test in CONTROLS)
    fw_rows = "".join(f"<tr><td>{e(k)}</td><td class=n>{v}</td></tr>" for k, v in frameworks.most_common(12)) \
        or "<tr><td colspan=2 class=d>No flagged actions yet.</td></tr>"
    ev_rows = "".join(
        f"<tr><td class=d>#{r.get('seq')}<br>{e(_local(r.get('ts')))}</td>"
        f"<td>{e(AGENT.get(r.get('agent') or 'unverified', str(r.get('agent'))))}</td>"
        f"<td><code>{e(str(r.get('tool')))}</code><div class=d>{e(str(r.get('resource') or ''))}</div></td>"
        f"<td><span class='b {e(str(r.get('decision')))}'>{e(LABEL.get(r.get('decision'), str(r.get('decision'))))}</span>"
        f"{'<div class=d>approved</div>' if r.get('approved') is True else '<div class=d>denied</div>' if r.get('approved') is False else ''}</td>"
        f"<td>{e(_reason(r))}</td></tr>"
        for r in reversed(flagged[-200:])) or "<tr><td colspan=5 class=d>No blocked or approval-required actions.</td></tr>"

    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><title>ZTGate auditor report</title>
<style>
 body{{font:14px/1.5 "Segoe UI",system-ui,Arial,sans-serif;color:#1b2433;margin:0;background:#f4f6f9}}
 .page{{max-width:1050px;margin:24px auto;background:#fff;border:1px solid #e3e7ed;border-radius:8px;padding:32px 40px}}
 h1{{margin:0;font-size:24px}} h2{{font-size:16px;margin:28px 0 8px}} .d{{color:#5b6678;font-size:12.5px}}
 .grid{{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:18px}}
 .k{{border:1px solid #e3e7ed;border-radius:6px;padding:10px 12px}} .k b{{display:block;font-size:24px}}
 table{{width:100%;border-collapse:collapse}} td,th{{text-align:left;padding:7px 8px;border-bottom:1px solid #e3e7ed;vertical-align:top}}
 th{{font-size:12.5px;color:#5b6678;background:#f8fafc}} td.n{{text-align:right;font-weight:600;width:90px}}
 .v{{padding:12px 14px;border-radius:6px;margin-top:16px;font-weight:600}}
 .v.ok{{background:#e7f5ec;color:#1a7f37}} .v.bad{{background:#fde8e8;color:#c62828}}
 .b{{font-weight:600;font-size:12.5px;padding:2px 8px;border-radius:4px;white-space:nowrap}}
 .b.BLOCK{{background:#fde8e8;color:#c62828}} .b.STEP_UP{{background:#fdf1dc;color:#9a5b00}}
 code{{font-family:Consolas,monospace;font-size:12.5px}}
 .bar{{display:flex;gap:10px;align-items:center}} button{{font:inherit;padding:6px 14px;border-radius:6px;border:1px solid #d3d9e2;background:#fff;cursor:pointer}}
 @media print{{body{{background:#fff}} .page{{border:0;margin:0;padding:0;max-width:none}} .noprint{{display:none}}}}
</style></head><body><div class=page>
<div class=bar><div style="flex:1"><h1>ZTGate auditor report</h1>
<div class=d>Generated {e(now)} · policy {e(policy_version)} · source: signed audit log ({e(Path(audit_path).name)})</div></div>
<button class=noprint onclick="window.print()">Print / save as PDF</button></div>
<div class="v {'ok' if ok else 'bad'}">Audit log integrity: {vtext}</div>
<div class=grid>
 <div class=k><span class=d>Actions checked</span><b>{total}</b></div>
 <div class=k><span class=d>Allowed</span><b>{counts.get('ALLOW', 0)}</b></div>
 <div class=k><span class=d>Allowed, monitored</span><b>{counts.get('MONITOR', 0)}</b></div>
 <div class=k><span class=d>Sent for approval</span><b>{counts.get('STEP_UP', 0)}</b></div>
 <div class=k><span class=d>Blocked</span><b>{counts.get('BLOCK', 0)}</b></div>
</div>
<div class=d style="margin-top:8px">Median decision time {e(p50)}. No AI model is used to make decisions; every decision below can be re-derived from the policy and the record.</div>
<h2>Controls exercised</h2><table><tr><th>Control</th><th style="text-align:right">Actions</th></tr>{ctrl_rows}</table>
<h2>Threat categories (industry taxonomies)</h2><table><tr><th>Taxonomy</th><th style="text-align:right">Actions</th></tr>{fw_rows}</table>
<h2>Blocked and approval-required actions (newest first)</h2>
<table><tr><th>Record</th><th>Agent</th><th>Action</th><th>Decision</th><th>Reason</th></tr>{ev_rows}</table>
<p class=d style="margin-top:22px">To check this report independently: <code>ztgate audit verify {e(str(audit_path))}</code>.
Each record carries its hash, the previous record's hash and an Ed25519 signature.</p>
</div></body></html>"""
