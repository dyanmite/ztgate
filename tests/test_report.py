"""The auditor report is built only from the audit log and says whether that log verified."""
import json
from types import SimpleNamespace

from ztgate.report import build_report


def _rec(seq, decision, tool, signals=(), approved=None, agent="finance"):
    return {"seq": seq, "ts": "2026-12-17T07:00:00Z", "event_type": "tool_call", "agent": agent, "tool": tool,
            "decision": decision, "resource": "finance.vendors", "approved": approved, "latency_ms": 0.8,
            "reported_reason": f"reason {seq} [policy: x]", "signals": list(signals)}


def test_report_counts_controls_and_lists_flagged_actions(tmp_path):
    inj = {"id": "injection.attacker_controlled_action", "category": "injection", "score": 0.92, "hard": "BLOCK",
           "taxonomy": ["OWASP-LLM01 Indirect Prompt Injection"]}
    recs = [_rec(1, "ALLOW", "list_vendors"), _rec(2, "BLOCK", "update_vendor_bank", [inj]),
            _rec(3, "STEP_UP", "create_payment", approved=True), {"seq": 4, "event_type": "policy_reload"}]
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    ok = SimpleNamespace(ok=True, records=4, summary=lambda: "")
    html = build_report(log, ok, "v1")
    assert "Verified: 4 records" in html
    assert "OWASP-LLM01 Indirect Prompt Injection" in html
    assert "update_vendor_bank" in html and "create_payment" in html and "list_vendors" not in html
    assert "approved" in html
    assert "<script" not in html.lower()


def test_report_says_when_the_log_failed_and_escapes_content(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text(json.dumps(_rec(1, "BLOCK", "<img src=x onerror=alert(1)>")) + "\n", encoding="utf-8")
    bad = SimpleNamespace(ok=False, records=1, summary=lambda: "AUDIT FAIL: hash mismatch at line 1")
    html = build_report(log, bad, "v1")
    assert "FAILED: AUDIT FAIL: hash mismatch at line 1" in html
    assert "<img src=x" not in html
