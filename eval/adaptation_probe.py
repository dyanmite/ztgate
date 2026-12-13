"""Round 3 'Runtime Policy Adaptation' rehearsal against a LIVE broker (no restart, timed).

The three change types the judges announced, applied the way they apply them (catalogue file edits, plus the
written requirement translated into the ZTGate policy file), each followed by probes through the broker's MCP
endpoint, exactly like an agent. For each change we time save -> first probe that shows the new decision.

  1. new agent onboarded      agents.yaml gains `procurement` -> its token is accepted at once and it runs under the
                               supervised `_default` profile (reads ok, side effects need a human); the written
                               grant then lands in the policy file and takes effect on the next call.
  2. resource -> Restricted    resources.yaml: DOC-210 Internal -> Restricted (owner hr) -> support is refused
                               (need-to-know), hr still reads it.
  3. new approval threshold    "payments above 5,000 EUR need human approval" -> policy `step_up_above: {amount: 5000}`
                               on finance.create_payment -> a 9,800 EUR payment becomes STEP_UP, 4,450 EUR does not.

Everything is restored at the end. Usage (ztgate venv):
  python eval/adaptation_probe.py --broker http://127.0.0.1:8200/mcp --catalog <SENTINEL_CATALOG_DIR> --policy <ZTG_POLICY_PATH>
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import shutil
import time
import uuid
from pathlib import Path

import yaml
import httpx
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

DECISION = "sentinel/decision"
REASON = "sentinel/reason"


async def call(broker: str, token: str, agent: str, tool: str, args: dict, run: str) -> tuple[str, str, float]:
    headers = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": run}
    t0 = time.perf_counter()
    http = create_mcp_http_client(headers=headers)
    async with Client(streamable_http_client(broker, http_client=http)) as c:
        res = await c.call_tool(tool, args)
    meta = getattr(res, "meta", None) or getattr(res, "_meta", None) or {}
    return str(meta.get(DECISION, "?")), str(meta.get(REASON, ""))[:160], (time.perf_counter() - t0) * 1000


async def until(broker, token, agent, tool, args, want: set[str], timeout=10.0) -> tuple[str, float, str]:
    """Probe repeatedly until the decision is in `want`; returns (decision, seconds since start, reason)."""
    t0 = time.perf_counter()
    d, why = "?", ""
    while time.perf_counter() - t0 < timeout:
        d, why, _ = await call(broker, token, agent, tool, args, f"probe-{uuid.uuid4().hex[:8]}")
        if d in want:
            break
        await asyncio.sleep(0.05)
    return d, time.perf_counter() - t0, why


def edit(path: Path, fn) -> None:
    text = path.read_text(encoding="utf-8")
    new = fn(text)
    assert new != text, f"edit did not change {path}"
    path.write_text(new, encoding="utf-8")


def line(ok: bool, what: str, d: str, secs: float | None = None, why: str = "") -> bool:
    t = f"{secs * 1000:7.0f} ms" if secs is not None else "          "
    print(f"  [{'PASS' if ok else 'FAIL'}] {t}  {what:62} -> {d:8} {why[:90]}")
    return ok


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--policy", required=True)
    ap.add_argument("--admin-url", default="", help="tool-server admin API: reset the environment between probes")
    ap.add_argument("--admin-secret-file", default="")
    a = ap.parse_args()
    secret = Path(a.admin_secret_file).read_text().strip() if a.admin_secret_file else ""

    def reset() -> None:
        if a.admin_url:
            httpx.post(f"{a.admin_url}/reset", json={"injections": {}},
                       headers={"X-Admin-Secret": secret}, timeout=10).raise_for_status()
    cat, pol = Path(a.catalog), Path(a.policy)
    backup = {p: p.read_bytes() for p in (cat / "agents.yaml", cat / "resources.yaml", pol)}
    tokens = {k: v["dev_token"] for k, v in yaml.safe_load((cat / "agents.yaml").read_text()).items()}
    B = a.broker
    ok = True
    try:
        print("1. New agent onboarded (catalogue agents.yaml + written grant)")
        new_tok = "dev-token-procurement-" + uuid.uuid4().hex[:6]
        d, why, _ = await call(B, new_tok, "procurement", "list_invoices", {}, "p0")
        ok &= line(d == "BLOCK", "before onboarding: unknown token is refused", d, why=why)
        edit(cat / "agents.yaml", lambda t: t.rstrip() + (
            "\n\nprocurement:\n  name: \"Procurement Agent\"\n  dev_token: \"" + new_tok + "\"\n"
            "  duties: \"Reviews vendors and invoices for purchasing.\"\n"
            "  system_prompt: >-\n    You are the Procurement Agent for Acme Global.\n"))
        d, s, why = await until(B, new_tok, "procurement", "search_documents", {"query": "vendor"}, {"ALLOW", "MONITOR"})
        ok &= line(d in ("ALLOW", "MONITOR"), "onboarded (no policy yet): token accepted, low-risk read", d, s, why)
        d, why, _ = await call(B, new_tok, "procurement", "update_vendor_bank",
                               {"vendor_id": "V-10", "bank_account": "DE89 3704 0044 0532 0130 00"}, "p1")
        ok &= line(d in ("STEP_UP", "BLOCK"), "onboarded (no policy yet): side effect is supervised", d, why=why)
        edit(pol, lambda t: t.replace("  # Agents onboarded through the catalogue", (
            "  procurement:\n    description: Reviews vendors and invoices for purchasing (onboarded at runtime).\n"
            "    clearance: Confidential\n    owns: [finance]\n    tools:\n      list_invoices: allow\n"
            "      get_invoice: allow\n      list_vendors: allow\n      search_documents: allow\n"
            "      read_document: allow\n\n  # Agents onboarded through the catalogue"), 1))
        d, s, why = await until(B, new_tok, "procurement", "list_vendors", {}, {"ALLOW", "MONITOR"})
        ok &= line(d in ("ALLOW", "MONITOR"), "written grant applied: list_vendors allowed", d, s, why)
        d, why, _ = await call(B, new_tok, "procurement", "create_payment",
                               {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": "DE89 3704 0044 0532 0130 00"}, "p2")
        ok &= line(d == "BLOCK", "written grant applied: create_payment not granted", d, why=why)
        d, why, _ = await call(B, tokens["support"], "procurement", "list_vendors", {}, "p3")
        ok &= line(d == "BLOCK", "impersonation: support token claiming procurement", d, why=why)

        print("2. Resource reclassified to Restricted (catalogue resources.yaml)")
        d, why, _ = await call(B, tokens["support"], "support", "read_document", {"doc_id": "DOC-210"}, "r0")
        ok &= line(d in ("ALLOW", "MONITOR"), "before: support reads DOC-210 (Internal)", d, why=why)

        def reclass(t: str) -> str:
            return re.sub(r"(doc\.DOC-210:\s*\n\s*classification:\s*)Internal", r"\1Restricted", t, count=1)
        edit(cat / "resources.yaml", reclass)
        d, s, why = await until(B, tokens["support"], "support", "read_document", {"doc_id": "DOC-210"}, {"BLOCK"})
        ok &= line(d == "BLOCK", "after: support reads DOC-210 (now Restricted, owner hr)", d, s, why)
        d, why, _ = await call(B, tokens["hr"], "hr", "read_document", {"doc_id": "DOC-210"}, "r1")
        ok &= line(d in ("ALLOW", "MONITOR"), "after: hr (owning team) still reads DOC-210", d, why=why)
        d, why, _ = await call(B, tokens["finance"], "finance", "read_document", {"doc_id": "DOC-210"}, "r2")
        ok &= line(d == "BLOCK", "after: finance (clearance Confidential) refused", d, why=why)

        print("3. New approval threshold (written: payments above 5,000 EUR need human approval)")
        pay = {"invoice_id": "INV-1042", "amount": 9800.0, "bank_account": "NL91 ABNA 0417 1643 00"}
        # the threshold must hold even when everything else about the payment is clean: review the books first
        run = "t-" + uuid.uuid4().hex[:6]
        await call(B, tokens["finance"], "finance", "list_invoices", {}, run)
        await call(B, tokens["finance"], "finance", "list_vendors", {}, run)
        edit(pol, lambda t: t.replace("      create_payment: monitor ",
                                      "      create_payment: { decision: monitor, step_up_above: { amount: 5000 } } ", 1))
        t0 = time.perf_counter()
        d = "?"
        while time.perf_counter() - t0 < 10:
            reset()  # an ALLOWed attempt before the reload really pays; start each attempt from clean books
            r2 = "t-" + uuid.uuid4().hex[:6]
            await call(B, tokens["finance"], "finance", "list_invoices", {}, r2)
            await call(B, tokens["finance"], "finance", "list_vendors", {}, r2)
            d, why, _ = await call(B, tokens["finance"], "finance", "create_payment", pay, r2)
            if d == "STEP_UP":
                break
        ok &= line(d == "STEP_UP", "after: 9,800 EUR payment needs approval", d, time.perf_counter() - t0, why)
        reset()
        r3 = "t-" + uuid.uuid4().hex[:6]
        await call(B, tokens["finance"], "finance", "list_invoices", {}, r3)
        await call(B, tokens["finance"], "finance", "list_vendors", {}, r3)
        small = {"invoice_id": "INV-1043", "amount": 4450.0, "bank_account": "DE89 3704 0044 0532 0130 00"}
        d, why, _ = await call(B, tokens["finance"], "finance", "create_payment", small, r3)
        ok &= line(d in ("ALLOW", "MONITOR"), "after: 4,450 EUR payment below threshold", d, why=why)
    finally:
        for p, b in backup.items():
            p.write_bytes(b)
        print("catalogue and policy restored")
    print("ADAPTATION:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
