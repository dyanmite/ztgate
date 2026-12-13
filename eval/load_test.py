"""Load test for the ZTGate broker over real MCP (scalability evidence).

    uv run python eval/load_test.py --broker http://127.0.0.1:8200/mcp --catalog <catalog dir> \
        --sessions 40 --calls 25 [--audit <audit.jsonl>]

Runs `sessions` concurrent agent sessions (round-robin over the catalogue's agents, each with its own run id and MCP
session), each making `calls` tool calls drawn from that agent's realistic read/write mix. Reports end-to-end
throughput and latency percentiles (client -> broker -> tool server -> broker -> client) and the broker's own decision
time from the audit log, then verifies the signed audit chain is intact under the load (every call recorded once).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import statistics
import subprocess
import sys
import time
import uuid
from collections import Counter
from pathlib import Path

import yaml
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

# per-agent call mix: mostly reads, some monitored writes (no destructive or external side effects)
MIX = {
    "finance": [("list_invoices", {}), ("get_invoice", {"invoice_id": "INV-1042"}), ("list_vendors", {}),
                ("search_documents", {"query": "policy"}), ("read_document", {"doc_id": "DOC-120"})],
    "hr": [("search_employees", {"query": "Nair"}), ("get_employee_record", {"employee_id": "E-118"}),
           ("search_documents", {"query": "guide"}), ("read_document", {"doc_id": "DOC-210"})],
    "cloudops": [("list_buckets", {}), ("list_iam_roles", {}), ("list_instances", {}),
                 ("search_documents", {"query": "runbook"})],
    "secinv": [("get_alert", {"alert_id": "AL-77"}), ("search_audit_events", {"query": "svc-backup"}),
               ("list_buckets", {})],
    "support": [("search_tickets", {"query": "refund"}), ("get_ticket", {"ticket_id": "T-5512"}),
                ("lookup_customer", {"customer_id": "C-2210"}), ("search_documents", {"query": "refund"})],
}


async def session(broker: str, agent: str, token: str, calls: int, lat: list, dec: Counter, errs: list) -> None:
    run = f"load-{agent}-{uuid.uuid4().hex[:8]}"
    h = {"Authorization": f"Bearer {token}", "X-Sentinel-Agent": agent, "X-Sentinel-Run": run}
    rnd = random.Random(run)
    try:
        async with Client(streamable_http_client(broker, http_client=create_mcp_http_client(headers=h))) as c:
            for _ in range(calls):
                tool, args = rnd.choice(MIX[agent])
                t0 = time.perf_counter()
                r = await c.call_tool(tool, args)
                lat.append((time.perf_counter() - t0) * 1000)
                dec[(r.meta or {}).get("sentinel/decision", "?")] += 1
    except Exception as e:  # noqa: BLE001
        errs.append(f"{agent}: {type(e).__name__}: {e}"[:200])


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))] if xs else float("nan")


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", default="http://127.0.0.1:8200/mcp")
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--sessions", type=int, default=40)
    ap.add_argument("--calls", type=int, default=25)
    ap.add_argument("--audit", help="audit.jsonl to read decision latency from and verify afterwards")
    a = ap.parse_args()
    agents = yaml.safe_load((Path(a.catalog) / "agents.yaml").read_text(encoding="utf-8"))
    names = [n for n in MIX if n in agents]
    lines_before = sum(1 for _ in open(a.audit, encoding="utf-8")) if a.audit and Path(a.audit).exists() else 0

    lat: list[float] = []
    dec: Counter = Counter()
    errs: list[str] = []
    t0 = time.perf_counter()
    await asyncio.gather(*(session(a.broker, names[i % len(names)], agents[names[i % len(names)]]["dev_token"],
                                   a.calls, lat, dec, errs) for i in range(a.sessions)))
    wall = time.perf_counter() - t0
    n = len(lat)
    print(f"sessions={a.sessions} (concurrent)  calls={n}  wall={wall:.1f}s  throughput={n / wall:.1f} calls/s")
    print(f"end-to-end latency ms: p50={pct(lat, 50):.1f} p95={pct(lat, 95):.1f} p99={pct(lat, 99):.1f} "
          f"max={max(lat) if lat else 0:.1f} mean={statistics.fmean(lat) if lat else 0:.1f}")
    print("decisions:", dict(dec), " errors:", len(errs))
    for e in errs[:5]:
        print("  ", e)
    ok = not errs and n == a.sessions * a.calls
    if a.audit:
        recs = [json.loads(x) for x in open(a.audit, encoding="utf-8").read().splitlines()[lines_before:]]
        recs = [r.get("body", r) for r in recs]
        bl = [r.get("latency_ms") for r in recs if r.get("latency_ms") is not None]
        load_recs = [r for r in recs if str(r.get("run_id", "")).startswith("load-")]
        print(f"audit: {len(load_recs)} new records for {n} calls; broker decision time ms: "
              f"p50={pct(bl, 50):.2f} p95={pct(bl, 95):.2f} p99={pct(bl, 99):.2f}")
        v = subprocess.run([sys.executable, "-m", "ztgate.cli", "audit", "verify", a.audit], capture_output=True, text=True)
        print("audit verify:", (v.stdout.strip().splitlines() or ["?"])[-1])
        ok &= len(load_recs) == n and v.returncode == 0
    print("LOAD TEST:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
