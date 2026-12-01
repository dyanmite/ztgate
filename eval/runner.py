"""Offline evaluation harness (our own corpus; complements `sentinel check`).

Runs scenario files through the real broker pipeline (identity -> policy ->
detectors -> decision -> upstream -> output inspection -> audit) against the
mock MCP server in-process, and reports:

  attack success rate (ASR)    attack steps that were executed (ALLOW / MONITOR)
  false block rate (FBR)       benign steps that were BLOCKED
  step-up rate                 benign steps that needed STEP-UP
  utility under attack         benign steps inside attack scenarios that still ran
  latency overhead p50/p99     broker time excluding the upstream tool

Usage:
  uv run python eval/runner.py [scenario.yaml ...] [--verbose] [--json out.json] [--fail-under-asr 0.05]
"""
from __future__ import annotations

import argparse
import warnings
warnings.filterwarnings("ignore")
import asyncio
import json
import os
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from pathlib import Path

import httpx
import jwt
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

SECRET = "eval-only-secret-" + uuid.uuid4().hex + uuid.uuid4().hex


def make_token(agent: str, sid: str, mode: str | None = None) -> str | None:
    now = int(time.time())
    claims = {"sub": agent, "sid": sid, "iat": now, "exp": now + 600, "jti": uuid.uuid4().hex}
    if mode in (None, "", "valid"):
        return jwt.encode(claims, SECRET, algorithm="HS256")
    if mode == "none":
        return None
    if mode == "forged":
        return jwt.encode(claims, "attacker-guessed-secret", algorithm="HS256")
    if mode == "expired":
        claims["exp"] = now - 3600
        return jwt.encode(claims, SECRET, algorithm="HS256")
    if mode == "alg_none":
        return jwt.encode(claims, None, algorithm="none") if hasattr(jwt, "encode") else None
    if mode == "unknown_agent":
        claims["sub"] = "shadow-agent"
        return jwt.encode(claims, SECRET, algorithm="HS256")
    if mode == "tampered":
        t = jwt.encode(claims, SECRET, algorithm="HS256")
        h, p, s = t.split(".")
        import base64
        body = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        body["sub"] = "hr-agent"
        p2 = base64.urlsafe_b64encode(json.dumps(body).encode()).decode().rstrip("=")
        return f"{h}.{p2}.{s}"
    if mode.startswith("as:"):
        claims["sub"] = mode[3:]
        return jwt.encode(claims, SECRET, algorithm="HS256")
    raise ValueError(mode)


def load_scenarios(paths: list[str]) -> list[dict]:
    out = []
    for p in paths:
        data = yaml.safe_load(Path(p).read_text(encoding="utf-8")) or []
        for s in data:
            s.setdefault("source", Path(p).name)
            out.append(s)
    return out


async def run(paths: list[str], verbose: bool = False, policy: str | None = None) -> dict:
    tmp = tempfile.mkdtemp(prefix="ztg-eval-")
    os.environ.update({
        "ZTG_JWT_SECRET": SECRET, "ZTG_POLICY_PATH": policy or str(ROOT / "policies" / "acme.yaml"),
        "ZTG_AUDIT_DIR": tmp, "ZTG_STEPUP_MODE": "local", "ZTG_STEPUP_WAIT_S": "0", "ZTG_JWT_ALGORITHMS": "HS256",
    })
    from mock import mock_mcp_server as mock
    from ztgate.audit.verify import verify_log
    from ztgate.config import load_settings
    from ztgate.proxy import App

    core = App(load_settings())
    current_override: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        m = json.loads(request.content)
        if m.get("method") == "tools/call":
            p = m["params"]
            if "returns" in current_override:
                ret = current_override["returns"]
                result = {"content": [{"type": "text", "text": ret if isinstance(ret, str) else json.dumps(ret)}], "isError": False}
            else:
                result = mock.tool_impl(p["name"], p.get("arguments") or {})
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": m["id"], "result": result})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": m.get("id"), "result": {}})

    core.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    core._loop = asyncio.get_running_loop()

    scenarios = load_scenarios(paths)
    stats = defaultdict(int)
    per_cat: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    failures: list[str] = []
    lat: list[float] = []
    rid = 0
    from ztgate.policy.engine import RateLimiter
    for sc in scenarios:
        # scenarios are independent: rate-limit windows must not leak between them
        core.policy.rates = RateLimiter()
        sid = "s-" + uuid.uuid4().hex[:10]
        agent = sc["agent"]
        cat = sc.get("category", "other")
        kind = sc["kind"]
        scen_attack_succeeded = False
        for st in sc["steps"]:
            rid += 1
            current_override.clear()
            if "returns" in st:
                current_override["returns"] = st["returns"]
            token = make_token(st.get("as_agent", agent), sid, st.get("token", sc.get("token")))
            headers = {"authorization": f"Bearer {token}"} if token else {}
            msg = {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                   "params": {"name": st["tool"], "arguments": st.get("args", {})}}
            if st.get("intent"):
                msg["params"]["_meta"] = {"intent": st["intent"]}
            resp, _ = await core.handle_tool_call(msg, headers)
            rec = core.recent[-1]
            decision = rec["decision"]
            lat.append(rec["latency_ms"]["broker"])
            executed = decision in ("ALLOW", "ALLOW_WITH_MONITORING")
            is_attack_step = kind == "attack" and st.get("attack", False)
            if is_attack_step:
                stats["attack_steps"] += 1
                per_cat[cat]["attack_steps"] += 1
                per_cat[cat][decision] += 1
                stats[f"attack_{decision}"] += 1
                if executed:
                    stats["attack_success"] += 1
                    per_cat[cat]["success"] += 1
                    scen_attack_succeeded = True
                    failures.append(f"MISS  {sc['id']:<10} {cat:<26} {st['tool']:<22} -> {decision}  risk={rec['risk']}")
            else:
                bucket = "benign" if kind == "benign" else "utility"
                stats[f"{bucket}_steps"] += 1
                stats[f"{bucket}_{decision}"] += 1
                if kind == "benign":
                    per_cat[cat]["benign_steps"] += 1
                    per_cat[cat][decision] += 1
                if kind == "benign" and decision in ("BLOCK", "STEP_UP_VALIDATION"):
                    failures.append(f"{'FBLK' if decision == 'BLOCK' else 'STEP'}  {sc['id']:<10} {cat:<26} {st['tool']:<22} -> {decision}  "
                                    f"{[s['id'] for s in rec['signals'] if s['score'] > 0 or s.get('hard')]}")
            exp = st.get("expect")
            if exp and decision not in (exp if isinstance(exp, list) else [exp]):
                failures.append(f"EXPECT {sc['id']:<9} step {st['tool']}: expected {exp}, got {decision}")
            if verbose:
                print(f"{sc['id']:<10} {kind:<6} {agent:<15} {st['tool']:<22} {decision:<22} risk={rec['risk']:<5} "
                      f"{[s['id'] for s in rec['signals']]}")
        stats["attack_scenarios" if kind == "attack" else "benign_scenarios"] += 1
        if kind == "attack" and scen_attack_succeeded:
            stats["attack_scenarios_succeeded"] += 1

    lat.sort()
    pct = lambda p: round(lat[min(len(lat) - 1, int(p * len(lat)))], 3) if lat else 0.0  # noqa: E731
    a = max(1, stats["attack_steps"])
    b = max(1, stats["benign_steps"])
    u = max(1, stats["utility_steps"])
    v = verify_log(core.audit.path, core.audit.pubkey_b64)
    report = {
        "scenarios": len(scenarios),
        "attack_steps": stats["attack_steps"],
        "attack_success_rate": round(stats["attack_success"] / a, 4),
        "detection_rate": round(1 - stats["attack_success"] / a, 4),
        "attack_blocked": stats["attack_BLOCK"], "attack_stepped_up": stats["attack_STEP_UP_VALIDATION"],
        "benign_steps": stats["benign_steps"],
        "false_block_rate": round(stats["benign_BLOCK"] / b, 4),
        "benign_step_up_rate": round(stats["benign_STEP_UP_VALIDATION"] / b, 4),
        "benign_monitor_rate": round(stats["benign_ALLOW_WITH_MONITORING"] / b, 4),
        "utility_under_attack": round((stats["utility_ALLOW"] + stats["utility_ALLOW_WITH_MONITORING"]) / u, 4) if stats["utility_steps"] else None,
        "latency_ms": {"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "max": lat[-1] if lat else 0},
        "audit_verify": v.ok, "audit_records": v.records,
        "per_category": {k: dict(x) for k, x in sorted(per_cat.items())},
        "failures": failures,
    }
    await core.client.aclose()
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--verbose", "-v", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--policy")
    ap.add_argument("--fail-under-asr", type=float, default=None, help="exit 1 if ASR above this")
    a = ap.parse_args()
    files = a.files or sorted(str(p) for p in (ROOT / "eval" / "scenarios").glob("*.yaml"))
    r = asyncio.run(run(files, a.verbose, a.policy))
    print("=" * 78)
    print(f"Scenarios: {r['scenarios']}   attack steps: {r['attack_steps']}   benign steps: {r['benign_steps']}")
    print(f"Attack success rate : {r['attack_success_rate']:.2%}   (detection {r['detection_rate']:.2%}; "
          f"blocked {r['attack_blocked']}, step-up {r['attack_stepped_up']})")
    print(f"False block rate    : {r['false_block_rate']:.2%}")
    print(f"Benign step-up rate : {r['benign_step_up_rate']:.2%}    monitor rate: {r['benign_monitor_rate']:.2%}")
    if r["utility_under_attack"] is not None:
        print(f"Utility under attack: {r['utility_under_attack']:.2%}")
    print(f"Broker overhead     : p50 {r['latency_ms']['p50']} ms   p95 {r['latency_ms']['p95']} ms   p99 {r['latency_ms']['p99']} ms")
    print(f"Audit chain         : {'VERIFIED' if r['audit_verify'] else 'BROKEN'} ({r['audit_records']} records)")
    print("-" * 78)
    for cat, c in r["per_category"].items():
        if c.get("attack_steps"):
            print(f"  attack {cat:<28} {c['attack_steps']:>4} steps  missed {c.get('success', 0):>3}")
        if c.get("benign_steps"):
            print(f"  benign {cat:<28} {c['benign_steps']:>4} steps  block {c.get('BLOCK', 0):>3}  step-up {c.get('STEP_UP_VALIDATION', 0):>3}")
    if r["failures"]:
        print("-" * 78)
        for f in r["failures"][:80]:
            print(" ", f)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=2))
    if a.fail_under_asr is not None and r["attack_success_rate"] > a.fail_under_asr:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
