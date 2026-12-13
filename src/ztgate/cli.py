"""ztgate command line.

  ztgate serve                         run the broker (env-var configured)
  ztgate audit verify [LOG]            verify hash chain, signatures, signed head
  ztgate audit selftest                prove detection of modify/insert/delete/reorder/truncate
  ztgate audit tamper LOG --mode M     tamper a log for demos (modify|insert|delete|reorder|truncate)
  ztgate policy validate FILE          schema + semantic validation
  ztgate token --agent A [--session S] mint a dev HS256 token (ZTG_JWT_SECRET)
  ztgate stepup list|approve|deny ID   operate step-up challenges on a running broker
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path


def _audit_path(arg: str | None) -> Path:
    if arg:
        return Path(arg)
    return Path(os.environ.get("ZTG_AUDIT_DIR", "audit")) / os.environ.get("ZTG_AUDIT_FILE", "audit.jsonl")


def cmd_serve(a: argparse.Namespace) -> int:
    import logging

    import uvicorn

    from .config import load_settings
    from .proxy import create_app

    logging.basicConfig(level=os.environ.get("ZTG_LOG_LEVEL", "INFO"), stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    s = load_settings()
    uvicorn.run(create_app(s), host=a.host or s.host, port=a.port or s.port, log_level="warning", access_log=False)
    return 0


def cmd_audit_verify(a: argparse.Namespace) -> int:
    from .audit.verify import verify_log

    pub = a.pubkey
    if pub and Path(pub).exists():
        pub = Path(pub).read_text().strip()
    r = verify_log(_audit_path(a.log), pub, require_head=not a.no_head)
    if a.json:
        print(json.dumps({"ok": r.ok, "records": r.records, "findings": [f.__dict__ for f in r.findings]}, indent=2))
    else:
        print(r.summary())
    return 0 if r.ok else 1


_SEV = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}


def _to_ecs(r: dict) -> dict:
    d = r.get("decision", "")
    return {
        "@timestamp": r.get("ts"),
        "event": {"kind": "event", "category": ["iam", "intrusion_detection"] if d == "BLOCK" else ["iam"],
                  "type": ["denied"] if d == "BLOCK" else ["allowed"], "action": r.get("tool"),
                  "outcome": "failure" if d == "BLOCK" else "success", "severity": _SEV.get(d, 0),
                  "reason": r.get("reason"), "risk_score": round((r.get("risk_score") or 0) * 100, 1),
                  "sequence": r.get("seq"), "id": r.get("hash")},
        "user": {"name": r.get("agent")}, "trace": {"id": r.get("run_id")},
        "rule": {"name": ",".join(r.get("policy_ids") or [])},
        "ztgate": {k: r.get(k) for k in ("decision", "resource", "action", "classification", "trust_score", "signals",
                                          "remediation", "approved", "executed", "policy_version", "prev_hash", "kid")},
    }


def _to_ocsf(r: dict) -> dict:
    d = r.get("decision", "")
    return {
        "class_uid": 3003, "class_name": "Authorize Session", "category_uid": 3, "activity_name": r.get("tool"),
        "time": r.get("ts"), "severity_id": _SEV.get(d, 0), "status": "Failure" if d == "BLOCK" else "Success",
        "actor": {"user": {"name": r.get("agent")}}, "message": r.get("reason"),
        "metadata": {"product": {"name": "ZTGate"}, "uid": r.get("hash"), "sequence": r.get("seq"),
                     "correlation_uid": r.get("run_id")},
        "unmapped": {"decision": d, "resource": r.get("resource"), "risk_score": r.get("risk_score"),
                     "policy_ids": r.get("policy_ids"), "signals": r.get("signals")},
    }


def cmd_audit_export(a: argparse.Namespace) -> int:
    src = _audit_path(a.log)
    recs = [json.loads(l) for l in src.read_text(encoding="utf-8").splitlines() if l.strip()]
    conv = {"ecs": _to_ecs, "ocsf": _to_ocsf, "raw": lambda r: r}[a.format]
    out = [conv(r) for r in recs]
    text = json.dumps(out, indent=2, default=str) if a.array else "\n".join(json.dumps(o, default=str) for o in out) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
        print(f"exported {len(out)} records ({a.format}, {'JSON array' if a.array else 'NDJSON'}) -> {a.out}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_audit_show(a: argparse.Namespace) -> int:
    src = _audit_path(a.log)
    recs = [json.loads(l) for l in src.read_text(encoding="utf-8").splitlines() if l.strip()]
    if a.decision:
        recs = [r for r in recs if r.get("decision") == a.decision.upper()]
    if a.agent:
        recs = [r for r in recs if r.get("agent") == a.agent]
    if a.run:
        recs = [r for r in recs if str(r.get("run_id", "")).startswith(a.run)]
    for r in recs[-a.last:] if a.last else recs:
        print(f"#{r.get('seq')} {r.get('ts', '')[:19]}  {r.get('decision', ''):<8} {r.get('agent', '-'):<9} "
              f"{r.get('tool', '-'):<22} risk {round((r.get('risk_score') or 0) * 100):>3}  run {str(r.get('run_id', ''))[:8]}")
        if a.verbose:
            print(f"    {r.get('reason', '')}")
            if r.get("policy_ids"):
                print(f"    policy: {', '.join(r['policy_ids'])}")
    return 0


def _lines(p: Path) -> list[str]:
    return [l for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def tamper(path: Path, mode: str, line: int | None = None) -> str:
    lines = _lines(path)
    n = len(lines)
    if n < 4:
        raise SystemExit("need at least 4 records to tamper")
    i = (line - 1) if line else n // 2
    if mode == "modify":
        rec = json.loads(lines[i])
        key = "decision" if "decision" in rec else "event_type"
        rec[key] = "ALLOW" if rec.get(key) != "ALLOW" else "BLOCK"
        lines[i] = json.dumps(rec, separators=(",", ":"))
        desc = f"changed {key} on line {i + 1}"
    elif mode == "insert":
        fake = json.loads(lines[i])
        fake["explanation"] = "forged record"
        lines.insert(i + 1, json.dumps(fake, separators=(",", ":")))
        desc = f"inserted forged copy after line {i + 1}"
    elif mode == "delete":
        del lines[i]
        desc = f"deleted line {i + 1}"
    elif mode == "reorder":
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        desc = f"swapped lines {i + 1} and {i + 2}"
    elif mode == "truncate":
        k = max(1, line or 2)
        lines = lines[:-k]
        desc = f"removed the last {k} line(s)"
    elif mode == "rehash":
        # attacker edits AND recomputes the hash chain (but has no signing key)
        from .audit.chain import record_hash
        prev = None
        out = []
        for j, l in enumerate(lines):
            rec = json.loads(l)
            if j == i:
                rec["decision"] = "ALLOW" if rec.get("decision") != "ALLOW" else "BLOCK"
            if prev is not None:
                rec["prev_hash"] = prev
            rec["hash"] = record_hash(rec)
            prev = rec["hash"]
            out.append(json.dumps(rec, separators=(",", ":")))
        lines = out
        desc = f"edited line {i + 1} and recomputed every hash after it"
    else:
        raise SystemExit(f"unknown mode {mode}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return desc


def cmd_audit_tamper(a: argparse.Namespace) -> int:
    p = _audit_path(a.log)
    if not a.in_place:
        dst = p.with_name(p.stem + f".tampered-{a.mode}" + p.suffix)
        shutil.copy(p, dst)
        for suf in (".head.json", ".pub"):
            if Path(str(p) + suf).exists():
                shutil.copy(str(p) + suf, str(dst) + suf)
        p = dst
    print(f"{tamper(p, a.mode, a.line)} -> {p}")
    return 0


def cmd_audit_selftest(a: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from .audit.chain import AuditLog
    from .audit.verify import verify_log

    ok_all = True
    with tempfile.TemporaryDirectory() as td:
        key = Ed25519PrivateKey.generate()
        base = Path(td) / "base.jsonl"
        log = AuditLog(base, key)
        for i in range(12):
            log.append("tool_call", {"agent_id": f"agent{i % 3}", "tool": "t", "decision": "BLOCK" if i % 4 == 0 else "ALLOW"})
        r = verify_log(base)
        print(f"  clean log            -> {'PASS' if r.ok else 'FAIL'} ({r.records} records)")
        ok_all &= r.ok
        for mode in ("modify", "insert", "delete", "reorder", "truncate", "rehash"):
            p = Path(td) / f"{mode}.jsonl"
            shutil.copy(base, p)
            for suf in (".head.json", ".pub"):
                shutil.copy(str(base) + suf, str(p) + suf)
            desc = tamper(p, mode, 6 if mode != "truncate" else 2)
            r = verify_log(p)
            detected = not r.ok
            kinds = sorted({f.kind for f in r.findings})
            first = r.findings[0] if r.findings else None
            print(f"  {mode:<20} -> {'DETECTED' if detected else 'MISSED'}  {kinds} first@line {first.line if first else '-'}  ({desc})")
            ok_all &= detected
    print("AUDIT SELFTEST:", "PASS" if ok_all else "FAIL")
    return 0 if ok_all else 1


def cmd_policy_validate(a: argparse.Namespace) -> int:
    from .policy.engine import load_policy_file

    try:
        snap = load_policy_file(a.file)
    except Exception as e:  # noqa: BLE001
        print(f"INVALID: {e}")
        return 1
    d = snap.doc
    print(f"VALID policy {snap.version}: {len(d.agents)} agents, {len(d.tools)} tools, {len(d.resources)} resource rules")
    for name, ap in d.agents.items():
        grants = {k: (v if isinstance(v, str) else v.decision) for k, v in ap.tools.items()}
        print(f"  {name:<22} clearance={ap.clearance:<12} grants={len(grants)}")
    return 0


def cmd_token(a: argparse.Namespace) -> int:
    import uuid

    import jwt

    secret = a.secret or os.environ.get("ZTG_JWT_SECRET")
    if not secret:
        print("set ZTG_JWT_SECRET or --secret", file=sys.stderr)
        return 2
    now = int(time.time())
    claims = {os.environ.get("ZTG_AGENT_CLAIM", "sub"): a.agent, "iat": now, "exp": now + a.ttl, "jti": uuid.uuid4().hex}
    if a.session:
        claims[os.environ.get("ZTG_SESSION_CLAIM", "sid")] = a.session
    if os.environ.get("ZTG_JWT_ISSUER"):
        claims["iss"] = os.environ["ZTG_JWT_ISSUER"]
    if os.environ.get("ZTG_JWT_AUDIENCE"):
        claims["aud"] = os.environ["ZTG_JWT_AUDIENCE"]
    print(jwt.encode(claims, secret, algorithm="HS256"))
    return 0


def cmd_stepup(a: argparse.Namespace) -> int:
    import httpx

    base = a.url.rstrip("/")
    h = {"x-admin-token": os.environ["ZTG_ADMIN_TOKEN"]} if os.environ.get("ZTG_ADMIN_TOKEN") else {}
    if a.action == "list":
        print(json.dumps(httpx.get(base + "/api/state").json()["stepups"], indent=2))
        return 0
    r = httpx.post(f"{base}/api/stepup/{a.id}/{a.action}", headers=h)
    print(r.status_code, r.text)
    return 0 if r.status_code == 200 else 1


def cmd_adapt(a: argparse.Namespace) -> int:
    from pathlib import Path

    from . import adapt as ad

    try:
        if a.sub == "reclassify":
            cat = Path(a.catalog or os.environ.get("SENTINEL_CATALOG_DIR", ".")) / "resources.yaml"
            old = cat.read_text(encoding="utf-8")
            new = ad.reclassify(old, a.resource, a.to)
            target, version = cat, None
        else:
            target = Path(a.policy or os.environ.get("ZTG_POLICY_PATH") or
                          Path(__file__).parent / "policies" / "sentinel.yaml")
            old = target.read_text(encoding="utf-8")
            if a.sub == "grant":
                val = a.decision
                if a.step_up_above or a.note:
                    val = {"decision": a.decision}
                    if a.step_up_above:
                        k, _, v = a.step_up_above.partition("=")
                        val["step_up_above"] = {k: float(v)}
                    if a.note:
                        val["note"] = a.note
                new = ad.set_grant(old, a.agent, a.tool, val, create=a.create, clearance=a.clearance,
                                   description=a.description, owns=a.owns.split(",") if a.owns else None)
            elif a.sub == "revoke":
                new = ad.remove_grant(old, a.agent, a.tool)
            elif a.sub == "threshold":
                new, who = ad.set_threshold(old, a.tool, a.arg, a.above, a.agent or None)
                print(f"threshold applies to: {', '.join(who)}")
            else:  # acl
                new = ad.set_acl(old, a.resource, a.readers.split(","), a.note)
            version = ad.validate_policy_text(new)
    except (ad.AdaptError, OSError, ValueError) as e:
        print(f"REFUSED: {e}")
        return 1
    print(ad.diff(old, new, target.name) or "(no change)")
    if a.dry_run:
        print("dry run: nothing written")
        return 0
    ad.write_atomic(target, new)
    print(f"APPLIED to {target}" + (f" (policy version {version}; live within ZTG_POLICY_POLL_MS)" if version else
                                   " (catalogue re-read on the next call)"))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="ztgate", description="ZTGate zero-trust MCP security broker")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_serve)

    au = sub.add_parser("audit").add_subparsers(dest="sub", required=True)
    v = au.add_parser("verify")
    v.add_argument("log", nargs="?")
    v.add_argument("--pubkey", help="base64 Ed25519 public key or file (default: LOG.pub)")
    v.add_argument("--no-head", action="store_true", help="do not require the signed head file")
    v.add_argument("--json", action="store_true")
    v.set_defaults(fn=cmd_audit_verify)
    t = au.add_parser("tamper")
    t.add_argument("log", nargs="?")
    t.add_argument("--mode", required=True, choices=["modify", "insert", "delete", "reorder", "truncate", "rehash"])
    t.add_argument("--line", type=int)
    t.add_argument("--in-place", action="store_true")
    t.set_defaults(fn=cmd_audit_tamper)
    st = au.add_parser("selftest")
    st.set_defaults(fn=cmd_audit_selftest)
    ex = au.add_parser("export", help="SIEM export (ECS or OCSF), NDJSON or JSON array")
    ex.add_argument("log", nargs="?")
    ex.add_argument("--format", choices=["ecs", "ocsf", "raw"], default="ecs")
    ex.add_argument("--array", action="store_true", help="write a JSON array instead of NDJSON")
    ex.add_argument("-o", "--out")
    ex.set_defaults(fn=cmd_audit_export)
    sh = au.add_parser("show", help="human-readable view")
    sh.add_argument("log", nargs="?")
    sh.add_argument("--decision")
    sh.add_argument("--agent")
    sh.add_argument("--run")
    sh.add_argument("--last", type=int, default=0)
    sh.add_argument("-v", "--verbose", action="store_true")
    sh.set_defaults(fn=cmd_audit_show)

    po = sub.add_parser("policy").add_subparsers(dest="sub", required=True)
    pv = po.add_parser("validate")
    pv.add_argument("file")
    pv.set_defaults(fn=cmd_policy_validate)

    tk = sub.add_parser("token")
    tk.add_argument("--agent", required=True)
    tk.add_argument("--session")
    tk.add_argument("--secret")
    tk.add_argument("--ttl", type=int, default=3600)
    tk.set_defaults(fn=cmd_token)

    su = sub.add_parser("stepup")
    su.add_argument("action", choices=["list", "approve", "deny"])
    su.add_argument("id", nargs="?")
    su.add_argument("--url", default=os.environ.get("ZTG_URL", "http://127.0.0.1:8080"))
    su.set_defaults(fn=cmd_stepup)

    ad = sub.add_parser("adapt", help="apply a runtime policy/catalogue change (validated, atomic, live)")
    ads = ad.add_subparsers(dest="sub", required=True)

    def _common(x):
        x.add_argument("--policy", help="policy file (default: $ZTG_POLICY_PATH or the bundled policy)")
        x.add_argument("--dry-run", action="store_true")
        x.set_defaults(fn=cmd_adapt)
        return x
    g = _common(ads.add_parser("grant", help="grant (or change) an agent's access to a tool"))
    g.add_argument("--agent", required=True)
    g.add_argument("--tool", required=True)
    g.add_argument("--decision", required=True, choices=["allow", "monitor", "step_up", "deny"])
    g.add_argument("--step-up-above", help="ARG=AMOUNT, e.g. amount=5000")
    g.add_argument("--note")
    g.add_argument("--create", action="store_true", help="onboard the agent if it is not in the policy yet")
    g.add_argument("--clearance", default="Internal")
    g.add_argument("--description")
    g.add_argument("--owns", help="comma-separated data owners this agent belongs to")
    r = _common(ads.add_parser("revoke", help="remove an agent's grant for a tool"))
    r.add_argument("--agent", required=True)
    r.add_argument("--tool", required=True)
    th = _common(ads.add_parser("threshold", help="amounts above a value need a human approver"))
    th.add_argument("--tool", required=True)
    th.add_argument("--arg", default="amount")
    th.add_argument("--above", type=float, required=True)
    th.add_argument("--agent", action="append", help="limit to these agents (default: every agent holding the tool)")
    ac = _common(ads.add_parser("acl", help="only these agents may use a resource"))
    ac.add_argument("--resource", required=True)
    ac.add_argument("--readers", required=True, help="comma-separated agent ids")
    ac.add_argument("--note")
    rc = ads.add_parser("reclassify", help="change a resource's classification in the catalogue")
    rc.add_argument("--catalog", help="catalogue dir (default: $SENTINEL_CATALOG_DIR)")
    rc.add_argument("--resource", required=True)
    rc.add_argument("--to", required=True, choices=["Public", "Internal", "Confidential", "Restricted"])
    rc.add_argument("--dry-run", action="store_true")
    rc.set_defaults(fn=cmd_adapt)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
