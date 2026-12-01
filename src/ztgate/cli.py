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

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
