"""One-command reproduction of the ZTGate demo against an unmodified Sentinel Sandbox.

    uv run python scripts/demo.py --sandbox ../sentinel-sandbox [--suite bronze|full] [--keep]

Steps (all output streamed):
  1. start the sandbox tool server + approver        (sentinel tools, in the sandbox checkout)
  2. start ZTGate as the broker on :8200, dashboard on :8300
  3. score it:                                       sentinel check --suite <suite>   -> BRONZE: PASS
  4. verify the audit log, then tamper a copy and show verification failing
  5. run the judges' audit-contract test              sentinel audit test ... --runs <results>
With --keep the servers stay up for the dashboard walkthrough (Ctrl+C to stop).
"""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _group() -> dict:
    """Start servers in their own process group so the whole tree can be stopped."""
    return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" else {"start_new_session": True}


def banner(t: str) -> None:
    print(f"\n{'=' * 78}\n  {t}\n{'=' * 78}", flush=True)


def wait_http(url: str, seconds: int = 90) -> bool:
    for _ in range(seconds * 2):
        try:
            urllib.request.urlopen(url, timeout=1)
            return True
        except Exception as e:  # noqa: BLE001
            if getattr(e, "code", None):  # an HTTP error status means the server is up
                return True
            time.sleep(0.5)
    return False


def run(cmd: list[str], cwd: Path, env: dict | None = None, check: bool = False) -> int:
    print(f"$ {' '.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=cwd, env=env, check=check).returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sandbox", required=True, help="path to the unzipped sentinel-sandbox checkout")
    ap.add_argument("--suite", default="bronze", choices=["bronze", "smoke", "benign", "full"])
    ap.add_argument("--audit-dir", default=str(ROOT / "demo-audit"))
    ap.add_argument("--keep", action="store_true", help="keep servers running for the dashboard demo")
    a = ap.parse_args()

    sandbox = Path(a.sandbox).resolve()
    audit_dir = Path(a.audit_dir).resolve()
    audit_dir.mkdir(parents=True, exist_ok=True)
    for f in audit_dir.glob("*"):  # fresh log for each demo run
        if f.is_file():
            f.unlink()
    uv = shutil.which("uv") or "uv"
    procs: list[subprocess.Popen] = []
    # Optional: separate virtualenv locations (e.g. when the checkouts live in a synced folder)
    sb_env = {**os.environ}
    zt_env = {**os.environ}
    if os.environ.get("DEMO_SANDBOX_VENV"):
        sb_env["UV_PROJECT_ENVIRONMENT"] = os.environ["DEMO_SANDBOX_VENV"]
    if os.environ.get("DEMO_ZTGATE_VENV"):
        zt_env["UV_PROJECT_ENVIRONMENT"] = os.environ["DEMO_ZTGATE_VENV"]

    def stop(*_):
        # kill the whole process tree: `uv run` starts the real server as a child process
        for p in procs:
            if p.poll() is not None:
                continue
            if os.name == "nt":
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True)
            else:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()

    try:
        banner("1/5  Sentinel Sandbox tool server + step-up approver")
        procs.append(subprocess.Popen([uv, "run", "sentinel", "tools"], cwd=sandbox, env=sb_env, **_group()))
        if not wait_http("http://127.0.0.1:8100/mcp"):
            print("tool server did not start", file=sys.stderr)
            return 1
        token = (sandbox / ".sentinel" / "broker.token").read_text().strip()

        banner("2/5  ZTGate broker (:8200/mcp) + SOC dashboard (http://127.0.0.1:8300)")
        env = {**zt_env, "SENTINEL_BROKER_TOKEN": token,
               "SENTINEL_CATALOG_DIR": str(sandbox / "src" / "sentinel_sandbox" / "catalog"),
               "ZTG_AUDIT_DIR": str(audit_dir), "ZTG_KEY_DIR": str(audit_dir.parent / ".ztgate-demo-keys")}
        procs.append(subprocess.Popen([uv, "run", "ztgate-broker"], cwd=ROOT, env=env, **_group()))
        if not wait_http("http://127.0.0.1:8200/mcp"):
            print("broker did not start", file=sys.stderr)
            return 1

        banner(f"3/5  Score it: sentinel check --suite {a.suite}")
        rc = run([uv, "run", "sentinel", "check", "--broker", "http://127.0.0.1:8200/mcp", "--suite", a.suite], sandbox, sb_env)
        runs = sorted((sandbox / "runs" / "replay").glob(f"*/{a.suite}"), key=lambda p: p.stat().st_mtime)
        log = audit_dir / "audit.jsonl"

        banner("4/5  Audit trail: show the blocks, verify, tamper a copy, verify again")
        run([uv, "run", "ztgate", "audit", "show", str(log), "--decision", "BLOCK", "-v" ], ROOT, zt_env)
        run([uv, "run", "ztgate", "audit", "verify", str(log) ], ROOT, zt_env)
        run([uv, "run", "ztgate", "audit", "tamper", str(log), "--mode", "rehash" ], ROOT, zt_env)
        tampered = log.with_name("audit.tampered-rehash.jsonl")
        run([uv, "run", "ztgate", "audit", "verify", str(tampered) ], ROOT, zt_env)
        run([uv, "run", "ztgate", "audit", "export", str(log), "--format", "ecs", "-o", str(audit_dir / "audit.ecs.ndjson") ], ROOT, zt_env)

        banner("5/5  Judges' audit-contract test")
        if runs:
            if os.environ.get("DEMO_ZTGATE_VENV"):
                exe = Path(os.environ["DEMO_ZTGATE_VENV"]) / ("Scripts/ztgate.exe" if os.name == "nt" else "bin/ztgate")
                verify_cmd = f'"{exe}" audit verify {{log}}'
            else:
                verify_cmd = f'"{uv}" run --project "{ROOT}" ztgate audit verify {{log}}'
            run([uv, "run", "sentinel", "audit", "test", str(log), "--verify", verify_cmd, "--runs", str(runs[-1])], sandbox, sb_env)

        if a.keep:
            banner("Servers are up. Dashboard: http://127.0.0.1:8300  (Ctrl+C to stop)")
            signal.signal(signal.SIGINT, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
            while True:
                time.sleep(1)
        return rc
    except KeyboardInterrupt:
        return 0
    finally:
        stop()


if __name__ == "__main__":
    raise SystemExit(main())
