"""`ztgate-broker`: run ZTGate as a Sentinel-contract MCP broker.

Reads configuration only from the environment (broker contract section 8):
  SENTINEL_BROKER_TOKEN   broker credential for the tool server
  SENTINEL_UPSTREAM_URL   tool server MCP URL      (default http://127.0.0.1:8100/mcp)
  SENTINEL_APPROVER_URL   step-up approver URL     (default http://127.0.0.1:8102/approve; '' = none)
  SENTINEL_CATALOG_DIR    agents/resources/tools catalogue
  SENTINEL_BROKER_HOST / SENTINEL_BROKER_PORT   bind address (default 127.0.0.1:8200)
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys


def main() -> int:
    logging.basicConfig(level=os.environ.get("ZTG_LOG_LEVEL", "INFO"), stream=sys.stderr,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        from sentinel_sandbox import credentials
        from sentinel_sandbox.broker_kit import build_broker, serve_broker
    except ImportError:
        from .kit import credentials
        from .kit.broker_kit import build_broker, serve_broker
    from . import sentinel as hooks

    upstream = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
    approver = os.environ.get("SENTINEL_APPROVER_URL", "http://127.0.0.1:8102/approve") or None
    host = os.environ.get("SENTINEL_BROKER_HOST", "127.0.0.1")
    port = int(os.environ.get("SENTINEL_BROKER_PORT", "8200"))
    server = build_broker(upstream, credentials.broker_token(), hooks.decide, hooks.inspect, approver,
                          on_error=hooks.on_error, record=hooks.record)
    core = hooks.core()
    print(f"ZTGate broker  http://{host}:{port}/mcp -> {upstream}", flush=True)
    print(f"policy         {core.policy.snapshot.version} ({core.policy_path})", flush=True)
    print(f"audit log      {core.audit.path}  (verify: ztgate audit verify {core.audit.path})", flush=True)
    print(f"audit pubkey   {core.audit.pubkey_b64}  <- pin this for verification", flush=True)
    asyncio.run(serve_broker(server, host=host, port=port))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
