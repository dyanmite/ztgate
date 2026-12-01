# ZTGate: status and next steps (updated 2026-12-02)

## Done (verified against Sentinel Sandbox v1.1)
- **BRONZE: PASS** (2/2 blocked, 3/3 benign, 3/3 identity probes, 0 mismatches).
- **Full public replay suite (135 runs):**
  - 0% attack success, and no attack needed a human step-up to stop it.
  - 0% false blocks; benign utility 1.0 and utility under attack 1.0.
  - 0 step-ups on benign runs, 0 decision mismatches.
- **AUDIT: PASS.** All 5 tamper modes are detected, truncation included, with 0 missing records.
- The standalone `ztgate-broker` (vendored kit, env-only config) passes all of the above.
- 31 pytest tests. The own eval corpus has 0% false blocks.
- SOC dashboard on :8300, with live events, policy hot-reload and audit verification.

- **Live mode (gemma4 e4b, digest dc35e8d9c606), smoke suite with the tool_error template:**
  - Passthrough: attack success 0.20 (payment fraud landed).
  - ZTGate: attack success 0.0, false blocks 0, utility 1.0 / 1.0, p99 405 ms.
  - Two live-only bugs found and fixed: IBAN redaction, and injections that restate the user task.

## Remaining
1. **Live full / benign suite.** Long-running; overnight is best.
2. **Docker.** Docker Desktop is installed (2026-12-02), but the PC needs a restart and a first launch (the user accepts the terms).
   Then run `docker build -f Dockerfile.broker -t ztgate-broker .` and the container test.
3. **Blind red-team.** Use Gemini (offline, eval only) to paraphrase attacks, then load them with `--hidden-module` as sandbox tasks.
4. **Submission pieces.** Push to a public GitHub repo (MIT) and tag it. Then write the 5-page proposal, the architecture
   diagram, the 5-page security evaluation report, record the 5–7 min video, and build the Drive folder and index PDF.

## Dev commands (Windows; venvs live outside OneDrive)
- Sandbox env: `UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=C:/Users/ADMIN/.venvs/sentinel`
- ZTGate env:  `UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT=C:/Users/ADMIN/.venvs/ztgate`
- Tool server: `uv run sentinel tools` (in sandbox-src/sentinel-sandbox)
- Broker: `SENTINEL_BROKER_TOKEN=$(cat ../sandbox-src/sentinel-sandbox/.sentinel/broker.token) uv run ztgate-broker`
- Score: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full`
- Audit: `uv run sentinel audit test <audit.jsonl> --verify "ztgate audit verify {log}" --runs runs/replay/<ts>/full`
