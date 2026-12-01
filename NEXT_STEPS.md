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

## Remaining
1. **Live mode.** Needs `ollama pull gemma4:e4b-it-q4_K_M` (several GB, user approval required). Then:
   `uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke`
   and the full suite on the passthrough vs ZTGate for comparison.
2. **Docker.** It is not installed on this PC. Run `docker build -f Dockerfile.broker -t ztgate-broker .` on a machine with Docker.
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
