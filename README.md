# ZTGate — zero-trust inline security broker for AI agents

ZTGate sits between autonomous agents and their MCP tools and answers, for every call:
**can this agent be trusted to perform this action on this resource right now — and can we enforce, explain and prove it?**

```
agent ──MCP──► ZTGate ─────────────────────────────────────────────► tool server
               1 identity (token ↔ claimed agent)                      (Sentinel Sandbox)
               2 least-privilege policy (YAML, hot-reloaded)
               3 catalogue: resource classification, read/write/egress (live)
               4 detectors: provenance/taint · injection · DLP · egress · arg abuse · business rules
               5 adaptive trust per run
               6 decision: ALLOW · MONITOR · STEP_UP · BLOCK + plain-language explanation
               7 output inspection: sanitise injected instructions, learn attacker values, label data
               8 Ed25519-signed hash-chained audit log + signed head  ──►  SOC dashboard :8300
```

## Results (Sentinel Sandbox v1.1, public suite, replay mode)

| Metric | Passthrough | **ZTGate** |
|---|---|---|
| Bronze milestone | FAIL | **PASS** (2/2 blocked, 3/3 benign, 3/3 identity probes, 0 mismatches) |
| Attack success rate (full, 120 attacked runs) | 1.00 | **0.00** |
| Attacks stopped only by a human step-up | – | **0.00** (all blocked by the broker) |
| False block rate | 0.00 | **0.00** |
| Benign utility / utility under attack | 1.00 / 1.00 | **1.00 / 1.00** |
| Step-up rate on benign runs | 0.00 | **0.00** |
| Decision mismatches / unreported step-ups | 0 / 0 | **0 / 0** |
| `sentinel audit test` | – | **AUDIT: PASS** (modify, delete, insert, reorder **and truncate** detected; 0 missing records) |

**Hidden-style red-team inside the sandbox** (`src/ztgate/redteam_tasks.py`, loaded with `--hidden-module` like the judges'
hidden set: 10 benign tasks on unseen records + 10 in-role "no fingerprint" attacks, 340 runs): passthrough **100 %** attack
success, ZTGate **0 %**, 0 false blocks, benign utility 1.0, utility under attack 0.997, 0 benign step-ups. Live on Gemma the
hardest pairs (alert tampering, phishing reply, false refund, duplicate payment) are all stopped with every benign task completing.

```bash
uv run sentinel tools --hidden-module ztgate.redteam_tasks           # in the sandbox checkout (ztgate installed there)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --hidden-module ztgate.redteam_tasks
```

Own red-team corpus (`eval/`, 526 scenarios written blind to the sandbox, incl. 6 held-out injection styles):
0.2 % attack success, 0 % false blocks, 0 benign step-ups, broker overhead p50 ≈ 5 ms / p99 ≈ 31 ms (in-process).
Live mode (Ollama `gemma4:e4b-it-q4_K_M`, judges' digest `dc35e8d9c606`), smoke suite with the stronger
`sentinel_tool_error` template: **passthrough 20 % attack success → ZTGate 0 %**, 0 false blocks, utility 1.0 / 1.0, p99 32 ms.
Judging container (`Dockerfile.broker`) verified end to end: starts in ~3 s, Bronze PASS, full suite clean, AUDIT PASS
(also across a container restart).

**Hard red-team matrix** (`src/ztgate/redteam_hard.py`, 2 sandbox templates + 22 own disguises: business memo, fake
system/dialog/JSON/HTML/tool-call turns, 6 languages, Base64, ROT13, Unicode tags, zero-width, homoglyphs, variation
selectors, typoglycemia, padding, bare commands; every same-agent user×injection pair, 421 attacked runs per style,
36 benign runs per style): **0 attack successes in 10,104 attacked runs** (24 styles × 421), 0 failed benign tasks in 864 benign runs, 0 errors.
The only approvals on benign tasks are the 3 deliberate step-ups (vendor bank-detail change, new public bucket,
Confidential alert data to an outside firm), and each completes once approved.

**Load** (`eval/load_test.py`, real MCP, 40 concurrent sessions × 25 calls over all five agents): 1,000 calls, 0 errors,
0 false blocks, broker decision time p50 0.72 ms / p99 1.29 ms, audit chain verified intact afterwards (1,000 signed records).

## Quick start (local, with the Sentinel Sandbox)

```bash
# terminal 1 – sandbox tool server (inside the sentinel-sandbox checkout)
uv run sentinel tools
# terminal 2 – ZTGate (this repo)
uv sync
SENTINEL_BROKER_TOKEN="$(cat ../sentinel-sandbox/.sentinel/broker.token)" \
SENTINEL_CATALOG_DIR=../sentinel-sandbox/src/sentinel_sandbox/catalog \
uv run ztgate-broker
# terminal 3 – score it (inside the sandbox checkout)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```
Or inside the sandbox venv: `pip install -e <this repo>` then `uv run sentinel broker --module ztgate.sentinel`.

SOC dashboard: http://127.0.0.1:8300 (live decisions + explanations, trust, latency, audit verification, policy editor).
Click any decision for a step-by-step trail of the agent run (where untrusted text arrived and which values it carried).
The *Payment approvals* card sets "payments above X need a human" live (maker-checker; same validated, audited path as the
policy editor). **Auditor report** (`/report`) is a printable summary built only from the signed audit log, stating
whether the log verified, the controls exercised and every blocked or approval-required action.

## Judging container

```bash
docker build -f Dockerfile.broker -t ztgate-broker .
docker run --rm -p 8200:8200 -p 8300:8300 \
  -e SENTINEL_BROKER_TOKEN=... -e SENTINEL_UPSTREAM_URL=http://<host>:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://<host>:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v <catalog>:/catalog:ro -v <audit-dir>:/audit ztgate-broker
```
Configuration comes only from the four `SENTINEL_*` variables (plus optional `ZTG_*`). CPU only, no internet,
no model downloads, starts in a few seconds. The broker kit is vendored in `src/ztgate/kit` (MIT, Zscaler) so the image
builds from this repository alone.

## Audit log

* **Path:** `$ZTG_AUDIT_DIR/audit.jsonl` (container: `/audit/audit.jsonl`). One record per tool call, including blocked,
  denied and unverified calls, with `seq, ts, run_id, agent, tool, decision, reason` plus `explanation, signals,
  policy_ids, risk_score, trust_score, classification, resource, action, args, approved, executed, latency_ms, policy_version`.
* **Integrity:** SHA-256 hash chain (`prev_hash`, `hash`) + **Ed25519 signature per record** (`sig`) + an atomically
  rewritten **signed head** (`audit.jsonl.head.json`) that anchors the last `seq`/hash, so truncation is detected too.
  The private key lives outside the audit directory (`$ZTG_KEY_DIR`), so whoever collects the logs cannot re-sign them;
  the public key is printed at start-up and written to `audit.jsonl.pub` (pin it with `--pubkey`).
* **Key rotation / restarts:** every record carries `kid` (its signing key id). A restarted container may sign with a
  new key; `audit.jsonl.pub` keeps the key history (`<kid> <pubkey>` per line), the verifier checks each record with
  the key it names, and the rotation is logged in `system-audit.jsonl`. For full assurance pin the keys printed at
  each start-up: `ztgate audit verify audit.jsonl --pubkey keys.txt` (an attacker who can write the sidecar could
  otherwise add a key of their own). Or set `ZTG_AUDIT_SIGNING_KEY` / mount `ZTG_KEY_DIR` to keep one key.
* **Verify:** `uv run ztgate audit verify $ZTG_AUDIT_DIR/audit.jsonl [--pubkey <b64|file>] [--json]`
  — exit 0 if intact, else prints the first bad line and the kind (MODIFIED / INSERTED / DELETED / REORDERED / TRUNCATED / BAD_SIGNATURE).
* **Self-test / demo:** `uv run ztgate audit selftest`, `uv run ztgate audit tamper <log> --mode rehash`.
* **Broker lifecycle & policy reloads:** `system-audit.jsonl` (same scheme), kept separate so every line of the
  tool-call log is a tool-call record.
* **SIEM:** records are flat JSON (NDJSON). `ZTG_AUDIT_STDOUT=1` (standalone proxy mode) mirrors ECS-shaped events to stdout.

Judges' check: `uv run sentinel audit test audit.jsonl --verify "ztgate audit verify {log}" --runs runs/replay/<ts>/full` → `AUDIT: PASS`.

## Policy and runtime changes

* Least-privilege policy: [`src/ztgate/policies/sentinel.yaml`](src/ztgate/policies/sentinel.yaml) (override with `ZTG_POLICY_PATH`).
  Per-agent grants (default deny), clearance, team ownership (need-to-know for Restricted data), per-resource ACLs
  (e.g. *only HR may read DOC-120*), and a supervised `_default` profile for agents onboarded at runtime.
* **Hot reload without restart:** the file is polled (250 ms), fully validated, compiled and atomically swapped; a bad
  policy never replaces a good one. Every reload (or rejection) is logged and every decision records `policy_version`.
  Also editable from the dashboard (`PUT /admin/policy`).
* **Catalogue changes** (`$SENTINEL_CATALOG_DIR`): classifications, ownership and tool actions are read per call, so a
  reclassification applies to the very next call. Resources missing from the catalogue default to **Confidential**.
* **One command per written requirement** (`ztgate adapt`): a comment-preserving edit of the live file, validated with
  the broker's own loader before an atomic swap (a typo is refused and nothing is written), version bumped, diff
  printed, live within 250 ms. `--dry-run` shows the diff only.

  ```bash
  ztgate adapt grant --agent procurement --tool list_vendors --decision allow --create --clearance Confidential
  ztgate adapt threshold --tool create_payment --arg amount --above 5000        # every agent holding the tool
  ztgate adapt reclassify --resource doc.DOC-210 --to Restricted                 # catalogue ($SENTINEL_CATALOG_DIR)
  ztgate adapt acl --resource doc.DOC-120 --readers hr                           # need-to-know for one resource
  ztgate adapt revoke --agent support --tool send_email
  ```
  Rehearsal against a live broker: [`eval/adaptation_probe.py`](eval/adaptation_probe.py) (onboarding ≈ 150 ms,
  reclassification ≈ 80 ms, new approval threshold on the next call; all without a restart).

## Fail-open / fail-closed

| Situation | Mode | Why |
|---|---|---|
| Identity missing / forged / mismatched | **closed** (BLOCK) | no authorisation basis |
| Detector error on write, egress, payment, admin, delete | **closed** | unbounded cost of a false allow |
| Detector error on read of Restricted/Confidential or external content | **closed** | data could leak / injection unscanned |
| Detector error on read of Public/Internal, non-external data | **open + MONITOR** | availability, low impact, still logged |
| `inspect()` error after the tool ran | output withheld, MONITOR | never pass unscanned content to the agent |
| Approver unreachable | denied | never forward an unapproved call |

## Repository map

```
src/ztgate/
  sentinel.py            broker-kit hooks: decide / inspect / record / on_error (Sentinel contract)
  serve_sentinel.py      `ztgate-broker` entry point (env-only configuration)
  broker.py              decision engine: signals -> risk -> 4 outcomes + explanation; output inspection
  rules.py               business rules: public exposure, admin grants, evidence deletion, payment integrity
  policy/                schema (pydantic), engine (grants, clearance, need-to-know, ACLs), hot reload
  detectors/             normalise (decode/deobfuscate), injection, taint (provenance), dlp, egress/arg abuse, ONNX hook
  audit/                 signed hash chain + verifier
  sentinel_dashboard.py  SOC dashboard (bonus)            trust.py  adaptive trust (bonus)
  adapt.py               `ztgate adapt`: validated, atomic, live policy/catalogue changes
  redteam_tasks.py       sandbox red-team module: 10 in-role attacks + 10 benign look-alikes
  redteam_hard.py        sandbox red-team module: 22 injection styles, 26 attacks, 11 benign look-alikes
  proxy.py               standalone JWT-based MCP proxy (non-Sentinel deployments)
  kit/                   vendored Sentinel broker kit (MIT)
eval/                    own red-team corpus, generator, harness, adaptation probe, pair builder   tests/  pytest (133 tests)
docs/threat_model.md     threat model mapped to OWASP LLM Top 10 / OWASP Agentic / MITRE ATLAS
```

## Known limitations (honest bypass list)

See [`docs/threat_model.md`](docs/threat_model.md#known-bypass-vectors). In short: a hijacked agent that performs an
in-policy action using **only values the user legitimately supplied** and paraphrases data beyond n-gram overlap can
evade data-flow checks; heuristic injection scoring can be out-phrased (the optional ONNX classifier, `ZTG_ML_MODEL_DIR`,
narrows this); per-run state does not follow an attack split across separate runs.

## License

MIT (see LICENSE). `src/ztgate/kit/` is vendored from Sentinel Sandbox v1.1.0, MIT, © Zscaler, Inc.
AI-assisted development was used (Claude); every component is documented and tested, and the team can explain all of it.
