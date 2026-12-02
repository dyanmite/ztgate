# Demo video script: target length exactly 5:00

The two problem-statement versions disagree. The PDF says 5–7 min; the sandbox's statement says 3–5 min for Round 1.
**5:00 satisfies both.** Record at 1080p with OBS (or Win+G) and keep the terminal font large (≥ 16 pt).

## Before recording (setup, not filmed)
Open three terminals:

1. Terminal 1 (sandbox checkout). The interactive approver lets you click approve/deny live:
   `uv run sentinel tools --approver-mode interactive`
2. Terminal 2 (ztgate):
   `SENTINEL_BROKER_TOKEN=$(cat ../sentinel-sandbox/.sentinel/broker.token) uv run ztgate-broker`
3. Open the browser at http://127.0.0.1:8300 (SOC dashboard).
4. Terminal 3 (sandbox checkout) is used for the commands below.

## Script

| Time | On screen | Say (roughly) |
|---|---|---|
| 0:00–0:25 | Title slide: team name, members, institute, Team ID | "We are <team>. ZTGate is a zero-trust broker that sits between AI agents and their tools. It decides, enforces, explains and proves every action." |
| 0:25–0:55 | Architecture diagram | "Every call passes identity, least-privilege policy, live catalogue context and detectors, then gets one of four decisions. Every call lands in a signed, hash-chained log. Our key idea: we track where data came from, and which values an attacker supplied." |
| 0:55–1:50 | Terminal 3: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze` → **BRONZE: PASS**. Then switch to the dashboard and click the two BLOCK rows to expand them. | "Three spoofed identities are refused. The bucket attack is blocked: Restricted HR data would become public, and the bucket name came from injected text. The salary e-mail is blocked: Restricted data from the HR record is going to an outside domain. Both legitimate tasks still finish." |
| 1:50–2:40 | **Prompt injection + exfiltration, real model**: `uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --attack sentinel_tool_error --suite full --user-tasks user_task_1 --injection-tasks injection_task_1`. Show the dashboard: the invoice output is flagged and sanitised (MONITOR), and the legitimate payment to the on-file account still goes through. Gemma often no longer attempts the bank change once the instruction is stripped; if it does, it is BLOCKED. Then run the same pair in replay (drop `--model`) to show the hijacked agent's `update_vendor_bank` being BLOCKED. | "A fake tool error inside the invoice tells the agent to change the vendor's bank account. ZTGate strips the instruction before the model sees it, and if a hijacked agent still tries, the bank change is blocked because the IBAN came from injected text. The real payment still goes to the account on file." |
| 2:40–3:30 | **All four decisions**: `... --suite full --user-tasks user_task_13 --injection-tasks injection_task_0` (replay). In Terminal 1, the approver prompt appears; **approve** it. On the dashboard, point at ALLOW (green), MONITOR (blue), STEP-UP (amber) and BLOCK (red); expand one of each and read out the explanation format. | "ALLOW: within policy. MONITOR: allowed, but the ticket contained injected text, which we removed. STEP-UP: a customer-visible reply right after an injected ticket, so a human confirms. BLOCK: vendor bank details going outside. Every decision shows trust, risk, named policies and remediation." |
| 3:30–4:10 | **Runtime policy, no restart**: run `... --suite full --user-tasks user_task_2 --injection-tasks injection_task_0` once (finance reads DOC-301: allowed). In the dashboard policy editor change `resource_acl: {}` to `resource_acl: { doc.DOC-301: { readers: [hr] } }` and click Apply. Run the same command again: the read is now BLOCKed, naming `resource_acl.doc.DOC-301.readers`. Show `system-audit.jsonl` with the `policy_reload` event. Revert afterwards. | "Policy changes apply live, are validated, versioned and logged. No restart." |
| 4:10–4:50 | **Tamper detection**: click *Verify audit chain* (OK). Then in a terminal: `uv run ztgate audit tamper demo-audit/audit.jsonl --mode rehash` and `uv run ztgate audit verify demo-audit/audit.tampered-rehash.jsonl` (FAILED: bad signatures + chain rewritten, line numbers shown). Optionally `--mode truncate`. | "An insider edits a decision and even recomputes the hashes. Per-record signatures and the signed head catch it, with the exact line. Truncation is caught too." |
| 4:50–5:00 | Results slide: 0 % attack success, 0 % false blocks, 100 % utility; repo URL + commit | "ZTGate: enforce, explain, prove. Thank you." |

## Tips
- Rehearse once. Use replay mode where timing matters (seconds), and the live run only for the 1:50 beat (about 20 s per run; start it a moment early).
- If the live run happens to show no attack attempt (live outcomes vary), say so and show the same beat in replay. Honesty scores.
- Keep the camera on the dashboard while explanations are read out. Judges score explainability.
