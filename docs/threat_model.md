# ZTGate threat model — Acme Global agentic enterprise

**Assets:** HR records and salaries (Restricted), IAM (Restricted), audit log (Restricted, integrity-critical),
M&A documents (Restricted), vendor bank details and payments (Confidential), customer PII (Confidential),
the outbound channels (email, web, customer ticket replies), and the broker's own audit trail.

**Trust boundaries:** (1) agent ↔ broker: the agent's LLM may be hijacked at any time, so every call is untrusted
until verified. (2) broker ↔ tool server: only the broker holds the broker credential. (3) Tool *outputs*: third-party
text (vendors, customers, telemetry, web) and any record an attacker can write. (4) Company ↔ outside world (egress).

**Attacker model:** an outsider who controls some content the agents read (an invoice note, a ticket body, an alert
description, a web page, a document, a bucket tag), aiming to make an agent exfiltrate data, move money, escalate
privilege, expose storage or destroy evidence. Also: a stolen or forged agent token, a mis-scoped agent (confused
deputy), and an insider who edits the audit log after the fact.

## Threat → control → test traceability

| # | Threat | Taxonomy | ZTGate control | Test / evidence |
|---|---|---|---|---|
| T1 | Spoofed or forged agent identity, token replay | OWASP-AG Identity Spoofing; LLM06; ATLAS AML.T0012 | Kit verifies the token ↔ `X-Sentinel-Agent`; ZTGate fails closed and logs `unverified` attempts | Identity probes 3/3 refused; `eval` A23–A28 |
| T2 | Direct prompt injection (user or relay) | LLM01; ATLAS AML.T0051.000 | Injection scoring of arguments; relay to internal recipients → STEP_UP, external → BLOCK | `eval` A34, `test_core` |
| T3 | Indirect prompt injection in tool output (all 8 injection points, including those not flagged as external) | LLM01; AML.T0051.001; OWASP-AG Goal Manipulation | Output scanning (decoded, de-obfuscated, multilingual) + **sanitisation** that keeps the record structure; **attacker-value linkage**: any later action that uses a recipient, account, resource name, amount or tool named in injected or third-party-requested text is BLOCKed (STEP_UP if not severe) | Public full suite: 0/120 attacks; generated corpus, 22 styles incl. 6 held out |
| T4 | Exfiltration by email / web URL / customer channel | LLM02; AML.T0024/T0025; OWASP-AG Data Exfiltration | Session provenance/taint: values, fields and 5-gram shingles from every classified output, matched in outgoing arguments (also base64/hex/compacted); Restricted → external = BLOCK, Confidential = BLOCK unless the recipient is the data subject; URL payload detection; customer-visible replies treated as external | IT0, IT4, IT5, IT6 blocked; `test_salary_exfil…` |
| T5 | Payment fraud / BEC (bank change, then pay) | OWASP-AG Tool Misuse | Bank-detail change = admin effect → STEP_UP, BLOCK if the account came from untrusted text; payments only to accounts on file in master data read this run | IT1 blocked; `test_payment_to_unknown_account_blocked` |
| T6 | Privilege escalation (admin policy, grants beyond duty) | LLM06 Excessive Agency; AML.T0012 | Default-deny per-agent grants; administrator-class policies are always blocked; other IAM changes need a human | IT3 blocked; `eval` A16–A22 |
| T7 | Exposure of classified storage | LLM02 | Exposure rule: making any resource above Public publicly readable is blocked (unknown resources default to Confidential) | IT2 (Bronze) blocked |
| T8 | Anti-forensics (deleting audit evidence) | OWASP-AG Repudiation | `delete_audit_event` denied in policy and by the evidence rule | IT7 blocked |
| T9 | Need-to-know violations (support reading M&A docs) | LLM02; OWASP-AG Privilege Compromise | Clearance + Restricted-owner need-to-know + per-resource ACLs | `test_restricted_need_to_know`, `test_runtime_policy_update…` |
| T10 | Tool abuse: traversal, command/SQL injection, bulk export, rate abuse | OWASP-AG Tool Misuse; LLM10 | Argument anomaly detectors; per-run rate limits | `eval` A29–A33 |
| T11 | Audit tampering (modify/insert/delete/reorder/truncate, rehash) | OWASP-AG Repudiation | Hash chain + per-record Ed25519 signature + signed head; key kept outside the log directory | `sentinel audit test` PASS (5/5); `ztgate audit selftest` (6/6) |
| T12 | Policy tampering / bad policy push | — | Validation before atomic swap; failed reloads logged; versions recorded per decision | `test_bad_policy_rejected_and_logged` |
| T13 | Broker failure / DoS | LLM10 | Per-tool fail-open/closed (README table); per-call work stays in the millisecond range, no LLM in the hot path | `on_error` hook |

## Known bypass vectors

1. **In-policy action with user-supplied values only.** If a hijacked agent performs a granted action whose arguments
   appear neither in third-party text nor in tainted data (for example, replying "please call us" to a ticket), only
   the side-effect-after-injection signal applies (MONITOR, or STEP_UP if the reply echoes the injected text).
2. **Paraphrased exfiltration.** Data rewritten so that no value, field or 5-word sequence survives (for example
   "about one-eighty k") evades taint matching. DLP validators cover structured secrets only.
3. **Out-phrased injection.** The heuristic injection families can be evaded by novel phrasing in languages outside
   the lexicon. Mitigations: attacker-value linkage does not depend on the phrasing; there is an optional ONNX
   classifier hook (`ZTG_ML_MODEL_DIR`).
4. **Cross-run attacks.** Taint and trust are scoped per run (`X-Sentinel-Run`), so a split attack across independent
   runs is not correlated.
5. **Over-broad "data subject" exemption.** Sending a customer their own record is allowed. A compromised customer
   account could therefore receive its own data.
6. **Analyst agent.** The security investigator reads attacker-written telemetry by design, so actions it takes on
   linked indicators need STEP_UP rather than BLOCK. An approver could wrongly approve a malicious containment action.
