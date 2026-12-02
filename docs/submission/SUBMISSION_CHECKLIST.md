# Round 1 submission checklist (deadline 8 Dec 2026; aim to submit by 6 Dec)

## Fill in before freezing
- [ ] Replace `[TEAM NAME]`, `[ID]`, `[github.com/ORG/ztgate]` and `[SHA]` in `proposal.html` and `evaluation.html`, then re-render the PDFs:
      `chrome --headless=new --no-pdf-header-footer --print-to-pdf=ZTGate_Technical_Proposal.pdf proposal.html`
      Same for `evaluation.html`. Check that the page count stays at 5 or fewer.
- [ ] README "Results" section: confirm the numbers, add the team name.
- [ ] Ask on the portal Doubt section which video length applies to Round 1 (PDF: 5–7 min; sandbox statement: 3–5 min). Default to exactly 5:00.

## Repository
- [ ] Create the GitHub repo (private plus organiser read access is allowed in Round 1; it must be public under MIT by Round 2). Push `main`.
- [ ] Tag the judged commit: `git tag -a round1 -m "Round 1 submission"`, then `git push --tags`. Record the full SHA.
- [ ] From a **fresh clone on another machine**, follow the README quick start exactly and confirm BRONZE: PASS.
- [ ] `docker build -f Dockerfile.broker -t ztgate-broker .` succeeds from the fresh clone.

## Bronze evidence (the portal asks for all three)
- [ ] Full `sentinel check --suite bronze` output ending in `BRONZE: PASS` (save it as `bronze_output.txt`).
- [ ] The commit SHA it was produced from.
- [ ] Audit log evidence: `ztgate audit show <log> --decision BLOCK -v` output plus the `audit.jsonl` itself.

## Google Drive folder ("Anyone with the link can view")
- [ ] `ZTGate_Technical_Proposal.pdf` (5 pages)
- [ ] `ZTGate_Architecture.png` (+ `.svg`)
- [ ] Demo video (MP4, ≤ 5:00), uploaded and **fully processed** (open it in an incognito window)
- [ ] `ZTGate_Security_Evaluation_Report.pdf` (3 pages)
- [ ] `bronze_output.txt`, `audit.jsonl`, `audit.jsonl.head.json`, `audit.jsonl.pub`
- [ ] `Additional_Links_and_Prototypes.pdf`: one master document listing the repository URL, tag/SHA, the reproduction command and the video link (loose links are not reviewed)
- [ ] Open the folder link in an **incognito window** and check every file opens.

## Q&A prep (every member)
- Run the pipeline yourself: identity → policy → catalogue → detectors → decision → inspection → audit.
- Be ready for: "How do you stop an attack with no static fingerprint?" (attacker-value linkage + provenance). "Can I delete the last lines of your log?" (signed head). "What if the policy file is broken?" (validated, atomic swap, logged). "How would you scale to thousands of calls per second?" (per-run state, shard by run id, no model in the hot path).
- Know the honest bypass list (evaluation report §7).
