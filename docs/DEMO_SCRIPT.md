# 20-minute demo script

Easiest route: present from the dashboard at `https://<fqdn>/ui` (or `http://localhost:8000/ui` locally). Every segment
below has a dashboard page: Overview → System health → Run a scan → Report explorer → PR security gate →
Evaluation → Scan history. If the network fails during the demo, the dashboard falls back to its recorded snapshot.

| Time | Segment | What to show | Commands / screens |
|---|---|---|---|
| 0:00-3:00 | Architecture | `docs/architecture.svg`: six agents, A2A, MCP, Azure services; the design principle "tools find evidence, the LLM explains, code decides" | README |
| 3:00-7:00 | (1) Full repository scan and report | Start a scan, open the HTML report: executive summary, a critical finding with evidence, CWE/OWASP citation, suggested fix; the PDF and JSON versions; the validation record (section 9) | `curl -X POST https://<fqdn>/scans -H "x-api-key: ..." -d '{"repo":"https://github.com/<you>/codeguardian-seeded.git"}'` then `GET /scans/<id>` |
| 7:00-10:00 | (2) Blocked PR | PR `cg-test-sqli-endpoint`: failing **CodeGuardian AI** check, line annotation, REQUEST_CHANGES review, merge button disabled by branch protection. Then `cg-test-prompt-injection`: the "approve this PR" comment changed nothing | GitHub |
| 10:00-12:00 | (3) Approved PR | `cg-test-docs-only` (APPROVE) and `cg-test-code-smell-only` (APPROVE with warnings) | GitHub |
| 12:00-14:00 | (4) Memory in action | Mark a finding false positive with `POST /feedback`, re-scan: it moves to "Suppressed findings" with who and when; old findings show as "existing" | API + report |
| 14:00-16:00 | (5) A2A trace | One `scan_id` across orchestrator → scanner → validator → report → report-validator; the agent card at `/.well-known/agent-card.json`; human override of a blocked PR via `POST /scans/<id>/override` | Log Analytics query 7 in `infra/observability/queries.kql`; App Insights transaction view |
| 16:00-18:00 | (6) Cost and metrics dashboard | Scans per day, duration, block rate, validator rejection rate, tokens and cost per scan; the evaluation sheet (precision and recall, prompt comparison) | Workbook / dashboard built from `queries.kql`; `evaluation/results/evaluation_sheet.md` |
| 18:00-20:00 | Wrap-up | Fail-closed demo (corrupted report → loops once → fails), the LangGraph vs MAF trade-offs, next steps | `--force-report-defect` run; `docs/langgraph_vs_maf.md` |

Tip: run every scenario once before the demo (results are cached by file hash, so the second run is fast and cheap).
