# Submission checklist (section 11.1)

Legend: ✅ done in this repository · 🔲 you must do it (needs your Azure / GitHub accounts)

## Built and verified
- ✅ Source code in the Appendix A layout, with README, design note and LangGraph vs MAF comparison
- ✅ One Dockerfile per service (9 images): non-root user, pinned dependencies, health endpoint, no secrets
- ✅ Repeatable deployment script `infra/deploy.sh` (all resources, roles, Key Vault, images, apps) and `teardown.sh`
- ✅ Seeded test repository, ground truth (24 defects) and evaluation script
- ✅ Sample reports (HTML, PDF, JSON) in `evaluation/sample_reports/` (offline baseline)
- ✅ Evaluation sheet (offline baseline) in `evaluation/results/`
- ✅ React review dashboard `frontend/` (served at `/ui`): live health, scan runner, report explorer, PR simulation, evaluation
- ✅ 55 automated tests: schema, policy, path safety, normalisers, validators, corrupted report, graph retry/fail,
  webhook signature and dedupe, A2A auth, prompt injection, human override, 10 PR scenarios, dashboard API, guardrails (citations, tool budget, semantic memory, human sampling)
- ✅ Architecture diagram `docs/architecture.svg` / `.png`

## Your steps (in order)
1. 🔲 `pip install -r requirements.txt && pytest`: confirm everything passes on your machine
2. 🔲 Push this project to your Git repository (do not commit `.env`)
3. 🔲 `az login` → `./infra/deploy.sh`: adjust `LOC`, `CHAT_MODEL`, `CHAT_MODEL_VERSION` and `MODEL_SKU` to your quota
4. 🔲 Copy the printed endpoints into `.env` → `python -m rag.ingest` → `python -m rag.eval_retrieval` (≥ 9/10)
5. 🔲 Push `evaluation/seeded_repo` to a new GitHub repo; create and install the GitHub App (README section 6);
   `GITHUB_APP_ID=... GITHUB_APP_KEY_FILE=... ./infra/deploy.sh secrets apps`
6. 🔲 Enable branch protection on `main` with the required check **CodeGuardian AI**
7. 🔲 Create the Foundry project and the `report-validator` agent (README section 7); redeploy with `REPORT_VALIDATOR_MODE=foundry`
8. 🔲 Optional MAF track: `pip install agent-framework --pre`, run `maf_agent.py` / `maf_workflow.py`, complete `docs/langgraph_vs_maf.md`
9. 🔲 `python -m evaluation.evaluate --experiment` with Azure OpenAI → update the evaluation sheet and design note section 5
10. 🔲 `create_test_prs.py` + `check_pr_results.py` → `evaluation/results/pr_gate_results.csv` (target 10/10)
11. 🔲 Regenerate `evaluation/sample_reports/` from an Azure run (`GET /scans/{id}/report.{html,pdf,json}`)
12. 🔲 Build the Azure Monitor workbook (cost and metrics) from `infra/observability/queries.kql`
13. 🔲 Open `https://<orchestrator-fqdn>/ui`, enter the API key, and check that System health is all green
14. 🔲 Screenshots or recording: resource group, running Container Apps, a scan report, a blocked PR, an approved PR,
    the dashboard, an A2A trace
15. 🔲 Rehearse `docs/DEMO_SCRIPT.md`; afterwards run `./infra/teardown.sh stop`

## Rubric coverage map
| Area (marks) | Where |
|---|---|
| Architecture and design (10) | `docs/architecture.svg`, README, `common/a2a.py`, `mcp_servers/` |
| Scanning quality (15) | `services/scanner_agent/`, `mcp_servers/analysis_mcp/`, `evaluation/` |
| Validation agents (15) | `services/validator_agent/`, `services/report_validator_agent/`, tests in `tests/test_agents.py` |
| RAG and memory (10) | `rag/`, `common/memory.py`, feedback API, suppressed appendix, new/existing/fixed tags |
| LangChain and LangGraph (10) | `common/llm.py` (structured output), `services/orchestrator/graph.py` (conditional routing, retries, checkpointer, interrupt) |
| PR gate (10) | `services/orchestrator/webhook.py`, `common/gate_policy.py`, `services/pr_gate_agent/`, override endpoint |
| Microsoft agent platform (8) | `services/report_validator_agent/foundry_client.py`, `infra/foundry/`, `maf_agent.py`, `maf_workflow.py`, comparison doc |
| Containerisation and deployment (10) | Dockerfiles, `docker-compose.yml`, `infra/deploy.sh` (internal/external ingress, managed identity) |
| Security and observability (7) | prompt-injection tests, secret masking, Key Vault, `common/telemetry.py`, `queries.kql` |
| Documentation and demo (5) | README, `docs/design_note.md`, `docs/DEMO_SCRIPT.md`, sample reports |
