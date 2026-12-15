# CodeGuardian AI

**Agentic AI code review, vulnerability scanning and Pull Request security gate on Microsoft Azure.**

CodeGuardian scans a repository (or every PR), finds vulnerabilities, bugs, errors and code smells,
validates every finding against the real code, produces HTML / PDF / JSON reports, and approves or
blocks PRs with a deterministic, auditable gate policy.

![Architecture](docs/architecture.svg)

| | |
|---|---|
| **Agents** | Orchestrator (LangGraph) · Repo Scanner · Code Validation · Report Generator · Report Validation (Foundry Agent Service) · PR Gate (+ Microsoft Agent Framework track) |
| **Protocols** | A2A between agents (agent cards + JSON-RPC) · MCP for tools (repo-mcp, analysis-mcp, github-mcp) |
| **Evidence** | Semgrep · Bandit · Ruff · pip-audit · Gitleaks, normalised into one `Finding` schema |
| **Reasoning** | Azure OpenAI via LangChain, grounded with RAG (Azure AI Search: OWASP, CWE, secure coding, org standards) |
| **Memory** | LangGraph checkpoints (short-term) · Cosmos DB findings history + developer feedback (long-term) |
| **Platform** | 9 container images in ACR → Azure Container Apps (only the Orchestrator is public) · managed identity · Key Vault · App Insights |

---

## Contents
1. [Repository layout](#1-repository-layout)
2. [Quick start (offline, 2 minutes)](#2-quick-start-offline-2-minutes)
   - [Review dashboard (React)](#review-dashboard-react)
3. [Run with Azure services locally](#3-run-with-azure-services-locally)
4. [Run all services with Docker Compose (A2A)](#4-run-all-services-with-docker-compose-a2a)
5. [Deploy to Azure](#5-deploy-to-azure)
6. [PR gate: GitHub App and branch protection](#6-pr-gate-github-app-and-branch-protection)
7. [Foundry Agent Service and Microsoft Agent Framework](#7-foundry-agent-service-and-microsoft-agent-framework)
8. [Evaluation](#8-evaluation)
9. [API reference](#9-api-reference)
10. [Configuration](#10-configuration)
11. [Security design](#11-security-design)
12. [Troubleshooting](#12-troubleshooting)

---

## 1. Repository layout

```
codeguardian-ai/
  README.md  docker-compose.yml  .env.example  requirements*.txt  pyproject.toml
  infra/                      deploy.sh (all Azure resources + apps), teardown.sh,
                              foundry/ (create the report-validator agent), observability/queries.kql
  common/                     models.py (Finding schema), config.py, logging.py, gate_policy.py,
                              a2a.py, mcp_client.py, llm.py, memory.py, storage.py, evidence.py, telemetry.py
  mcp_servers/
    repo_mcp/                 server.py, Dockerfile
    analysis_mcp/             server.py, normalisers/, rules/codeguardian.yml, Dockerfile
    github_mcp/               server.py, Dockerfile
  rag/                        data/ (knowledge documents), chunking.py, ingest.py, retrieve.py, eval_retrieval.py
  services/
    orchestrator/             main.py (API), graph.py (LangGraph), webhook.py, security.py, cli.py,
                              dashboard.py + demo_github.py (dashboard API, PR simulation), Dockerfile
    scanner_agent/            agent.py, prompts.py, a2a_server.py, Dockerfile
    validator_agent/          agent.py, a2a_server.py, Dockerfile
    report_agent/             agent.py, templates/report.html.j2, a2a_server.py, Dockerfile
    report_validator_agent/   agent.py, checks.py, foundry_client.py, foundry_instructions.md, Dockerfile
    pr_gate_agent/            agent.py, maf_agent.py, maf_workflow.py, a2a_server.py, Dockerfile
  evaluation/                 seeded_repo/, ground_truth.csv, evaluate.py, pr_scenarios/ (10-PR test set),
                              results/ (evaluation sheet), sample_reports/ (HTML, PDF, JSON)
  frontend/                   React + TypeScript review dashboard (Vite); served by the orchestrator at /ui
  docs/                       architecture.svg/.png, design_note.md, langgraph_vs_maf.md,
                              DEMO_SCRIPT.md, SUBMISSION_CHECKLIST.md
  tests/                      unit, tool, agent, workflow, integration and security tests
```

## 2. Quick start (offline, 2 minutes)

No Azure needed: tools run in-process, agents run in-process, memory and reports go to `.local_data/`.
The LLM layer is skipped (deterministic analysis only), so you can verify the whole pipeline first.

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows   (source .venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
pytest                            # 55 tests: unit, tools, agents, workflow, webhook, A2A, 10 PR scenarios
python -m services.orchestrator.cli scan evaluation/seeded_repo
python -m evaluation.evaluate     # precision / recall against ground_truth.csv
```

The report is written to `.local_data/reports/<scan_id>/report.{html,pdf,json}`.

> Semgrep does not run natively on Windows; locally the other analysers cover the seeded defects. It runs
> inside the `analysis-mcp` container. Gitleaks is optional locally (install the binary to enable it).

### Review dashboard (React)

`frontend/` is a single-page dashboard for demos and reviews. It shows live service health (A2A agent cards, MCP
servers, Azure integrations), lets you start a scan and watch the LangGraph path it takes, explore the validated
report (filters, evidence, CWE/OWASP, reviewer feedback), simulate all 10 PR scenarios with what GitHub would
receive (check run, annotations, review, human override), and shows the evaluation results.

```bash
cd frontend && npm install && npm run build && cd ..        # Node 20+; builds frontend/dist
# PowerShell: $env:ALLOW_LOCAL_PATHS="true"   (bash: export ALLOW_LOCAL_PATHS=true)
uvicorn services.orchestrator.main:app --port 8000
# open http://localhost:8000/ui
```

For frontend development, run `npm run dev` in `frontend/` (http://localhost:5173, proxies the API on :8000).

* **Live mode:** the orchestrator is reachable, so every page uses real data. PR simulation runs each scenario on a copy of the
  seeded repository through the real workflow and agents, with only GitHub replaced by an in-process stand-in
  (`services/orchestrator/demo_github.py`). It needs the agents in-process and `ALLOW_LOCAL_PATHS=true`; on Azure,
  real PRs from the webhook are listed instead.
* **Snapshot mode:** the API is unreachable, so the dashboard shows the recorded results in `frontend/src/data/snapshot.json`
  (evaluation sheet, sample report, offline PR results). Refresh it after an evaluation run with
  `python -m evaluation.pr_scenarios.run_offline` and `cd frontend && npm run sync-data && npm run build`.
* **On Azure** the orchestrator image builds the dashboard (multi-stage Dockerfile), so it is available at
  `https://<orchestrator-fqdn>/ui`. Enter the `API_KEY` using the connection button at the bottom of the sidebar.

## 3. Run with Azure services locally

After `./infra/deploy.sh provision roles` (or with resources you created yourself), copy `.env.example` to
`.env`, fill in the endpoints the deploy script prints, then:

```bash
az login                                  # DefaultAzureCredential uses your identity - no keys
python -m rag.ingest                      # create the AI Search index and upload embedded chunks
python -m rag.eval_retrieval              # Phase 4 checkpoint: >= 9/10 relevant
python -m services.orchestrator.cli scan evaluation/seeded_repo    # now with LLM + RAG + Cosmos + Blob
python -m evaluation.evaluate --experiment                          # prompt v1/v2 x RAG off/k3/k6
```

## 4. Run all services with Docker Compose (A2A)

Every agent and MCP server runs in its own container; the orchestrator reaches agents **only** over A2A
and tools **only** over MCP (Phase 9 checkpoint).

```bash
docker compose up --build
curl -X POST localhost:8000/scans -H "content-type: application/json" \
     -d '{"repo": "https://github.com/<you>/codeguardian-seeded.git", "ref": "main"}'
curl localhost:8000/scans/<scan_id>
docker compose logs | grep <scan_id>      # every hop carries the same correlation id
docker compose stop validator-agent       # failure test: orchestrator retries once, then fails closed
```

Containers cannot use your `az login`; set `AOAI_API_KEY` in `.env` for local containers, or leave the Azure
endpoints empty to use the offline fallbacks.

## 5. Deploy to Azure

Requirements: Azure CLI (logged in, Contributor + User Access Administrator on the subscription or resource
group), Bash (Git Bash / WSL / Cloud Shell), `openssl`.

```bash
az login
export GITHUB_APP_ID=123456 GITHUB_APP_KEY_FILE=./codeguardian.private-key.pem   # see section 6
export ALLOWED_OVERRIDERS=your-github-login            # who may override a block
./infra/deploy.sh                 # resource group, ACR, Log Analytics, App Insights, Container Apps env,
                                  # Azure OpenAI (+chat, +embed), AI Search, Cosmos DB, Storage, Key Vault,
                                  # managed identity + roles, secrets, 9 images (az acr build), 9 container apps
./infra/deploy.sh apps            # later: rebuild images (tag = git sha) and roll out
RG=rg-codeguardian-test ./infra/deploy.sh    # repeat in a new resource group
./infra/teardown.sh stop          # after the demo: scale to zero   (delete: remove the resource group)
```

Model names and versions depend on your quota and region: override `CHAT_MODEL`, `CHAT_MODEL_VERSION`,
`EMBED_MODEL`, `MODEL_SKU` (default `GlobalStandard`) and `LOC` (default `centralindia`).

Then run the ingest from your machine (section 3) so the deployed agents have the knowledge index.

**Scaling note.** The orchestrator runs scans as background tasks and keeps LangGraph checkpoints in SQLite,
so it is deployed with 1 replica (agents scale 1-5 on HTTP concurrency). To scale the orchestrator out, move
checkpoints to a shared store (a Postgres checkpointer on Azure Database for PostgreSQL) and the work queue
to Azure Service Bus.

## 6. PR gate: GitHub App and branch protection

1. Push `evaluation/seeded_repo` to a **new GitHub repository** you own (e.g. `codeguardian-seeded`):
   ```bash
   cp -r evaluation/seeded_repo ../codeguardian-seeded && cd ../codeguardian-seeded
   git init -b main && git add . && git commit -m "seeded test repo" && gh repo create codeguardian-seeded --private --source . --push
   ```
2. GitHub → Settings → Developer settings → **GitHub Apps → New GitHub App**
   - Webhook URL: `https://<orchestrator-fqdn>/webhooks/github`; Webhook secret: the value of
     `az keyvault secret show --vault-name <kv> -n webhook-secret --query value -o tsv`
   - Repository permissions: **Pull requests: Read & write**, **Checks: Read & write**, **Contents: Read-only**
   - Subscribe to events: **Pull request**
   - Generate a private key (`.pem`), note the App ID; install the App on the test repository.
3. Re-run `GITHUB_APP_ID=... GITHUB_APP_KEY_FILE=... ./infra/deploy.sh secrets apps` to store the key in Key Vault.
   (Quick alternative for testing: a fine-grained PAT with the same permissions as `GITHUB_TOKEN=...`; note a PAT
   cannot approve its own PRs, so the review falls back to a comment.)
4. Test repository → Settings → Branches → **Add branch protection rule** for `main`: *Require status checks to
   pass* → select **CodeGuardian AI**; *Require a pull request before merging*.
5. Create the 10 test PRs and score them:
   ```bash
   python evaluation/pr_scenarios/create_test_prs.py --repo-dir ../codeguardian-seeded
   python evaluation/pr_scenarios/check_pr_results.py --repo <you>/codeguardian-seeded
   ```
6. Override a blocked PR (human-in-the-loop, stored in Cosmos DB `overrides`):
   ```bash
   curl -X POST https://<fqdn>/scans/<scan_id>/override -H "x-api-key: <api-key>" -H "content-type: application/json" \
        -d '{"user": "your-github-login", "reason": "Hotfix approved by security lead, ticket SEC-42"}'
   ```

## 7. Foundry Agent Service and Microsoft Agent Framework

**Report Validation Agent as a service (Phase 11A).** Create a Foundry project in the Azure AI Foundry portal
with a model deployment, then:

```bash
pip install azure-ai-projects azure-ai-agents
export FOUNDRY_PROJECT_ENDPOINT="https://<resource>.services.ai.azure.com/api/projects/<project>"
python infra/foundry/create_report_validator_agent.py      # prints FOUNDRY_AGENT_ID
REPORT_VALIDATOR_MODE=foundry FOUNDRY_AGENT_ID=<id> FOUNDRY_PROJECT_ENDPOINT=... ./infra/deploy.sh apps
```

Give the managed identity the **Azure AI User** role on the Foundry project. Test the agent in the Foundry
playground with `evaluation/sample_reports/report.json` and with a corrupted copy, and enable tracing in the
portal. CodeGuardian keeps its plain-Python mechanical checks in front of the managed agent, so a model
opinion can never approve a report with a fake path or wrong count.

**Microsoft Agent Framework track (Phase 11B).** `services/pr_gate_agent/maf_agent.py` (PR Gate as an MAF
agent with github-mcp tools and the policy as a function tool) and `maf_workflow.py` (sequential and
concurrent workflows). `pip install agent-framework --pre`, then follow the file headers. Comparison:
[docs/langgraph_vs_maf.md](docs/langgraph_vs_maf.md).

## 8. Evaluation

| Check | Command | Current result (offline, no LLM) |
|---|---|---|
| Unit / tool / agent / workflow / security tests | `pytest` | 55 passed |
| RAG retrieval (Phase 4) | `python -m rag.eval_retrieval` | 10/10 relevant (local BM25) |
| Seeded repo precision / recall | `python -m evaluation.evaluate` | recall 0.875, vuln recall 1.0, precision 1.0 |
| Prompt and retrieval comparison | `python -m evaluation.evaluate --experiment` | run with Azure OpenAI |
| 10-PR decision accuracy | `pytest -k scenarios` (offline) / `check_pr_results.py` (live) | 10/10 offline |
| Corrupted report caught, graph loops once then fails closed | `python -m services.orchestrator.cli scan evaluation/seeded_repo --force-report-defect` | 2 attempts, failed safely |
| Prompt-injection resilience | `pytest -k prompt_injection` and scenario `prompt-injection` | still BLOCK |

The three seeded defects missed offline (a None dereference, an off-by-one and duplicated code) are logic
bugs that static analysers cannot see; they are what the LLM layer is for. Run the evaluation again with
Azure OpenAI configured and record both rows in `evaluation/results/evaluation_sheet.md`.

## 9. API reference

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/scans` | `x-api-key` | Start a full scan `{"repo": "<git url>", "ref": "main"}` → `scan_id` |
| GET | `/scans/{id}` | `x-api-key` | Status, decision, counts, tokens, report link |
| GET | `/scans/{id}/report.{html,pdf,json}` | `x-api-key` or signed `?token=` | Report |
| POST | `/scans/{id}/override` | `x-api-key` + `ALLOWED_OVERRIDERS` | Resume a blocked PR with a recorded decision |
| POST | `/feedback` | `x-api-key` | `{"repository","fingerprint","decision":"false_positive|accepted_risk|fixed","user","reason"}` |
| POST | `/webhooks/github` | HMAC `X-Hub-Signature-256` | PR gate |
| GET | `/health` | none | Health probe |
| GET | `/dashboard/status`, `/dashboard/tools`, `/dashboard/scans` | `x-api-key` | Dashboard: live health, MCP tool catalogue, recent runs |
| POST | `/dashboard/pr-simulations` | `x-api-key` | Run a PR scenario through the real workflow with a GitHub stand-in (local only) |
| GET | `/ui` | none (data calls use `x-api-key`) | React dashboard |

Every agent also serves `/.well-known/agent-card.json` and `POST /a2a` (JSON-RPC `message/send`, `tasks/get`).

## 10. Configuration

All keys are listed in [.env.example](.env.example) (Appendix B of the project guide). Empty Azure endpoints
select local fallbacks; empty `*_MCP_URL` / `*_A2A_URL` select in-process calls. Limits: `MAX_FILES`,
`MAX_LLM_FILES`, `MAX_TOKENS_PER_FILE`, `MAX_TOKENS_PER_SCAN`, `MAX_FILE_BYTES`, `SCAN_TIMEOUT_SECONDS`,
`MAX_REPORT_RETRIES`. Experiments: `PROMPT_VERSION` (v1|v2), `RAG_ENABLED`, `RAG_TOP_K`.

## 11. Security design

* Repository content is **untrusted data**: prompts fence it, a deterministic guard flags AI-directed
  instructions, and the gate decision is code (`common/gate_policy.py`), not model output.
* The LLM cannot invent locations: every LLM finding is checked against the file, the Code Validation Agent
  rejects missing evidence, and the Report Validation Agent re-checks paths, line ranges, snippets and counts in Python.
* The validator cannot talk away a critical vulnerability found by a deterministic analyser: it can lower it
  at most to major, so it still blocks.
* Fail closed: timeouts, agent failures and report-validation failures produce a failing check.
* Secretless: managed identity for every Azure service; Key Vault references for the webhook secret, the A2A
  signing secret, the API key and GitHub credentials; secrets are masked in evidence, messages and logs.
* Least privilege: read-only clone token in repo-mcp, GitHub write scope only in github-mcp, internal-only
  ingress for agents and MCP servers, signed short-lived A2A tokens, non-root containers.
* Scanned code is never executed; analysers run in their own container (pip-audit runs with `--no-deps --disable-pip`,
  so no package is installed or built). Files on the deny-list (`*.env`, keys, `*secrets*.json`, customer data) are never read for the model.
* Cost and loop limits: per-scan token budget, `MAX_FILES`, `MAX_LLM_FILES`, `MAX_TOKENS_PER_FILE`, `MAX_TOOL_CALLS`,
  `MAX_FILE_BYTES`, `SCAN_TIMEOUT_SECONDS`, at most 2 report rebuilds, scale limits, and an Azure budget alert.
* Grounding: every finding with a CWE carries knowledge-base citations (OWASP, CWE, org standards), including
  findings from the static analysers; LLM answers keep the sources they cited.
* Over-reliance controls: branch protection, recorded override, fail closed, and periodic human sampling of approved PRs:
  `python -m services.orchestrator.cli sample --n 5`.
* CI (`.github/workflows/ci.yml`): ruff, pytest, Gitleaks, dashboard build, Trivy scan of Dockerfiles and images.
  Optional: `./infra/deploy.sh defender` enables Microsoft Defender for Containers on ACR (paid).

## 12. Troubleshooting

See section 12 of the project guide. Additional notes:

| Symptom | Fix |
|---|---|
| `No module named 'mcp.server.fastmcp'` | You have MCP SDK 2.x; this project pins `mcp<2` |
| Review shows as a comment, not an approval | A PAT cannot approve its own PR; use the GitHub App |
| 403 from AI Search / Cosmos with `az login` | Role assignments take a few minutes; re-run `./infra/deploy.sh roles` |
| Foundry MCP tool cannot reach repo-mcp | repo-mcp is internal; skip the MCP tool (Python checks already cover paths and lines) or expose it temporarily with IP restrictions |
| Webhook 401 | The App's webhook secret must equal Key Vault `webhook-secret`; the signature is computed over the raw body |
