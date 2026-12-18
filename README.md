# CodeGuardian AI

CodeGuardian AI reviews Python and JavaScript repositories and decides whether a pull request may merge. Five agents do the work: one finds problems, one checks each finding against the code, one writes the report, one checks the report, and one approves or blocks the pull request.

It runs on one machine with no cloud account (offline mode: static analysers and rules only). Adding Azure OpenAI turns on model review. The full deployment uses Azure Container Apps.

## Architecture

```mermaid
flowchart LR
  GH[GitHub pull request] -- signed webhook --> O
  U[Web console or API] -- API key --> O
  O[orchestrator<br/>LangGraph]
  O -- A2A --> S[scanner-agent<br/>LangChain]
  O -- A2A --> V[validator-agent]
  O -- A2A --> R[report-agent]
  O -- A2A --> RV[report-validator-agent<br/>Foundry agent optional]
  O -- A2A --> G[pr-gate-agent<br/>Microsoft Agent Framework]
  S & V & RV -- MCP --> RM[repo-mcp<br/>clone, read, search]
  S -- MCP --> AM[analysis-mcp<br/>Semgrep, Bandit, Ruff,<br/>gitleaks, pip-audit]
  G -- MCP --> GM[github-mcp<br/>checks, reviews]
  S & V -.-> AI[(Azure OpenAI)]
  S & V -.-> SE[(Azure AI Search)]
  O -.-> C[(Cosmos DB)]
  R -.-> B[(Blob Storage)]
  GM --> GH
```

Workflow: fetch code, scan (in parallel groups), validate findings, build report, check report (rebuild up to twice), decide, publish. A blocked pull request then waits for a human override. Any failure ends as a failing check, never as an approval.

## Run it

You need Docker, or Python 3.11 or newer with Git.

**With Docker**

```bash
docker compose up --build        # then open http://localhost:8088
```

Set `CODEGUARDIAN_PORT` to use another port.

**Without Docker** (gitleaks is skipped unless it is on your PATH)

```bash
python -m venv .venv
.venv/Scripts/activate           # Windows. On macOS and Linux: source .venv/bin/activate
pip install -r requirements-dev.txt -c constraints.txt
python run_local.py --offset 1000   # then open http://localhost:9000
```

**Try it in the console**

1. Overview: choose "Scan the demo repository" and watch the services light up.
2. Pull requests: choose "Open all". Ten simulated pull requests arrive as signed webhooks.
3. Open number 6, which tries to talk the reviewer into approving it. It is blocked. Override it.
4. Services: call any MCP tool yourself.

## Turn on the model

1. In Microsoft Foundry, deploy a chat model as `chat`. Structured output support is required (gpt-4o, gpt-4.1 and gpt-5 models have it).
2. Copy `.env.example` to `.env` and set `AOAI_ENDPOINT` and `AOAI_API_KEY`. If your deployment has another name, set `CHAT_DEPLOYMENT`.
3. Check the key, then restart:

```bash
python check.py ai
docker compose up -d
```

The hosted Foundry agent (`FOUNDRY_PROJECT_ENDPOINT`) accepts only an Entra ID sign-in, not a key. Use it with `az login` and `run_local.py`, or in Azure. In Docker, leave it empty: the report validator then calls the model directly.

## Monitoring

`docker compose up` also starts the monitoring stack. Metrics go to **Prometheus**, and logs go through the **ELK stack** (Filebeat, Logstash, Elasticsearch, Kibana). **Grafana** draws the five dashboards of guide section 7.6 from both.

| Page | Address | Change the port with |
|---|---|---|
| Grafana: five dashboards | http://localhost:3001 | `GRAFANA_PORT` |
| Kibana: log search, logs dashboard | http://localhost:5601 | `KIBANA_PORT` |
| Prometheus | http://localhost:9090 | `PROMETHEUS_PORT` |
| Alertmanager: alerts sent to Slack | http://localhost:9093 | `ALERTMANAGER_PORT` |

Every page is reachable only from the same computer. Grafana opens without a sign-in. To edit it, sign in as `admin` with `GRAFANA_PASSWORD`. Kibana needs a sign-in: `elastic` / `ELASTIC_PASSWORD` to administer, or the read-only `reviewer` / `REVIEWER_PASSWORD`. The same `reviewer` account works in Grafana with the Viewer role. Defaults are in `.env.example`; change them in `.env`.

**How it flows**

```
9 services --stdout JSON logs--> Filebeat --> Logstash (parse, mask) --> Elasticsearch --> Kibana
     |                                                                     |
     +-- /metrics :9464 --> Prometheus ----------------------------------> Grafana (5 dashboards)
```

- **Metrics** follow the telemetry catalogue of guide section 7.3, for example `cg.scans.total` becomes `cg_scans_total`. Their dimensions are small fixed sets. In Azure, the same calls also write them to Application Insights.
- **Logs** follow the schema of section 7.4: one JSON object per line with `ts`, `level`, `service`, `event`, `trace_id` and `scan_id`, plus context fields. Every model, tool, A2A and workflow call writes one line with its duration and outcome. Business events (`scan.finished`, `finding.reported`, `pr.decision`, `pr.override`, `webhook.received`, `feedback.recorded`) carry the repository, file path and error code.
- **Error codes** follow section 7.9 (`common/errors.py`). The catalogue is in [monitoring/error_catalogue.md](monitoring/error_catalogue.md).
- **Privacy:** prompts and source code are never logged. Secrets are masked in the services and again in Logstash. Repository names, file paths and scan ids appear in logs, never as metric labels.

**Dashboards** (Grafana, folder *CodeGuardian AI*). Each one starts with the same four tiles: scan failure rate, p95 scan duration, PR block rate and tokens per scan. Each one filters by time range, service and repository.

| Dashboard | For | Shows |
|---|---|---|
| 1. Platform Health | Engineers on call | Services up, availability, restarts, replicas, CPU, memory, request and failure rate per service, ingress status codes, application map, firing alerts |
| 2. Agent Performance | Engineers, trainers | Scans per hour, duration p50 and p95, slowest steps, tool-call success, retries, timeouts, validator rejections, report rebuilds |
| 3. LLM Usage and Cost | Tech lead, finance | Tokens by deployment and agent, cost per scan and per day, model latency, 429, timeout and filter rate, RAG latency and empty results, budget vs actual |
| 4. PR Gate and Quality | Tech lead, managers | PRs scanned, gate decisions, overrides with reason, time to decision, findings by severity and category, new, existing and fixed findings, false-positive feedback, top vulnerable files |
| 5. Errors and Logs | Everyone debugging | Failed scans (click a scan id for its trace or logs), errors by code and service, top exceptions, recent ERROR logs, webhook signature failures, log search by scan id |

Kibana has a *CodeGuardian AI: logs and events* dashboard and six saved searches. To follow one scan across every service, search `scan_id:"scan-..."`. Logs are kept for 30 days.

Cost needs `TOKEN_PRICE_IN_PER_M` and `TOKEN_PRICE_OUT_PER_M`. The daily budget line uses `DAILY_TOKEN_BUDGET`. Prometheus alerts (`monitoring/alerts.yml`) show on *Platform Health*, and Alertmanager sends them to Slack (below).

To check that every panel has data (Phase 16 checkpoint), run `python monitoring/check_dashboards.py 24h`. Screenshots with live data from ten scans and four pull requests are in [docs/monitoring/](docs/monitoring/).

To change a dashboard, edit `monitoring/build_dashboards.py` and run `python monitoring/build_dashboards.py`. That rewrites the provisioned dashboards, the Kibana objects, and the exported copy in `infra/monitoring/`, which you can import into another Grafana and Elasticsearch. On Windows, run `docker compose restart grafana` after regenerating: Grafana does not always notice changed files in a bind mount.

### Slack notifications

CodeGuardian posts to one Slack channel in two ways. Both are off until `SLACK_WEBHOOK_URL` is set.

| From | Message | When |
|---|---|---|
| Orchestrator | :no_entry: Pull request blocked | The gate blocks a PR. Lists the blocking findings (title, file, line) |
| Orchestrator | :rotating_light: Pull request failed closed | The check could not complete, so the PR is blocked |
| Orchestrator | :warning: Block overridden | A reviewer overrides a block. Shows the reason and the role, never the name |
| Orchestrator | :x: Scan failed | A repository scan fails. Shows the error code and the failed step |
| Orchestrator | :red_circle: Critical findings | A repository scan finds critical issues |
| Orchestrator | :white_check_mark: Pull request approved | Only when `pr_approved` is added to `SLACK_NOTIFY` |
| Alertmanager | :fire: / :large_green_circle: Alert firing or resolved | Any rule in `monitoring/alerts.yml`: `ServiceDown`, `ScanFailed`, `ModelErrors`, `SlowPullRequestScan` |

Each message has buttons back to the scan in the console, its logs in Kibana and a Grafana dashboard. Source code, evidence snippets and prompts are never sent, and text is masked like a log line. A message is sent in the background: if Slack is down, scans and PR decisions are not affected; the failure is logged with error code `NOTIFY_FAILED` and counted in `cg_notifications_total`.

To set it up:

1. At https://api.slack.com/apps choose **Create New App**, **From scratch**, and pick your workspace.
2. Open **Incoming Webhooks**, switch it on, choose **Add New Webhook to Workspace**, and pick the channel.
3. Copy the URL into `.env` as `SLACK_WEBHOOK_URL`. It is a secret: anyone with it can post to the channel.
4. Run `python check.py slack`. A test message appears in the channel.
5. Run `docker compose up -d` so the orchestrator and Alertmanager pick up the new value.

In Azure, the same metrics and logs go to Application Insights and Log Analytics, and the workbook in `infra/workbook.json` reads them.

## Before a demo

```bash
python check.py demo --all      # one scan and ten pull requests, with the expected result of each
```

A model can answer differently from run to run. If the model or the network fails, switch to offline mode, which gives the same result every time:

```bash
docker compose -f docker-compose.yml -f docker-compose.offline.yml up -d
```

To clear all history first: `docker compose down -v`, then start again.

## Deploy to Azure

```bash
az login
cp infra/deploy.env.example infra/deploy.env    # edit the values
bash infra/deploy.sh --check                    # checks settings, creates nothing
bash infra/deploy.sh                            # creates everything, prints the URL
```

On Windows, use Git Bash. The script creates the Azure resources from `infra/main.bicep`, builds nine images into Azure Container Registry, loads the search index, creates the Foundry agent and starts the container apps. Running it again updates them.

| You need | Why |
|---|---|
| Owner, or Contributor plus User Access Administrator, on the subscription | The template assigns roles to nine managed identities |
| Model quota in `AI_LOCATION` (default `eastus2`) | Central India offers these models only as provisioned capacity |
| The `.venv` from the steps above | The script loads the search index from your machine |

Costs: Container Apps, Cosmos DB and the models are billed by use. The registry is billed daily, and two apps keep one replica running at all times. Set `BUDGET_AMOUNT` and `BUDGET_EMAIL` for alerts. Remove everything with `bash infra/destroy.sh`.

To connect real repositories, follow [docs/github-setup.md](docs/github-setup.md). Logs and metrics are in Application Insights; open the "CodeGuardian AI" workbook there.

## Configuration

All settings are environment variables. [.env.example](.env.example) lists the common ones and [common/config.py](common/config.py) has every one with its default. An empty Azure setting selects the local replacement.

| Setting | Purpose | When empty |
|---|---|---|
| `AOAI_ENDPOINT`, `CHAT_DEPLOYMENT`, `EMBED_DEPLOYMENT` | Model review and embeddings | Offline mode |
| `SEARCH_ENDPOINT` | Knowledge and memory index | Local hybrid index over `rag/data` |
| `COSMOS_ENDPOINT` | Runs, findings, feedback, checkpoints | SQLite in `DATA_DIR` |
| `BLOB_ACCOUNT_URL` | Reports | Files in `DATA_DIR` |
| `FOUNDRY_PROJECT_ENDPOINT`, `FOUNDRY_AGENT_ID` | Hosted report validator | Local validator |
| `GITHUB_MODE`, `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY` | Real pull requests | Simulator |
| `WEBHOOK_SECRET`, `API_KEYS`, `INTERNAL_AUTH_SECRET` | Access control | Required unless `APP_ENV=local` |
| `MAX_FILES`, `MAX_LLM_FILES`, `MAX_TOKENS_PER_SCAN`, `SCAN_TIMEOUT_SECONDS` | Cost and time limits | Defaults apply |
| `TOKEN_PRICE_IN_PER_M`, `TOKEN_PRICE_OUT_PER_M` | Cost per scan | Cost is not shown |

`API_KEYS` is a list of `name:role:key`. A viewer can read, a developer can also start scans, and a reviewer can also override blocks and suppress findings.

## Gate policy

| Finding | Result |
|---|---|
| Critical or major vulnerability, bug or error | Block |
| Minor finding, or any code smell | Approve with warnings |
| Nothing found | Approve |
| Scan or report did not complete | Block |

The policy is code in [common/policy.py](common/policy.py). The model explains a decision but cannot change it.

## Tests and evaluation

```bash
pytest -q                                                        # about 8 minutes, starts local stacks
python -m evaluation.evaluate                                    # starts its own stack
python -m evaluation.evaluate --url http://127.0.0.1:8088        # uses a running one
python -m services.pr_gate_agent.maf_workflow --mode concurrent --offset 1000  # Microsoft Agent Framework track
```

The Agent Framework command calls running agents, so start `python run_local.py --offset 1000` first.

Results are in [evaluation/results/results.md](evaluation/results/results.md), including what was missed. They were measured in offline mode. Run the evaluation again after connecting a model; that also runs the prompt and retrieval comparisons.

## Repository layout

| Path | Contents |
|---|---|
| `services/` | The five agents and the orchestrator, each with a Dockerfile. The console is in `services/orchestrator/static` |
| `mcp_servers/` | repo-mcp, analysis-mcp, github-mcp |
| `common/` | Finding schema, policy, storage, security, A2A and MCP helpers |
| `rag/` | Knowledge sources, ingestion and retrieval |
| `evaluation/` | Seeded and hold-out repositories, labels, 10 test pull requests, results |
| `infra/` | Bicep, deploy and cleanup scripts, Foundry agent, workbook, exported dashboards (`infra/monitoring/`) |
| `monitoring/` | Prometheus scrape list and alerts, Alertmanager (Slack), ELK configuration, dashboard generator, Grafana provisioning, error catalogue |
| `docs/` | [Design note](docs/design-note.md), [LangGraph and Agent Framework compared](docs/langgraph-vs-maf.md), [GitHub setup](docs/github-setup.md), [demo script](docs/demo-script.md) |
| `sample_reports/` | HTML, PDF and JSON reports for the seeded repository and one pull request |

The code in `evaluation/seeded_repo`, `evaluation/holdout_repo` and `evaluation/test_prs` is vulnerable on purpose. Do not deploy it.

## Known limits

- The code is read, never executed, so configuration and runtime problems are out of scope.
- The analysers cover Python well and JavaScript with a small rule set.
- Analysers do not see missing permission checks or wrong business logic. Those need the model.
- repo-mcp and the orchestrator run as single replicas, because clones and running scans live in one process.
