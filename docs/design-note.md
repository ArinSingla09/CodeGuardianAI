# Design note

## The main choice: evidence first, model second

Analysers propose findings, and the model adds to them and questions them. The model never has the last word on whether code may merge. This keeps decisions repeatable and limits what a hostile pull request can achieve by writing text at the reviewer.

| Question | Who answers it |
|---|---|
| What might be wrong? | Semgrep, Bandit, Ruff, gitleaks, pip-audit and AST checks, plus model review of the riskiest files |
| Is it real? | Rules that can prove a finding wrong, then the model |
| Is the report correct? | Code for paths, lines, evidence and counts. The model only for explanations and fixes |
| May it merge? | A fixed policy in code |

## Services

Each agent is its own container with an A2A endpoint and an agent card. Tools sit behind three MCP servers, so an agent never holds a GitHub key or runs an analyser itself. Every internal call carries a short-lived token made for one caller and one receiver.

analysis-mcp works on its own copy of the code, fetched through repo-mcp. This avoids a shared disk between container apps. repo-mcp therefore runs as one replica.

## State

LangGraph checkpoints go to the same store as runs and findings, so a blocked pull request can wait for a person for days and survive a restart. Findings have a fingerprint made from the file, the weakness and the code text. Line numbers are left out, so moving code does not make an old finding look new.

## Failure behaviour

| What fails | Result |
|---|---|
| An agent does not answer | One retry, then a failing check |
| An analyser fails on a pull request | Failing check |
| An analyser fails on a full scan | The report lists what did not run, and old findings are not marked fixed |
| The report has defects | Rebuilt up to twice, then the scan fails |
| The gate agent is down | The orchestrator writes the failing check itself |
| The orchestrator restarts during a scan | The scan is found later and closed as failed |

## Threats considered

- **Text that instructs the model.** Repository text is fenced as untrusted data. The model cannot dismiss an analyser's critical or major finding without quoting the code that makes it safe, and not at all in a file that contains such text. A test runs a model that calls every finding false; the pull requests with analyser evidence are still blocked.
- **Scanner opt-out comments.** `nosec`, `noqa`, `nosemgrep` and `gitleaks:allow` are ignored, because a pull request could use them to hide its own problem.
- **Secrets in reports.** Secrets are masked inside analysis-mcp, before they reach a model, log or report.
- **Forged webhooks and replays.** Signatures are checked on the raw body, and each delivery is accepted once.
- **Unsafe repositories.** Code is never executed, dependencies are never installed, paths cannot leave the workspace, and clones come only from allowed hosts.

## Accepted trade-offs

- Reports are limited to what can be proven against the code, so some true observations are withheld.
- A plain word used as a key in test code is reported as minor. A real secret that is only letters, in a test file, would therefore not block.
- Only the files with the highest risk score get model review, to control cost.
- Internal tokens use one shared secret. Separate keys per service would limit the damage of a leak.
