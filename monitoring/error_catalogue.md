# Error catalogue

Every failure is logged with an `error_code` (see `common/errors.py`) and counted in `cg_errors_total`.
Find them in Grafana **5. Errors and Logs** (*Errors by code*, *Failed scans*) or in Kibana
(saved search *CodeGuardian: errors and critical logs*, or the query `error_code:<CODE>`).

| Code | Meaning | Likely cause | Action |
|---|---|---|---|
| `LLM_RATE_LIMIT` | Azure OpenAI answered 429 | Deployment capacity too low, too many parallel calls | Lower `LLM_CONCURRENCY`, raise capacity; calls already back off and retry |
| `LLM_TIMEOUT` | A model call took too long | Model overloaded, very large file | Retry; lower `MAX_TOKENS_PER_FILE` |
| `LLM_CONTENT_FILTER` | The content filter blocked a prompt | Code text tripped the filter | Not retried; review the file, adjust the filter policy |
| `LLM_ERROR` | Any other model failure, or a malformed answer | Wrong API version, broken JSON from the model | Check *LLM Usage and Cost*; retries are counted in `cg_retries_total` |
| `CONFIG_ERROR` | A setting is missing or wrong | Wrong `CHAT_DEPLOYMENT`, missing secret | Fix the setting, restart the service (drill scenario 2) |
| `TOOL_ERROR` | An MCP tool failed or its server is unreachable | analysis-mcp stopped, analyser crashed | Start the server, re-run the scan (drill scenario 1) |
| `TOOL_TIMEOUT` | An MCP tool call timed out | Very large repository, slow analyser | Re-run; raise the tool timeout if it recurs |
| `A2A_UNREACHABLE` | An agent did not answer after one retry | Agent container down or restarting | Check *Platform Health*, start the agent; PRs fail closed meanwhile |
| `A2A_AUTH` | An internal token was rejected | `INTERNAL_AUTH_SECRET` differs between services | Use the same secret everywhere |
| `GITHUB_API_ERROR` | GitHub refused or failed a call | Rate limit, missing App permission | Check the App permissions; re-run the PR check |
| `WEBHOOK_BAD_SIGNATURE` | A webhook failed HMAC verification | Wrong secret, or a forged request | Security event: compare GitHub delivery history; rotate the secret if tampering is suspected (drill scenario 3) |
| `VALIDATION_FAILED` | The report still had defects after the allowed rebuilds | Report generator bug, injected fault | Read *Report checks* on the scan page; fix and re-run |
| `SCAN_TIMEOUT` | The scan exceeded `SCAN_TIMEOUT_SECONDS` | Large repository, slow model, time budget too low | Restore or raise the budget (drill scenario 4); PRs fail closed |
| `BUDGET_EXCEEDED` | The scan used its token budget | Very large repository, loop | Lower file limits; check *Tokens per scan* |
| `RUN_ABANDONED` | The orchestrator restarted during a scan | Deployment or crash | The run was failed closed automatically; re-run it |
| `NOTIFY_FAILED` | A Slack message was not delivered | Wrong or revoked `SLACK_WEBHOOK_URL`, no internet access | Run `python check.py slack`; scans and PR decisions are not affected |
| `UNKNOWN` | Not classified | New failure type | Read the exception in Kibana, then add a pattern to `common/errors.py` |
