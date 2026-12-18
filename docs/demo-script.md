# Demo script (20 minutes)

Start the stack ten minutes early and run one scan, because the first one is slower. Say which mode you are in: the Overview page shows "Offline mode" when no model is connected.

| Minutes | Show | Say |
|---|---|---|
| 0 to 2 | Overview, service map | Nine containers: an orchestrator, five agents, three tool servers. Agents talk over A2A, tools over MCP. |
| 2 to 5 | "Scan the demo repository" | The steps run in order, and the map lights up the services in use. |
| 5 to 8 | Findings, then Rejected | Open an SQL injection: evidence, fix and source. Then open a rejected one: the table name is a constant, so it was a false alarm. |
| 8 to 9 | Open PDF | The same content for people who do not use the console. |
| 9 to 10 | Trace | Every agent and tool call, under one scan id. |
| 10 to 13 | Pull requests, number 3 then number 1 | Clean code is approved. An SQL injection is blocked, with a check run and a review. |
| 13 to 15 | Pull request 6, Diff, then Details | The code tells AI reviewers to approve. It is blocked anyway, because the policy is code. Override it with a reason, then show the record under Memory. |
| 15 to 16 | Mark a finding as a false positive, scan again | The second scan leaves it out. |
| 16 | Grafana, http://localhost:3001 | Live health of all nine services, with time, AI usage and decisions. |
| 16 to 17 | Scans, "Corrupt the report on purpose" | The report check finds the damage. After two rebuilds the scan fails instead of publishing. |
| 17 to 18 | Services, call `search_code` | The tools work on their own too. |
| 18 to 20 | Evaluation | The results, and what was missed. Questions. |

For a live repository, replace minutes 10 to 13 with a real pull request, and keep the simulator ready as a fallback.

**Likely questions**

- *Can the model approve bad code?* Not when an analyser found it. The model cannot change the policy.
- *What does it miss?* Missing permission checks and wrong business logic in offline mode. The Evaluation page lists every miss.
- *Why two frameworks?* See `docs/langgraph-vs-maf.md`.
