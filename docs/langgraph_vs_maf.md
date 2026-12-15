# LangGraph versus Microsoft Agent Framework: one-page comparison

Both implementations call the **same agent handlers** (scanner, validator, PR gate) over A2A, so the
comparison is about orchestration only. LangGraph: `services/orchestrator/graph.py`. MAF:
`services/pr_gate_agent/maf_workflow.py` and `maf_agent.py`.

*Measured lines are from this repository. Fill in the [bracketed] observations after running the MAF track.*

| Dimension | LangGraph (production path) | Microsoft Agent Framework (track) |
|---|---|---|
| Lines of code | 426 for the full workflow: 9 nodes, fan-out, retries, fail-closed, human review, run summary | 107 for scan → validate → gate (sequential + concurrent variants); 70 for the PR Gate agent. No retry, report or human-review path yet |
| Workflow model | Typed state graph; conditional edges; `Send` for map-reduce fan-out with an `operator.add` reducer | Executors linked by edges; fan-out and fan-in edges for the concurrent variant; messages carry the state |
| State handling | One `ScanState` TypedDict, merged by reducers and visible to every node, checkpointed after each step | State travels in the messages between executors (or shared state); [note how this felt for large finding lists] |
| Human-in-the-loop | `interrupt()` in `human_review`, resumed later with `Command(resume=...)` from `POST /scans/{id}/override`, even after a restart | Request/response (human input) executors; [record how resuming a paused workflow works in your version] |
| Checkpointing | Built in: SQLite, Postgres and memory savers, one thread per scan or PR | Workflow checkpointing available; [record storage options] |
| Tools and protocols | MCP through our client (`common/mcp_client.py`); LangChain tools for RAG | Native MCP tool (`MCPStreamableHTTPTool`) and function tools; first-class Azure OpenAI / Foundry clients |
| Agent as a service | Self-hosted on Container Apps | Pairs naturally with Foundry Agent Service (the managed `report-validator` agent) |
| Observability | Our OpenTelemetry + JSON logs with a correlation id; LangSmith optional | Built-in OpenTelemetry spans for agents and workflows; Foundry portal tracing |
| Deployment | Any container; no platform coupling | Any container, or hosted agents in Foundry |
| Maturity | Stable 1.x APIs | Fast-moving (preview at time of writing); names changed between releases, so pin versions |

**Choice for CodeGuardian.** LangGraph stays the production orchestrator: the scan needs durable
checkpoints, a long-running interrupt for reviewer overrides, map-reduce fan-out and conditional retry
loops, and LangGraph expresses all of these directly with stable APIs. MAF is the better fit for
agent-centric pieces that live close to Azure: the PR Gate agent with native MCP tools, and the managed
Foundry agent. Its built-in tracing is a real advantage. [Add one sentence on developer experience from
your run.]
