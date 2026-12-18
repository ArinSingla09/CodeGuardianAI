# LangGraph and Microsoft Agent Framework compared

Both were used in this project. LangGraph runs the production workflow (`services/orchestrator/graph.py`). Microsoft Agent Framework (MAF) runs the PR gate agent, and also a second version of the scan, validate and decide path (`services/pr_gate_agent/maf_workflow.py`), in a sequential and a concurrent form.

**Recommendation:** keep LangGraph for the orchestrator, because the retry loop and the human override depend on its state handling. Use MAF for agents that sit close to Azure and Foundry, and for short workflows with typed steps. A2A lets the two work together, so this is a choice per service.

| Topic | LangGraph | MAF |
|---|---|---|
| Model | A shared state that nodes read and update | Executors that send typed messages along edges |
| Parallel work | `Send` creates as many branches as the data needs | Fan-out and fan-in edges between executors fixed at build time |
| Joining results | Reducers on state fields | A fan-in executor receives a list. The merge is your code |
| Loops | Conditional edges with a counter in the state | Possible with conditional edges. Not used here |
| Pause for a person | `interrupt` and `Command(resume)`. Used for overrides | Has request and response support. Not used here |
| Saved state | Checkpointer interface. Our Cosmos DB version is 110 lines | Has checkpoint storage. Not used here |
| Azure models | Through LangChain | Own client, works with Entra ID |
| What was easy | Routing on state, resuming after a restart | Small, typed steps that are simple to test alone |
| What was hard | Shared state needs care when branches write the same field | Data for later steps must travel in every message |

## Measured on the seeded repository

Both MAF forms gave the same decision (block) and the same 32 findings as LangGraph, in offline mode.

| Form | Run 1 | Run 2 |
|---|---|---|
| Sequential | 10.3 s | 7.7 s |
| Concurrent (security and quality branches) | 10.0 s | 10.2 s |

The concurrent form was not faster. The scanner agent already runs its analysers in parallel, so splitting them adds a second agent call and saves nothing. It would help if the branches were separate slow agents, for example two model reviewers. Two runs on one computer are too few to rank the frameworks by speed, so this comparison does not.
