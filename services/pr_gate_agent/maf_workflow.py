"""Phase 11B: MAF workflows chaining Scanner -> Validator -> PR Gate.

* ``sequential``: scan -> validate -> decide (same order as the LangGraph graph)
* ``concurrent``: security scan and quality scan run in parallel, then merge

Each step is an MAF executor that calls the existing agent handlers (in-process
or over A2A via ``common.a2a.send_task``), so the comparison with LangGraph is
about orchestration only.

    pip install agent-framework --pre
    python -m services.pr_gate_agent.maf_workflow --repo evaluation/seeded_repo --mode sequential

API names follow the MAF workflow samples (``WorkflowBuilder``, ``Executor``,
``handler``, ``WorkflowContext``); confirm them against the version you install.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time

from common.a2a import send_task
from common.mcp_client import call_tool


async def _prepare(repo: str) -> dict:
    cloned = await call_tool("repo", "clone_repo", {"repo_url": repo, "ref": "main", "repo_id": f"maf{int(time.time())}"})
    return {"repo_id": cloned["repo_id"], "repo_url": repo, "ref": "main", "repository": repo}


def build_workflow(mode: str):
    from agent_framework import Executor, WorkflowBuilder, WorkflowContext, handler

    class Scan(Executor):
        def __init__(self, id: str, kind: str = "all"):
            super().__init__(id=id)
            self.kind = kind

        @handler
        async def run(self, ctx_in: dict, ctx: WorkflowContext[dict]) -> None:
            out = await send_task("scanner", "scan_files", {**ctx_in, "use_llm": self.kind != "quality"})
            findings = out["candidate_findings"]
            if self.kind == "security":
                findings = [f for f in findings if f["category"] == "vulnerability"]
            elif self.kind == "quality":
                findings = [f for f in findings if f["category"] != "vulnerability"]
            await ctx.send_message({**ctx_in, "candidate_findings": findings})

    class Merge(Executor):
        @handler
        async def run(self, parts: list[dict], ctx: WorkflowContext[dict]) -> None:
            base = dict(parts[0])
            base["candidate_findings"] = [f for p in parts for f in p["candidate_findings"]]
            await ctx.send_message(base)

    class Validate(Executor):
        @handler
        async def run(self, ctx_in: dict, ctx: WorkflowContext[dict]) -> None:
            out = await send_task("validator", "validate_findings", ctx_in)
            await ctx.send_message({**ctx_in, "validated_findings": out["validated"]})

    class Gate(Executor):
        @handler
        async def run(self, ctx_in: dict, ctx: WorkflowContext[dict]) -> None:
            decision = await send_task("pr_gate", "decide_pr", {"validated_findings": ctx_in["validated_findings"]})
            await ctx.yield_output(decision)

    validate, gate = Validate(id="validate"), Gate(id="gate")
    if mode == "sequential":
        scan = Scan(id="scan")
        return (WorkflowBuilder().set_start_executor(scan)
                .add_edge(scan, validate).add_edge(validate, gate).build())
    sec, qual, merge = Scan(id="security", kind="security"), Scan(id="quality", kind="quality"), Merge(id="merge")
    start = _fanout_cls()(id="fanout")
    return (WorkflowBuilder().set_start_executor(start)
            .add_fan_out_edges(start, [sec, qual]).add_fan_in_edges([sec, qual], merge)
            .add_edge(merge, validate).add_edge(validate, gate).build())


def _fanout_cls():
    from agent_framework import Executor, WorkflowContext, handler

    class Fanout(Executor):
        @handler
        async def run(self, ctx_in: dict, ctx: WorkflowContext[dict]) -> None:
            await ctx.send_message(ctx_in)

    return Fanout


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--mode", choices=["sequential", "concurrent"], default="sequential")
    args = ap.parse_args()
    start = time.time()
    wf = build_workflow(args.mode)
    events = await wf.run(await _prepare(args.repo))
    outputs = events.get_outputs() if hasattr(events, "get_outputs") else events
    print(json.dumps(outputs, indent=2, default=str))
    print(f"MAF {args.mode} workflow finished in {time.time() - start:.1f}s")


if __name__ == "__main__":
    asyncio.run(main())
