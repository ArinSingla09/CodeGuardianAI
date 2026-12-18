"""Phase 14: the same review pipeline orchestrated by Microsoft Agent Framework.

    python -m services.pr_gate_agent.maf_workflow --mode sequential
    python -m services.pr_gate_agent.maf_workflow --mode concurrent

It calls the running agents over A2A, so start the stack first (python run_local.py).
Nothing is published to GitHub. docs/langgraph-vs-maf.md compares it with the LangGraph version.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from dataclasses import dataclass, field, replace
from typing import Never

from agent_framework import Executor, WorkflowBuilder, WorkflowContext, handler

from common import tracing
from common.a2a import call_agent
from common.config import settings
from common.mcp_client import mcp_session

CALLER = "maf-track"
CODE = (".py", ".js", ".ts", ".jsx", ".tsx", ".txt", ".html")
SECURITY = ["run_semgrep", "run_bandit", "run_secret_scan", "run_dependency_audit"]
QUALITY = ["run_linter", "run_bug_checks"]


@dataclass
class Review:
    repo: str
    workspace: str
    files: list[str]
    findings: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class Start(Executor):
    @handler
    async def run(self, r: Review, ctx: WorkflowContext[Review]) -> None:
        await ctx.send_message(r)


class Scan(Executor):
    """Calls the scanner agent, for all analysers or for one part of them."""

    def __init__(self, id: str, tools: list[str] | None = None):
        super().__init__(id=id)
        self.tools = tools

    @handler
    async def run(self, r: Review, ctx: WorkflowContext[Review]) -> None:
        out = await call_agent(CALLER, "scanner-agent", settings().SCANNER_A2A_URL, "scan_files", {
            "workspace": r.workspace, "files": r.files, "tools": self.tools,
            "options": {"use_llm": self.tools != QUALITY}})  # one branch is enough for the model review
        await ctx.send_message(replace(r, findings=out["findings"], errors=out["errors"]))


class Merge(Executor):
    """Fan-in: waits for every branch, then removes findings reported by more than one."""

    @handler
    async def run(self, parts: list[Review], ctx: WorkflowContext[Review]) -> None:
        unique = {f["fingerprint"] or f["id"]: f for p in parts for f in p.findings}
        await ctx.send_message(replace(parts[0], findings=list(unique.values()), errors=sum((p.errors for p in parts), [])))


class Validate(Executor):
    @handler
    async def run(self, r: Review, ctx: WorkflowContext[Review]) -> None:
        out = await call_agent(CALLER, "validator-agent", settings().VALIDATOR_A2A_URL, "validate_findings", {
            "workspace": r.workspace, "repository": r.repo, "findings": r.findings, "options": {}})
        await ctx.send_message(replace(r, findings=out["validated"], errors=r.errors + out["errors"]))


class Gate(Executor):
    @handler
    async def run(self, r: Review, ctx: WorkflowContext[Never, dict]) -> None:
        gate = await call_agent(CALLER, "pr-gate-agent", settings().PRGATE_A2A_URL, "decide_pr", {
            "findings": r.findings, "scan_ok": not r.errors, "report_ok": True, "error": "; ".join(r.errors)})
        await ctx.yield_output({"decision": gate["decision"], "findings": len(r.findings), "reasons": gate["reasons"]})


def build(mode: str):
    start, validate, gate = Start(id="start"), Validate(id="validate"), Gate(id="gate")
    b = WorkflowBuilder(start_executor=start, output_from=[gate])
    if mode == "sequential":
        b.add_chain([start, Scan("scan"), validate, gate])
    else:
        sec, qual, merge = Scan("security", SECURITY), Scan("quality", QUALITY), Merge(id="merge")
        b.add_fan_out_edges(start, [sec, qual]).add_fan_in_edges([sec, qual], merge).add_chain([merge, validate, gate])
    return b.build()


async def review(repo: str, ref: str, mode: str) -> dict:
    tracing.begin(f"maf-{int(time.time())}")
    async with mcp_session(CALLER, "repo-mcp") as m:
        ws = (await m("clone_repo", repo=repo, ref=ref))["workspace"]
        try:
            files = [f["path"] for f in await m("list_files", repo=ws) if f["path"].endswith(CODE) and not f["binary"]]
            t = time.perf_counter()
            result = await build(mode).run(Review(repo, ws, files))
            return {"mode": mode, "seconds": round(time.perf_counter() - t, 1), **result.get_outputs()[0]}
        finally:
            await m("release_repo", repo=ws)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Review a repository with a MAF workflow")
    ap.add_argument("--repo", default="demo/seeded-repo")
    ap.add_argument("--ref", default="main")
    ap.add_argument("--mode", choices=["sequential", "concurrent"], default="sequential")
    ap.add_argument("--offset", type=int, help="port offset that run_local.py was started with")
    a = ap.parse_args()
    if a.offset is not None:
        from run_local import Stack

        os.environ.update(Stack(a.offset).env)
        settings.cache_clear()
    print(json.dumps(asyncio.run(review(a.repo, a.ref, a.mode)), indent=2))
