"""Orchestrator Agent: LangGraph workflow (Phase 8) with A2A calls (Phase 9).

prepare_repo -> scan (fan-out per file group) -> validate_findings -> build_report
-> validate_report -> (approved) decide_pr [PR] -> publish -> human_review [blocked PR]
                    -> (defects, retries left) build_report
                    -> (otherwise) fail  (fail closed)

* State: ScanState (section 4.8); candidate_findings uses an ``operator.add`` reducer
  so the parallel scan branches merge.
* Persistence: compiled with a checkpointer (SQLite file locally; mount Azure Files
  or swap for a Postgres/Cosmos saver in Azure) so a blocked PR can pause at
  ``human_review`` (interrupt) and resume later with a reviewer decision.
* Every agent is reached through ``send_task`` (A2A); every tool through MCP.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import operator
import os
import time
import traceback
from collections import Counter
from collections.abc import Awaitable, Callable
from pathlib import PurePosixPath
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from common import semantic_memory
from common.a2a import LOCAL_AGENTS, send_task
from common.config import get_settings
from common.llm import current_budget
from common.logging import get_logger
from common.mcp_client import call_tool
from common.memory import get_memory, repo_key
from common.models import Decision, Finding
from common.storage import get_report_store
from common.telemetry import record_scan_metrics

logger = get_logger("orchestrator")
SOURCE_EXT = (".py", ".js", ".ts")


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: str  # full | pr
    repository: str
    repo_id: str
    pr: dict[str, Any]
    file_inventory: list[str]
    file_groups: list[list[str]]
    changed_files: list[str]
    affected_files: list[str]
    candidate_findings: Annotated[list[dict], operator.add]
    scan_stats: Annotated[list[dict], operator.add]
    validated_findings: list[dict]
    suppressed_findings: list[dict]
    rejected: list[dict]
    changes: dict[str, Any]
    report_draft: dict[str, Any]
    report_status: str
    report_defects: list[dict]
    validation_record: dict[str, Any]
    retry_count: int
    decision: dict[str, Any]
    report_url: str
    errors: Annotated[list[str], operator.add]
    failed: bool
    deadline: float
    started_at: float
    force_report_defect: bool
    override: dict[str, Any]


def _update_run(state: ScanState, **fields) -> None:
    get_memory().update_run(state["scan_id"], **fields)


def _mark(state: ScanState, node: str) -> None:
    """Record the node in the run's trail (the dashboard draws the path the graph took, retries included)."""
    mem = get_memory()
    run = mem.get_run(state["scan_id"]) or {}
    trail = list(run.get("trail") or [])
    if not trail or trail[-1]["node"] != node or node != "scan":
        trail.append({"node": node, "at": round(time.time() - state.get("started_at", time.time()), 2)})
    mem.update_run(state["scan_id"], step=node, trail=trail)


def guarded(name: str, fn: Callable[[ScanState], Awaitable[dict]]):
    """Catch node errors -> mark the run failed (routes to `fail`, which fails closed)."""

    async def wrapper(state: ScanState) -> dict:
        if state.get("deadline") and time.time() > state["deadline"] and name not in ("fail",):
            return {"errors": [f"{name}: global time budget exceeded"], "failed": True}
        try:
            _mark(state, name)
            return await fn(state)
        except Exception as exc:
            logger.error(f"node {name} failed: {exc}", extra={"data": {"trace": traceback.format_exc()[-1500:]}})
            return {"errors": [f"{name}: {exc}"], "failed": True}

    wrapper.__name__ = name
    return wrapper


# ------------------------------------------------------------------------ nodes
async def prepare_repo(state: ScanState) -> dict:
    s = get_settings()
    out: dict[str, Any] = {"retry_count": 0, "repo_id": state["scan_id"]}
    clone_url, ref = state["repo"], state.get("ref", "main")
    if state["mode"] == "pr":
        pr = state["pr"]
        meta = await call_tool("github", "get_pr", {"owner_repo": pr["owner_repo"], "pr_number": pr["pr_number"]})
        clone_url, ref = meta["clone_url"], meta["head_sha"]
        out["pr"] = {**pr, "head_sha": meta["head_sha"], "author": meta["author"], "html_url": meta["html_url"]}
        files = await call_tool("github", "get_pr_files", {"owner_repo": pr["owner_repo"], "pr_number": pr["pr_number"]})
        changed = [f["filename"] for f in files["files"] if f["status"] != "removed"]
        out["changed_files"] = changed
    await call_tool("repo", "clone_repo", {"repo_url": clone_url, "ref": ref, "repo_id": state["scan_id"]})
    out["ref"] = ref
    out["repo"] = clone_url

    if state["mode"] == "pr":
        changed_src = [f for f in out["changed_files"] if f.endswith(SOURCE_EXT)]
        affected: set[str] = set()
        for f in changed_src[:20]:  # neighbours: files importing a changed module
            mod = PurePosixPath(f).stem
            if mod in ("__init__", "main"):
                continue
            hits = await call_tool("repo", "search_code", {"repo": state["scan_id"], "query": rf"(import|from)\s+[\w.]*\b{mod}\b",
                                                           "regex": True, "max_results": 20})
            affected |= {h["path"] for h in hits["results"]}
        out["affected_files"] = sorted(affected - set(changed_src))
        out["file_inventory"] = sorted(set(changed_src) | affected)
        out["file_groups"] = [out["file_inventory"]] if out["file_inventory"] or out["changed_files"] else []
        return out

    inventory: list[str] = []
    for pattern in ("**/*.py", "**/*.js", "**/*.ts"):
        inventory += (await call_tool("repo", "list_files", {"repo": state["scan_id"], "pattern": pattern}))["files"]
    inventory = sorted(set(inventory))[: s.max_files]
    groups: dict[str, list[str]] = {}
    for f in inventory:  # group by top-level directory, then chunk
        groups.setdefault(f.split("/")[0] if "/" in f else ".", []).append(f)
    chunks: list[list[str]] = []
    for files in groups.values():
        chunks += [files[i:i + s.scan_group_size] for i in range(0, len(files), s.scan_group_size)]
    out["file_inventory"] = inventory
    out["file_groups"] = chunks or [[]]
    return out


def fan_out(state: ScanState):
    if state.get("failed"):
        return "fail"
    remaining = max(30.0, state["deadline"] - time.time())
    base = {"repo_id": state["repo_id"], "repo_url": state["repo"], "ref": state["ref"],
            "time_budget_seconds": remaining * 0.6}
    ids = {"scan_id": state["scan_id"], "started_at": state["started_at"]}
    if state["mode"] == "pr":
        return [Send("scan", {**ids, "task": {**base, "skill": "scan_diff", "changed_files": state.get("changed_files", []),
                                              "affected_files": state.get("affected_files", [])}})]
    return [Send("scan", {**ids, "task": {**base, "skill": "scan_files", "files": g, "include_secrets": i == 0,
                                          "include_dependencies": i == 0, "restrict_secrets_to_files": False}})
            for i, g in enumerate(state["file_groups"])]


async def scan(task_state: dict) -> dict:
    task = task_state["task"]
    if task_state.get("scan_id"):
        _mark(task_state, "scan")
    try:
        out = await send_task("scanner", task["skill"], task)
        return {"candidate_findings": out["candidate_findings"],
                "scan_stats": [{**out.get("stats", {}), "files_scanned": out.get("files_scanned", []),
                                "files_skipped": out.get("files_skipped", [])}]}
    except Exception as exc:
        return {"errors": [f"scan: {exc}"], "failed": True}


async def validate_findings(state: ScanState) -> dict:
    # cross-group dedupe of identical fingerprints
    seen, unique = set(), []
    for f in state.get("candidate_findings", []):
        if f.get("fingerprint") not in seen:
            seen.add(f.get("fingerprint"))
            unique.append(f)
    out = await send_task("validator", "validate_findings", {
        "repo_id": state["repo_id"], "repository": state["repository"], "candidate_findings": unique})
    validated = [Finding.model_validate(f) for f in out["validated"]]
    await asyncio.to_thread(semantic_memory.annotate_similar, state["repository"], validated)  # no-op locally
    suppressed_fps = {f.get("fingerprint") for f in out["suppressed"] if f.get("fingerprint")}
    changes = get_memory().tag_changes(state["repository"], validated, suppressed_fps) if state["mode"] == "full" else {}
    return {"validated_findings": [f.model_dump(mode="json") for f in validated],
            "suppressed_findings": out["suppressed"], "rejected": out["rejected"], "changes": changes}


def _scan_meta(state: ScanState) -> dict[str, Any]:
    stats = state.get("scan_stats", [])
    tools: dict[str, Any] = {}
    for st in stats:
        for t, v in (st.get("tools") or {}).items():
            cur = tools.setdefault(t, {"available": v.get("available"), "count": 0})
            cur["count"] += v.get("count", 0)
            cur["available"] = cur["available"] or v.get("available")
    return {"repo": state["repository"], "ref": state.get("ref"), "commit": (state.get("pr") or {}).get("head_sha"),
            "mode": state["mode"], "pr_number": (state.get("pr") or {}).get("pr_number"), "scan_id": state["scan_id"],
            "tools": tools, "files_scanned": sorted({f for st in stats for f in st.get("files_scanned", [])}),
            "files_skipped": [x for st in stats for x in st.get("files_skipped", [])],
            "tokens": current_budget().as_dict(), "candidate_count": len(state.get("candidate_findings", [])),
            "rejected_count": len(state.get("rejected", []))}


async def build_report(state: ScanState) -> dict:
    out = await send_task("report", "build_report", {
        "scan": _scan_meta(state), "validated_findings": state.get("validated_findings", []),
        "suppressed_findings": state.get("suppressed_findings", []), "changes": state.get("changes", {}),
        "defects": state.get("report_defects") or [], "render_pdf": False,
        "force_defect": state.get("force_report_defect", False)})
    return {"report_draft": out["report"]}


async def validate_report(state: ScanState) -> dict:
    res = await send_task("report_validator", "validate_report", {"report": state["report_draft"], "repo_id": state["repo_id"]})
    retry = state.get("retry_count", 0)
    record = {**res, "attempts": retry + 1}
    if res["status"] == "approved":
        return {"report_status": "approved", "report_defects": [], "validation_record": record}
    return {"report_status": "defects", "report_defects": res["defects"], "retry_count": retry + 1, "validation_record": record}


def route_after_report_check(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    if state.get("report_status") == "approved":
        return "decide_pr" if state["mode"] == "pr" else "publish"
    return "build_report" if state.get("retry_count", 0) < get_settings().max_report_retries else "fail"


async def decide_pr(state: ScanState) -> dict:
    decision = await send_task("pr_gate", "decide_pr", {"validated_findings": state.get("validated_findings", [])})
    return {"decision": decision}


async def _store_report(state: ScanState, report: dict[str, Any]) -> str:
    s = get_settings()
    final = await send_task("report", "finalize_report", {"report": report})
    store = get_report_store()
    import json

    store.save(state["scan_id"], "report.json", json.dumps(final["report"], indent=2).encode())
    store.save(state["scan_id"], "report.html", final["html"].encode("utf-8"))
    if final.get("pdf_b64"):
        store.save(state["scan_id"], "report.pdf", base64.b64decode(final["pdf_b64"]))
    from services.orchestrator.security import report_token

    return f"{s.public_base_url.rstrip('/')}/scans/{state['scan_id']}/report.html?token={report_token(state['scan_id'])}"


async def publish(state: ScanState) -> dict:
    report = dict(state["report_draft"])
    report["validation_record"] = state.get("validation_record", {})
    if state.get("decision"):
        report["executive_summary"] = {**report["executive_summary"], "gate_result": state["decision"]}
    report_url = await _store_report(state, report)
    validated = [Finding.model_validate(f) for f in report["findings"]]
    get_memory().save_findings(state["repository"], state["scan_id"], validated, full_scan=state["mode"] == "full",
                               extra_fingerprints={f.get("fingerprint") for f in state.get("suppressed_findings", [])})
    if state["mode"] == "full":  # semantic memory: embeddings of confirmed findings (best-effort, Azure only)
        await asyncio.to_thread(semantic_memory.index_findings, state["repository"], state["scan_id"], validated)
    if state["mode"] == "pr":
        pr = state["pr"]
        await send_task("pr_gate", "publish_result", {
            "decision": state["decision"], "validated_findings": report["findings"], "owner_repo": pr["owner_repo"],
            "pr_number": pr["pr_number"], "check_run_id": pr.get("check_run_id"), "head_sha": pr.get("head_sha", ""),
            "report_url": report_url})
    return {"report_url": report_url}


def route_after_publish(state: ScanState) -> str:
    if state.get("failed"):
        return "fail"
    d = state.get("decision") or {}
    if state["mode"] == "pr" and d.get("decision") == Decision.BLOCK.value and not d.get("fail_closed"):
        return "human_review"
    return END


async def human_review(state: ScanState) -> dict:
    """Pause for a reviewer decision (resume via POST /scans/{id}/override)."""
    _mark(state, "human_review")
    # status becomes "awaiting_review" in run_scan once the interrupt is checkpointed (no resume race)
    _update_run(state, decision=(state.get("decision") or {}).get("decision"),
                report_url=state.get("report_url"))
    answer = interrupt({"scan_id": state["scan_id"], "decision": state.get("decision"),
                        "question": "Override this block? Provide approve=true, user and reason."})
    if not (answer.get("approve") and answer.get("user") and answer.get("reason")):
        return {"override": {"approved": False, **answer}}
    pr = state["pr"]
    rec = get_memory().record_override(state["repository"], state["scan_id"], pr.get("pr_number"), answer["user"], answer["reason"])
    await send_task("pr_gate", "publish_override", {**rec, "owner_repo": pr["owner_repo"], "head_sha": pr.get("head_sha"),
                                                    "report_url": state.get("report_url", "")})
    return {"override": rec, "decision": {**state["decision"], "decision": Decision.APPROVE_OVERRIDE.value,
                                          "check_conclusion": "success", "review_event": "APPROVE",
                                          "reasons": state["decision"].get("reasons", []) + [f"Override by {answer['user']}: {answer['reason']}"]}}


async def fail(state: ScanState) -> dict:
    """Fail closed: record the failure and, in PR mode, publish a failing check."""
    if state.get("scan_id"):
        _mark(state, "fail")
    errors = list(state.get("errors", []))
    if state.get("report_status") == "defects":
        errors = errors + [f"report validation failed after {state.get('retry_count', 0)} attempt(s)"]
    out: dict[str, Any] = {"failed": True}
    if state.get("mode") == "pr" and state.get("pr"):
        try:
            decision = await send_task("pr_gate", "decide_pr", {
                "validated_findings": [], "scan_failed": True, "error_reason": "; ".join(errors)[:500] or "unknown error"})
            pr = state["pr"]
            await send_task("pr_gate", "publish_result", {
                "decision": decision, "validated_findings": [], "owner_repo": pr["owner_repo"], "pr_number": pr["pr_number"],
                "check_run_id": pr.get("check_run_id"), "head_sha": pr.get("head_sha", ""), "report_url": ""})
            out["decision"] = decision
        except Exception as exc:  # even if publishing fails, branch protection keeps the merge blocked
            errors.append(f"could not publish failure: {exc}")
    out["errors"] = errors[len(state.get("errors", [])):]
    return out


def _ok(next_node: str):
    def route(state: ScanState) -> str:
        return "fail" if state.get("failed") else next_node

    return route


def build_graph():
    g = StateGraph(ScanState)
    g.add_node("prepare_repo", guarded("prepare_repo", prepare_repo))
    g.add_node("scan", scan)
    for name, fn in [("validate_findings", validate_findings), ("build_report", build_report),
                     ("validate_report", validate_report), ("decide_pr", decide_pr), ("publish", publish),
                     ("human_review", human_review)]:
        g.add_node(name, guarded(name, fn) if name != "human_review" else fn)
    g.add_node("fail", fail)

    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan", "fail"])
    g.add_conditional_edges("scan", _ok("validate_findings"), ["validate_findings", "fail"])
    g.add_conditional_edges("validate_findings", _ok("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", _ok("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges("validate_report", route_after_report_check,
                            {"decide_pr": "decide_pr", "publish": "publish", "build_report": "build_report", "fail": "fail"})
    g.add_conditional_edges("decide_pr", _ok("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, {"human_review": "human_review", "fail": "fail", END: END})
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    return g


@contextlib.asynccontextmanager
async def checkpointer_ctx():
    """Durable SQLite checkpointer if available, else in-memory."""
    path = get_settings().checkpoint_db
    try:
        from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        async with AsyncSqliteSaver.from_conn_string(path) as saver:
            yield saver
    except ImportError:
        from langgraph.checkpoint.memory import InMemorySaver

        yield InMemorySaver()


def _summarise(state: dict[str, Any], started: float) -> dict[str, Any]:
    findings = state.get("validated_findings", [])
    report_findings = (state.get("report_draft") or {}).get("findings", findings)
    in_process = not any(os.getenv(env) for _, env in LOCAL_AGENTS.values())
    tokens = current_budget().as_dict() if in_process else {
        "total_tokens": sum((st.get("tokens") or {}).get("total_tokens", 0) for st in state.get("scan_stats", []))}
    return {
        "status": "failed" if state.get("failed") else ("awaiting_review" if state.get("__interrupt__") else "completed"),
        "duration_seconds": round(time.time() - started, 2),
        "report_url": state.get("report_url"), "decision": (state.get("decision") or {}).get("decision"),
        "decision_detail": state.get("decision"), "errors": state.get("errors", []),
        "candidate_count": len(state.get("candidate_findings", [])), "validated_count": len(report_findings),
        "rejected_count": len(state.get("rejected", [])), "suppressed_count": len(state.get("suppressed_findings", [])),
        "severity_counts": dict(Counter(f["severity"] for f in report_findings)),
        "report_attempts": (state.get("validation_record") or {}).get("attempts"),
        "tool_calls": sum(st.get("tool_calls", 0) for st in state.get("scan_stats", [])),
        "tokens": tokens, "changes": {k: (state.get("changes") or {}).get(k) for k in ("new", "existing", "fixed")},
    }


async def run_scan(graph, scan_id: str, request: dict[str, Any]) -> dict[str, Any]:
    """Run one scan through the graph with a global time budget (fail closed on timeout)."""
    import asyncio

    from common.llm import start_budget
    from common.logging import correlation_id

    s = get_settings()
    correlation_id.set(scan_id)
    start_budget()
    started = time.time()
    mode = request.get("mode", "full")
    state: ScanState = {
        "scan_id": scan_id, "repo": request["repo"], "ref": request.get("ref") or "main", "mode": mode,
        "repository": repo_key(request.get("owner_repo") or request["repo"]), "started_at": started,
        "deadline": started + s.scan_timeout_seconds,
        "force_report_defect": bool(request.get("force_report_defect")) and s.debug_allow_fault_injection,
    }
    if mode == "pr":
        state["pr"] = {"owner_repo": request["owner_repo"], "pr_number": request["pr_number"],
                       "head_sha": request.get("head_sha"), "check_run_id": request.get("check_run_id")}
    get_memory().update_run(scan_id, mode=mode, repository=state["repository"], status="running", request=request,
                            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    config = {"configurable": {"thread_id": scan_id}, "recursion_limit": 60}
    try:
        result = await asyncio.wait_for(graph.ainvoke(state, config), timeout=s.scan_timeout_seconds + 30)
    except TimeoutError:
        result = {**state, "failed": True, "errors": ["global scan timeout"]}
        extra = await fail(result)
        result.update({**extra, "errors": result["errors"] + extra.get("errors", [])})
    summary = _summarise(result, started)
    run = get_memory().update_run(scan_id, **summary)
    record_scan_metrics(run)
    return run


async def resume_review(graph, scan_id: str, answer: dict[str, Any]) -> dict[str, Any]:
    from common.logging import correlation_id

    correlation_id.set(scan_id)
    config = {"configurable": {"thread_id": scan_id}}
    result = await graph.ainvoke(Command(resume=answer), config)
    override = result.get("override") or {}
    status = "overridden" if override.get("decision") == Decision.APPROVE_OVERRIDE.value else "blocked"
    return get_memory().update_run(scan_id, status=status, decision=(result.get("decision") or {}).get("decision"),
                                   override=override)
