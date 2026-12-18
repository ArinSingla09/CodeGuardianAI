"""Run records and the background runner."""
from __future__ import annotations

import asyncio
import logging
import time
import uuid

from common import monitoring, slack, tracing
from common.config import settings
from common.errors import classify_text
from common.logging import event
from common.mcp_client import call_tool
from common.models import Finding, count_by
from common.storage import store

log = logging.getLogger("codeguardian.orchestrator")
_live: dict[str, dict] = {}  # runs owned by this process
_lock = asyncio.Lock()
_slots = asyncio.Semaphore(3)
_tasks: set[asyncio.Task] = set()
ACTIVE = ("queued", "running")


async def get(scan_id: str) -> dict | None:
    return _live.get(scan_id) or await store().get("runs", scan_id, scan_id)


async def _save(run: dict) -> None:
    run["updated_at"] = time.time()
    await store().upsert("runs", run["scan_id"], run)


async def update(scan_id: str, **fields) -> None:
    async with _lock:
        run = await get(scan_id)
        run.update(fields)
        await _save(run)


async def stage(scan_id: str, name: str, status: str) -> None:
    async with _lock:
        run, now = await get(scan_id), time.time()
        st = run["stages"].setdefault(name, {"started": now, "count": 0, "open": 0})
        if status == "running":
            st["count"] += 1
            st["open"] += 1
            st["status"] = "running"
            run["stage"] = name
        else:
            st["open"] -= 1
            st["ended"] = now
            if st.get("status") != "failed":
                st["status"] = status if st["open"] == 0 or status == "failed" else "running"
        await _save(run)


async def create(repository: str, ref: str, mode: str, options: dict, user: str, pr: dict | None = None) -> dict:
    run = {"scan_id": f"scan-{time.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8]}", "repository": repository, "ref": ref,
           "mode": mode, "pr": pr, "options": options, "requested_by": user, "status": "queued", "stage": "queued",
           "stages": {}, "created_at": time.time(), "commit": "", "errors": [], "decision": None, "counts": None,
           "llm": settings().llm_enabled}
    _live[run["scan_id"]] = run
    await _save(run)
    return run


def spawn(coro) -> None:
    t = asyncio.create_task(coro)
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


def cost(usage: dict) -> float | None:
    s = settings()
    if not (s.TOKEN_PRICE_IN_PER_M or s.TOKEN_PRICE_OUT_PER_M):
        return None
    return round(usage["input_tokens"] / 1e6 * s.TOKEN_PRICE_IN_PER_M
                 + usage["output_tokens"] / 1e6 * s.TOKEN_PRICE_OUT_PER_M, 4)


async def execute(graph, scan_id: str, graph_input) -> None:
    """Run or resume the graph for one scan. Never raises; always leaves a final status."""
    from services.orchestrator.graph import fail_closed

    async with _slots:
        run = await get(scan_id)
        _live[scan_id] = run
        resumed = bool(run.get("finished_at"))  # an override resumes a run that was already counted
        before = await store().get("traces", scan_id, scan_id) or {"spans": []}
        spans, usage = tracing.begin(scan_id)
        started = time.time()
        await update(scan_id, status="running")
        state: dict = {}
        cfg = {"configurable": {"thread_id": scan_id}, "recursion_limit": 60}
        try:
            async with asyncio.timeout(settings().SCAN_TIMEOUT_SECONDS):
                state = await graph.ainvoke(graph_input, cfg)
            failed, waiting = bool(state.get("failed")) or state.get("report_status") == "defects", \
                "__interrupt__" in state
            errors = state.get("errors", [])
        except Exception as e:  # noqa: BLE001
            failed, waiting = True, False
            errors = ["scan exceeded its time budget" if isinstance(e, TimeoutError) else f"{type(e).__name__}: {e}"]
            log.exception("run %s failed", scan_id)
            try:
                await fail_closed(scan_id, (await get(scan_id)).get("pr"), errors[0])
            except Exception:  # noqa: BLE001 - the check stays in progress, so the merge stays blocked
                log.exception("could not publish the failing check")
        findings = [Finding(**f) for f in state.get("validated_findings", [])]
        old = run.get("usage") or {}
        total = {k: v + old.get(k, 0) for k, v in usage.items()}
        took = round(time.time() - started, 1)
        await store().upsert("traces", scan_id, {"scan_id": scan_id, "spans": (before["spans"] + spans)[-1500:]})
        counts = {
            "total": len(findings), "by_severity": count_by(findings, "severity"),
            "by_category": count_by(findings, "category"), "candidates": len(state.get("candidate_findings", [])),
            "rejected": len(state.get("rejected", [])), "suppressed": len(state.get("suppressed", [])),
        } if state.get("validated_findings") is not None else run.get("counts")
        status = "failed" if failed else "awaiting_override" if waiting else "completed"
        decision = ("block" if run["mode"] == "pr" else None) if failed else state.get("decision") or None
        code = classify_text(" | ".join(errors) or "report_status defects") if failed else ""
        await update(
            scan_id, errors=errors, usage=total, cost=cost(total), counts=counts,
            duration=round((run.get("duration") or 0) + took, 1), status=status, decision=decision,
            error_code=code, warnings=state.get("scan_errors", []), rejected=state.get("rejected", []),
            gate=state.get("gate"), finished_at=time.time())
        _observe(run, state, findings, counts, total, took, failed, code, errors, resumed)
        if ws := run.get("workspace"):
            try:
                await call_tool("orchestrator", "repo-mcp", "release_repo", repo=ws)
            except Exception:  # noqa: BLE001 - repo-mcp also sweeps old workspaces
                log.warning("workspace %s was not released", ws)
        _live.pop(scan_id, None)


def _observe(run: dict, state: dict, findings: list[Finding], counts: dict | None, usage: dict, took: float,
             failed: bool, code: str, errors: list[str], resumed: bool) -> None:
    """Metrics and business events for one finished run (guide sections 7.3 and 7.4)."""
    mode, scan_id = run["mode"], run["scan_id"]
    outcome = ("timeout" if code == "SCAN_TIMEOUT" else "failed") if failed else "ok"
    to_decision = round((time.time() - run["created_at"]) * 1000) if mode == "pr" and not resumed else None
    if to_decision is not None:
        monitoring.pr_time_to_decision(to_decision)
    if not resumed:
        monitoring.scans(mode=mode, status=outcome)
        monitoring.scan_duration(took * 1000, mode=mode)
        if failed:
            monitoring.errors(error_code=code)
        for f in findings:
            monitoring.findings(severity=f.severity.value, category=f.category.value)
            event(log, "finding.reported", scan_id=scan_id, repository=run["repository"], mode=mode, id=f.id,
                  severity=f.severity.value, category=f.category.value, file_path=f.file_path,
                  start_line=f.start_line, end_line=f.end_line, rule_id=f.rule_id or "", cwe=f.cwe or "",
                  finding_status=f.status, confidence=f.confidence)
    stages = run.get("stages") or {}
    failed_step = next((n for n, st in stages.items() if st.get("status") == "failed"), "")
    c = counts or {}
    sev = c.get("by_severity", {})
    event(log, "scan.finished", f"scan {scan_id} finished: {outcome}", logging.ERROR if failed else logging.INFO,
          repository=run["repository"], ref=run["ref"], mode=mode, status=outcome, run_status=run["status"],
          decision=run.get("decision") or "", duration_ms=round(took * 1000), error_code=code,
          failed_step=failed_step, error=(errors[0] if errors else "")[:500],
          pr_number=(run.get("pr") or {}).get("number"), resumed=resumed, time_to_decision_ms=to_decision,
          findings_total=c.get("total", 0), critical=sev.get("critical", 0), major=sev.get("major", 0),
          minor=sev.get("minor", 0), info=sev.get("info", 0), candidates=c.get("candidates", 0),
          rejected=c.get("rejected", 0), suppressed=c.get("suppressed", 0),
          new_findings=sum(f.status == "new" for f in findings),
          existing_findings=sum(f.status == "existing" for f in findings),
          fixed_findings=len(state.get("fixed", [])), tokens_in=usage.get("input_tokens", 0),
          tokens_out=usage.get("output_tokens", 0), tokens=usage.get("input_tokens", 0) + usage.get("output_tokens", 0),
          llm_calls=usage.get("llm_calls", 0), tool_calls=usage.get("tool_calls", 0), cost=run.get("cost"))
    # Pull requests are announced by their gate decision (graph.py); these cover repository scans.
    if mode != "pr" and not resumed:
        if failed:
            slack.scan_failed(scan_id, run["repository"], run["ref"], code, errors[0] if errors else "", failed_step)
        elif sev.get("critical"):
            slack.critical_findings(scan_id, run["repository"], run["ref"], sev,
                                    [f"{f.title} ({f.file_path}:{f.start_line})" for f in findings
                                     if f.severity.value == "critical"])


async def reap_stale() -> None:
    """Fail closed any run whose process died. Runs on every replica; stale means no heartbeat."""
    from services.orchestrator.graph import fail_closed

    while True:
        try:
            limit = time.time() - settings().SCAN_TIMEOUT_SECONDS - 60
            for run in await store().query("runs", limit=100):
                if run["status"] in ACTIVE and run["updated_at"] < limit and run["scan_id"] not in _live:
                    log.warning("run %s was abandoned; failing closed", run["scan_id"],
                                extra={"ctx": {"event": "scan.abandoned", "error_code": "RUN_ABANDONED"}})
                    await update(run["scan_id"], status="failed", errors=["the orchestrator restarted during the scan"],
                                 decision="block" if run["mode"] == "pr" else None, finished_at=time.time(),
                                 error_code="RUN_ABANDONED")
                    monitoring.scans(mode=run["mode"], status="failed")
                    monitoring.errors(error_code="RUN_ABANDONED")
                    await fail_closed(run["scan_id"], run.get("pr"), "the orchestrator restarted during the scan")
        except Exception:  # noqa: BLE001
            log.exception("stale run check failed")
        await asyncio.sleep(60)
