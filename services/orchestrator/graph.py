"""LangGraph workflow (guide section 4.8).

prepare_repo -> scan (fan-out) -> validate_findings -> build_report -> validate_report
validate_report -> build_report (rebuild) | publish | decide_pr -> publish | fail
publish -> human_review (blocked PR, paused) -> publish (override) -> END

A blocked PR is published before the pause, so the author sees the failed check at once.
Any exception in any node routes to `fail`, which posts a failing check in PR mode.
"""
from __future__ import annotations

import logging
import math
import re
import time
from operator import add
from pathlib import PurePosixPath
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send, interrupt

from common import memory, monitoring, slack, tracing
from common.a2a import call_agent
from common.config import settings
from common.logging import event
from common.mcp_client import call_tool, mcp_session
from common.models import SEVERITY_ORDER, Finding
from services.orchestrator import runs

log = logging.getLogger("codeguardian.orchestrator")
NAME = "orchestrator"
CODE = {".py", ".js", ".ts", ".jsx", ".tsx"}
SCANNABLE = CODE | {".txt", ".toml", ".cfg", ".ini", ".yml", ".yaml", ".json", ".env", ".md", ".sh", ".html", ".xml",
                    ".properties", ".pem", ".key", ".conf", ""}


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: str  # full | pr
    pr: dict
    options: dict
    commit: str
    workspace: str
    file_inventory: dict
    groups: list
    group: dict  # set per fan-out branch
    metrics: dict
    tools: dict
    candidate_findings: Annotated[list, add]
    scan_errors: Annotated[list, add]
    limits: Annotated[list, add]
    llm_reviewed: Annotated[list, add]
    validated_findings: list
    suppressed: list
    rejected: list
    fixed: list
    report_draft: dict
    report_status: str
    defects: list
    checks: list
    retry_count: int
    gate: dict
    decision: str
    override: dict
    errors: Annotated[list, add]
    failed: bool


async def agent(name: str, skill: str, payload: dict) -> dict:
    s = settings()
    url = {"scanner-agent": s.SCANNER_A2A_URL, "validator-agent": s.VALIDATOR_A2A_URL,
           "report-agent": s.REPORT_A2A_URL, "report-validator-agent": s.REPORT_VALIDATOR_A2A_URL,
           "pr-gate-agent": s.PRGATE_A2A_URL}[name]
    return await call_agent(NAME, name, url, skill, payload)


def report_url(scan_id: str) -> str:
    return f"{settings().PUBLIC_URL.rstrip('/')}/#/scans/{scan_id}"


# ---------------------------------------------------------------------- nodes
async def _neighbours(repo, ws: str, changed: list[str], known: set[str]) -> list[str]:
    """Files that import a changed Python module. Scanned for context, never gating."""
    out: set[str] = set()
    for path in [c for c in changed if c.endswith(".py")][:20]:
        stem = PurePosixPath(path).stem
        if stem == "__init__":
            stem = PurePosixPath(path).parent.name
        for hit in await repo("search_code", repo=ws, query=stem, pattern="**/*.py", limit=200):
            if re.search(rf"^\s*(from|import)\b.*\b{re.escape(stem)}\b", hit["text"]):
                out.add(hit["path"])
    return sorted((out - set(changed)) & known)[:15]


async def prepare_repo(s: ScanState) -> dict:
    cfg, pr_mode = settings(), s["mode"] == "pr"
    changed: list[str] = []
    out: dict[str, Any] = {}
    if pr_mode:
        pr = dict(s["pr"])
        async with mcp_session(NAME, "github-mcp") as gh:
            if not pr.get("check_id"):
                pr["check_id"] = await gh("create_check_run", repo=pr["repository"], sha=pr["sha"],
                                          details_url=report_url(s["scan_id"]))
                await runs.update(s["scan_id"], pr=pr)
            files = await gh("get_pr_files", repo=pr["repository"], number=pr["number"])
        changed = [f["path"] for f in files if f["status"] != "removed"]
        out["pr"] = {**pr, "changed": changed}

    async with mcp_session(NAME, "repo-mcp") as repo:
        demo = s["repo"].startswith("demo/")
        clone = await repo("clone_repo", repo=s["repo"], ref=s["ref"],
                           commit="" if demo or not pr_mode else s["pr"]["sha"])
        ws = clone["workspace"]
        await runs.update(s["scan_id"], commit=clone["commit"], workspace=ws)
        listing = await repo("list_files", repo=ws)
        scanned, skipped = [], []
        for f in listing:
            why = ("binary" if f["binary"] else "over the size limit" if f["size"] > cfg.MAX_FILE_BYTES
                   else "file type not supported" if PurePosixPath(f["path"]).suffix.lower() not in SCANNABLE else "")
            if pr_mode and f["path"] not in changed:
                continue
            (skipped.append({"path": f["path"], "reason": why}) if why else scanned.append(f["path"]))
        neighbours = []
        if pr_mode:
            # A changed code file that cannot be scanned must not pass unnoticed.
            blind = [c for c in changed if PurePosixPath(c).suffix in CODE and c not in scanned]
            if blind or len(scanned) > cfg.MAX_FILES:
                raise RuntimeError(f"cannot scan every changed file: {', '.join(blind[:5]) or len(scanned)}")
            neighbours = await _neighbours(repo, ws, changed, {f["path"] for f in listing})
        elif len(scanned) > cfg.MAX_FILES:
            scanned.sort(key=lambda p: PurePosixPath(p).suffix not in CODE)
            skipped += [{"path": p, "reason": "file limit reached"} for p in scanned[cfg.MAX_FILES:]]
            scanned = scanned[:cfg.MAX_FILES]

    todo = sorted(scanned + neighbours)  # sorted by path, so groups follow directories
    size = cfg.SCAN_GROUP_SIZE
    groups = [todo[i:i + size] for i in range(0, len(todo), size)]
    async with mcp_session(NAME, "analysis-mcp") as an:
        tools = await an("tool_versions")
        metrics = await an("code_metrics", repo=ws, files=scanned) if scanned else {}
    return {**out, "commit": clone["commit"], "workspace": ws, "groups": groups, "tools": tools, "metrics": metrics,
            "file_inventory": {"scanned": scanned, "skipped": skipped, "neighbours": neighbours},
            "retry_count": 0}


async def scan(s: ScanState) -> dict:
    g = s["group"]
    payload = {"workspace": s["workspace"], "files": g["files"], "options": s["options"],
               "token_budget": g["token_budget"], "max_llm_files": g["max_llm_files"]}
    if s["mode"] == "pr":
        r = await agent("scanner-agent", "scan_diff", {**payload, "changed": s["pr"]["changed"]})
        if r["errors"]:
            raise RuntimeError("analysis incomplete: " + "; ".join(r["errors"])[:600])
    else:
        r = await agent("scanner-agent", "scan_files", payload)
    return {"candidate_findings": r["findings"], "scan_errors": r["errors"], "limits": r["limits"],
            "llm_reviewed": r["llm_reviewed"]}


async def validate_findings(s: ScanState) -> dict:
    r = await agent("validator-agent", "validate_findings", {
        "workspace": s["workspace"], "repository": s["repo"], "findings": s.get("candidate_findings", []),
        "options": s["options"]})
    if s["mode"] == "pr" and r["errors"]:
        # Unanswered validations keep the finding, so this is safe; it is recorded, not fatal.
        log.warning("validator errors: %s", r["errors"])
    found = sorted((Finding(**f) for f in r["validated"]),
                   key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.start_line))
    for i, f in enumerate(found, 1):
        f.id = f"CG-{i:04d}"
    await memory.tag_status(s["repo"], found)
    fixed = []
    if s["mode"] == "full":
        seen = {f.fingerprint for f in found} | {f["fingerprint"] for f in r["suppressed"]}
        fixed = [{"title": d["finding"]["title"], "file_path": d["finding"]["file_path"]}
                 for d in await memory.fixed_since_last(s["repo"], seen)]
    return {"validated_findings": [f.model_dump(mode="json") for f in found], "suppressed": r["suppressed"],
            "rejected": r["rejected"], "fixed": fixed, "scan_errors": r["errors"]}


def _meta(s: ScanState) -> dict:
    return {"scan_id": s["scan_id"], "repository": s["repo"], "ref": s["ref"], "commit": s["commit"],
            "mode": s["mode"], "date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "tools": s["tools"], "gate": s.get("decision"),
            "model": f"Azure OpenAI deployment '{settings().CHAT_DEPLOYMENT}'" if settings().llm_enabled
            else "None (offline mode: static analysis and rules only)"}


async def build_report(s: ScanState) -> dict:
    attempt = s.get("retry_count", 0) + (1 if s.get("defects") else 0)
    r = await agent("report-agent", "build_report", {
        "meta": _meta(s), "inventory": s["file_inventory"], "findings": s["validated_findings"],
        "suppressed": s.get("suppressed", []), "fixed": s.get("fixed", []), "metrics": s.get("metrics", {}),
        "llm_reviewed": s.get("llm_reviewed", []), "defects": s.get("defects", []), "attempt": attempt + 1,
        "limits": s.get("limits", []) + [f"Check did not complete: {e}" for e in s.get("scan_errors", [])],
        "inject_fault": s["options"].get("fault") == "corrupt_report"})
    return {"report_draft": r["report"], "retry_count": attempt}


async def validate_report(s: ScanState) -> dict:
    r = await agent("report-validator-agent", "validate_report", {
        "report": s["report_draft"], "workspace": s["workspace"], "attempt": s["retry_count"] + 1})
    status = r["status"]
    monitoring.report_validation(result="approved" if status == "approved" else "defects")
    event(log, "report.validated", result=status, defects_count=len(r["defects"]), attempt=s["retry_count"] + 1)
    # Defects accumulate, so a later rebuild does not bring back what an earlier one removed.
    return {"report_status": status, "defects": s.get("defects", []) + r["defects"],
            "checks": r["checks"] + [{"name": "advisory", "result": f"{a['finding_id']}: {a['detail']}"}
                                     for a in r["advisories"]]}


async def decide_pr(s: ScanState) -> dict:
    gate = await agent("pr-gate-agent", "decide_pr", {
        "findings": s["validated_findings"], "scan_ok": True, "report_ok": s["report_status"] == "approved",
        "report_url": report_url(s["scan_id"])})
    return {"gate": gate, "decision": gate["decision"]}


async def publish(s: ScanState) -> dict:
    rep = s["report_draft"]
    rep["meta"]["gate"] = s.get("decision")
    rep["validation"] = {"status": s["report_status"], "checks": s["checks"], "attempts": s["retry_count"] + 1}
    if s.get("override"):
        rep["validation"]["override"] = s["override"]
    saved = await agent("report-agent", "render_report", {"report": rep})
    await runs.update(s["scan_id"], report_path=saved["path"])
    if s["mode"] == "pr":
        await agent("pr-gate-agent", "publish_result", {
            "gate": {**s["gate"], "decision": s["decision"]}, "pr": s["pr"], "findings": s["validated_findings"],
            "report_url": report_url(s["scan_id"]), "override": s.get("override")})
        _decided(s["decision"], s, len((s.get("gate") or {}).get("blocking_ids") or []))
    else:
        found = [Finding(**f) for f in s["validated_findings"]]
        if not s.get("scan_errors"):  # a partial scan must not mark old findings as fixed
            await memory.remember_scan(s["repo"], s["scan_id"], found, [Finding(**f) for f in s["suppressed"]])
        await memory.index_confirmed(s["repo"], found)
    return {"report_draft": rep}


async def human_review(s: ScanState) -> dict:
    """Pauses here. The run resumes only through POST /scans/{id}/override."""
    decision = interrupt({"scan_id": s["scan_id"], "reasons": s["gate"]["reasons"]})
    return {"override": decision, "decision": "approve_override"}


async def fail(s: ScanState) -> dict:
    why = "; ".join(s.get("errors", [])) or "the report could not be validated after the allowed rebuilds"
    await fail_closed(s["scan_id"], s.get("pr"), why, scan_ok=s.get("report_status") is not None)
    return {"decision": "block" if s["mode"] == "pr" else "", "errors": [] if s.get("errors") else [why]}


async def fail_closed(scan_id: str, pr: dict | None, why: str, *, scan_ok: bool = False) -> None:
    """Make sure a PR ends with a failing check, even when the gate agent itself is down."""
    if not pr:
        return
    url = report_url(scan_id)
    try:
        gate = await agent("pr-gate-agent", "decide_pr", {
            "findings": [], "scan_ok": scan_ok, "report_ok": False, "error": why[:600], "report_url": url})
        await agent("pr-gate-agent", "publish_result", {"gate": gate, "pr": pr, "findings": [], "report_url": url})
    except Exception:  # noqa: BLE001
        log.exception("gate agent unavailable, writing the failing check directly")
        check = pr.get("check_id") or await call_tool(NAME, "github-mcp", "create_check_run",
                                                      repo=pr["repository"], sha=pr["sha"])
        await call_tool(NAME, "github-mcp", "update_check_run", repo=pr["repository"], check_id=check,
                        conclusion="failure", title="Blocked: the check could not complete",
                        summary=f"Fail closed: {why[:600]}\n\nRe-run the check.", details_url=url)
    monitoring.pr_decisions(decision="fail_closed")
    event(log, "pr.decision", f"pull request fails closed: {why[:200]}", logging.WARNING, decision="fail_closed",
          gate_decision="block", repository=pr["repository"], pr_number=pr["number"], reason=why[:500])
    slack.pr_failed(scan_id, pr["repository"], pr["number"], why[:500])


def _decided(decision: str, s: ScanState, blocking: int) -> None:
    monitoring.pr_decisions(decision=monitoring.GATE.get(decision, decision))
    event(log, "pr.decision", decision=monitoring.GATE.get(decision, decision), gate_decision=decision,
          repository=s["repo"], pr_number=s["pr"]["number"], blocking_findings=blocking,
          override=bool(s.get("override")))
    gate = s.get("gate") or {}
    if decision == "block":
        slack.pr_blocked(s["scan_id"], s["repo"], s["pr"]["number"], gate.get("reasons") or [])
    elif decision in ("approve", "approve_with_warnings"):  # an override is announced by POST /override
        slack.pr_approved(s["scan_id"], s["repo"], s["pr"]["number"], decision, len(gate.get("warning_ids") or []))


# --------------------------------------------------------------------- routing
def fan_out(s: ScanState):
    if s.get("failed"):
        return "fail"
    groups = s["groups"]
    if not groups:
        return "validate_findings"
    n = len(groups)
    cfg = settings()
    share = {"token_budget": cfg.MAX_TOKENS_PER_SCAN // n, "max_llm_files": math.ceil(cfg.MAX_LLM_FILES / n)}
    keep = {k: s[k] for k in ("scan_id", "mode", "workspace", "options") if k in s} | {"pr": s.get("pr", {})}
    return [Send("scan", {**keep, "group": {"files": g, **share}}) for g in groups]


def route_after_report_check(s: ScanState) -> str:
    if s.get("failed"):
        return "fail"
    if s["report_status"] == "approved":
        return "decide_pr" if s["mode"] == "pr" else "publish"
    return "build_report" if s["retry_count"] < settings().MAX_REPORT_RETRIES else "fail"


def route_after_publish(s: ScanState) -> str:
    if s.get("failed"):
        return "fail"
    return "human_review" if s["mode"] == "pr" and s["decision"] == "block" else END


def _or_fail(target: str):
    return lambda s: "fail" if s.get("failed") else target


def node(name: str, fn):
    """Record the stage, and turn an exception into state so that routing handles it."""
    async def run(s: ScanState) -> dict:
        if s.get("failed") and name != "fail":
            return {}
        scan_id = s["scan_id"]
        await runs.stage(scan_id, name, "running")
        try:
            with tracing.span(name, "node", NAME):
                out = await fn(s)
        except Exception as e:  # noqa: BLE001
            log.exception("node %s failed", name)
            await runs.stage(scan_id, name, "failed")
            return {"failed": True, "errors": [f"{name}: {e}"[:800]]}
        bad = name == "fail" or (name == "validate_report" and out["report_status"] != "approved")
        await runs.stage(scan_id, name, "defects" if bad and name != "fail" else "failed" if bad else "done")
        return out
    return run


def build_graph(checkpointer):
    g = StateGraph(ScanState)
    for name, fn in (("prepare_repo", prepare_repo), ("scan", scan), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report),
                     ("decide_pr", decide_pr), ("publish", publish), ("fail", fail)):
        g.add_node(name, node(name, fn))
    g.add_node("human_review", human_review)  # unwrapped: interrupt() must reach LangGraph
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", fan_out, ["scan", "validate_findings", "fail"])
    g.add_edge("scan", "validate_findings")
    g.add_conditional_edges("validate_findings", _or_fail("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", _or_fail("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges("validate_report", route_after_report_check,
                            ["decide_pr", "publish", "build_report", "fail"])
    g.add_conditional_edges("decide_pr", _or_fail("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, ["human_review", "fail", END])
    g.add_edge("human_review", "publish")
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)
