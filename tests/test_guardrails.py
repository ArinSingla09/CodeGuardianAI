"""Guardrails added for the document's sections 4.5, 4.6, 5 (Phase 5 limits) and 9."""

from common.memory import get_memory
from common.models import Category, Finding, Severity
from tests.conftest import SEEDED


def _finding(cwe="CWE-89", path="app/db/users.py", citations=None) -> Finding:
    f = Finding(id="CG-1", category=Category.VULNERABILITY, severity=Severity.CRITICAL, title="SQL injection",
                file_path=path, start_line=11, end_line=11, evidence="cur.execute(q % name)", explanation="x", cwe=cwe,
                suggested_fix="parameterise", citations=citations or [])
    f.compute_fingerprint()
    return f


def test_tool_findings_get_knowledge_base_citations():
    from services.scanner_agent.agent import attach_citations

    findings = [_finding(), _finding(cwe=None, path="app/x.py"), _finding(citations=["kept (LLM source)"])]
    attach_citations(findings)
    assert findings[0].citations and any("89" in c or "SQL" in c for c in findings[0].citations)
    assert findings[1].citations == []                       # no CWE -> nothing invented
    assert findings[2].citations == ["kept (LLM source)"]    # existing citations untouched


async def test_full_scan_report_has_citations_and_configuration():
    from services.orchestrator.graph import build_graph, checkpointer_ctx, run_scan

    async with checkpointer_ctx() as saver:
        run = await run_scan(build_graph().compile(checkpointer=saver), "cit-1", {"repo": str(SEEDED), "mode": "full"})
    import json

    from common.storage import get_report_store

    report = json.loads(get_report_store().load(run["id"], "report.json"))
    vulns = [f for f in report["findings"] if f["category"] == "vulnerability" and f.get("cwe")]
    assert vulns and all(f["citations"] for f in vulns)
    assert report["appendix"]["configuration"]["prompt_version"]


def test_tool_call_budget_skips_files(monkeypatch):
    import asyncio

    monkeypatch.setenv("MAX_TOOL_CALLS", "2")
    from common.config import reset_settings

    reset_settings()
    from mcp_servers.repo_mcp.server import clone_repo
    from services.scanner_agent.agent import scan_files

    clone_repo(str(SEEDED), "main", "budget")
    out = asyncio.run(scan_files({"repo_id": "budget", "repo_url": str(SEEDED), "include_dependencies": False}))
    assert any(s["reason"] == "tool-call budget" for s in out["files_skipped"])


def test_semantic_memory_is_a_no_op_without_azure():
    from common import semantic_memory

    assert semantic_memory.enabled() is False
    assert semantic_memory.index_findings("r", "s", [_finding()]) == 0
    assert semantic_memory.annotate_similar("r", [_finding()]) == 0


def test_human_sampling_only_returns_automatic_approvals():
    from services.orchestrator.cli import sample_approved

    mem = get_memory()
    mem.update_run("pr-a", mode="pr", decision="APPROVE", request={"pr_number": 1})
    mem.update_run("pr-b", mode="pr", decision="APPROVE_WITH_WARNINGS", request={"pr_number": 2})
    mem.update_run("pr-c", mode="pr", decision="BLOCK")
    mem.update_run("pr-d", mode="pr", decision="APPROVE_OVERRIDE")
    mem.update_run("scan-e", mode="full")
    picked = sample_approved(n=10)
    assert {p["scan_id"] for p in picked} == {"pr-a", "pr-b"}
