"""Report Generator Agent: group, deduplicate and explain findings; build HTML/PDF/JSON.

The JSON report is the source of truth (section 7 structure); HTML is rendered
from it with Jinja2 and PDF from the HTML (xhtml2pdf, pure Python). When the
Report Validation Agent returns defects, ``build_report`` is called again with
them and removes / corrects the offending entries; counts are always
recomputed from the detail so the summary can never drift.
"""

from __future__ import annotations

import base64
import io
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from common.config import get_settings
from common.llm import llm_available, structured_call
from common.logging import get_logger
from common.models import SEVERITY_ORDER, Category, Finding, Severity

logger = get_logger("report-agent")
TEMPLATES = Path(__file__).parent / "templates"
SEV_WEIGHT = {"critical": 10, "major": 5, "minor": 2, "info": 1}
LOCATION_DEFECTS = {"path_exists", "line_range", "evidence_present", "required_fields", "duplicate", "cwe_format", "owasp_format"}


def _risk_rating(findings: list[Finding]) -> str:
    sev = {f.severity for f in findings}
    if Severity.CRITICAL in sev:
        return "Critical"
    if Severity.MAJOR in sev:
        return "High"
    if Severity.MINOR in sev:
        return "Medium"
    return "Low"


def _bucket(f: Finding) -> str:
    if f.severity == Severity.CRITICAL or (f.severity == Severity.MAJOR and f.category == Category.VULNERABILITY):
        return "fix_first"
    if f.severity == Severity.MAJOR or (f.severity == Severity.MINOR and f.category == Category.VULNERABILITY):
        return "fix_next"
    return "backlog"


def _apply_defects(findings: list[Finding], defects: list[dict[str, Any]]) -> tuple[list[Finding], list[dict[str, Any]]]:
    bad = {d["finding_id"]: d for d in defects if d.get("finding_id") and d.get("blocking", True)
           and d.get("check") in LOCATION_DEFECTS}
    removed = [{"id": fid, "reason": d["message"]} for fid, d in bad.items()]
    kept, seen = [], set()
    for f in findings:
        if f.id in bad:
            continue
        key = f.fingerprint or f.compute_fingerprint()
        if key in seen:
            removed.append({"id": f.id, "reason": "duplicate removed"})
            continue
        seen.add(key)
        kept.append(f)
    return kept, removed


def build_report_json(payload: dict[str, Any]) -> dict[str, Any]:
    s = get_settings()
    findings = [Finding.model_validate(x) for x in payload.get("validated_findings", [])]
    suppressed = [Finding.model_validate(x) for x in payload.get("suppressed_findings", [])]
    findings, removed = _apply_defects(findings, payload.get("defects") or [])
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.category.value, f.file_path, f.start_line))
    for i, f in enumerate(findings, 1):
        f.id = f"CG-{i:04d}"

    by_sev = Counter(f.severity.value for f in findings)
    by_cat = Counter(f.category.value for f in findings)
    matrix: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for f in findings:
        matrix[f.category.value][f.severity.value] += 1
    file_risk = Counter()
    for f in findings:
        file_risk[f.file_path] += SEV_WEIGHT[f.severity.value]
    meta = payload.get("scan", {})
    changes = payload.get("changes") or {}
    plan = defaultdict(list)
    for f in findings:
        plan[_bucket(f)].append(f"{f.id} {f.title} ({f.file_path}:{f.start_line})")

    deps = [f for f in findings if f.tool == "pip-audit"]
    secrets = [f for f in findings if f.cwe == "CWE-798" or f.tool == "gitleaks"]
    quality = [f for f in findings if f.category == Category.CODE_SMELL]

    report = {
        "report_version": "1.0",
        "executive_summary": {
            "repository": meta.get("repo"), "branch_or_ref": meta.get("ref"), "commit": meta.get("commit"),
            "mode": meta.get("mode", "full"), "pr_number": meta.get("pr_number"),
            "scan_id": meta.get("scan_id"), "scan_date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "tools": meta.get("tools", {}), "model": {"chat_deployment": s.chat_deployment if llm_available() else None,
                                                      "prompt_version": s.prompt_version, "llm_enabled": llm_available()},
            "overall_risk": _risk_rating(findings),
            "counts_by_severity": {sv.value: by_sev.get(sv.value, 0) for sv in Severity},
            "counts_by_category": {c.value: by_cat.get(c.value, 0) for c in Category},
            "total_findings": len(findings),
            "gate_result": payload.get("gate"),
            "narrative": payload.get("narrative", ""),
        },
        "scope_and_method": {
            "files_scanned": meta.get("files_scanned", []), "files_skipped": meta.get("files_skipped", []),
            "tools_used": [t for t, v in (meta.get("tools") or {}).items() if v.get("available")],
            "tools_unavailable": [t for t, v in (meta.get("tools") or {}).items() if not v.get("available")],
            "knowledge_sources": ["OWASP Top 10 (2021)", "MITRE CWE (selected)", "Python/JavaScript secure coding guides",
                                  "Organisation coding standards", "Remediation patterns"] if s.rag_enabled else [],
            "limits": {"MAX_FILES": s.max_files, "MAX_LLM_FILES": s.max_llm_files, "MAX_TOKENS_PER_FILE": s.max_tokens_per_file,
                       "MAX_TOKENS_PER_SCAN": s.max_tokens_per_scan, "SCAN_TIMEOUT_SECONDS": s.scan_timeout_seconds},
            "tokens": meta.get("tokens", {}),
            "candidates": meta.get("candidate_count"), "rejected_by_validator": meta.get("rejected_count"),
        },
        "findings_overview": {
            "matrix": {c: dict(v) for c, v in matrix.items()},
            "top_risky_files": [{"file": p, "risk_score": sc} for p, sc in file_risk.most_common(5)],
            "change_since_last_scan": {k: changes.get(k, 0) for k in ("new", "existing", "fixed")},
            "fixed_findings": changes.get("fixed_findings", []), "first_scan": changes.get("first_scan", True),
        },
        "findings": [f.model_dump(mode="json") for f in findings],
        "suppressed_findings": [{"title": f.title, "file_path": f.file_path, "start_line": f.start_line,
                                 "fingerprint": f.fingerprint, **(f.suppressed_by or {})} for f in suppressed],
        "dependency_and_secret_scan": {
            "vulnerable_packages": [{"id": f.id, "title": f.title, "fix": f.suggested_fix} for f in deps],
            "secrets": [{"id": f.id, "file_path": f.file_path, "line": f.start_line, "evidence_masked": f.evidence} for f in secrets],
        },
        "code_quality": {"code_smells": len(quality),
                         "by_rule": dict(Counter(f.rule_id or f.title for f in quality).most_common())},
        "recommendations": {"fix_first": plan["fix_first"], "fix_next": plan["fix_next"], "backlog": plan["backlog"]},
        "validation_record": payload.get("validation_record") or {"status": "pending"},
        "appendix": {"removed_during_validation": removed,
                     "raw_json_export": "report.json (same scan id, same storage folder)",
                     "configuration": {"prompt_version": s.prompt_version, "rag_enabled": s.rag_enabled,
                                       "rag_top_k": s.rag_top_k, "report_validator_mode": s.report_validator_mode,
                                       "max_tool_calls": s.max_tool_calls, "max_report_retries": s.max_report_retries,
                                       "chat_deployment": s.chat_deployment if llm_available() else None,
                                       "search_index": s.search_index if s.search_endpoint else "local BM25"},
                     "limitations": ["Static analysis + LLM review; no dynamic testing (DAST).",
                                     "LLM findings are verified against the file but may still need human judgement.",
                                     "Only Python (and optionally JavaScript) is analysed in depth."]},
    }
    if payload.get("force_defect") and get_settings().debug_allow_fault_injection:
        # test-only corruption: fake path + wrong count, to prove the validator and retry loop work
        report["findings"].append({**(report["findings"][0] if report["findings"] else {}),
                                   "id": "CG-9999", "file_path": "does/not/exist.py", "start_line": 9999, "end_line": 9999,
                                   "title": "Injected fake finding", "category": "bug", "severity": "minor",
                                   "evidence": "fake", "explanation": "fake", "suggested_fix": "fake"})
        report["executive_summary"]["counts_by_severity"]["critical"] += 7
    return report


def render_html(report: dict[str, Any]) -> str:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "j2"]))
    return env.get_template("report.html.j2").render(r=report)


def render_pdf(html: str) -> bytes | None:
    try:
        from xhtml2pdf import pisa
    except ImportError:
        return None
    buf = io.BytesIO()
    result = pisa.CreatePDF(src=html, dest=buf, encoding="utf-8")
    return None if result.err else buf.getvalue()


async def _narrative(report: dict[str, Any]) -> str:
    es = report["executive_summary"]
    base = (f"{es['total_findings']} validated findings; overall risk {es['overall_risk']}. "
            f"Critical {es['counts_by_severity']['critical']}, major {es['counts_by_severity']['major']}, "
            f"minor {es['counts_by_severity']['minor']}, info {es['counts_by_severity']['info']}.")
    if not llm_available() or not report["findings"]:
        return base
    from pydantic import BaseModel

    class Summary(BaseModel):
        summary: str

    top = "\n".join(f"- {f['severity']} {f['category']}: {f['title']} ({f['file_path']}:{f['start_line']})"
                    for f in report["findings"][:15])
    try:
        out = await structured_call(Summary, "Write a 3-sentence executive summary of a code security report for "
                                    "engineering leads. Use only the facts given. No new findings.", f"{base}\n{top}")
        return out.summary if out else base
    except Exception:
        return base


async def build_report(payload: dict[str, Any]) -> dict[str, Any]:
    """A2A skill ``build_report``: returns report JSON, HTML and PDF (base64)."""
    report = build_report_json(payload)
    if not payload.get("defects"):
        report["executive_summary"]["narrative"] = await _narrative(report)
    html = render_html(report)
    pdf = render_pdf(html) if payload.get("render_pdf", True) else None
    return {"report": report, "html": html, "pdf_b64": base64.b64encode(pdf).decode() if pdf else None}


async def finalize_report(payload: dict[str, Any]) -> dict[str, Any]:
    """Re-render an approved report after the validation record / gate result is attached."""
    report = payload["report"]
    html = render_html(report)
    pdf = render_pdf(html)
    return {"report": report, "html": html, "pdf_b64": base64.b64encode(pdf).decode() if pdf else None}
