"""Report Generator Agent: builds the report model (guide section 7) and renders it.

Every number in the report is computed from the finding list, so the summary cannot
disagree with the details unless something is broken. The Report Validation Agent
checks that independently.
"""
from __future__ import annotations

import json
import time
from collections import Counter, defaultdict

from common.config import settings
from common.models import SEVERITY_ORDER, Category, Finding, Severity, count_by
from common.storage import blobs
from services.report_agent.render import put_in_order, to_html, to_pdf

NAME = "report-agent"
STRUCTURAL = {"path_exists", "line_range", "evidence_match", "required_fields", "reference_format", "duplicates"}
LIMITATIONS = [
    "Static review only. The scanned code is never executed, so runtime and configuration issues may be missed.",
    "An approval is one required control. It does not replace human review.",
]


def risk_rating(f: list[Finding]) -> str:
    sev = {x.severity for x in f if x.category != Category.CODE_SMELL}
    return ("Critical" if Severity.CRITICAL in sev else "High" if Severity.MAJOR in sev
            else "Medium" if Severity.MINOR in sev else "Low")


def _recommend(f: list[Finding]) -> dict:
    plan = {"fix_first": [], "fix_next": [], "backlog": []}
    for x in f:
        slot = "backlog"
        if x.category != Category.CODE_SMELL:
            slot = {"critical": "fix_first", "major": "fix_next"}.get(x.severity.value, "backlog")
        plan[slot].append(x.id)
    return plan


def build(p: dict) -> dict:
    meta, inv = p["meta"], p["inventory"]
    findings = [Finding(**f) for f in p["findings"]]
    defects = p.get("defects", [])
    # Rebuild: remove what the validator could not verify, and say so in the report.
    bad = {d["finding_id"] for d in defects if d["check"] in STRUCTURAL and d.get("finding_id")}
    withheld = [{"id": f.id, "title": f.title, "reason": next(d["detail"] for d in defects if d.get("finding_id") == f.id)}
                for f in findings if f.id in bad]
    unclear = {d["finding_id"] for d in defects if d["check"] == "judgement"}
    findings = sorted((f for f in findings if f.id not in bad),
                      key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.start_line))
    from common.catalog import FAMILIES

    for f in findings:
        if f.id in unclear and f.family in FAMILIES:  # fall back to the reviewed catalog text
            f.explanation, f.suggested_fix = FAMILIES[f.family].explanation, FAMILIES[f.family].fix

    weight = {"critical": 10, "major": 5, "minor": 2, "info": 1}
    per_file: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        per_file[f.file_path].append(f)
    top = sorted(per_file.items(), key=lambda kv: -sum(weight[f.severity.value] for f in kv[1]))[:5]
    smells = [f for f in findings if f.category == Category.CODE_SMELL]
    report = {
        "meta": meta,
        "summary": {"risk": risk_rating(findings), "total": len(findings),
                    "by_severity": count_by(findings, "severity"), "by_category": count_by(findings, "category")},
        "scope": {"files_scanned": inv["scanned"], "files_skipped": inv["skipped"], "tools": meta["tools"],
                  "llm_reviewed": p.get("llm_reviewed", []), "limits": p.get("limits", []),
                  "knowledge": sorted({f"{c.source}" for f in findings for c in f.citations})},
        "overview": {
            "matrix": {c.value: {s.value: sum(f.category == c and f.severity == s for f in findings)
                                 for s in Severity} for c in Category},
            "top_files": [{"path": k, "findings": len(v), "score": sum(weight[f.severity.value] for f in v)}
                          for k, v in top],
            "new": sum(f.status == "new" for f in findings),
            "existing": sum(f.status == "existing" for f in findings), "fixed": len(p.get("fixed", []))},
        "findings": [f.model_dump(mode="json") for f in findings],
        "fixed": p.get("fixed", []),
        "suppressed": p.get("suppressed", []),
        "dependencies": [f.id for f in findings if f.family in ("vulnerable-dependency", "unpinned-dependency")],
        "secrets": [f.id for f in findings if f.family == "hardcoded-secret"],
        "quality": {"metrics": p.get("metrics", {}), "smells": dict(Counter(f.title for f in smells).most_common())},
        "recommendations": _recommend(findings),
        "withheld": withheld,
        "validation": {"status": "pending", "checks": [], "attempts": p.get("attempt", 1)},
        "appendix": {"limitations": LIMITATIONS, "configuration": {
            "max_files": settings().MAX_FILES, "max_tokens_per_scan": settings().MAX_TOKENS_PER_SCAN,
            "scan_timeout_seconds": settings().SCAN_TIMEOUT_SECONDS}},
    }
    if p.get("inject_fault") and settings().fault_injection:  # demo of the validator's job
        report["summary"]["by_severity"]["critical"] += 1
        if report["findings"]:
            report["findings"][0]["file_path"] = "does/not/exist.py"
    return report


async def build_report(p: dict) -> dict:
    return {"report": build(p)}


async def render_report(p: dict) -> dict:
    """Render an approved report to HTML, PDF and JSON and store all three."""
    rep = p["report"]
    rep["meta"]["rendered_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    base = f"{rep['meta']['repository']}/{rep['meta']['scan_id']}"
    put_in_order(rep)
    await blobs().save(f"{base}/report.json", json.dumps(rep, indent=2).encode(), "application/json")
    await blobs().save(f"{base}/report.html", to_html(rep).encode(), "text/html; charset=utf-8")
    await blobs().save(f"{base}/report.pdf", to_pdf(rep), "application/pdf")
    return {"path": base, "formats": ["html", "pdf", "json"]}
