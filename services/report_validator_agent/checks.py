"""Mechanical report checks in plain Python (Phase 6B step 2) - no LLM involved.

Checklist:
  * every finding has file path, line range, evidence, severity, explanation and fix
  * all paths exist; line numbers are within file length
  * the evidence snippet really is at the reported lines
  * severity/category counts in the summary equal the counts in the detail
  * no duplicate findings and unique ids
  * CWE / OWASP ids are well formed
  * suppressed findings do not appear in the main list
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from common.evidence import CWE_RE, OWASP_RE, evidence_matches, strip_line_numbers
from common.mcp_client import call_tool
from common.models import Category, ReportDefect, Severity

REQUIRED = ("file_path", "start_line", "end_line", "evidence", "severity", "explanation", "suggested_fix", "category", "title")
CHECKS = [
    "required_fields: every finding has file, lines, evidence, severity, explanation and fix",
    "path_exists: every file path exists in the scanned repository",
    "line_range: line numbers are within the file length",
    "evidence_present: evidence snippet exists at the reported lines",
    "summary_counts: summary counts equal the detailed findings",
    "duplicate: no duplicate findings or ids",
    "cwe_format / owasp_format: references are well formed",
    "suppressed_separation: suppressed findings are not in the main list",
]


async def mechanical_checks(report: dict[str, Any], repo_id: str) -> list[ReportDefect]:
    defects: list[ReportDefect] = []
    findings = report.get("findings", [])
    file_cache: dict[str, dict[str, Any]] = {}

    ids = Counter(f.get("id") for f in findings)
    for fid, n in ids.items():
        if n > 1:
            defects.append(ReportDefect(check="duplicate", message=f"id {fid} used {n} times", finding_id=fid))
    seen: dict[tuple, str] = {}

    for f in findings:
        fid = f.get("id")
        missing = [k for k in REQUIRED if f.get(k) in (None, "", [])]
        if missing:
            defects.append(ReportDefect(check="required_fields", message=f"missing {', '.join(missing)}", finding_id=fid))
            continue
        if f["severity"] not in {s.value for s in Severity} or f["category"] not in {c.value for c in Category}:
            defects.append(ReportDefect(check="required_fields", message="invalid severity/category", finding_id=fid))
        key = (f["file_path"], f["start_line"], f.get("rule_id"), f["title"])
        if key in seen:
            defects.append(ReportDefect(check="duplicate", message=f"duplicate of {seen[key]}", finding_id=fid))
        seen[key] = fid
        if f.get("cwe") and not CWE_RE.match(f["cwe"]):
            defects.append(ReportDefect(check="cwe_format", message=f"malformed CWE id {f['cwe']!r}", finding_id=fid))
        if f.get("owasp") and not OWASP_RE.match(f["owasp"]):
            defects.append(ReportDefect(check="owasp_format", message=f"malformed OWASP id {f['owasp']!r}", finding_id=fid))

        path = f["file_path"]
        if path not in file_cache:
            file_cache[path] = await call_tool("repo", "get_file_info", {"repo": repo_id, "path": path})
        info = file_cache[path]
        if not info.get("exists"):
            defects.append(ReportDefect(check="path_exists", message=f"file {path} does not exist", finding_id=fid))
            continue
        start, end, total = int(f["start_line"]), int(f["end_line"]), int(info["total_lines"])
        if not (1 <= start <= end <= max(total, 1)):
            defects.append(ReportDefect(check="line_range", message=f"lines {start}-{end} outside 1-{total}", finding_id=fid))
            continue
        window = await call_tool("repo", "read_file", {"repo": repo_id, "path": path,
                                                        "start": max(1, start - 2), "end": min(total, end + 2)})
        if not evidence_matches(f["evidence"], strip_line_numbers(window["content"])):
            defects.append(ReportDefect(check="evidence_present", message="evidence not found at reported lines", finding_id=fid))

    es = report.get("executive_summary", {})
    sev_detail = Counter(f.get("severity") for f in findings)
    cat_detail = Counter(f.get("category") for f in findings)
    for sv, n in (es.get("counts_by_severity") or {}).items():
        if n != sev_detail.get(sv, 0):
            defects.append(ReportDefect(check="summary_counts", message=f"summary says {n} {sv}, detail has {sev_detail.get(sv, 0)}"))
    for c, n in (es.get("counts_by_category") or {}).items():
        if n != cat_detail.get(c, 0):
            defects.append(ReportDefect(check="summary_counts", message=f"summary says {n} {c}, detail has {cat_detail.get(c, 0)}"))
    if es.get("total_findings") is not None and es["total_findings"] != len(findings):
        defects.append(ReportDefect(check="summary_counts", message=f"total_findings {es['total_findings']} != {len(findings)}"))

    main_fps = {f.get("fingerprint") for f in findings if f.get("fingerprint")}
    for s in report.get("suppressed_findings", []):
        if s.get("fingerprint") in main_fps:
            defects.append(ReportDefect(check="suppressed_separation", message=f"suppressed finding {s.get('title')} also in main list"))
    return defects
