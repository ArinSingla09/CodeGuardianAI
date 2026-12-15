"""PR Gate Agent: apply the gate policy (code, not the LLM) and publish to GitHub.

Skills:
  * decide_pr       - deterministic decision from validated findings (section 4.4)
  * publish_result  - check run (success/failure + annotations), review
                      (APPROVE / REQUEST_CHANGES) and a summary comment via github-mcp
  * publish_override - record a human override and flip the check to success
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from common.gate_policy import decide, is_blocking
from common.mcp_client import call_tool
from common.models import Decision, Finding, GateDecision

LEVEL = {"critical": "failure", "major": "failure", "minor": "warning", "info": "notice"}


async def decide_pr(payload: dict[str, Any]) -> dict[str, Any]:
    findings = [Finding.model_validate(f) for f in payload.get("validated_findings", [])]
    decision = decide(findings, scan_failed=payload.get("scan_failed", False),
                      report_validation_failed=payload.get("report_validation_failed", False),
                      error_reason=payload.get("error_reason"))
    return decision.model_dump(mode="json")


def build_summary(decision: GateDecision, findings: list[Finding], report_url: str) -> tuple[str, str]:
    in_diff = [f for f in findings if f.in_diff]
    counts = Counter(f.severity.value for f in in_diff)
    title = {Decision.BLOCK: "Blocked: blocking issues found" if not decision.fail_closed else "Blocked: scan did not complete (fail closed)",
             Decision.APPROVE_WITH_WARNINGS: "Approved with warnings", Decision.APPROVE: "Approved: no issues found",
             Decision.APPROVE_OVERRIDE: "Approved by reviewer override"}[decision.decision]
    lines = [f"## CodeGuardian AI: {decision.decision.value}", "",
             "| Critical | Major | Minor | Info |", "|---|---|---|---|",
             f"| {counts.get('critical', 0)} | {counts.get('major', 0)} | {counts.get('minor', 0)} | {counts.get('info', 0)} |", "",
             *[f"- {r}" for r in decision.reasons], ""]
    blocking = [f for f in in_diff if is_blocking(f)]
    if blocking:
        lines += ["### Blocking findings", ""]
        lines += [f"- **{f.severity.value.upper()}** {f.title} - `{f.file_path}:{f.start_line}`"
                  f"{' (' + f.cwe + ')' if f.cwe else ''}" for f in blocking[:25]]
        lines.append("")
    warnings = [f for f in in_diff if not is_blocking(f)]
    if warnings:
        lines += [f"<details><summary>{len(warnings)} warning(s)</summary>", ""]
        lines += [f"- {f.severity.value} {f.category.value}: {f.title} - `{f.file_path}:{f.start_line}`" for f in warnings[:50]]
        lines += ["", "</details>", ""]
    if report_url:
        lines.append(f"Full report: {report_url}")
    lines.append("\n_Automated security gate. Findings are verified against the code; the decision is made by a "
                 "deterministic policy. A reviewer can override a block with a recorded reason._")
    return title, "\n".join(lines)


def annotations_for(findings: list[Finding]) -> list[dict[str, Any]]:
    out = []
    for f in findings:
        if not f.in_diff:
            continue
        out.append({"path": f.file_path, "start_line": f.start_line, "end_line": max(f.end_line, f.start_line),
                    "annotation_level": LEVEL[f.severity.value], "title": f"{f.severity.value.upper()}: {f.title}"[:255],
                    "message": f"{f.explanation}\n\nFix: {f.suggested_fix}"[:4000]})
    out.sort(key=lambda a: ["failure", "warning", "notice"].index(a["annotation_level"]))
    return out[:200]


async def publish_result(payload: dict[str, Any]) -> dict[str, Any]:
    decision = GateDecision.model_validate(payload["decision"])
    findings = [Finding.model_validate(f) for f in payload.get("validated_findings", [])]
    owner_repo, pr, check_id = payload["owner_repo"], payload["pr_number"], payload.get("check_run_id")
    report_url = payload.get("report_url", "")
    title, summary = build_summary(decision, findings, report_url)
    result: dict[str, Any] = {"decision": decision.decision.value}
    if check_id:
        result["check"] = await call_tool("github", "update_check_run", {
            "owner_repo": owner_repo, "check_run_id": check_id, "conclusion": decision.check_conclusion,
            "title": title, "summary": summary, "annotations": annotations_for(findings), "details_url": report_url})
    result["review"] = await call_tool("github", "submit_review", {
        "owner_repo": owner_repo, "pr_number": pr, "event": decision.review_event, "body": summary,
        "commit_id": payload.get("head_sha", "")})
    return result


async def publish_override(payload: dict[str, Any]) -> dict[str, Any]:
    owner_repo, pr = payload["owner_repo"], payload["pr_number"]
    body = (f"## CodeGuardian AI: APPROVE_OVERRIDE\n\nBlock overridden by **{payload['user']}** at {payload['timestamp']}.\n\n"
            f"Reason: {payload['reason']}\n\nThis decision is recorded in the audit log (scan {payload['scan_id']}).")
    out: dict[str, Any] = {}
    head_sha = payload.get("head_sha")
    if head_sha:
        created = await call_tool("github", "create_check_run", {"owner_repo": owner_repo, "head_sha": head_sha,
                                                                 "details_url": payload.get("report_url", "")})
        out["check"] = await call_tool("github", "update_check_run", {
            "owner_repo": owner_repo, "check_run_id": created["check_run_id"], "conclusion": "success",
            "title": "Approved by reviewer override", "summary": body})
    out["comment"] = await call_tool("github", "post_comment", {"owner_repo": owner_repo, "pr_number": pr, "body": body})
    return out
