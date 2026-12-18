"""PR gate policy (guide section 4.4).

Pure and deterministic: no model, no network, no free text. Nothing written in a
repository, a finding or an LLM response can change how this function branches.
"""
from __future__ import annotations

from pydantic import BaseModel

from common.models import Category, Decision, Finding, Severity

BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.MAJOR}
BLOCKING_CATEGORIES = {Category.VULNERABILITY, Category.BUG, Category.ERROR}


class GateResult(BaseModel):
    decision: Decision
    reasons: list[str]
    blocking_ids: list[str] = []
    warning_ids: list[str] = []


def is_blocking(f: Finding) -> bool:
    return f.gating and f.severity in BLOCKING_SEVERITIES and f.category in BLOCKING_CATEGORIES


def decide(findings: list[Finding], *, scan_ok: bool, report_ok: bool, error: str = "") -> GateResult:
    if not scan_ok or not report_ok:
        what = "scan did not complete" if not scan_ok else "report validation failed"
        return GateResult(
            decision=Decision.BLOCK,
            reasons=[f"Fail closed: {what}. {error}".strip(), "A human must re-run the check."],
        )
    blocking = [f for f in findings if is_blocking(f)]
    warnings = [f for f in findings if not is_blocking(f)]
    if blocking:
        return GateResult(
            decision=Decision.BLOCK,
            reasons=[
                f"{f.severity.value} {f.category.value}: {f.title} ({f.file_path}:{f.start_line})"
                for f in blocking
            ],
            blocking_ids=[f.id for f in blocking],
            warning_ids=[f.id for f in warnings],
        )
    if warnings:
        return GateResult(
            decision=Decision.APPROVE_WITH_WARNINGS,
            reasons=[f"No blocking findings; {len(warnings)} warning(s) listed."],
            warning_ids=[f.id for f in warnings],
        )
    return GateResult(decision=Decision.APPROVE, reasons=["No findings in the changed files."])
