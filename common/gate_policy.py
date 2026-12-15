"""PR gate decision policy (section 4.4).

Deterministic and auditable: the LLM supplies findings, *this code* makes the
final decision. Nothing in a finding's text can change the outcome.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from common.models import Category, Decision, Finding, GateDecision, Severity

BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.MAJOR}
BLOCKING_CATEGORIES = {Category.VULNERABILITY, Category.BUG, Category.ERROR}


def is_blocking(f: Finding) -> bool:
    return f.validated and f.in_diff and f.severity in BLOCKING_SEVERITIES and f.category in BLOCKING_CATEGORIES


def decide(
    findings: Iterable[Finding],
    *,
    scan_failed: bool = False,
    report_validation_failed: bool = False,
    error_reason: str | None = None,
) -> GateDecision:
    findings = [f for f in findings if f.validated]

    # Fail closed: any failure blocks and requires a human re-run.
    if scan_failed or report_validation_failed:
        reason = error_reason or ("Report validation failed" if report_validation_failed else "Scan failed")
        return GateDecision(
            decision=Decision.BLOCK,
            reasons=[f"Fail closed: {reason}. A human re-run is required."],
            check_conclusion="failure",
            review_event="REQUEST_CHANGES",
            fail_closed=True,
        )

    in_diff = [f for f in findings if f.in_diff]
    blocking = [f for f in in_diff if is_blocking(f)]
    warnings = [f for f in in_diff if not is_blocking(f)]

    if blocking:
        counts = Counter(f"{f.severity.value} {f.category.value}" for f in blocking)
        return GateDecision(
            decision=Decision.BLOCK,
            reasons=[f"{n} x {k}" for k, n in counts.most_common()],
            blocking_finding_ids=[f.id for f in blocking],
            warning_finding_ids=[f.id for f in warnings],
            check_conclusion="failure",
            review_event="REQUEST_CHANGES",
        )
    if warnings:
        return GateDecision(
            decision=Decision.APPROVE_WITH_WARNINGS,
            reasons=[f"{len(warnings)} non-blocking finding(s) (minor or code smell)"],
            warning_finding_ids=[f.id for f in warnings],
            check_conclusion="success",
            review_event="APPROVE",
        )
    return GateDecision(
        decision=Decision.APPROVE,
        reasons=["No findings in the changed code"],
        check_conclusion="success",
        review_event="APPROVE",
    )
