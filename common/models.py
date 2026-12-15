"""Typed schema exchanged by every agent (section 4.2 of the project guide).

The core ``Finding`` fields follow the guide exactly. A few optional fields were
added (fingerprint, tool, status, in_diff, citations, ...) so that memory,
change tracking and the PR gate can work without a second schema.
"""

from __future__ import annotations

import hashlib
import re
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}


class Finding(BaseModel):
    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False
    # ---- extensions -------------------------------------------------------
    tool: str = "llm"  # bandit | semgrep | ruff | gitleaks | pip-audit | llm
    fingerprint: str | None = None
    status: str | None = None  # new | existing (change since last scan)
    in_diff: bool = True  # PR mode: finding is in a changed file
    citations: list[str] = Field(default_factory=list)  # RAG sources
    validation_note: str | None = None
    suppressed_by: dict[str, Any] | None = None

    def compute_fingerprint(self) -> str:
        """Stable fingerprint: rule id + file path + normalised code snippet hash."""
        norm = re.sub(r"\s+", "", self.evidence or "").lower()
        key = f"{self.rule_id or self.title.lower()}|{self.file_path}|{norm}"
        self.fingerprint = hashlib.sha256(key.encode()).hexdigest()[:32]
        return self.fingerprint


class FindingList(BaseModel):
    findings: list[Finding] = Field(default_factory=list)


class ScanRequest(BaseModel):
    repo: str = Field(description="Git URL, or a local folder when ALLOW_LOCAL_PATHS=true")
    ref: str = "main"
    mode: str = "full"  # full | pr
    # PR mode only
    pr_number: int | None = None
    owner_repo: str | None = None  # "owner/name"
    head_sha: str | None = None
    check_run_id: int | None = None
    # test-only fault injection (honoured only when DEBUG_ALLOW_FAULT_INJECTION=true)
    force_report_defect: bool = False


class Decision(str, Enum):
    BLOCK = "BLOCK"
    APPROVE_WITH_WARNINGS = "APPROVE_WITH_WARNINGS"
    APPROVE = "APPROVE"
    APPROVE_OVERRIDE = "APPROVE_OVERRIDE"


class GateDecision(BaseModel):
    decision: Decision
    reasons: list[str] = Field(default_factory=list)
    blocking_finding_ids: list[str] = Field(default_factory=list)
    warning_finding_ids: list[str] = Field(default_factory=list)
    check_conclusion: str  # success | failure
    review_event: str  # APPROVE | REQUEST_CHANGES
    fail_closed: bool = False


class ReportDefect(BaseModel):
    check: str
    message: str
    finding_id: str | None = None
    blocking: bool = True


class ReportValidationResult(BaseModel):
    status: str  # approved | defects
    defects: list[ReportDefect] = Field(default_factory=list)
    checks_performed: list[str] = Field(default_factory=list)
    validator: str = "local"
