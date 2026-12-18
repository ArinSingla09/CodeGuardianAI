"""Typed contracts exchanged by every agent (guide section 4.2)."""
from __future__ import annotations

import hashlib
import re
from enum import Enum

from pydantic import BaseModel, Field, field_validator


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


class Citation(BaseModel):
    source: str
    title: str
    url: str = ""


class Finding(BaseModel):
    # --- fields required by the guide ---
    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(description="Exact code snippet from the repo (secrets masked)")
    explanation: str
    rule_id: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    suggested_fix: str
    confidence: float = Field(default=0.0, ge=0, le=1)
    validated: bool = False
    # --- traceability extensions ---
    family: str = ""  # canonical weakness key, used to merge tools
    sources: list[str] = []  # tools (or "llm") that reported it
    citations: list[Citation] = []
    justification: str = ""  # why the validator kept or rejected it
    fingerprint: str = ""
    status: str = "new"  # new | existing
    gating: bool = True  # False for neighbour files in PR mode

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, v: str | None) -> str | None:
        if v is not None and not re.fullmatch(r"CWE-\d{1,5}", v):
            raise ValueError("cwe must look like CWE-89")
        return v

    @property
    def key(self) -> tuple[str, str, int]:
        return (self.file_path, self.family or self.rule_id or self.title, self.start_line)


def fingerprint(f: Finding) -> str:
    """Stable across line shifts: weakness + path + whitespace-insensitive snippet."""
    snippet = re.sub(r"\s+", "", f.evidence)
    raw = f"{f.family or f.rule_id}|{f.file_path}|{snippet}"
    return hashlib.sha256(raw.encode()).hexdigest()[:20]


def count_by(findings: list[Finding], attr: str) -> dict[str, int]:
    enum = Severity if attr == "severity" else Category
    return {e.value: sum(getattr(f, attr) == e for f in findings) for e in enum}


class Decision(str, Enum):
    APPROVE = "approve"
    APPROVE_WITH_WARNINGS = "approve_with_warnings"
    BLOCK = "block"
    OVERRIDDEN = "approve_override"
