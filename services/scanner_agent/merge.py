"""Merge reports of the same weakness from several tools into one finding."""
from __future__ import annotations

from common.models import SEVERITY_ORDER, Finding, fingerprint

# When two tools agree, keep the location from the more precise one.
PRECISION = {"semgrep": 0, "ast": 1, "ruff": 2, "gitleaks": 3, "bandit": 4, "pip-audit": 0, "builtin": 5, "llm": 6}


def _same(a: Finding, b: Finding) -> bool:
    if a.file_path != b.file_path or a.family != b.family:
        return False
    if set(a.sources) & set(b.sources):  # one tool reporting twice means two locations
        return a.start_line == b.start_line and a.rule_id == b.rule_id
    return a.start_line <= b.end_line + 2 and b.start_line <= a.end_line + 2


def merge(findings: list[Finding]) -> list[Finding]:
    out: list[Finding] = []
    order = sorted(findings, key=lambda f: (PRECISION.get(f.sources[0], 9), f.file_path, f.start_line))
    for f in order:
        match = min((o for o in out if _same(o, f)), key=lambda o: abs(o.start_line - f.start_line), default=None)
        if match is None:
            out.append(f.model_copy(deep=True))
            continue
        new = [s for s in f.sources if s not in match.sources]
        match.sources += new
        if new:  # independent agreement
            match.confidence = round(min(0.98, max(match.confidence, f.confidence) + 0.05), 2)
        if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[match.severity]:
            match.severity = f.severity
    for f in out:
        f.fingerprint = fingerprint(f)
        f.id = f"F-{f.fingerprint[:8]}-{f.start_line}"
    return sorted(out, key=lambda f: (SEVERITY_ORDER[f.severity], f.file_path, f.start_line))
