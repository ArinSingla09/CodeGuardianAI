"""Turn each tool's native output into Finding objects. No LLM involvement.

The evidence is always re-read from the file, never copied from tool output, so a
finding cannot carry text that is not in the repository. Secrets are masked here,
before anything leaves analysis-mcp.
"""
from __future__ import annotations

import re
from pathlib import Path

from common.catalog import BANDIT, BANDIT_SKIP, FAMILIES, RUFF
from common.masking import mask_for
from common.models import Finding, Severity

BANDIT_CONF = {"HIGH": 0.8, "MEDIUM": 0.65, "LOW": 0.5}


class Files:
    def __init__(self, base: Path):
        self.base, self._cache = base, {}

    def lines(self, rel: str) -> list[str]:
        if rel not in self._cache:
            self._cache[rel] = (self.base / rel).read_text("utf-8", errors="replace").splitlines()
        return self._cache[rel]

    def rel(self, path: str) -> str:
        p = Path(path)
        return (p.resolve().relative_to(self.base) if p.is_absolute() else p).as_posix()


def make(files: Files, family: str, rel: str, start: int, end: int, rule: str, source: str,
         conf: float, *, title: str = "", explanation: str = "", fix: str = "",
         severity: Severity | None = None) -> Finding | None:
    fam, lines = FAMILIES[family], files.lines(rel)
    if not lines:
        return None
    start = min(max(1, start), len(lines))
    end = min(max(start, end), len(lines), start + 11)  # keep snippets readable
    return Finding(
        id=f"{source}-{rule}-{rel}-{start}", category=fam.category, severity=severity or fam.severity,
        title=title or fam.title, file_path=rel, start_line=start, end_line=end,
        evidence=mask_for(fam.cwe, "\n".join(lines[start - 1:end])),
        explanation=explanation or fam.explanation, rule_id=rule, cwe=fam.cwe, owasp=fam.owasp,
        suggested_fix=fix or fam.fix, confidence=conf, family=family, sources=[source],
    )


def bandit(data: dict, files: Files) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        rule = r["test_id"]
        if rule in BANDIT_SKIP:
            continue
        rng = r.get("line_range") or [r["line_number"]]
        fam = BANDIT.get(rule, "security-other")
        extra = {"title": r["test_name"].replace("_", " "), "explanation": r["issue_text"]} \
            if fam == "security-other" else {}
        out.append(make(files, fam, files.rel(r["filename"]), r["line_number"],
                        max(rng[-1], r["line_number"]), f"bandit:{rule}", "bandit",
                        BANDIT_CONF.get(r["issue_confidence"], 0.5), **extra))
    return [f for f in out if f]


def semgrep(data: dict, files: Files) -> list[Finding]:
    out = []
    for r in data.get("results", []):
        meta = r["extra"].get("metadata", {})
        rule = r["check_id"].split(".")[-1]
        out.append(make(files, meta.get("family", "security-other"), files.rel(r["path"]),
                        r["start"]["line"], r["end"]["line"], f"semgrep:{rule}", "semgrep",
                        float(meta.get("confidence_score", 0.8)), explanation=r["extra"]["message"].strip()))
    return [f for f in out if f]


def ruff(data: list, files: Files) -> list[Finding]:
    out = []
    for r in data:
        code = r.get("code") or "invalid-syntax"
        fam = RUFF.get(code, "maintainability")
        start = r["location"]["row"]
        # Complexity rules span the whole function; the signature line is the evidence.
        end = start if fam in ("high-complexity", "too-many-arguments") else r["end_location"]["row"]
        msg = r["message"].rstrip(".") + "."
        base = FAMILIES[fam]
        out.append(make(files, fam, files.rel(r["filename"]), start, end, f"ruff:{code}", "ruff",
                        0.5 if code == "ERA001" else 0.9, explanation=f"{msg} {base.explanation}"))
    return [f for f in out if f]


def gitleaks(data: list, files: Files) -> list[Finding]:
    out = []
    for r in data or []:
        out.append(make(files, "hardcoded-secret", files.rel(r["File"]), r["StartLine"], r["EndLine"],
                        f"gitleaks:{r['RuleID']}", "gitleaks", 0.85))
    return [f for f in out if f]


def pip_audit(data: dict, files: Files, rel: str) -> list[Finding]:
    out = []
    lines = files.lines(rel)
    for d in data.get("dependencies", []):
        if not d.get("vulns"):
            continue
        name = re.sub(r"[-_.]+", "-", d["name"]).lower()
        row = next((i for i, ln in enumerate(lines, 1)
                    if re.sub(r"[-_.]+", "-", re.split(r"[=<>!~\[; ]", ln.strip())[0]).lower() == name), 1)
        # Two advisory databases can list the same CVE.
        ids = list(dict.fromkeys(next((a for a in v.get("aliases", []) if a.startswith("CVE")), v["id"])
                                 for v in d["vulns"]))
        fixed = sorted({x for v in d["vulns"] for x in v.get("fix_versions", [])}, key=_ver)
        shown = ", ".join(ids[:5]) + (f" and {len(ids) - 5} more" if len(ids) > 5 else "")
        out.append(make(
            files, "vulnerable-dependency", rel, row, row, f"pip-audit:{ids[0]}", "pip-audit", 0.95,
            title=f"{d['name']} {d['version']} has {len(ids)} known "
                  f"{'vulnerability' if len(ids) == 1 else 'vulnerabilities'}",
            explanation=f"Published advisories for {d['name']} {d['version']}: {shown}.",
            fix=f"Upgrade to {d['name']}=={fixed[-1]} or later." if fixed else
                "No fixed version is published. Replace the package or restrict how it is used."))
    return [f for f in out if f]


def _ver(v: str):
    return [int(x) if x.isdigit() else 0 for x in re.split(r"[.\-+a-z]+", v) if x != ""]
