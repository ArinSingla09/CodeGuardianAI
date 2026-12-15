"""Normalise every static-analysis tool's output into the Finding schema.

No LLM is involved here: this is the deterministic evidence layer. Evidence is
always re-read from the file itself (never trusted from tool output), and
secrets are masked before they leave this server.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from common.evidence import SECRET_CWES, mask_known_patterns, mask_secret_literals, mask_value
from common.models import Category, Finding, Severity

C, MJ, MN, IN = Severity.CRITICAL, Severity.MAJOR, Severity.MINOR, Severity.INFO
V, B, S, E = Category.VULNERABILITY, Category.BUG, Category.CODE_SMELL, Category.ERROR

OWASP = {
    "CWE-89": "A03:2021 Injection", "CWE-78": "A03:2021 Injection", "CWE-94": "A03:2021 Injection",
    "CWE-95": "A03:2021 Injection", "CWE-79": "A03:2021 Injection", "CWE-22": "A01:2021 Broken Access Control",
    "CWE-798": "A07:2021 Identification and Authentication Failures", "CWE-259": "A07:2021 Identification and Authentication Failures",
    "CWE-327": "A02:2021 Cryptographic Failures", "CWE-328": "A02:2021 Cryptographic Failures",
    "CWE-916": "A02:2021 Cryptographic Failures", "CWE-330": "A02:2021 Cryptographic Failures",
    "CWE-295": "A02:2021 Cryptographic Failures", "CWE-502": "A08:2021 Software and Data Integrity Failures",
    "CWE-1104": "A06:2021 Vulnerable and Outdated Components", "CWE-937": "A06:2021 Vulnerable and Outdated Components",
    "CWE-489": "A05:2021 Security Misconfiguration", "CWE-918": "A10:2021 Server-Side Request Forgery",
}

# Bandit test id -> (category, severity, cwe, title, suggested fix)
BANDIT_MAP: dict[str, tuple] = {
    "B608": (V, C, "CWE-89", "SQL injection through string-built query",
             "Use a parameterised query, e.g. cursor.execute('SELECT ... WHERE name = ?', (name,))."),
    "B602": (V, C, "CWE-78", "OS command injection via subprocess with shell=True",
             "Pass the command as a list and keep shell=False: subprocess.run(['ping', '-c', '1', host], check=True)."),
    "B605": (V, C, "CWE-78", "OS command injection via os.system",
             "Replace os.system with subprocess.run([...], shell=False) and validate the argument against an allow-list."),
    "B604": (V, C, "CWE-78", "Function call with shell=True", "Avoid shell=True; pass arguments as a list."),
    "B307": (V, C, "CWE-95", "Use of eval on dynamic input", "Use ast.literal_eval for literals or a safe parser."),
    "B102": (V, C, "CWE-94", "Use of exec", "Remove exec; dispatch through an explicit mapping of allowed operations."),
    "B105": (V, C, "CWE-798", "Hard-coded secret", "Load the secret at runtime from Azure Key Vault or an environment variable; rotate the exposed value."),
    "B106": (V, C, "CWE-798", "Hard-coded secret passed as argument", "Load the secret from Key Vault or the environment; rotate it."),
    "B107": (V, C, "CWE-798", "Hard-coded secret as default argument", "Remove the default; load the secret from Key Vault."),
    "B301": (V, MJ, "CWE-502", "Insecure deserialisation with pickle",
             "Never unpickle untrusted data; use json.loads with schema validation instead."),
    "B506": (V, MJ, "CWE-502", "Unsafe yaml.load", "Use yaml.safe_load."),
    "B303": (V, MJ, "CWE-327", "Weak hash algorithm (MD5/SHA1)",
             "For passwords use a slow salted KDF (hashlib.scrypt, bcrypt or argon2); otherwise use SHA-256."),
    "B324": (V, MJ, "CWE-327", "Weak hash algorithm (MD5/SHA1)",
             "For passwords use hashlib.scrypt / bcrypt / argon2 with a per-user salt; otherwise SHA-256."),
    "B304": (V, MJ, "CWE-327", "Insecure cipher", "Use AES-GCM from the cryptography package."),
    "B501": (V, MJ, "CWE-295", "TLS certificate verification disabled", "Remove verify=False."),
    "B201": (V, MJ, "CWE-489", "Flask debug mode enabled", "Never run with debug=True in production."),
    "B311": (V, MN, "CWE-330", "Non-cryptographic random generator", "Use the secrets module for security-sensitive values."),
    "B108": (V, MN, "CWE-377", "Insecure temporary file", "Use tempfile.mkstemp / NamedTemporaryFile."),
    "B110": (S, MN, None, "try/except/pass swallows errors", "Log or handle the exception explicitly."),
}
BANDIT_SKIP = {"B101", "B403", "B404", "B603", "B607"}  # import-only / noisy informational checks

SEMGREP_SEV = {"ERROR": MJ, "WARNING": MN, "INFO": IN}

# Ruff rule (prefix match, longest first) -> (category, severity, title, fix)
RUFF_MAP: dict[str, tuple] = {
    "F821": (E, MJ, "Undefined name", "Define or import the name before use."),
    "F822": (E, MJ, "Undefined name in __all__", "Fix __all__."),
    "F823": (E, MJ, "Local variable referenced before assignment", "Assign the variable before use."),
    "F632": (B, MJ, "Identity comparison with a literal ('is' instead of '==')", "Use == / != to compare values."),
    "F401": (S, IN, "Unused import", "Remove the unused import."),
    "F841": (S, IN, "Unused local variable", "Remove the variable or use it."),
    "F811": (S, IN, "Redefinition of unused name", "Remove the duplicate definition."),
    "E722": (S, MN, "Bare except clause", "Catch specific exceptions (e.g. except ValueError:) and log them."),
    "E741": (S, IN, "Ambiguous variable name", "Use a descriptive name instead of l / O / I."),
    "E711": (S, IN, "Comparison to None with ==", "Use 'is None'."),
    "B006": (B, MN, "Mutable default argument", "Use None as the default and create the list/dict inside the function."),
    "B007": (S, IN, "Unused loop control variable", "Rename the variable to _ or use it."),
    "B904": (S, IN, "raise without from inside except", "Use 'raise ... from err'."),
    "C901": (S, IN, "Function is too complex", "Split the function into smaller, single-purpose functions."),
    "PLR0913": (S, IN, "Too many function arguments", "Group related parameters into a dataclass or object."),
    "PLR0912": (S, IN, "Too many branches", "Simplify control flow; extract helpers or use a lookup table."),
    "PLR0915": (S, IN, "Too many statements", "Split the function into smaller functions."),
    "PLW0603": (S, MN, "Use of global statement", "Avoid mutable global state; pass values explicitly or use a class."),
    "SIM115": (B, MN, "File opened without a context manager (resource leak)", "Use 'with open(...) as f:' so the file is always closed."),
    "SIM102": (S, IN, "Nested if statements can be collapsed", "Combine the conditions with 'and'."),
}
RUFF_SELECT = ",".join(sorted(RUFF_MAP))


def _read_lines(repo_dir: Path, rel: str) -> list[str]:
    try:
        return (repo_dir / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []


def _evidence(repo_dir: Path, rel: str, start: int, end: int, max_lines: int = 6) -> str:
    lines = _read_lines(repo_dir, rel)
    end = min(end, start + max_lines - 1, len(lines))
    return "\n".join(lines[start - 1:end]).strip() if lines and start >= 1 else ""


def _rel(repo_dir: Path, filename: str) -> str:
    p = Path(filename)
    try:
        return (p if p.is_absolute() else (repo_dir / p)).resolve().relative_to(repo_dir.resolve()).as_posix()
    except ValueError:
        return p.as_posix().lstrip("./")


def _id(tool: str, rule: str, rel: str, line: int) -> str:
    return "T-" + hashlib.sha1(f"{tool}|{rule}|{rel}|{line}".encode()).hexdigest()[:10]


def _make(tool, rule, rel, start, end, category, severity, title, explanation, fix, cwe, evidence, confidence) -> dict[str, Any]:
    if cwe in SECRET_CWES:  # never let a secret leave this server - in evidence OR tool messages
        evidence = mask_secret_literals(evidence)
        explanation = mask_secret_literals(explanation)
    explanation = mask_known_patterns(explanation)
    f = Finding(id=_id(tool, rule, rel, start), category=category, severity=severity, title=title, file_path=rel,
                start_line=start, end_line=max(start, end), evidence=evidence, explanation=explanation,
                rule_id=f"{tool}:{rule}", cwe=cwe, owasp=OWASP.get(cwe or ""), suggested_fix=fix,
                confidence=confidence, tool=tool)
    f.compute_fingerprint()
    return f.model_dump(mode="json")


_CONF = {"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.5}


def normalise_bandit(data: dict[str, Any], repo_dir: Path) -> list[dict[str, Any]]:
    out = []
    for r in data.get("results", []):
        test_id = r.get("test_id", "")
        if test_id in BANDIT_SKIP:
            continue
        rel = _rel(repo_dir, r["filename"])
        start = int(r.get("line_number", 1))
        rng = r.get("line_range") or [start]
        end = max(rng) if rng else start
        cwe = f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe", {}).get("id") else None
        if test_id in BANDIT_MAP:
            cat, sev, cwe_m, title, fix = BANDIT_MAP[test_id]
            cwe = cwe_m or cwe
        else:
            cat = V
            sev = {"HIGH": MJ, "MEDIUM": MN, "LOW": IN}.get(r.get("issue_severity", "LOW"), IN)
            title, fix = r.get("test_name", test_id).replace("_", " ").capitalize(), "Review and remediate per the referenced CWE."
        out.append(_make("bandit", test_id, rel, start, end, cat, sev, title, r.get("issue_text", title), fix, cwe,
                         _evidence(repo_dir, rel, start, end), _CONF.get(r.get("issue_confidence", "MEDIUM"), 0.7)))
    return out


def normalise_semgrep(data: dict[str, Any], repo_dir: Path) -> list[dict[str, Any]]:
    out = []
    for r in data.get("results", []):
        rel = _rel(repo_dir, r["path"])
        start, end = int(r["start"]["line"]), int(r["end"]["line"])
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe_raw = meta.get("cwe")
        cwe_raw = cwe_raw[0] if isinstance(cwe_raw, list) and cwe_raw else cwe_raw
        m = re.search(r"CWE-\d+", str(cwe_raw or ""))
        cwe = m.group(0) if m else None
        sev = Severity(meta["cg_severity"]) if meta.get("cg_severity") else SEMGREP_SEV.get(extra.get("severity", "INFO"), IN)
        cat = Category(meta["cg_category"]) if meta.get("cg_category") else V
        rule = r.get("check_id", "semgrep").split(".")[-1]
        out.append(_make("semgrep", rule, rel, start, end, cat, sev, meta.get("cg_title") or rule.replace("-", " ").capitalize(),
                         extra.get("message", ""), meta.get("cg_fix") or "See the referenced rule guidance.", cwe,
                         _evidence(repo_dir, rel, start, end), {"HIGH": 0.9, "MEDIUM": 0.75, "LOW": 0.55}.get(meta.get("confidence", "MEDIUM"), 0.75)))
    return out


def _ruff_lookup(code: str):
    for key in sorted(RUFF_MAP, key=len, reverse=True):
        if code.startswith(key):
            return RUFF_MAP[key]
    return None


def normalise_ruff(data: list[dict[str, Any]], repo_dir: Path) -> list[dict[str, Any]]:
    out = []
    for r in data or []:
        code = r.get("code") or ""
        mapped = _ruff_lookup(code)
        if not mapped:
            continue
        cat, sev, title, fix = mapped
        rel = _rel(repo_dir, r["filename"])
        start = int(r["location"]["row"])
        end = int((r.get("end_location") or r["location"])["row"])
        if code in ("C901", "PLR0913", "PLR0912", "PLR0915"):
            end = start  # function signature line is the evidence
        out.append(_make("ruff", code, rel, start, end, cat, sev, title, r.get("message", title), fix, None,
                         _evidence(repo_dir, rel, start, end, max_lines=3), 0.95 if cat != S else 0.9))
    return out


def normalise_gitleaks(data: list[dict[str, Any]], repo_dir: Path) -> list[dict[str, Any]]:
    out = []
    for r in data or []:
        rel = _rel(repo_dir, r.get("File", ""))
        start, end = int(r.get("StartLine", 1)), int(r.get("EndLine", r.get("StartLine", 1)))
        ev = mask_value(_evidence(repo_dir, rel, start, end), r.get("Secret", ""))
        out.append(_make("gitleaks", r.get("RuleID", "secret"), rel, start, end, V, C,
                         f"Hard-coded secret ({r.get('Description') or r.get('RuleID')})",
                         "A credential is committed to source control; anyone with repository access can use it.",
                         "Remove the secret from code, rotate it immediately, and load it from Azure Key Vault at runtime.",
                         "CWE-798", ev, 0.9))
    return out


def normalise_pip_audit(data: dict[str, Any], repo_dir: Path, req_rel: str) -> list[dict[str, Any]]:
    out = []
    lines = _read_lines(repo_dir, req_rel)
    deps = data.get("dependencies", data if isinstance(data, list) else [])
    for dep in deps:
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        name = dep.get("name", "")
        line_no = next((i for i, ln in enumerate(lines, 1)
                        if re.match(rf"^\s*{re.escape(name)}\s*([=<>!~\[]|$)", ln, re.I)), 1)
        ids = ", ".join(v.get("id", "") for v in vulns)
        aliases = sorted({a for v in vulns for a in v.get("aliases", []) if a.startswith("CVE-")})
        fixes = sorted({fv for v in vulns for fv in v.get("fix_versions", [])})
        fix = f"Upgrade {name} to {fixes[-1]} or later." if fixes else f"Replace or remove {name}; no fixed version published."
        out.append(_make("pip-audit", vulns[0].get("id", "vuln"), req_rel, line_no, line_no, V,
                         MJ if fixes else MN, f"Vulnerable dependency {name} {dep.get('version', '')}",
                         f"{name} {dep.get('version', '')} has known vulnerabilities: {ids}"
                         + (f" ({', '.join(aliases)})" if aliases else "") + ". " + (vulns[0].get("description", "")[:300]),
                         fix, "CWE-1104", lines[line_no - 1].strip() if lines else name, 0.95))
    return out
