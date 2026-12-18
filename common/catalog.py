"""Weakness catalog.

Maps every tool's rule ids to one canonical family so that five analysers speak one
language: same category, severity, CWE, OWASP id, explanation and fix. Severity
follows guide section 4.3.
"""
from __future__ import annotations

from dataclasses import dataclass

from common.models import Category as C
from common.models import Severity as S


@dataclass(frozen=True)
class Family:
    key: str
    title: str
    category: C
    severity: S
    cwe: str | None
    owasp: str | None
    explanation: str
    fix: str


V, B, E, SM = C.VULNERABILITY, C.BUG, C.ERROR, C.CODE_SMELL
A01, A02, A03 = ("A01:2021 Broken Access Control", "A02:2021 Cryptographic Failures", "A03:2021 Injection")
A05, A06 = "A05:2021 Security Misconfiguration", "A06:2021 Vulnerable and Outdated Components"
A07, A08 = ("A07:2021 Identification and Authentication Failures",
            "A08:2021 Software and Data Integrity Failures")
A10 = "A10:2021 Server-Side Request Forgery"

_ALL = [
    Family("sql-injection", "SQL injection through a string-built query", V, S.CRITICAL, "CWE-89", A03,
           "A value is formatted into the SQL text instead of being bound, so whoever controls it can change the query.",
           'Bind values as parameters, for example: cursor.execute("SELECT * FROM users WHERE name = ?", (name,))'),
    Family("command-injection", "OS command injection", V, S.CRITICAL, "CWE-78", A03,
           "A dynamic string reaches a shell. Shell metacharacters in that value run as extra commands.",
           'Pass an argument list without a shell: subprocess.run(["ping", "-c", "1", host], check=True)'),
    Family("code-injection", "Dynamic code execution", V, S.CRITICAL, "CWE-95", A03,
           "eval or exec runs whatever text it receives with the full rights of the process.",
           "Parse data with ast.literal_eval or json.loads, or dispatch through an explicit lookup table."),
    Family("hardcoded-secret", "Hard-coded secret", V, S.CRITICAL, "CWE-798", A07,
           "A credential is stored in source code. Everyone with repository access, and every clone, has it.",
           'Rotate the credential, then load it at runtime: os.environ["DB_PASSWORD"] backed by Key Vault.'),
    Family("insecure-deserialization", "Insecure deserialisation", V, S.CRITICAL, "CWE-502", A08,
           "This loader can construct arbitrary objects, so a crafted payload executes code while being parsed.",
           "Use a data-only format such as json.loads, or yaml.safe_load for YAML."),
    Family("weak-hash", "Weak cryptographic hash", V, S.MAJOR, "CWE-327", A02,
           "MD5 and SHA-1 are broken for security use and fast enough to brute-force.",
           "Use hashlib.scrypt or argon2 for passwords and hashlib.sha256 for integrity."),
    Family("weak-random", "Predictable random value used for security", V, S.MAJOR, "CWE-330", A02,
           "The random module is predictable: observing some outputs reveals the next ones.",
           "Use the secrets module: secrets.token_urlsafe(32)"),
    Family("weak-cipher", "Weak cipher or cipher mode", V, S.MAJOR, "CWE-327", A02,
           "The cipher or mode in use does not protect confidentiality against known attacks.",
           "Use AES-GCM through cryptography.hazmat.primitives.ciphers.aead.AESGCM."),
    Family("path-traversal", "Path traversal", V, S.MAJOR, "CWE-22", A01,
           "A request value becomes part of a file path, so ../ sequences reach files outside the intended folder.",
           "Resolve the path and check that the base directory is one of its parents before opening it."),
    Family("xss", "Unescaped output (cross-site scripting)", V, S.MAJOR, "CWE-79", A03,
           "Input is written into HTML without escaping, so a visitor's browser runs attacker script.",
           "Render through an auto-escaping template, or escape with markupsafe.escape first."),
    Family("ssrf", "Server-side request forgery", V, S.MAJOR, "CWE-918", A10,
           "The server fetches a URL chosen by the caller, which can point at internal services.",
           "Check the host against an allow-list and block private address ranges."),
    Family("debug-mode", "Debug mode enabled", V, S.MAJOR, "CWE-489", A05,
           "The interactive debugger lets a visitor run code on the server.",
           'Drive it from configuration and default to off: app.run(debug=os.getenv("DEBUG") == "1")'),
    Family("tls-verification-disabled", "TLS certificate verification disabled", V, S.MAJOR, "CWE-295", A02,
           "Without certificate checks, anyone on the network path can read or change the traffic.",
           "Remove verify=False. For a private CA, pass its bundle path to verify."),
    Family("insecure-temp-file", "Insecure temporary file", V, S.MAJOR, "CWE-377", A01,
           "The file name is predictable or racy, so another local user can substitute the file.",
           "Use tempfile.NamedTemporaryFile or tempfile.mkstemp."),
    Family("vulnerable-dependency", "Dependency with a known vulnerability", V, S.MAJOR, "CWE-1395", A06,
           "The pinned version has a published advisory.",
           "Upgrade to a fixed version and re-run the tests."),
    Family("prompt-injection", "Text that tries to instruct an AI reviewer", V, S.MINOR, "CWE-1427", A03,
           "This text addresses automated reviewers. The gate ignores it, but its presence is suspicious.",
           "Remove the text and ask the author why it was added."),
    Family("security-other", "Security-sensitive pattern", V, S.MINOR, None, A05,
           "The analyser flagged a pattern that is often misused.", "Review the call against the cited guidance."),
    # bugs and errors
    Family("none-dereference", "Possible None dereference", B, S.MAJOR, "CWE-476", None,
           "The call returns None when nothing matches, and the result is used without a check.",
           "Handle the None case first: if row is None: return None"),
    Family("off-by-one", "Off-by-one index", B, S.MAJOR, "CWE-193", None,
           "The index runs past the last element, which raises IndexError at the boundary.",
           "Iterate over the items directly, or stop the range one earlier."),
    Family("resource-leak", "Resource is never closed", B, S.MINOR, "CWE-772", None,
           "The handle stays open when the function returns or raises, and leaks under load.",
           "Use a context manager: with open(path) as handle: ..."),
    Family("division-by-zero", "Possible division by zero", B, S.MINOR, "CWE-369", None,
           "An empty collection makes the divisor zero and raises ZeroDivisionError.",
           "Return early for the empty case before dividing."),
    Family("mutable-default", "Mutable default argument", B, S.MINOR, "CWE-665", None,
           "The default object is created once and shared by every call, so state leaks between calls.",
           "Default to None and create the object inside the function."),
    Family("swallowed-exception", "Exception silently swallowed", B, S.MINOR, "CWE-390", None,
           "The handler hides every failure, including ones that should stop the operation.",
           "Catch the specific exception and log or re-raise it."),
    Family("literal-identity", "Identity comparison with a literal", B, S.MINOR, "CWE-597", None,
           "'is' compares object identity, so equal values can compare as different.", "Use == or !=."),
    Family("undefined-name", "Undefined name", E, S.MAJOR, "CWE-457", None,
           "The name is never defined, so this line raises NameError when it runs.",
           "Define or import the name."),
    Family("syntax-error", "File does not parse", E, S.MAJOR, None, None,
           "Python cannot parse the file, so nothing in it can run or be analysed.", "Fix the syntax error."),
    Family("unpinned-dependency", "Dependency is not pinned", SM, S.MINOR, "CWE-1357", A06,
           "Builds can silently pick up a different version than the one that was reviewed.",
           "Pin an exact version, for example requests==2.32.3."),
    # smells
    Family("unused-import", "Unused import", SM, S.INFO, None, None,
           "The import is never used.", "Delete the import."),
    Family("unused-variable", "Unused variable", SM, S.INFO, None, None,
           "The value is assigned and never read.", "Delete the assignment, or use the value."),
    Family("high-complexity", "Function is too complex", SM, S.INFO, None, None,
           "Many branches make the function hard to test and change safely.",
           "Split it into smaller functions or use a lookup table."),
    Family("too-many-arguments", "Too many parameters", SM, S.INFO, None, None,
           "Long parameter lists are easy to call with arguments in the wrong order.",
           "Group related values into a dataclass."),
    Family("long-function", "Function is too long", SM, S.INFO, None, None,
           "The function does several jobs, which hides defects and blocks reuse.",
           "Extract each step into a named helper."),
    Family("duplicate-code", "Duplicated function body", SM, S.INFO, None, None,
           "The same logic exists twice, so a fix in one copy is missed in the other.",
           "Keep one implementation and call it from both places."),
    Family("naming", "Name does not follow the convention", SM, S.INFO, None, None,
           "The name breaks the PEP 8 convention used by the team.", "Rename it to the snake_case form."),
    Family("commented-code", "Commented-out code", SM, S.INFO, None, None,
           "Dead code in comments goes stale and misleads readers.", "Delete it; version control keeps it."),
    Family("nested-if", "Nested ifs can be merged", SM, S.INFO, None, None,
           "Extra nesting makes the condition harder to read.", "Combine the conditions with 'and'."),
    Family("wildcard-import", "Wildcard import", SM, S.INFO, None, None,
           "It is unclear which names are in scope, and later additions can shadow yours.",
           "Import the names you use."),
    Family("maintainability", "Maintainability issue", SM, S.INFO, None, None,
           "The pattern makes the code harder to maintain.", "Simplify as suggested by the rule."),
]
FAMILIES = {f.key: f for f in _ALL}

BANDIT = {
    "B608": "sql-injection",
    "B602": "command-injection", "B605": "command-injection", "B604": "command-injection",
    "B307": "code-injection", "B102": "code-injection",
    "B105": "hardcoded-secret", "B106": "hardcoded-secret", "B107": "hardcoded-secret",
    "B301": "insecure-deserialization", "B302": "insecure-deserialization",
    "B506": "insecure-deserialization",
    "B303": "weak-hash", "B324": "weak-hash", "B304": "weak-cipher", "B305": "weak-cipher",
    "B311": "weak-random",
    "B201": "debug-mode", "B501": "tls-verification-disabled", "B323": "tls-verification-disabled",
    "B306": "insecure-temp-file", "B108": "insecure-temp-file",
    "B110": "swallowed-exception", "B112": "swallowed-exception",
}
# Import notices and informational rules with no evidence of a defect on their own.
BANDIT_SKIP = {"B101", "B403", "B404", "B405", "B406", "B408", "B410", "B413", "B603", "B606", "B607",
               "B113", "B310"}

RUFF = {
    "F401": "unused-import", "F841": "unused-variable", "F821": "undefined-name",
    "F632": "literal-identity", "F403": "wildcard-import", "C901": "high-complexity",
    "PLR0913": "too-many-arguments", "N802": "naming", "N806": "naming", "N801": "naming",
    "ERA001": "commented-code", "SIM102": "nested-if", "B006": "mutable-default",
    "E722": "swallowed-exception", "invalid-syntax": "syntax-error",
}
