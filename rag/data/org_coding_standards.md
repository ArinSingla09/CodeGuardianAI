---
source: Organisation coding standards v1.0 (sample for the CodeGuardian capstone)
topic: org-standard
language: python
---
# Organisation coding standards (sample)

## ORG-SEC-001 No secrets in source code
<!-- meta: rule_id=ORG-SEC-001 mandatory=true cwe_id=CWE-798 -->
Secrets (passwords, API keys, tokens, connection strings, private keys) must never be committed. Use Azure Key
Vault and managed identity. A committed secret is a critical finding and must be rotated even after removal.

## ORG-SEC-002 Parameterised data access only
<!-- meta: rule_id=ORG-SEC-002 mandatory=true cwe_id=CWE-89 -->
All database access must use parameterised queries or the approved ORM. String-built SQL is not permitted
under any circumstances, including internal tools.

## ORG-SEC-003 No shell invocation with dynamic input
<!-- meta: rule_id=ORG-SEC-003 mandatory=true cwe_id=CWE-78 -->
`os.system`, `os.popen` and `shell=True` are forbidden for any command containing variables.

## ORG-SEC-004 Approved cryptography
<!-- meta: rule_id=ORG-SEC-004 mandatory=true cwe_id=CWE-327 -->
Only SHA-256 or stronger for hashing, argon2/bcrypt/scrypt for passwords, AES-GCM for encryption. MD5 and SHA1
are forbidden for security purposes.

## ORG-SEC-005 No pickle across trust boundaries
<!-- meta: rule_id=ORG-SEC-005 mandatory=true cwe_id=CWE-502 -->
Use JSON with Pydantic validation for any data received from users, files or other services.

## ORG-DEP-001 Dependency policy
<!-- meta: rule_id=ORG-DEP-001 mandatory=true cwe_id=CWE-1104 -->
All dependencies are pinned in requirements files and audited in CI. Known vulnerabilities with an available fix
must be resolved before merge (major). Vulnerabilities without a fix require a recorded accepted-risk decision.

## ORG-ERR-001 Error handling
<!-- meta: rule_id=ORG-ERR-001 mandatory=true cwe_id=CWE-703 -->
Bare `except:` is not allowed. Exceptions must be caught specifically, logged with the correlation id and either
handled or re-raised. Swallowing exceptions in core flows is a major bug.

## ORG-LOG-001 Logging
<!-- meta: rule_id=ORG-LOG-001 mandatory=true cwe_id=CWE-532 -->
Use the structured logger. Never log secrets, tokens, passwords or full personal data. Use print only in CLI
tools.

## ORG-QUAL-001 Function size and complexity
<!-- meta: rule_id=ORG-QUAL-001 mandatory=false -->
Functions should stay under 50 lines and a cyclomatic complexity of 8. More than 6 parameters indicates the need
for a parameter object. Treated as informational code smells.

## ORG-QUAL-002 Naming
<!-- meta: rule_id=ORG-QUAL-002 mandatory=false -->
Use descriptive snake_case names; avoid single-letter names other than loop indices and never use `l`, `O` or
`I`. Constants are UPPER_CASE.

## ORG-QUAL-003 No duplicated logic and no dead code
<!-- meta: rule_id=ORG-QUAL-003 mandatory=false -->
Duplicated blocks longer than five lines must be extracted into a shared function. Unused imports, variables and
unreachable code must be removed.

## ORG-QUAL-004 Global state
<!-- meta: rule_id=ORG-QUAL-004 mandatory=false -->
Avoid the `global` statement and module-level mutable state; pass dependencies explicitly.
