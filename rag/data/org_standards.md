---
source: Organisation coding standards (sample)
url: docs/org-coding-standards
language: python
---

## ORG-001 Parameterised queries only
<!-- rule_id=ORG-001 cwe_id=CWE-89 topic=sql mandatory=true -->
Every SQL statement must bind its values as parameters. Building SQL by string formatting is not allowed, including in scripts and tests. Column names chosen at run time must come from an allow-list constant.

## ORG-002 No secrets in source control
<!-- rule_id=ORG-002 cwe_id=CWE-798 topic=secrets mandatory=true -->
Credentials live in Azure Key Vault. A secret that was committed must be rotated the same day, even if the commit was removed.

## ORG-003 Error handling
<!-- rule_id=ORG-003 cwe_id=CWE-390 topic=error-handling mandatory=true -->
Do not use a bare except or an except block that only contains pass. Catch specific exceptions, log with the request id, and re-raise when the caller must know.

## ORG-004 Logging
<!-- rule_id=ORG-004 topic=logging mandatory=true -->
Use the logging module with structured fields, not print. Never log passwords, tokens, or personal data.

## ORG-005 Naming
<!-- rule_id=ORG-005 topic=naming mandatory=false -->
Functions and variables use snake_case, classes use PascalCase, and constants use UPPER_CASE. Names say what a value means, not its type.

## ORG-006 Function size and complexity
<!-- rule_id=ORG-006 topic=complexity mandatory=false -->
Keep functions under 50 lines, cyclomatic complexity at 10 or below, and at most 6 parameters. Split a function that does more than one job. Remove duplicated code and commented-out code.

## ORG-007 Dependency policy
<!-- rule_id=ORG-007 cwe_id=CWE-1395 topic=dependencies mandatory=true -->
Pin exact versions. A dependency with a known vulnerability and a published fix must be upgraded before merge. Unused imports and dependencies are removed.

## ORG-008 Resource handling
<!-- rule_id=ORG-008 cwe_id=CWE-772 topic=resources mandatory=true -->
Open files, sockets and database connections in a with statement.
