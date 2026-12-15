---
source: CodeGuardian Python secure coding guide (based on OWASP Cheat Sheet Series - https://cheatsheetseries.owasp.org/)
topic: secure-coding
language: python
---
# Python secure coding guide

## Building SQL queries safely in Python
<!-- meta: cwe_id=CWE-89 owasp_id=A03:2021 -->
Always use the DB-API parameter substitution of your driver. sqlite3 uses `?` placeholders, psycopg uses
`%s` placeholders - but the values are passed as a separate tuple, never with the `%` operator:
`cursor.execute("SELECT id FROM users WHERE email = ?", (email,))`. With SQLAlchemy use bound parameters
(`text("... WHERE email = :email")`, `{"email": email}`) or the ORM. Table and column names cannot be
parameterised: map them through an allow-list dictionary.

## Running external commands safely
<!-- meta: cwe_id=CWE-78 owasp_id=A03:2021 -->
Use `subprocess.run(["tool", arg1, arg2], shell=False, check=True, timeout=30)`. Never interpolate user input
into a string passed to `os.system`, `os.popen` or `subprocess(..., shell=True)`. Validate arguments (for
example a hostname with a strict regular expression) and use `shlex.quote` only as a last resort.

## Secrets and configuration
<!-- meta: cwe_id=CWE-798 owasp_id=A07:2021 -->
Never commit passwords, API keys, tokens or connection strings. In Azure, use managed identity
(`DefaultAzureCredential`) to reach services without secrets, and Key Vault for the secrets that remain.
Locally use environment variables loaded from a git-ignored `.env`. Run Gitleaks in pre-commit and CI.

## Password storage
<!-- meta: cwe_id=CWE-916 owasp_id=A02:2021 -->
Use `argon2-cffi`, `bcrypt` or `hashlib.scrypt` with a per-user random salt. `hashlib.md5(password)` and
`hashlib.sha256(password)` are not acceptable for passwords. Compare hashes with `hmac.compare_digest`.

## Deserialisation
<!-- meta: cwe_id=CWE-502 owasp_id=A08:2021 -->
Do not use `pickle`, `marshal` or `shelve` on data that crosses a trust boundary (HTTP bodies, cookies, uploads,
queues, caches shared with other tenants). Use `json` with validation (Pydantic). For YAML use
`yaml.safe_load`.

## Error handling and logging
<!-- meta: cwe_id=CWE-703 owasp_id=A09:2021 -->
Catch the narrowest exception type, log with context (never log secrets or personal data) and re-raise or
return a clear error. Do not use bare `except:`; do not swallow exceptions with `pass`.

## Resource management
<!-- meta: cwe_id=CWE-772 -->
Open files, sockets, locks and database connections in `with` blocks so they are released even when an
exception occurs. Use `contextlib.closing` for objects that only provide `close()`.

## Input validation
<!-- meta: cwe_id=CWE-20 owasp_id=A03:2021 -->
Validate type, length, format and range of every external input at the boundary (Pydantic models for APIs).
Prefer allow-lists to deny-lists.
