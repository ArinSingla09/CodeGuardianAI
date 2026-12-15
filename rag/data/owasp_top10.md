---
source: OWASP Top 10:2021 - https://owasp.org/Top10/
topic: owasp
language: any
---
# OWASP Top 10 (2021) - summary for code review

## A01:2021 Broken Access Control
<!-- meta: owasp_id=A01:2021 cwe_id=CWE-22 -->
Access control enforces that users cannot act outside their intended permissions. Typical defects: missing
authorisation checks on endpoints, insecure direct object references (changing an id in the URL to read
another user's record), path traversal (CWE-22) when a user-supplied file name is joined to a base folder,
CORS misconfiguration, and elevation of privilege. Review guidance: every request handler that reads or
changes data must check the caller's identity and ownership of the resource on the server side; deny by
default; resolve file paths and verify they stay inside the permitted directory.

## A02:2021 Cryptographic Failures
<!-- meta: owasp_id=A02:2021 cwe_id=CWE-327 -->
Failures related to cryptography that expose sensitive data: weak or broken algorithms such as MD5, SHA1, DES
or RC4 (CWE-327), unsalted or fast password hashing (CWE-916), hard-coded keys, disabled certificate
validation (CWE-295) and use of non-cryptographic random numbers for tokens (CWE-330). Review guidance:
passwords must be hashed with a slow, salted key-derivation function (argon2, bcrypt, scrypt, PBKDF2 with a
high iteration count); use the `secrets` module for tokens; never pass `verify=False` to TLS clients.

## A03:2021 Injection
<!-- meta: owasp_id=A03:2021 cwe_id=CWE-89 -->
An application is vulnerable to injection when user-supplied data is not validated, filtered or sanitised
and is concatenated into an interpreter command: SQL (CWE-89), OS commands (CWE-78), code evaluation
(CWE-94, CWE-95), LDAP, XPath or templates. Cross-site scripting (CWE-79) is also part of this category.
Review guidance: use parameterised queries / prepared statements, never build SQL with f-strings, `%` or
`+`; call subprocess with an argument list and `shell=False`; never pass untrusted input to `eval`/`exec`;
validate input against allow-lists; encode output for its context.

## A04:2021 Insecure Design
<!-- meta: owasp_id=A04:2021 -->
Missing or ineffective security controls at design level: no rate limiting on authentication, business logic
that trusts client-side values, missing threat modelling. Review guidance: look for flows where limits,
quotas or server-side validation are absent.

## A05:2021 Security Misconfiguration
<!-- meta: owasp_id=A05:2021 cwe_id=CWE-489 -->
Insecure default configuration, verbose error messages with stack traces, debug mode enabled in production
(for example Flask `debug=True`, CWE-489), unnecessary features enabled, missing security headers.

## A06:2021 Vulnerable and Outdated Components
<!-- meta: owasp_id=A06:2021 cwe_id=CWE-1104 -->
Using libraries with known vulnerabilities (CVE). Dependencies must be pinned and audited (pip-audit, npm
audit, Trivy) and upgraded to fixed versions. A dependency with a known, exploitable vulnerability and an
available fix is a major finding.

## A07:2021 Identification and Authentication Failures
<!-- meta: owasp_id=A07:2021 cwe_id=CWE-798 -->
Weak authentication: hard-coded credentials (CWE-798, CWE-259), credential stuffing exposure, weak
passwords, missing MFA, session ids in URLs. Hard-coded secrets in source code are critical: anyone with
read access to the repository can use them, and they persist in git history. Remediation: remove, rotate,
and load secrets at runtime from a secret store such as Azure Key Vault or managed identity.

## A08:2021 Software and Data Integrity Failures
<!-- meta: owasp_id=A08:2021 cwe_id=CWE-502 -->
Code and infrastructure that do not protect against integrity violations: insecure deserialisation of
untrusted data (CWE-502, for example Python `pickle.loads`, `yaml.load` without SafeLoader), unsigned
updates, untrusted CI/CD plugins. Deserialising attacker-controlled pickle data leads to remote code
execution.

## A09:2021 Security Logging and Monitoring Failures
<!-- meta: owasp_id=A09:2021 cwe_id=CWE-778 -->
Missing audit logs, logging of secrets or personal data, exceptions swallowed silently (`except: pass`) so
attacks and failures are invisible.

## A10:2021 Server-Side Request Forgery (SSRF)
<!-- meta: owasp_id=A10:2021 cwe_id=CWE-918 -->
The application fetches a remote resource from a user-supplied URL without validation, allowing access to
internal services or cloud metadata endpoints. Validate URLs against an allow-list of hosts and schemes.
