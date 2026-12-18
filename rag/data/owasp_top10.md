---
source: OWASP Top 10
url: https://owasp.org/Top10/2021/
language: any
---

## A01:2021 Broken Access Control
<!-- owasp_id=A01:2021 topic=access-control -->
Users can act outside their intended permissions. Typical causes are missing ownership checks on record ids, path traversal through file names, and trusting a role sent by the client. Deny by default, check ownership on the server for every record, and resolve file paths against a fixed base directory before opening them. Log and alert on repeated denials.

## A02:2021 Cryptographic Failures
<!-- owasp_id=A02:2021 topic=cryptography -->
Sensitive data is exposed because it is not encrypted, or is protected with weak algorithms. MD5 and SHA-1 must not protect passwords or signatures. Store passwords with Argon2, scrypt, bcrypt or PBKDF2 and a unique salt. Encrypt with authenticated modes such as AES-GCM, never ECB. Generate keys and tokens with a cryptographic random generator. Keep TLS certificate verification on.

## A03:2021 Injection
<!-- owasp_id=A03:2021 topic=injection -->
Untrusted data is interpreted as code or as part of a query: SQL, NoSQL, operating system commands, LDAP, templates and HTML. Keep data separate from commands. Use parameterised queries or an ORM, pass subprocess arguments as a list without a shell, and let the template engine escape output. Allow-list values that cannot be bound, such as table or column names.

## A04:2021 Insecure Design
<!-- owasp_id=A04:2021 topic=design -->
The weakness is in the design, not the implementation. Use threat modelling, limit resource use per user, and write abuse cases as tests. Fail closed when a security control cannot complete.

## A05:2021 Security Misconfiguration
<!-- owasp_id=A05:2021 topic=configuration -->
Defaults, debug features and verbose errors are left on in production. Never run a web framework with its interactive debugger enabled on a reachable host, because it allows code execution. Keep configuration per environment, remove unused features, and automate hardening so that every environment is identical.

## A06:2021 Vulnerable and Outdated Components
<!-- owasp_id=A06:2021 topic=dependencies -->
Applications inherit the vulnerabilities of the libraries they use. Pin versions, keep an inventory, scan dependencies on every change with a tool such as pip-audit, and upgrade when a fixed version is published. Remove dependencies that are unmaintained or unused.

## A07:2021 Identification and Authentication Failures
<!-- owasp_id=A07:2021 topic=authentication -->
Weak authentication lets attackers take over accounts. Do not ship default or hard-coded credentials. Compare secrets in constant time, limit login attempts, rotate session identifiers after login, and store credentials in a secret manager.

## A08:2021 Software and Data Integrity Failures
<!-- owasp_id=A08:2021 topic=integrity -->
Code or data is trusted without verifying its integrity. Insecure deserialisation is the classic case: pickle, marshal and unsafe YAML loaders can execute code while reading data. Accept data-only formats such as JSON from untrusted sources, and verify signatures on updates and build artifacts.

## A09:2021 Security Logging and Monitoring Failures
<!-- owasp_id=A09:2021 topic=logging -->
Attacks go unnoticed when security events are not recorded. Log authentication, authorisation and validation failures with enough context to investigate. Never log passwords, tokens or full card numbers. Do not silently swallow exceptions, because that hides both attacks and defects.

## A10:2021 Server-Side Request Forgery
<!-- owasp_id=A10:2021 topic=ssrf -->
The server fetches a URL supplied by a user, which can reach internal services or cloud metadata endpoints. Allow-list destination hosts and schemes, block private and link-local address ranges after DNS resolution, and do not follow redirects blindly.
