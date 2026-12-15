---
source: MITRE CWE - https://cwe.mitre.org/
topic: cwe
language: any
---
# Selected CWE entries

## CWE-89 Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)
<!-- meta: cwe_id=CWE-89 owasp_id=A03:2021 severity_hint=critical -->
The product constructs an SQL command using externally influenced input without neutralising special
elements, so the input can modify the intended SQL command. Example: `"SELECT * FROM users WHERE name = '%s'"
% name`. Consequences: read or modify any data, bypass authentication, sometimes execute commands.
Mitigation: parameterised queries (`cursor.execute("... WHERE name = ?", (name,))`), ORM query builders,
least-privilege database accounts. Escaping alone is not a reliable mitigation.

## CWE-78 Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)
<!-- meta: cwe_id=CWE-78 owasp_id=A03:2021 severity_hint=critical -->
The product builds an operating system command from external input. With `os.system(f"ping {host}")` or
`subprocess.run(cmd, shell=True)` an attacker can append `; rm -rf /` or similar. Mitigation: avoid the shell,
call `subprocess.run([...], shell=False)` with a list of arguments, validate input with an allow-list, use
library functions instead of shell commands.

## CWE-94 / CWE-95 Code Injection and Eval Injection
<!-- meta: cwe_id=CWE-95 owasp_id=A03:2021 severity_hint=critical -->
Passing untrusted data to `eval`, `exec` or `compile` lets an attacker run arbitrary Python code. Mitigation:
use `ast.literal_eval` for literals, explicit dispatch tables for operations, or a dedicated safe parser.

## CWE-22 Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)
<!-- meta: cwe_id=CWE-22 owasp_id=A01:2021 severity_hint=major -->
User input such as `../../etc/passwd` joined to a base directory escapes it. Mitigation: resolve the final
path (`Path(base, name).resolve()`) and verify that the base directory is one of its parents; reject absolute
paths; prefer generated identifiers over user-supplied file names.

## CWE-798 Use of Hard-coded Credentials
<!-- meta: cwe_id=CWE-798 owasp_id=A07:2021 severity_hint=critical -->
The product contains hard-coded credentials such as passwords, API keys or cryptographic keys. They cannot be
rotated without a code change and are visible to everyone with repository access and in git history.
Mitigation: remove the value, rotate it immediately, and read it at runtime from Azure Key Vault, managed
identity or environment configuration injected by the platform.

## CWE-327 Use of a Broken or Risky Cryptographic Algorithm
<!-- meta: cwe_id=CWE-327 owasp_id=A02:2021 severity_hint=major -->
Use of MD5, SHA1, DES, RC4 or ECB mode. MD5 and SHA1 have practical collision attacks and are far too fast
for password storage. Mitigation: SHA-256 or better for integrity; argon2, bcrypt, scrypt or PBKDF2 for
passwords; AES-GCM for encryption.

## CWE-916 Use of Password Hash With Insufficient Computational Effort
<!-- meta: cwe_id=CWE-916 owasp_id=A02:2021 severity_hint=major -->
Fast hashes (MD5, SHA-x) without salt allow offline brute force and rainbow-table attacks. Use a salted,
deliberately slow KDF: `hashlib.scrypt(password, salt=os.urandom(16), n=2**14, r=8, p=1)`.

## CWE-502 Deserialization of Untrusted Data
<!-- meta: cwe_id=CWE-502 owasp_id=A08:2021 severity_hint=major -->
Python `pickle`, `marshal`, `shelve` and `yaml.load` (unsafe loader) can execute arbitrary code during
deserialisation. If the data comes from a request, cookie, file upload or message queue this is remote code
execution. Mitigation: use JSON with schema validation; `yaml.safe_load`; sign and verify data that must be
serialised.

## CWE-1104 Use of Unmaintained Third Party Components
<!-- meta: cwe_id=CWE-1104 owasp_id=A06:2021 severity_hint=major -->
Dependencies with known CVEs. Example: PyYAML before 5.4 (CVE-2020-14343) allows arbitrary code execution
through `full_load`. Mitigation: pin, audit in CI and upgrade to the fixed version.

## CWE-476 NULL Pointer Dereference (Python: None dereference)
<!-- meta: cwe_id=CWE-476 severity_hint=major -->
A function that may return `None` (lookup not found, regex no match, `dict.get`) is used without a check:
`user = find_user(id); return user["email"]` raises `TypeError` when the user does not exist. Mitigation:
check for `None` and handle the missing case explicitly, or raise a meaningful error.

## CWE-193 Off-by-one Error
<!-- meta: cwe_id=CWE-193 severity_hint=major -->
A loop or index uses an incorrect boundary, for example `for i in range(len(items) + 1): items[i]` or
`items[len(items)]`, causing `IndexError` or skipped elements. Mitigation: iterate directly over the sequence
(`for item in items`) or use correct half-open ranges.

## CWE-772 Missing Release of Resource after Effective Lifetime
<!-- meta: cwe_id=CWE-772 severity_hint=minor -->
Files, sockets or database connections opened and not closed on every path (especially on exceptions),
leading to descriptor exhaustion. Mitigation: use context managers (`with open(...) as f:`) or
`try/finally`.

## CWE-703 / CWE-396 Improper Check or Handling of Exceptional Conditions
<!-- meta: cwe_id=CWE-703 severity_hint=minor -->
Bare `except:` or `except Exception: pass` hides failures, catches `KeyboardInterrupt`/`SystemExit` and
makes incidents invisible. Mitigation: catch specific exceptions, log them, re-raise when the caller must
know.

## CWE-1321 / Mutable default arguments (Python-specific bug pattern)
<!-- meta: cwe_id=CWE-1321 severity_hint=minor -->
A mutable default value (`def add(item, bucket=[])`) is created once and shared between calls, so state leaks
across calls. Mitigation: default to `None` and create a new object inside the function.

## CWE-295 Improper Certificate Validation
<!-- meta: cwe_id=CWE-295 owasp_id=A02:2021 severity_hint=major -->
`requests.get(url, verify=False)` disables TLS verification and enables man-in-the-middle attacks.

## CWE-330 Use of Insufficiently Random Values
<!-- meta: cwe_id=CWE-330 owasp_id=A02:2021 severity_hint=minor -->
`random` is not suitable for tokens, password resets or session ids. Use `secrets.token_urlsafe()`.
