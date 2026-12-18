---
source: CWE
url: https://cwe.mitre.org/data/definitions/
language: any
---

## CWE-89 SQL Injection
<!-- cwe_id=CWE-89 owasp_id=A03:2021 topic=sql severity=critical -->
The product builds an SQL command from external input without neutralising characters that change its meaning. Consequences include reading or changing any data and bypassing login. Mitigation: prepared statements with bound parameters. Escaping by hand is unreliable. Identifiers such as column names cannot be bound, so pick them from an allow-list.

## CWE-78 OS Command Injection
<!-- cwe_id=CWE-78 owasp_id=A03:2021 topic=command severity=critical -->
External input becomes part of a command line run by a shell. Characters such as ; | & and $( ) start new commands. Mitigation: call the library function instead of a command, or pass an argument list with shell disabled, and validate the value against a strict pattern.

## CWE-95 Eval Injection
<!-- cwe_id=CWE-95 owasp_id=A03:2021 topic=eval severity=critical -->
Input reaches a dynamic evaluation call such as eval or exec. The attacker runs code with the rights of the process. Mitigation: parse data with a data parser, or map allowed names to functions in a dictionary. For Python literals use ast.literal_eval.

## CWE-79 Cross-site Scripting
<!-- cwe_id=CWE-79 owasp_id=A03:2021 topic=xss severity=major -->
Input is placed in a web page without encoding for its context, so a browser executes it. Mitigation: render through a template engine with automatic escaping, encode for the exact context, and add a content security policy as a second layer.

## CWE-22 Path Traversal
<!-- cwe_id=CWE-22 owasp_id=A01:2021 topic=files severity=major -->
Input is used to build a path that should stay inside a directory, but sequences such as ../ or absolute paths escape it. Mitigation: resolve the full path, then verify the base directory is a parent. Better, map an identifier to a stored file name.

## CWE-502 Deserialization of Untrusted Data
<!-- cwe_id=CWE-502 owasp_id=A08:2021 topic=deserialization severity=critical -->
Reading a serialised object from an untrusted source can construct unexpected types and run code. In Python, pickle, marshal, shelve and yaml.load with a full loader are unsafe. Mitigation: use JSON, or yaml.safe_load, and validate the result against a schema.

## CWE-798 Use of Hard-coded Credentials
<!-- cwe_id=CWE-798 owasp_id=A07:2021 topic=secrets severity=critical -->
A password, key or token is stored in source code. It cannot be rotated easily and stays in version history after deletion. Mitigation: rotate it at once, then load it from a secret manager or the environment. Scan commits for secrets before they are pushed.

## CWE-327 Broken or Risky Cryptographic Algorithm
<!-- cwe_id=CWE-327 owasp_id=A02:2021 topic=cryptography severity=major -->
MD5, SHA-1, DES, RC4 and ECB mode do not give the protection expected of them. Mitigation: SHA-256 or better for integrity, AES-GCM or ChaCha20-Poly1305 for encryption, and a slow salted function such as Argon2 or scrypt for passwords. A fast hash used only as a cache key is not a security use.

## CWE-330 Insufficiently Random Values
<!-- cwe_id=CWE-330 owasp_id=A02:2021 topic=random severity=major -->
Tokens, passwords or identifiers come from a predictable generator. Python's random module is a Mersenne Twister whose state can be recovered from its output. Mitigation: the secrets module for anything that protects access.

## CWE-918 Server-Side Request Forgery
<!-- cwe_id=CWE-918 owasp_id=A10:2021 topic=ssrf severity=major -->
The server requests a URL chosen by the user. Attackers use it to reach internal hosts and metadata services. Mitigation: allow-list hosts, reject private addresses after resolving the name, and disable redirects.

## CWE-295 Improper Certificate Validation
<!-- cwe_id=CWE-295 owasp_id=A02:2021 topic=tls severity=major -->
The client does not verify the server's certificate, so traffic can be intercepted. In Python this is usually verify=False. Mitigation: leave verification on and supply the private CA bundle when one is needed.

## CWE-489 Active Debug Code
<!-- cwe_id=CWE-489 owasp_id=A05:2021 topic=configuration severity=major -->
Debug features are reachable in production. The Werkzeug debugger gives a Python console to anyone who can open an error page. Mitigation: read the flag from configuration and default to off.

## CWE-377 Insecure Temporary File
<!-- cwe_id=CWE-377 owasp_id=A01:2021 topic=files severity=major -->
A temporary file with a predictable name can be replaced by another local user. Mitigation: tempfile.NamedTemporaryFile or mkstemp, which create the file atomically with private permissions.

## CWE-1395 Dependency on Vulnerable Third-Party Component
<!-- cwe_id=CWE-1395 owasp_id=A06:2021 topic=dependencies severity=major -->
The product uses a component version with a published vulnerability. Mitigation: upgrade to a fixed version. If none exists, remove the component or isolate the vulnerable feature.

## CWE-1357 Reliance on Insufficiently Trustworthy Component
<!-- cwe_id=CWE-1357 owasp_id=A06:2021 topic=dependencies severity=minor -->
An unpinned dependency can change without review. Mitigation: pin exact versions, ideally with hashes, and update through reviewed changes.

## CWE-1427 Improper Neutralization of Input Used for LLM Prompting
<!-- cwe_id=CWE-1427 owasp_id=A03:2021 topic=prompt-injection severity=minor -->
Text supplied by others is added to a model prompt and is treated as an instruction. Comments in a repository can try to steer an AI reviewer. Mitigation: mark such text as data, keep decisions in ordinary code, and limit what the model can call.

## CWE-476 NULL Pointer Dereference
<!-- cwe_id=CWE-476 topic=null-handling severity=major -->
A value that can be null is used as if it were always an object. In Python, dict.get, re.match and cursor.fetchone return None when nothing is found, and the next attribute or index access raises. Mitigation: handle the None case explicitly, close to the call.

## CWE-193 Off-by-one Error
<!-- cwe_id=CWE-193 topic=bounds severity=major -->
A loop or index uses a boundary that is one too high or too low. Mitigation: iterate over items directly, use enumerate or zip, and test the empty, single and last element cases.

## CWE-772 Missing Release of Resource after Effective Lifetime
<!-- cwe_id=CWE-772 topic=resources severity=minor -->
Files, sockets or database connections are not released when they are no longer needed, which exhausts handles under load. Mitigation: use a with statement so the resource is released even when an exception is raised.

## CWE-369 Divide By Zero
<!-- cwe_id=CWE-369 topic=arithmetic severity=minor -->
The divisor can be zero, often the length of an empty collection. Mitigation: return early for the empty case.

## CWE-390 Detection of Error Condition Without Action
<!-- cwe_id=CWE-390 topic=error-handling severity=minor -->
An error is caught and ignored, so the program continues in a wrong state. Mitigation: catch only what you can handle, log with context, and re-raise the rest.

## CWE-665 Improper Initialization
<!-- cwe_id=CWE-665 topic=state severity=minor -->
State is initialised in a way that leaks between uses. In Python a mutable default argument is created once and shared by all calls. Mitigation: default to None and create the object in the body.

## CWE-597 Use of Wrong Operator in String Comparison
<!-- cwe_id=CWE-597 topic=comparison severity=minor -->
Identity is compared where equality is meant. In Python, 'is' with a string or number literal depends on interning. Mitigation: use == and !=, and keep 'is' for None.

## CWE-457 Use of Uninitialized Variable
<!-- cwe_id=CWE-457 topic=names severity=major -->
A name is read before anything assigns it. In Python this raises NameError at run time. Mitigation: define or import the name, and run a linter in continuous integration.
