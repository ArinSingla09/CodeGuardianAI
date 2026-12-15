---
source: CodeGuardian JavaScript secure coding guide (based on OWASP Cheat Sheet Series - https://cheatsheetseries.owasp.org/)
topic: secure-coding
language: javascript
---
# JavaScript / Node.js secure coding guide

## SQL and NoSQL queries in Node.js
<!-- meta: cwe_id=CWE-89 owasp_id=A03:2021 -->
Use placeholders (`db.query("SELECT * FROM users WHERE id = $1", [id])`) and never template literals with user
input. For MongoDB, reject objects where strings are expected to prevent operator injection (`{"$gt": ""}`).

## Child processes
<!-- meta: cwe_id=CWE-78 owasp_id=A03:2021 -->
Prefer `execFile` / `spawn` with an argument array over `exec` with a concatenated string.

## Cross-site scripting
<!-- meta: cwe_id=CWE-79 owasp_id=A03:2021 -->
Do not assign untrusted data to `innerHTML`, `document.write` or `dangerouslySetInnerHTML`; use text APIs or a
sanitiser such as DOMPurify. Set a Content-Security-Policy.

## eval and dynamic code
<!-- meta: cwe_id=CWE-95 owasp_id=A03:2021 -->
Avoid `eval`, `new Function` and string arguments to `setTimeout`. Use `JSON.parse` for data.

## Secrets in front-end code
<!-- meta: cwe_id=CWE-798 owasp_id=A07:2021 -->
Anything shipped to the browser is public. Keep API keys on the server and proxy requests.
