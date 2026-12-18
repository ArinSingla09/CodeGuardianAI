---
source: JavaScript secure coding guide
url: https://cheatsheetseries.owasp.org/cheatsheets/Nodejs_Security_Cheat_Sheet.html
language: javascript
---

## Preventing XSS in browser JavaScript
<!-- cwe_id=CWE-79 topic=xss -->
Assign text with textContent, not innerHTML. If HTML is required, sanitise it with DOMPurify first. Avoid document.write. In React, avoid dangerouslySetInnerHTML with data that came from a user.

## Building SQL queries safely in Node.js
<!-- cwe_id=CWE-89 topic=sql -->
Use placeholders: db.query("SELECT * FROM users WHERE id = $1", [id]). Template literals do not escape anything, so a value inside one can change the query.

## Running commands safely in Node.js
<!-- cwe_id=CWE-78 topic=command -->
Use child_process.execFile or spawn with an argument array. child_process.exec runs a shell and must not receive user input.

## Avoiding eval in JavaScript
<!-- cwe_id=CWE-95 topic=eval -->
Do not use eval, new Function or setTimeout with a string. Parse data with JSON.parse and choose behaviour through an object map.
