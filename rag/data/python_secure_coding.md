---
source: Python secure coding guide
url: https://docs.python.org/3/library/security_warnings.html
language: python
---

## Building SQL queries safely in Python
<!-- cwe_id=CWE-89 topic=sql -->
Pass values as the second argument of execute: cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,)). The placeholder is ? for sqlite3 and %s for psycopg2 and mysqlclient. Never use %, +, str.format or an f-string to add a value. SQLAlchemy binds values when you use its expression language or text() with named parameters.

## Running subprocesses safely in Python
<!-- cwe_id=CWE-78 topic=command -->
Use subprocess.run with a list of arguments, check=True and a timeout. Keep shell=False, which is the default. Avoid os.system and os.popen. When a value could start with a dash, add -- before it so that it is not read as an option.

## Loading YAML and pickles in Python
<!-- cwe_id=CWE-502 topic=deserialization -->
Use yaml.safe_load, never yaml.load with Loader or FullLoader on untrusted input. The pickle documentation warns that it is not secure: only unpickle data you trust. Use json for data exchange and validate it with Pydantic.

## Hashing passwords in Python
<!-- cwe_id=CWE-327 topic=cryptography -->
Use argon2-cffi, bcrypt or hashlib.scrypt with a random salt from os.urandom(16). Compare digests with hmac.compare_digest. If MD5 is needed for a checksum that has no security role, pass usedforsecurity=False to record the intent.

## Generating tokens in Python
<!-- cwe_id=CWE-330 topic=random -->
Use secrets.token_urlsafe(32) for session and reset tokens, and secrets.choice for passwords. The random module is for simulation only.

## Handling files and uploads in Python
<!-- cwe_id=CWE-22 topic=files -->
Resolve the target with Path.resolve() and check that the base directory is in its parents. Use werkzeug.utils.secure_filename for uploaded names. Open files in a with statement so they are always closed.

## Handling missing values in Python
<!-- cwe_id=CWE-476 topic=null-handling -->
re.match, dict.get and fetchone return None when nothing is found. Check the result before using it. Type checkers such as mypy and pyright find many of these cases when functions are annotated.

## Keeping secrets out of Python code
<!-- cwe_id=CWE-798 topic=secrets -->
Read secrets from environment variables that are injected from Azure Key Vault. Keep .env files out of version control, and commit a .env.example that lists only the key names.
