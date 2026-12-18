---
source: Remediation patterns
url: docs/remediation-patterns
language: python
---

## Fix SQL injection
<!-- cwe_id=CWE-89 topic=sql -->
Before: cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
After: cur.execute("SELECT * FROM users WHERE name = ?", (name,))

## Fix command injection
<!-- cwe_id=CWE-78 topic=command -->
Before: os.system("ping -c 1 " + host)
After: subprocess.run(["ping", "-c", "1", "--", host], check=True, timeout=10)

## Fix unsafe YAML loading
<!-- cwe_id=CWE-502 topic=deserialization -->
Before: yaml.load(stream, Loader=yaml.Loader)
After: yaml.safe_load(stream)

## Fix a hard-coded secret
<!-- cwe_id=CWE-798 topic=secrets -->
Before: DB_PASSWORD = "literal value"
After: DB_PASSWORD = os.environ["DB_PASSWORD"]

## Fix a weak password hash
<!-- cwe_id=CWE-327 topic=cryptography -->
Before: hashlib.md5(password.encode()).hexdigest()
After: hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

## Fix an unchecked None
<!-- cwe_id=CWE-476 topic=null-handling -->
Before: return cur.fetchone()[0]
After: row = cur.fetchone(); return row[0] if row is not None else None

## Fix a leaked file handle
<!-- cwe_id=CWE-772 topic=resources -->
Before: f = open(path); return f.read()
After: with open(path) as f: return f.read()

## Fix an off-by-one loop
<!-- cwe_id=CWE-193 topic=bounds -->
Before: for i in range(len(items)): compare(items[i], items[i + 1])
After: for a, b in zip(items, items[1:]): compare(a, b)
