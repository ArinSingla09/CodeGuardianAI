---
source: CodeGuardian remediation patterns
topic: remediation
language: python
---
# Remediation patterns (before and after)

## Fix pattern: SQL injection with f-string or % formatting
<!-- meta: cwe_id=CWE-89 -->
Before: `cur.execute(f"SELECT * FROM users WHERE name = '{name}'")`
After: `cur.execute("SELECT * FROM users WHERE name = ?", (name,))`

## Fix pattern: OS command injection
<!-- meta: cwe_id=CWE-78 -->
Before: `os.system(f"ping -c 1 {host}")` or `subprocess.run(f"tar xf {name}", shell=True)`
After: validate `host` with `re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host)` then
`subprocess.run(["ping", "-c", "1", host], check=True, timeout=10)`

## Fix pattern: hard-coded secret
<!-- meta: cwe_id=CWE-798 -->
Before: `API_TOKEN = "cg_live_..."`
After: `API_TOKEN = os.environ["API_TOKEN"]` (populated from a Key Vault reference) or
`SecretClient(vault_url, DefaultAzureCredential()).get_secret("api-token").value`; rotate the leaked value.

## Fix pattern: weak password hashing
<!-- meta: cwe_id=CWE-327 -->
Before: `hashlib.md5(password.encode()).hexdigest()`
After: `salt = os.urandom(16); digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)`

## Fix pattern: insecure deserialisation
<!-- meta: cwe_id=CWE-502 -->
Before: `data = pickle.loads(request_body)`
After: `data = SessionModel.model_validate_json(request_body)` (Pydantic) or `json.loads` + validation.

## Fix pattern: None dereference
<!-- meta: cwe_id=CWE-476 -->
Before: `user = repo.get(user_id); return user["email"]`
After: `user = repo.get(user_id)
if user is None: raise UserNotFound(user_id)
return user["email"]`

## Fix pattern: off-by-one loop
<!-- meta: cwe_id=CWE-193 -->
Before: `for i in range(len(items) + 1): total += items[i]`
After: `total = sum(items)` or `for item in items: total += item`

## Fix pattern: resource leak
<!-- meta: cwe_id=CWE-772 -->
Before: `f = open(path); data = f.read()`
After: `with open(path, encoding="utf-8") as f: data = f.read()`

## Fix pattern: mutable default argument
<!-- meta: cwe_id=CWE-1321 -->
Before: `def add_tag(tag, tags=[]):`
After: `def add_tag(tag, tags=None): tags = [] if tags is None else tags`
