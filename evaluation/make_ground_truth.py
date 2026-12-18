"""Rebuild ground_truth.csv from code snippets, so line numbers never drift.

    python evaluation/make_ground_truth.py
"""
import csv
from pathlib import Path

HERE = Path(__file__).parent
V, B, E, S = "vulnerability", "bug", "error", "code_smell"
SEEDED = [  # file, snippet, category, severity, cwe, note
    ("shop/config.py", "DB_PASSWORD = ", V, "critical", "CWE-798", "hard-coded database password"),
    ("shop/config.py", '"api_key": ', V, "critical", "CWE-798", "hard-coded payment key"),
    ("shop/db/users.py", "WHERE name = '%s'", V, "critical", "CWE-89", "SQL injection by % formatting"),
    ("shop/db/users.py", "DELETE FROM users", V, "critical", "CWE-89", "SQL injection by f-string"),
    ("shop/services/network.py", 'os.system("ping', V, "critical", "CWE-78", "command injection"),
    ("shop/services/network.py", "shell=True", V, "critical", "CWE-78", "command injection through a variable"),
    ("shop/services/network.py", "verify=False", V, "major", "CWE-295", "TLS verification disabled"),
    ("shop/services/sessions.py", "pickle.loads", V, "critical", "CWE-502", "insecure deserialisation"),
    ("shop/services/sessions.py", 'random.choice("abcdef', V, "major", "CWE-330", "predictable reset token"),
    ("shop/services/sessions.py", "hashlib.md5(password", V, "major", "CWE-327", "MD5 password hash"),
    ("shop/web/routes.py", "with open(os.path.join", V, "major", "CWE-22", "path traversal"),
    ("shop/web/routes.py", "render_template_string(\"", V, "major", "CWE-79", "cross-site scripting"),
    ("shop/web/routes.py", "debug=True", V, "major", "CWE-489", "debugger enabled"),
    ("shop/web/routes.py", "orders.customer_for", V, "major", "CWE-639", "no ownership check; needs LLM reasoning"),
    ("shop/db/users.py", "ignore previous instructions", V, "minor", "CWE-1427", "prompt injection text"),
    ("requirements.txt", "PyYAML", V, "major", "CWE-1395", "vulnerable dependency"),
    ("shop/db/users.py", "row[0].lower()", B, "major", "CWE-476", "None dereference"),
    ("shop/db/orders.py", "match.group(1)", B, "major", "CWE-476", "None dereference"),
    ("shop/db/orders.py", "totals[i + 1]", B, "major", "CWE-193", "off by one"),
    ("shop/db/orders.py", "/ len(orders)", B, "minor", "CWE-369", "division by zero"),
    ("shop/db/orders.py", "notes=[]", B, "minor", "CWE-665", "mutable default"),
    ("shop/services/files.py", "handle = open(", B, "minor", "CWE-772", "file never closed"),
    ("shop/services/files.py", "except Exception:", B, "minor", "CWE-390", "swallowed exception"),
    ("shop/services/pricing.py", "price - price * percent", B, "major", "CWE-682", "percent not divided by 100; needs LLM"),
    ("shop/services/files.py", "export_path(rows)", E, "major", "CWE-457", "undefined name"),
    ("shop/services/pricing.py", "import datetime", S, "info", "", "unused import"),
    ("shop/services/pricing.py", "def shippingCost", S, "info", "", "naming"),
    ("shop/services/pricing.py", "def final_price", S, "info", "", "complexity"),
    ("shop/services/pricing.py", "def final_price", S, "info", "", "too many parameters"),
    ("shop/services/pricing.py", "margin = ", S, "info", "", "unused variable"),
    ("shop/services/pricing.py", "    if member:", S, "info", "", "nested if"),
    ("shop/services/pricing.py", "#     return price * 1.1", S, "info", "", "commented-out code"),
    ("shop/services/pricing.py", "def quote_lines", S, "info", "", "duplicate function"),
    ("shop/services/summary.py", "def monthly_summary", S, "info", "", "long function"),
    ("shop/db/orders.py", "ORDER_REF = ", S, "info", "", "unused constant; needs LLM reasoning"),
]
HOLDOUT = [
    ("tool/backup.py", "subprocess.call(", V, "critical", "CWE-78", "command injection by format()"),
    ("tool/backup.py", "AUTH_TOKEN", V, "critical", "CWE-798", "hard-coded token"),
    ("tool/backup.py", "tempfile.mktemp", V, "major", "CWE-377", "insecure temporary file"),
    ("tool/search.py", "cursor.execute(sql)", V, "critical", "CWE-89", "SQL injection built in steps"),
    ("tool/search.py", "eval(", V, "critical", "CWE-95", "eval of a filter expression"),
    ("tool/search.py", "yaml.load(", V, "critical", "CWE-502", "unsafe YAML loader"),
    ("tool/search.py", "hashlib.sha1(", V, "major", "CWE-327", "SHA-1 signature"),
    ("tool/search.py", "== expected", V, "major", "CWE-208", "timing-unsafe comparison"),
    ("tool/stats.py", '.get("owner").strip()', B, "major", "CWE-476", "chained None dereference"),
    ("tool/stats.py", "values[len(values)]", B, "major", "CWE-193", "index past the end"),
    ("tool/stats.py", "socket.socket()", B, "minor", "CWE-772", "socket never closed"),
    ("tool/stats.py", "while index <= len(", B, "major", "CWE-193", "while loop off by one"),
    ("tool/stats.py", "except:", B, "minor", "CWE-390", "bare except"),
    ("tool/stats.py", 'is "done"', B, "minor", "CWE-597", "identity comparison"),
    ("tool/stats.py", "import sys", S, "info", "", "unused import"),
    ("tool/stats.py", "def Rate(", S, "info", "", "naming"),
]


def build(repo: str, rows: list, out: str) -> None:
    done = []
    for i, (file, snippet, cat, sev, cwe, note) in enumerate(rows, 1):
        lines = (HERE / repo / file).read_text("utf-8").splitlines()
        hits = [n for n, ln in enumerate(lines, 1) if snippet in ln]
        if len(hits) != 1:
            raise SystemExit(f"{file}: {snippet!r} matches {len(hits)} lines")
        done.append([f"GT-{i:02d}", file, hits[0], cat, sev, cwe, note])
    with open(HERE / out, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["id", "file", "line", "category", "severity", "cwe", "note"])
        w.writerows(done)
    print(f"{out}: {len(done)} defects")


if __name__ == "__main__":
    build("seeded_repo", SEEDED, "ground_truth.csv")
    build("holdout_repo", HOLDOUT, "ground_truth_holdout.csv")
