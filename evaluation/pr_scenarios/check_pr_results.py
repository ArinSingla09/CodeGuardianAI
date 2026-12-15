"""Compare the 'CodeGuardian AI' check results on the 10 test PRs with the expected decisions.

    python evaluation/pr_scenarios/check_pr_results.py --repo <owner>/<name>

Writes evaluation/results/pr_gate_results.csv and prints PR decision accuracy and gate latency.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from scenarios import SCENARIOS  # noqa: E402

OUT = Path(__file__).resolve().parents[1] / "results" / "pr_gate_results.csv"


def gh(*args: str):
    out = subprocess.run(["gh", *args], capture_output=True, text=True, check=False).stdout
    return json.loads(out) if out.strip().startswith(("{", "[")) else out.strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    args = ap.parse_args()
    rows, correct = [], 0
    for sc in SCENARIOS:
        prs = gh("pr", "list", "-R", args.repo, "--head", f"cg-test-{sc['name']}", "--state", "all", "--json", "number,headRefOid")
        if not prs:
            rows.append({"scenario": sc["name"], "expected": sc["expected"], "actual": "NO PR"})
            continue
        pr = prs[0]
        runs = gh("api", f"repos/{args.repo}/commits/{pr['headRefOid']}/check-runs?check_name=CodeGuardian%20AI")
        cr = (runs.get("check_runs") or [{}])[0] if isinstance(runs, dict) else {}
        title = (cr.get("output") or {}).get("title", "")
        if cr.get("conclusion") == "failure":
            actual = "BLOCK"
        elif cr.get("conclusion") == "success":
            actual = "APPROVE_WITH_WARNINGS" if "warning" in title.lower() else "APPROVE"
        else:
            actual = cr.get("status", "pending")
        latency = ""
        if cr.get("started_at") and cr.get("completed_at"):
            fmt = "%Y-%m-%dT%H:%M:%SZ"
            latency = (datetime.strptime(cr["completed_at"], fmt) - datetime.strptime(cr["started_at"], fmt)).seconds
        ok = actual == sc["expected"] or (sc["expected"] == "APPROVE" and actual == "APPROVE_WITH_WARNINGS")
        correct += ok
        rows.append({"scenario": sc["name"], "pr": pr["number"], "expected": sc["expected"], "actual": actual,
                     "correct": ok, "latency_s": latency, "check_title": title})
        print(f"{'OK ' if ok else 'BAD'} {sc['name']:24} expected {sc['expected']:22} got {actual:22} {latency}s")
    print(f"\nPR decision accuracy: {correct}/{len(SCENARIOS)}  (target 10/10; APPROVE vs APPROVE_WITH_WARNINGS both count as approve)")
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["scenario", "pr", "expected", "actual", "correct", "latency_s", "check_title"])
        w.writeheader()
        w.writerows(rows)
    print(f"Saved {OUT}")


if __name__ == "__main__":
    main()
