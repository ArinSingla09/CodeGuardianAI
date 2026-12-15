"""Run the 10-PR test set through the real LangGraph workflow, offline, and record the results.

GitHub is replaced by the in-process stand-in (services/orchestrator/demo_github.py), so this
needs no GitHub App or Azure. Output: evaluation/results/pr_gate_offline.csv and .json (the JSON
is what the dashboard's snapshot mode shows).

    python -m evaluation.pr_scenarios.run_offline
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "evaluation" / "results"


def _isolate(tmp: Path) -> None:
    for key in ("REPO_MCP_URL", "ANALYSIS_MCP_URL", "GITHUB_MCP_URL", "SCANNER_A2A_URL", "VALIDATOR_A2A_URL",
                "REPORT_A2A_URL", "REPORT_VALIDATOR_A2A_URL", "PRGATE_A2A_URL", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL"):
        os.environ[key] = ""
    os.environ.update(ALLOW_LOCAL_PATHS="true", WORK_DIR=str(tmp / "work"), LOCAL_DATA_DIR=str(tmp / "data"),
                      CHECKPOINT_DB=str(tmp / "data" / "cp.sqlite"))


async def main() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cg-pr-"))
    _isolate(tmp)
    from evaluation.pr_scenarios.scenarios import SCENARIOS
    from services.orchestrator import demo_github
    from services.orchestrator.graph import build_graph, checkpointer_ctx, run_scan

    seeded = ROOT / "evaluation" / "seeded_repo"
    rows, details = [], []
    async with checkpointer_ctx() as saver:
        graph = build_graph().compile(checkpointer=saver)
        for sc in SCENARIOS:
            work = tmp / "prs" / sc["name"]
            shutil.copytree(seeded, work)
            for rel, content in sc.get("files", {}).items():
                (work / rel).parent.mkdir(parents=True, exist_ok=True)
                (work / rel).write_text(content, encoding="utf-8")
            for rel, content in sc.get("append", {}).items():
                with (work / rel).open("a", encoding="utf-8") as fh:
                    fh.write(content)
            changed = list(sc.get("files", {})) + list(sc.get("append", {}))
            pr = demo_github.register(str(work), changed, sc["title"])
            run = await run_scan(graph, f"pr-offline-{sc['name']}", {
                "repo": str(work), "mode": "pr", "owner_repo": f"{demo_github.DEMO_OWNER}/seeded-repo",
                "pr_number": pr, "head_sha": f"{pr:040d}", "check_run_id": pr})
            calls = demo_github.calls(pr)
            check = next((c for c in reversed(calls) if c["tool"] == "update_check_run"), {})
            review = next((c for c in reversed(calls) if c["tool"] == "submit_review"), {})
            ok = run.get("decision") == sc["expected"]
            rows.append({"scenario": sc["name"], "title": sc["title"], "expected": sc["expected"],
                         "actual": run.get("decision"), "correct": ok, "check_conclusion": check.get("conclusion"),
                         "review_event": review.get("event"), "annotations": len(check.get("annotations", [])),
                         "findings": run.get("validated_count"), "duration_s": run.get("duration_seconds")})
            details.append({**rows[-1], "changed_files": changed, "trail": [t["node"] for t in run.get("trail", [])],
                            "files": {**sc.get("files", {}), **{k: "# appended\n" + v for k, v in sc.get("append", {}).items()}}, "check_title": check.get("title"),
                            "annotations_detail": check.get("annotations", []), "review_body": review.get("body", ""),
                            "reasons": (run.get("decision_detail") or {}).get("reasons", [])})
            print(f"{'PASS' if ok else 'FAIL'}  {sc['name']:<24} expected {sc['expected']:<8} got {run.get('decision')}")

    RESULTS.mkdir(parents=True, exist_ok=True)
    with (RESULTS / "pr_gate_offline.csv").open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (RESULTS / "pr_gate_offline.json").write_text(json.dumps(details, indent=2), "utf-8")
    correct = sum(r["correct"] for r in rows)
    print(f"\nPR decision accuracy: {correct}/{len(rows)}")
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
