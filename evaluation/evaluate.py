"""Evaluate CodeGuardian against the seeded repository (section 8, Phase 13).

    python -m evaluation.evaluate                       # one scan with the current settings
    python -m evaluation.evaluate --experiment          # prompt v1/v2 x RAG off/k3/k6 comparison
    python -m evaluation.evaluate --report path/to/report.json   # score an existing report

Matching rule: same file, line ranges overlap within +/-3 lines, same category.
Metrics: recall (all, vulnerabilities), precision, F1, severity accuracy on matched
findings, report validity (evidence present). Results are appended to
evaluation/results/evaluation_sheet.csv and rendered to evaluation_sheet.md.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GROUND_TRUTH = ROOT / "ground_truth.csv"
SEEDED = ROOT / "seeded_repo"
RESULTS = ROOT / "results"
SLACK = 3

EXPERIMENTS = [
    {"name": "v1 prompt, RAG k=5", "PROMPT_VERSION": "v1", "RAG_ENABLED": "true", "RAG_TOP_K": "5"},
    {"name": "v2 prompt, no RAG", "PROMPT_VERSION": "v2", "RAG_ENABLED": "false", "RAG_TOP_K": "5"},
    {"name": "v2 prompt, RAG k=3", "PROMPT_VERSION": "v2", "RAG_ENABLED": "true", "RAG_TOP_K": "3"},
    {"name": "v2 prompt, RAG k=6", "PROMPT_VERSION": "v2", "RAG_ENABLED": "true", "RAG_TOP_K": "6"},
]


def load_ground_truth() -> list[dict]:
    with GROUND_TRUTH.open(encoding="utf-8") as f:
        return [{**r, "start_line": int(r["start_line"]), "end_line": int(r["end_line"])} for r in csv.DictReader(f)]


def _match(f: dict, g: dict) -> bool:
    return (f["file_path"] == g["file"] and f["category"] == g["category"]
            and f["start_line"] <= g["end_line"] + SLACK and g["start_line"] <= f["end_line"] + SLACK)


def score(findings: list[dict], truth: list[dict]) -> dict:
    matched_truth: dict[str, dict] = {}
    true_findings = 0
    for f in findings:
        hits = [g for g in truth if _match(f, g)]
        if hits:
            true_findings += 1
            for g in hits:
                matched_truth.setdefault(g["id"], f)
    tp = len(matched_truth)
    vulns = [g for g in truth if g["category"] == "vulnerability"]
    vuln_tp = sum(1 for g in vulns if g["id"] in matched_truth)
    recall = tp / len(truth) if truth else 0
    precision = true_findings / len(findings) if findings else 0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0
    sev_ok = sum(1 for gid, f in matched_truth.items() if f["severity"] == next(g for g in truth if g["id"] == gid)["severity"])
    return {
        "findings": len(findings), "true_findings": true_findings, "false_positives": len(findings) - true_findings,
        "seeded": len(truth), "found": tp, "recall": round(recall, 3), "vuln_recall": round(vuln_tp / len(vulns), 3) if vulns else 0,
        "precision": round(precision, 3), "fp_rate": round(1 - precision, 3) if findings else 0, "f1": round(f1, 3),
        "severity_accuracy": round(sev_ok / tp, 3) if tp else 0,
        "missed": [f"{g['id']} {g['description']}" for g in truth if g["id"] not in matched_truth],
        "unmatched_findings": [f"{f['file_path']}:{f['start_line']} {f['category']} {f['title']}" for f in findings
                               if not any(_match(f, g) for g in truth)],
    }


async def run_scan_once() -> tuple[dict, dict]:
    from services.orchestrator.graph import build_graph, checkpointer_ctx, run_scan

    async with checkpointer_ctx() as saver:
        graph = build_graph().compile(checkpointer=saver)
        scan_id = f"eval-{int(time.time())}"
        run = await run_scan(graph, scan_id, {"repo": str(SEEDED), "ref": "main", "mode": "full"})
    from common.storage import get_report_store

    data = get_report_store().load(run["id"], "report.json")
    return run, (json.loads(data) if data else {"findings": []})


def write_sheet(rows: list[dict]) -> None:
    RESULTS.mkdir(parents=True, exist_ok=True)
    csv_path = RESULTS / "evaluation_sheet.csv"
    cols = ["timestamp", "variant", "llm_enabled", "findings", "found", "seeded", "recall", "vuln_recall", "precision",
            "fp_rate", "f1", "severity_accuracy", "report_validity", "duration_s", "tokens", "scan_id"]
    new = not csv_path.exists()
    with csv_path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerows(rows)
    with csv_path.open(encoding="utf-8") as f:
        all_rows = list(csv.DictReader(f))
    md = ["# Evaluation sheet", "",
          "Targets: recall >= 0.80 (vulnerabilities >= 0.90), precision >= 0.80 (FP <= 20%), report validity 100%.", "",
          "| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    md += ["| " + " | ".join(str(r.get(c, "")) for c in cols) + " |" for r in all_rows]
    (RESULTS / "evaluation_sheet.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def _print(name: str, s: dict) -> None:
    print(f"\n=== {name} ===")
    for k in ("findings", "found", "seeded", "recall", "vuln_recall", "precision", "fp_rate", "f1", "severity_accuracy"):
        print(f"  {k:18} {s[k]}")
    if s["missed"]:
        print("  missed:\n    - " + "\n    - ".join(s["missed"]))
    if s["unmatched_findings"]:
        print("  findings not in ground truth (review: real issue or false positive?):\n    - "
              + "\n    - ".join(s["unmatched_findings"]))


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--experiment", action="store_true")
    ap.add_argument("--report", help="score an existing report.json")
    args = ap.parse_args()
    os.environ.setdefault("ALLOW_LOCAL_PATHS", "true")
    truth = load_ground_truth()

    if args.report:
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        _print(args.report, score(report["findings"], truth))
        return

    from common.config import get_settings, reset_settings

    variants = EXPERIMENTS if args.experiment else [{"name": "current settings"}]
    rows = []
    for v in variants:
        for k, val in v.items():
            if k != "name":
                os.environ[k] = val
        reset_settings()
        run, report = await run_scan_once()
        s = score(report.get("findings", []), truth)
        validity = report.get("validation_record", {}).get("status") == "approved"
        _print(v["name"], s)
        rows.append({**s, "timestamp": time.strftime("%Y-%m-%d %H:%M"), "variant": v["name"],
                     "llm_enabled": get_settings().llm_enabled, "report_validity": "100%" if validity else "FAILED",
                     "duration_s": run.get("duration_seconds"), "tokens": (run.get("tokens") or {}).get("total_tokens", 0),
                     "scan_id": run["id"]})
        (RESULTS / "raw").mkdir(parents=True, exist_ok=True)
        (RESULTS / "raw" / f"{run['id']}.json").write_text(json.dumps({"run": run, "score": s}, indent=2, default=str), "utf-8")
    write_sheet(rows)
    print(f"\nSaved {RESULTS / 'evaluation_sheet.md'}")


if __name__ == "__main__":
    asyncio.run(main())
