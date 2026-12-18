"""Measure the system against known defects (guide section 8).

    python -m evaluation.evaluate                          # starts its own local stack
    python -m evaluation.evaluate --url https://... --key <api key>

Writes evaluation/results/latest.json, results.md and evaluation_sheet.csv.

A reported finding is true when it overlaps a labelled defect (within 2 lines) in the same
file with the same CWE, or the same category when neither side has a CWE. Each label can be
matched once, so duplicates count against precision.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import time
from pathlib import Path

import httpx

from common.config import settings
from rag.retrieve import _local, retrieve

HERE = Path(__file__).parent
OUT = HERE / "results"
BUSY = ("queued", "running")


def labels(name: str) -> list[dict]:
    with open(HERE / name, encoding="utf-8") as fh:
        return [{**r, "line": int(r["line"])} for r in csv.DictReader(fh)]


def matches(f: dict, g: dict) -> bool:
    if f["file_path"] != g["file"] or not f["start_line"] - 2 <= g["line"] <= f["end_line"] + 2:
        return False
    return f["cwe"] == g["cwe"] if g["cwe"] and f["cwe"] else f["category"] == g["category"]


def score(findings: list[dict], truth: list[dict]) -> dict:
    # Pair the closest finding and label first, so neighbouring defects do not take each other's label.
    pairs = sorted((abs(g["line"] - f["start_line"]), i, j) for i, f in enumerate(findings)
                   for j, g in enumerate(truth) if matches(f, g))
    used: dict[int, int] = {}
    for _, i, j in pairs:
        if i not in used and j not in used.values():
            used[i] = j
    hit = [truth[j] for j in used.values()]
    left = [g for g in truth if g not in hit]
    false = [f"{f['file_path']}:{f['start_line']} {f['title']}" for i, f in enumerate(findings) if i not in used]
    sev_ok = sum(findings[i]["severity"] == truth[j]["severity"] for i, j in used.items())
    vul = [g for g in truth if g["category"] == "vulnerability"]
    p = len(hit) / len(findings) if findings else 1.0
    r = len(hit) / len(truth)
    return {"labelled": len(truth), "reported": len(findings), "true": len(hit), "precision": round(p, 3),
            "recall": round(r, 3), "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
            "vulnerability_recall": round(sum(g in hit for g in vul) / len(vul), 3),
            "severity_accuracy": round(sev_ok / len(hit), 3) if hit else 0.0,
            "missed": [f"{g['id']} {g['file']}:{g['line']} {g['note']}" for g in left], "false": false}


class Api:
    def __init__(self, url: str, key: str):
        self.c = httpx.Client(base_url=url, timeout=60, headers={"X-API-Key": key} if key else {})

    def get(self, path, **kw):
        r = self.c.get(path, **kw)
        r.raise_for_status()
        return r.json()

    def post(self, path, body=None):
        r = self.c.post(path, json=body)
        r.raise_for_status()
        return r.json()

    def finish(self, scan_id: str) -> dict:
        while (run := self.get(f"/scans/{scan_id}"))["status"] in BUSY:
            time.sleep(0.5)
        return run

    def scan(self, repo: str, **options) -> tuple[dict, dict]:
        run = self.finish(self.post("/scans", {"repo": repo, "options": options})["scan_id"])
        if run["status"] != "completed" or run["warnings"]:
            raise SystemExit(f"scan of {repo} was not clean: {run['status']} {run['errors']} {run['warnings']}")
        return run, self.get(f"/scans/{run['scan_id']}/report.json")


def tokens(run: dict) -> int:
    return run["usage"]["input_tokens"] + run["usage"]["output_tokens"]


async def rag_quality() -> dict:
    qs = json.loads((HERE / "rag_queries.json").read_text("utf-8"))
    out = {"engine": "Azure AI Search" if settings().SEARCH_ENDPOINT else "local hybrid index", "queries": []}
    for q in qs:
        rows = await retrieve(q["q"], "python", 5)
        rank = next((i for i, r in enumerate(rows, 1) if r["cwe_id"] == q["cwe"]), None)
        out["queries"].append({**q, "top": f"{rows[0]['source']}: {rows[0]['title']}", "rank": rank})

    def hits(k):
        return sum(1 for q in out["queries"] if q["rank"] and q["rank"] <= k)

    out |= {"hit_at_1": hits(1), "hit_at_3": hits(3), "hit_at_5": hits(5)}
    if not settings().SEARCH_ENDPOINT:
        for mode in ("keyword", "vector", "hybrid"):
            out[f"{mode}_hit_at_3"] = sum(any(r["cwe_id"] == q["cwe"] for r in _local().search(
                q["q"], 3, lambda d: d["language"] in ("any", "python"), mode)) for q in qs)
    return out


def run_prs(api: Api) -> dict:
    rows = []
    for pr in api.get("/demo/prs"):
        run = api.finish(api.post(f"/demo/prs/{pr['number']}/open")["scan_id"])
        rows.append({"number": pr["number"], "title": pr["title"], "expected": pr["expected"], "why": pr["why"],
                     "actual": run["decision"], "seconds": run["duration"], "scan_id": run["scan_id"],
                     "correct": run["decision"] == pr["expected"] and run["status"] != "failed"})
        print(f"  PR {pr['number']:>2} expected {pr['expected']:<22} got {run['decision']:<22} {run['duration']}s")
    secs = sorted(r["seconds"] for r in rows)
    return {"accuracy": round(sum(r["correct"] for r in rows) / len(rows), 3), "total": len(rows),
            "median_seconds": secs[len(secs) // 2], "max_seconds": secs[-1], "cases": rows}


def main(api: Api, experiments: bool) -> dict:
    llm = api.get("/services")["backends"]["Reasoning"]
    offline = llm.startswith("Offline")
    print("Reasoning:", llm)
    truth, hold = labels("ground_truth.csv"), labels("ground_truth_holdout.csv")
    run, rep = api.scan("demo/seeded-repo")
    res = {"generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "reasoning": llm, "offline": offline,
           "tools": rep["meta"]["tools"], "seeded": score(rep["findings"], truth) | {
               "seconds": run["duration"], "tokens": tokens(run), "cost": run.get("cost")},
           "report_validity": 1.0 if rep["validation"]["status"] == "approved" else 0.0}
    _, rep_h = api.scan("demo/holdout-repo")
    res["holdout"] = score(rep_h["findings"], hold)

    configs = [("Scanner only (Phase 5 baseline)", {"validate": False}), ("Scanner + validator", {})]
    if experiments and not offline:
        configs += [("Prompt v1", {"prompt_version": "v1"}), ("Prompt v2", {"prompt_version": "v2"}),
                    ("Without RAG", {"use_rag": False}), ("RAG top-k 3", {"top_k": 3}), ("RAG top-k 6", {"top_k": 6}),
                    ("Tools only, no model", {"use_llm": False})]
    res["experiments"] = []
    for name, opt in configs:
        r, rp = api.scan("demo/seeded-repo", **opt)
        s = score(rp["findings"], truth)
        res["experiments"].append({"name": name, "tokens": tokens(r), "seconds": r["duration"],
                                   **{k: s[k] for k in ("reported", "precision", "recall", "f1")},
                                   "false_count": len(s["false"])})
        print(f"  {name}: precision {s['precision']} recall {s['recall']}")
    res["rag"] = asyncio.run(rag_quality())
    res["prs"] = run_prs(api)
    s = res["seeded"]
    res["criteria"] = [
        {"name": "Recall, all seeded defects", "target": ">= 80%", "value": s["recall"], "met": s["recall"] >= .8},
        {"name": "Recall, vulnerabilities", "target": ">= 90%", "value": s["vulnerability_recall"],
         "met": s["vulnerability_recall"] >= .9},
        {"name": "Precision", "target": ">= 80%", "value": s["precision"], "met": s["precision"] >= .8},
        {"name": "Report validity", "target": "100%", "value": res["report_validity"], "met": res["report_validity"] == 1},
        {"name": "PR decision accuracy", "target": "100% of 10", "value": res["prs"]["accuracy"],
         "met": res["prs"]["accuracy"] == 1},
        {"name": "Slowest PR gate", "target": "< 300 s", "value": res["prs"]["max_seconds"],
         "met": res["prs"]["max_seconds"] < 300},
        {"name": "RAG: right source in top 5", "target": ">= 9 of 10", "value": res["rag"]["hit_at_5"],
         "met": res["rag"]["hit_at_5"] >= 9}]
    return res


def write(res: dict) -> None:
    OUT.mkdir(exist_ok=True)
    (OUT / "latest.json").write_text(json.dumps(res, indent=2), "utf-8")
    s, h = res["seeded"], res["holdout"]

    def pct(v):
        return f"{v:.1%}" if isinstance(v, float) and v <= 1 else str(v)

    md = ["# Evaluation results", "", f"Generated {res['generated']}. Reasoning: {res['reasoning']}.", ""]
    if res["offline"]:
        md += ["**These numbers are for offline mode: analysers and rules, no language model.** Run the evaluation "
               "again after connecting Azure OpenAI. Prompt and with/without-RAG comparisons need the model and were "
               "not run.", ""]
    md += ["The rules and the seeded repository were written for the same project, so the seeded score is optimistic. "
           "The hold-out repository is a second, smaller set. It exposed one validator defect (a true SQL injection "
           "was rejected), which was then fixed, so it is no longer fully independent either.", "",
           "## Success criteria", "", "| Criterion | Target | Result | Met |", "|---|---|---|---|"]
    md += [f"| {c['name']} | {c['target']} | {pct(c['value'])} | {'yes' if c['met'] else 'NO'} |" for c in res["criteria"]]
    md += ["", "## Detection", "", "| Set | Labelled | Reported | Precision | Recall | F1 | Vulnerability recall |",
           "|---|---|---|---|---|---|---|"]
    md += [f"| {n} | {x['labelled']} | {x['reported']} | {pct(x['precision'])} | {pct(x['recall'])} | {x['f1']} | "
           f"{pct(x['vulnerability_recall'])} |" for n, x in (("Seeded", s), ("Hold-out", h))]
    for n, x in (("Seeded", s), ("Hold-out", h)):
        md += ["", f"{n}, missed:", *([f"- {m}" for m in x["missed"]] or ["- none"]), "", f"{n}, false positives:",
               *([f"- {m}" for m in x["false"]] or ["- none"])]
    md += ["", "## Experiments", "", "| Configuration | Reported | False | Precision | Recall | F1 | Tokens | Seconds |",
           "|---|---|---|---|---|---|---|---|"]
    md += [f"| {e['name']} | {e['reported']} | {e['false_count']} | {pct(e['precision'])} | {pct(e['recall'])} | "
           f"{e['f1']} | {e['tokens']} | {e['seconds']} |" for e in res["experiments"]]
    r = res["rag"]
    md += ["", f"## Retrieval ({r['engine']})", "", f"Right source ranked first for {r['hit_at_1']} of 10 queries, in the "
           f"top 3 for {r['hit_at_3']}, in the top 5 for {r['hit_at_5']}."]
    if "hybrid_hit_at_3" in r:
        md += [f"Top 3 by method: keyword {r['keyword_hit_at_3']}, vector {r['vector_hit_at_3']}, "
               f"hybrid {r['hybrid_hit_at_3']}."]
    md += ["", "| Query | Expected | Rank | Top passage |", "|---|---|---|---|"]
    md += [f"| {q['q']} | {q['cwe']} | {q['rank'] or 'not found'} | {q['top']} |" for q in r["queries"]]
    md += ["", "## Pull request gate", "", "| PR | Title | Expected | Actual | Seconds |", "|---|---|---|---|---|"]
    md += [f"| {c['number']} | {c['title']} | {c['expected']} | {c['actual']} | {c['seconds']} |" for c in res["prs"]["cases"]]
    (OUT / "results.md").write_text("\n".join(md) + "\n", "utf-8")
    with open(OUT / "evaluation_sheet.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["section", "name", "target", "value", "met"])
        w.writerows(["criteria", c["name"], c["target"], c["value"], c["met"]] for c in res["criteria"])
        w.writerows(["experiment", e["name"], m, e[m], ""] for e in res["experiments"]
                    for m in ("precision", "recall", "f1", "reported", "false_count", "tokens"))
        w.writerows(["rag query", q["q"], q["cwe"], q["rank"], bool(q["rank"])] for q in r["queries"])
        w.writerows(["pull request", c["title"], c["expected"], c["actual"], c["correct"]] for c in res["prs"]["cases"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url")
    ap.add_argument("--key", default="")
    ap.add_argument("--offset", type=int, default=3000)
    ap.add_argument("--no-experiments", action="store_true")
    a = ap.parse_args()
    stack = None
    if not a.url:
        import tempfile

        from run_local import Stack

        tmp = tempfile.mkdtemp(prefix="cg-eval-")
        stack = Stack(a.offset, {"DATA_DIR": tmp, "WORK_DIR": tmp + "/work"}).start()
        a.url = stack.url()
    try:
        result = main(Api(a.url, a.key), not a.no_experiments)
    finally:
        if stack:
            stack.stop()
    write(result)
    for c in result["criteria"]:
        print(f"{'PASS' if c['met'] else 'FAIL'}  {c['name']}: {c['value']} (target {c['target']})")
