"""Phase 4 checkpoint: ten retrieval test queries; target >= 9/10 relevant.

    python -m rag.eval_retrieval      # local BM25 or Azure AI Search (if SEARCH_ENDPOINT set)
"""

from __future__ import annotations

import csv
from pathlib import Path

from rag.retrieve import retrieve

QUERIES = [
    ("How should SQL queries be built safely in Python?", "CWE-89"),
    ("Is it safe to call os.system with a hostname from the request?", "CWE-78"),
    ("Where should API keys and passwords be stored?", "CWE-798"),
    ("Which algorithm should be used to hash user passwords?", ("CWE-916", "CWE-327")),
    ("Can I unpickle data received from a client?", "CWE-502"),
    ("What is the policy for dependencies with known CVEs?", "CWE-1104"),
    ("Function returns None when user not found and caller indexes the result", "CWE-476"),
    ("Loop uses range(len(items) + 1) and raises IndexError", "CWE-193"),
    ("File opened without with statement is never closed", "CWE-772"),
    ("Is a bare except clause allowed by our standards?", "CWE-703"),
]


def main() -> None:
    rows, hits = [], 0
    for q, expected in QUERIES:
        expected = expected if isinstance(expected, tuple) else (expected,)
        passages = retrieve(q, "python", k=5)
        ok = any(p["cwe_id"] in expected for p in passages[:5])
        hits += ok
        top = passages[0] if passages else {}
        rows.append({"query": q, "expected": "/".join(expected), "relevant_in_top5": ok,
                     "top_title": top.get("title", ""), "top_source": top.get("source", "")})
        print(f"[{'OK ' if ok else 'MISS'}] {q}\n       -> {top.get('title', '-')} ({top.get('source', '-')})")
    print(f"\nRelevant: {hits}/{len(QUERIES)} (target >= 9)")
    out = Path("evaluation/results/retrieval_eval.csv")
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"Saved {out}")


if __name__ == "__main__":
    main()
