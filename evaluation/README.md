# Evaluation

| File | Purpose |
|---|---|
| `seeded_repo/` | Deliberately vulnerable Flask app (fake secrets). Push it to its own GitHub repo for PR tests |
| `ground_truth.csv` | All 24 seeded defects: 9 vulnerabilities (4 injection, 2 secrets, 2 deserialisation/crypto, 1 dependency), 5 bugs, 10 code smells |
| `evaluate.py` | Runs a scan and computes recall, vulnerability recall, precision, FP rate, F1 and severity accuracy; `--experiment` compares prompt v1/v2 and RAG off/k3/k6 |
| `pr_scenarios/` | The 10-PR test set (`scenarios.py`), PR creation (`create_test_prs.py`) and scoring (`check_pr_results.py`) |
| `results/` | `evaluation_sheet.md/.csv`, `retrieval_eval.csv`, `pr_gate_results.csv` |
| `sample_reports/` | HTML, PDF and JSON reports for the seeded repository (offline baseline; regenerate with Azure OpenAI) |

Matching rule: same file, line ranges overlapping within ±3 lines, same category. A finding that is not in
the ground truth counts as a false positive; review the "findings not in ground truth" list that
`evaluate.py` prints. If such a finding is a real issue, add it to `ground_truth.csv` and note that in the design note.
