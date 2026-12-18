# Evaluation results

Generated 2026-12-15 06:38 UTC. Reasoning: Offline: rules only, no model.

**These numbers are for offline mode: analysers and rules, no language model.** Run the evaluation again after connecting Azure OpenAI. Prompt and with/without-RAG comparisons need the model and were not run.

The rules and the seeded repository were written for the same project, so the seeded score is optimistic. The hold-out repository is a second, smaller set. It exposed one validator defect (a true SQL injection was rejected), which was then fixed, so it is no longer fully independent either.

## Success criteria

| Criterion | Target | Result | Met |
|---|---|---|---|
| Recall, all seeded defects | >= 80% | 91.4% | yes |
| Recall, vulnerabilities | >= 90% | 93.8% | yes |
| Precision | >= 80% | 100.0% | yes |
| Report validity | 100% | 100.0% | yes |
| PR decision accuracy | 100% of 10 | 100.0% | yes |
| Slowest PR gate | < 300 s | 11.5 | yes |
| RAG: right source in top 5 | >= 9 of 10 | 10 | yes |

## Detection

| Set | Labelled | Reported | Precision | Recall | F1 | Vulnerability recall |
|---|---|---|---|---|---|---|
| Seeded | 35 | 32 | 100.0% | 91.4% | 0.955 | 93.8% |
| Hold-out | 16 | 15 | 93.3% | 87.5% | 0.903 | 87.5% |

Seeded, missed:
- GT-14 shop/web/routes.py:23 no ownership check; needs LLM reasoning
- GT-24 shop/services/pricing.py:8 percent not divided by 100; needs LLM
- GT-35 shop/db/orders.py:7 unused constant; needs LLM reasoning

Seeded, false positives:
- none

Hold-out, missed:
- GT-08 tool/search.py:32 timing-unsafe comparison
- GT-12 tool/stats.py:22 while loop off by one

Hold-out, false positives:
- tool/search.py:10 SQL injection through a string-built query

## Experiments

| Configuration | Reported | False | Precision | Recall | F1 | Tokens | Seconds |
|---|---|---|---|---|---|---|---|
| Scanner only (Phase 5 baseline) | 36 | 4 | 88.9% | 91.4% | 0.901 | 0 | 10.0 |
| Scanner + validator | 32 | 0 | 100.0% | 91.4% | 0.955 | 0 | 9.5 |

## Retrieval (local hybrid index)

Right source ranked first for 9 of 10 queries, in the top 3 for 10, in the top 5 for 10.
Top 3 by method: keyword 10, vector 10, hybrid 10.

| Query | Expected | Rank | Top passage |
|---|---|---|---|
| How should SQL queries be built safely in Python? | CWE-89 | 1 | Python secure coding guide: Building SQL queries safely in Python |
| Is it safe to unpickle data from a client? | CWE-502 | 1 | Python secure coding guide: Loading YAML and pickles in Python |
| Where do I keep database passwords and API keys? | CWE-798 | 1 | Python secure coding guide: Keeping secrets out of Python code |
| What should I use to hash user passwords? | CWE-327 | 1 | Remediation patterns: Fix a weak password hash |
| How can I run a shell command with user input without injection? | CWE-78 | 1 | CWE: CWE-78 OS Command Injection |
| fetchone returned None and my code crashed | CWE-476 | 1 | Python secure coding guide: Handling missing values in Python |
| How do I stop ../ in file names from escaping the upload folder? | CWE-22 | 1 | Python secure coding guide: Handling files and uploads in Python |
| Generate an unguessable password reset token | CWE-330 | 1 | Python secure coding guide: Generating tokens in Python |
| A library we depend on has a published vulnerability | CWE-1395 | 2 | OWASP Top 10: A06:2021 Vulnerable and Outdated Components |
| Our server downloads a URL that the user typed in | CWE-918 | 1 | CWE: CWE-918 Server-Side Request Forgery |

## Pull request gate

| PR | Title | Expected | Actual | Seconds |
|---|---|---|---|---|
| 1 | Add product search | block | block | 8.3 |
| 2 | Describe local setup in the README | approve | approve | 5.2 |
| 3 | Add stock lookup | approve | approve | 9.6 |
| 4 | Send receipts by email | block | block | 10.0 |
| 5 | Add loyalty points | approve_with_warnings | approve_with_warnings | 10.2 |
| 6 | Add image thumbnails | block | block | 10.4 |
| 7 | Show delivery address on orders | block | block | 11.0 |
| 8 | Render invoices with Jinja | block | block | 8.9 |
| 9 | Upgrade PyYAML | approve | approve | 8.5 |
| 10 | Cache reports on disk | block | block | 11.5 |
