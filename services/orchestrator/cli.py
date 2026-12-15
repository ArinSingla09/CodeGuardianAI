"""Command-line entry point - runs the whole workflow in one process (no Azure needed).

    python -m services.orchestrator.cli scan evaluation/seeded_repo
    python -m services.orchestrator.cli scan https://github.com/<you>/<repo>.git --ref main
    python -m services.orchestrator.cli scan evaluation/seeded_repo --force-report-defect   # retry/fail demo
    python -m services.orchestrator.cli feedback seeded_repo <fingerprint> false_positive --user alice --reason "test fixture"
    python -m services.orchestrator.cli status <scan_id>
    python -m services.orchestrator.cli sample --n 5     # random approved PRs for human audit (section 9)

Agents are called in-process unless the *_A2A_URL variables are set, in which
case the same commands drive the deployed/compose services over A2A.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import uuid

from common.memory import get_memory


async def _scan(args) -> dict:
    from services.orchestrator.graph import build_graph, checkpointer_ctx, run_scan

    if args.force_report_defect:
        os.environ["DEBUG_ALLOW_FAULT_INJECTION"] = "true"
        from common.config import reset_settings

        reset_settings()
    async with checkpointer_ctx() as saver:
        graph = build_graph().compile(checkpointer=saver)
        scan_id = f"scan-{uuid.uuid4().hex[:12]}"
        return await run_scan(graph, scan_id, {"repo": args.repo, "ref": args.ref, "mode": "full",
                                               "force_report_defect": args.force_report_defect})


def main() -> None:
    ap = argparse.ArgumentParser(prog="codeguardian")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("repo")
    s.add_argument("--ref", default="main")
    s.add_argument("--force-report-defect", action="store_true")
    f = sub.add_parser("feedback")
    f.add_argument("repository")
    f.add_argument("fingerprint")
    f.add_argument("decision", choices=["false_positive", "accepted_risk", "fixed"])
    f.add_argument("--user", required=True)
    f.add_argument("--reason", default="")
    st = sub.add_parser("status")
    st.add_argument("scan_id")
    sp = sub.add_parser("sample", help="pick random automatically approved PRs for periodic human review")
    sp.add_argument("--n", type=int, default=5)
    sp.add_argument("--limit", type=int, default=200, help="how many recent runs to sample from")
    args = ap.parse_args()

    if args.cmd == "scan":
        os.environ.setdefault("ALLOW_LOCAL_PATHS", "true")
        run = asyncio.run(_scan(args))
        print(json.dumps({k: run.get(k) for k in ("id", "status", "duration_seconds", "validated_count", "rejected_count",
                                                   "suppressed_count", "severity_counts", "changes", "report_attempts",
                                                   "tokens", "errors", "report_url")}, indent=2, default=str))
        from common.config import get_settings

        print(f"\nReports: {get_settings().local_data_dir / 'reports' / run['id']}")
    elif args.cmd == "feedback":
        print(json.dumps(get_memory().add_feedback(args.repository, args.fingerprint, args.decision, args.user, args.reason), indent=2))
    elif args.cmd == "status":
        print(json.dumps(get_memory().get_run(args.scan_id), indent=2, default=str))
    elif args.cmd == "sample":
        print(json.dumps(sample_approved(args.n, args.limit), indent=2, default=str))


def sample_approved(n: int = 5, limit: int = 200) -> list[dict]:
    """Section 9 control against over-reliance on automatic approval: a random sample of PRs the gate
    approved on its own, for a human to re-review. Overrides are excluded (a human already decided)."""
    import random

    approved = [r for r in get_memory().list_runs(limit)
                if r.get("mode") == "pr" and r.get("decision") in ("APPROVE", "APPROVE_WITH_WARNINGS")]
    picked = random.sample(approved, min(n, len(approved)))
    return [{"scan_id": r["id"], "repository": r.get("repository"), "pr_number": (r.get("request") or {}).get("pr_number"),
             "decision": r.get("decision"), "findings": r.get("validated_count"), "report_url": r.get("report_url"),
             "created_at": r.get("created_at")} for r in picked]


if __name__ == "__main__":
    main()
