"""In-process GitHub stand-in for the dashboard's PR-gate simulation.

Used only for repositories named ``codeguardian-demo/...`` (see common/mcp_client.py) and
only when the agents run in-process, so a review can watch the full PR workflow -
check run, annotations, review, human override - without a GitHub App. Every call is
recorded per PR number and shown in the dashboard as "what GitHub would receive".
"""

from __future__ import annotations

import threading
import time
from typing import Any

DEMO_OWNER = "codeguardian-demo"
_lock = threading.Lock()
_PRS: dict[int, dict[str, Any]] = {}
_next = [1000]


def register(clone_url: str, changed: list[str], title: str) -> int:
    with _lock:
        _next[0] += 1
        number = _next[0]
        _PRS[number] = {"clone_url": clone_url, "changed": changed, "title": title, "calls": []}
    return number


def calls(pr_number: int) -> list[dict[str, Any]]:
    return list(_PRS.get(int(pr_number), {}).get("calls", []))


def _record(pr_number: int | None, tool: str, data: dict[str, Any]) -> None:
    pr = _PRS.get(int(pr_number or 0))
    if pr is not None:
        pr["calls"].append({"tool": tool, "at": time.strftime("%H:%M:%S"), **data})


def get_pr(owner_repo, pr_number):
    pr = _PRS[int(pr_number)]
    _record(pr_number, "get_pr", {})
    return {"number": int(pr_number), "title": pr["title"], "author": "demo-developer", "head_sha": f"{int(pr_number):040d}",
            "head_ref": "feature/demo", "base_ref": "main", "clone_url": pr["clone_url"],
            "html_url": f"https://github.com/{owner_repo}/pull/{pr_number}"}


def get_pr_files(owner_repo, pr_number):
    pr = _PRS[int(pr_number)]
    return {"files": [{"filename": f, "status": "added", "additions": 1, "deletions": 0, "patch": ""} for f in pr["changed"]]}


def _pr_for_sha(head_sha: str | None) -> int | None:
    try:
        return int(head_sha or "0")
    except ValueError:
        return None


def create_check_run(owner_repo, head_sha, details_url=""):
    number = _pr_for_sha(head_sha)
    _record(number, "create_check_run", {"name": "CodeGuardian AI", "status": "in_progress"})
    return {"check_run_id": number or 1, "html_url": ""}


def update_check_run(owner_repo, check_run_id, conclusion, title, summary, annotations=None, details_url=""):
    _record(check_run_id, "update_check_run", {"conclusion": conclusion, "title": title, "summary": summary,
                                              "annotations": annotations or []})
    return {"check_run_id": check_run_id, "conclusion": conclusion}


def submit_review(owner_repo, pr_number, event, body, commit_id=""):
    _record(pr_number, "submit_review", {"event": event, "body": body})
    return {"review_id": int(pr_number), "state": event, "event_used": event}


def post_comment(owner_repo, pr_number, body):
    _record(pr_number, "post_comment", {"body": body})
    return {"comment_id": int(pr_number)}
