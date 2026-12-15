"""In-process stand-in for github-mcp used by the PR workflow tests."""

CALLS: list[tuple[str, dict]] = []
STATE = {"clone_url": "", "changed": []}


def reset(clone_url: str, changed: list[str]) -> None:
    CALLS.clear()
    STATE.update(clone_url=clone_url, changed=changed)


def get_pr(owner_repo, pr_number):
    CALLS.append(("get_pr", {"pr": pr_number}))
    return {"number": pr_number, "title": "t", "author": "dev", "head_sha": "a" * 40, "head_ref": "feature",
            "base_ref": "main", "clone_url": STATE["clone_url"], "html_url": "https://github.com/o/r/pull/1"}


def get_pr_files(owner_repo, pr_number):
    return {"files": [{"filename": f, "status": "added", "additions": 1, "deletions": 0, "patch": ""} for f in STATE["changed"]]}


def create_check_run(owner_repo, head_sha, details_url=""):
    CALLS.append(("create_check_run", {}))
    return {"check_run_id": 99, "html_url": ""}


def update_check_run(owner_repo, check_run_id, conclusion, title, summary, annotations=None, details_url=""):
    CALLS.append(("update_check_run", {"conclusion": conclusion, "title": title, "annotations": annotations or []}))
    return {"check_run_id": check_run_id, "conclusion": conclusion}


def submit_review(owner_repo, pr_number, event, body, commit_id=""):
    CALLS.append(("submit_review", {"event": event, "body": body}))
    return {"review_id": 1, "state": event, "event_used": event}


def post_comment(owner_repo, pr_number, body):
    CALLS.append(("post_comment", {"body": body}))
    return {"comment_id": 1}
