"""github-mcp: pull request reads and the only write path to GitHub.

GITHUB_MODE=live talks to the REST API. GITHUB_MODE=mock serves the ten pull requests
in evaluation/test_prs and records checks and reviews in the document store, so the
whole gate can be demonstrated and tested without a GitHub account. Repositories named
demo/* always use the simulator.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
import time
import uuid
from pathlib import Path

import httpx

from common.config import settings
from common.github_auth import WRITE, github_token, has_app
from common.logging import setup_logging
from common.mcp_server import build_app, new_server
from common.storage import store

log = setup_logging("github-mcp")
mcp = new_server("github-mcp", "Pull request data, check runs and reviews.")
DEMO = Path(__file__).resolve().parents[2] / "evaluation"
CHECK = "CodeGuardian AI"


def _is_demo(repo: str) -> bool:
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
        raise ValueError("repository must be owner/name")
    demo = repo.startswith("demo/")
    if demo and not settings().ALLOW_DEMO_REPOS:
        raise ValueError("demo repositories are disabled")
    if not demo and settings().GITHUB_MODE != "live":
        raise ValueError("GITHUB_MODE is mock; only demo/* repositories are available")
    return demo


async def _api(repo: str, method: str, path: str, *, ok: tuple[int, ...] = (), **kw) -> httpx.Response:
    tok = await github_token(repo, WRITE)
    hdr = {"Accept": kw.pop("accept", "application/vnd.github+json"), "Authorization": f"Bearer {tok}",
           "X-GitHub-Api-Version": "2022-11-28"}
    async with httpx.AsyncClient(base_url=settings().GITHUB_API_URL, headers=hdr, timeout=30) as c:
        r = await c.request(method, f"/repos/{repo}{path}", **kw)
    if r.is_error and r.status_code not in ok:
        raise RuntimeError(f"GitHub {method} {path}: {r.status_code} {r.text[:300]}")
    return r


# ----------------------------------------------------------------- simulator
def _demo_pr(number: int) -> tuple[dict, Path]:
    d = DEMO / "test_prs" / f"pr-{number:02d}"
    if not (d / "pr.json").is_file():
        raise ValueError(f"demo pull request {number} does not exist")
    return json.loads((d / "pr.json").read_text("utf-8")), d


def _demo_files(number: int) -> list[dict]:
    meta, d = _demo_pr(number)
    base, out = DEMO / "seeded_repo", []
    changed = [p for p in sorted((d / "files").rglob("*")) if p.is_file() and "__pycache__" not in p.parts] \
        if (d / "files").is_dir() else []
    for p in changed:
        rel = p.relative_to(d / "files").as_posix()
        old = (base / rel).read_text("utf-8").splitlines() if (base / rel).is_file() else []
        new = p.read_text("utf-8").splitlines()
        patch = list(difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}", lineterm=""))
        out.append({"path": rel, "status": "modified" if old else "added", "patch": "\n".join(patch[2:])})
    return out + [{"path": g, "status": "removed", "patch": ""} for g in meta.get("deleted", [])]


async def _mock_put(repo: str, kind: str, doc: dict) -> dict:
    doc = {"repository": repo, "kind": kind, "at": time.time(), **doc}
    await store().upsert("github_mock", f"{kind}-{doc['id']}", doc)
    return doc


# --------------------------------------------------------------------- tools
@mcp.tool()
async def list_demo_prs() -> list[dict]:
    """The simulated pull requests that ship with the project."""
    out = []
    for d in sorted((DEMO / "test_prs").glob("pr-*")):
        meta = json.loads((d / "pr.json").read_text("utf-8"))
        n = int(d.name[3:])
        sha = hashlib.sha1(json.dumps([meta, _demo_files(n)]).encode(), usedforsecurity=False).hexdigest()
        out.append({"number": n, "sha": sha, **meta})
    return out


@mcp.tool()
async def get_pr_files(repo: str, number: int) -> list[dict]:
    """Changed files with status and patch."""
    if _is_demo(repo):
        return _demo_files(number)
    out: list[dict] = []
    for page in range(1, 31):
        rows = (await _api(repo, "GET", f"/pulls/{number}/files", params={"per_page": 100, "page": page})).json()
        out += [{"path": f["filename"], "status": f["status"], "patch": f.get("patch", "")} for f in rows]
        if len(rows) < 100:
            break
    else:
        raise RuntimeError("pull request has more than 3000 files")
    return out


@mcp.tool()
async def get_pr_diff(repo: str, number: int) -> str:
    """Unified diff of the pull request."""
    if _is_demo(repo):
        return "\n".join(f"--- a/{f['path']}\n+++ b/{f['path']}\n{f['patch']}" for f in _demo_files(number))
    return (await _api(repo, "GET", f"/pulls/{number}", accept="application/vnd.github.diff")).text


@mcp.tool()
async def create_check_run(repo: str, sha: str, details_url: str = "") -> str:
    """Create the 'CodeGuardian AI' check in progress. Returns its id."""
    if _is_demo(repo):
        return (await _mock_put(repo, "check", {"id": uuid.uuid4().hex[:10], "name": CHECK, "sha": sha,
                                                "status": "in_progress", "conclusion": None}))["id"]
    if not has_app():  # the Checks API only accepts GitHub Apps; a PAT can set a commit status
        await _api(repo, "POST", f"/statuses/{sha}", json={
            "state": "pending", "context": CHECK, "description": "Scanning", "target_url": details_url or None})
        return f"status:{sha}"
    r = await _api(repo, "POST", "/check-runs", json={
        "name": CHECK, "head_sha": sha, "status": "in_progress", **({"details_url": details_url} if details_url else {})})
    return str(r.json()["id"])


@mcp.tool()
async def update_check_run(repo: str, check_id: str, conclusion: str, title: str, summary: str,
                           annotations: list[dict] | None = None, details_url: str = "") -> bool:
    """Complete the check with success or failure, a Markdown summary and line annotations."""
    if conclusion not in ("success", "failure"):
        raise ValueError("conclusion must be success or failure")
    notes = annotations or []
    if _is_demo(repo):
        cur = await store().get("github_mock", repo, f"check-{check_id}") or {"id": check_id}
        await _mock_put(repo, "check", {**cur, "status": "completed", "conclusion": conclusion,
                                        "title": title, "summary": summary, "annotations": notes,
                                        "details_url": details_url, "at": time.time()})
        return True
    if check_id.startswith("status:"):
        await _api(repo, "POST", f"/statuses/{check_id[7:]}", json={
            "state": conclusion, "context": CHECK, "description": title[:140], "target_url": details_url or None})
        return True
    # GitHub accepts 50 annotations per request and appends on each update.
    for i in range(0, max(1, len(notes)), 50):
        await _api(repo, "PATCH", f"/check-runs/{check_id}", json={
            "status": "completed", "conclusion": conclusion,
            "output": {"title": title, "summary": summary[:65000], "annotations": notes[i:i + 50]},
            **({"details_url": details_url} if details_url else {})})
    return True


@mcp.tool()
async def submit_review(repo: str, number: int, sha: str, event: str, body: str) -> str:
    """Submit an APPROVE or REQUEST_CHANGES review for an exact commit."""
    if event not in ("APPROVE", "REQUEST_CHANGES"):
        raise ValueError("event must be APPROVE or REQUEST_CHANGES")
    if _is_demo(repo):
        return (await _mock_put(repo, "review", {"id": uuid.uuid4().hex[:10], "number": number, "sha": sha,
                                                 "event": event, "body": body}))["id"]
    r = await _api(repo, "POST", f"/pulls/{number}/reviews", ok=(422,),
                   json={"commit_id": sha, "event": event, "body": body})
    if r.status_code == 422:  # GitHub refuses reviews on your own pull request (PAT testing)
        log.warning("review refused, posting a comment instead: %s", r.text[:200])
        r = await _api(repo, "POST", f"/pulls/{number}/reviews",
                       json={"commit_id": sha, "event": "COMMENT", "body": f"**{event}**\n\n{body}"})
    return str(r.json()["id"])


@mcp.tool()
async def post_comment(repo: str, number: int, body: str) -> str:
    """Post a comment on the pull request conversation."""
    if _is_demo(repo):
        return (await _mock_put(repo, "comment", {"id": uuid.uuid4().hex[:10], "number": number,
                                                  "body": body}))["id"]
    return str((await _api(repo, "POST", f"/issues/{number}/comments", json={"body": body})).json()["id"])


app = build_app(mcp, {"orchestrator", "pr-gate-agent"})
