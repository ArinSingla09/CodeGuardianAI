"""github-mcp: GitHub pull-request operations exposed as MCP tools.

Tools: get_pr_files, get_pr_diff, get_pr, create_check_run, update_check_run,
submit_review, post_comment.

Authentication (least privilege): a GitHub App installation token (Checks RW,
Pull requests RW, Contents R) minted from GITHUB_APP_ID + GITHUB_PRIVATE_KEY
(both from Key Vault). GITHUB_TOKEN (fine-grained PAT) is accepted as a local
testing fallback. Read-only cloning uses a separate token (GIT_CLONE_TOKEN) in
repo-mcp, so write scope never reaches the scanner.
"""

from __future__ import annotations

import os
import re
import time

import httpx
import jwt
from mcp.server.fastmcp import FastMCP

from common.config import get_settings

mcp = FastMCP("github-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True)
_OWNER_REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_token_cache: dict[str, tuple[str, float]] = {}
CHECK_NAME = "CodeGuardian AI"


@mcp.custom_route("/health", methods=["GET"])
async def health(request):
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "ok", "server": "github-mcp"})


def _installation_token(owner_repo: str) -> str:
    s = get_settings()
    if not (s.github_app_id and s.github_private_key):
        if s.github_token:
            return s.github_token
        raise RuntimeError("No GitHub credentials configured (GITHUB_APP_ID/GITHUB_PRIVATE_KEY or GITHUB_TOKEN)")
    cached = _token_cache.get(owner_repo)
    if cached and cached[1] > time.time() + 120:
        return cached[0]
    now = int(time.time())
    key = s.github_private_key.replace("\\n", "\n")
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, key, algorithm="RS256")
    headers = {"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"}
    with httpx.Client(base_url=s.github_api_url, headers=headers, timeout=30) as c:
        inst_id = s.github_installation_id
        if not inst_id:
            r = c.get(f"/repos/{owner_repo}/installation")
            r.raise_for_status()
            inst_id = r.json()["id"]
        r = c.post(f"/app/installations/{inst_id}/access_tokens")
        r.raise_for_status()
        token = r.json()["token"]
    _token_cache[owner_repo] = (token, time.time() + 3300)
    return token


def _client(owner_repo: str, accept: str = "application/vnd.github+json") -> httpx.Client:
    if not _OWNER_REPO.match(owner_repo):
        raise ValueError("owner_repo must look like 'owner/name'")
    return httpx.Client(base_url=get_settings().github_api_url, timeout=60, headers={
        "Authorization": f"Bearer {_installation_token(owner_repo)}", "Accept": accept,
        "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "codeguardian-ai"})


def _check(r: httpx.Response) -> dict:
    if r.status_code >= 400:
        raise RuntimeError(f"GitHub API {r.request.method} {r.request.url.path} -> {r.status_code}: {r.text[:300]}")
    return r.json() if r.content else {}


@mcp.tool()
def get_pr(owner_repo: str, pr_number: int) -> dict:
    """Return PR metadata: head sha/ref, base ref, clone url, author."""
    with _client(owner_repo) as c:
        pr = _check(c.get(f"/repos/{owner_repo}/pulls/{pr_number}"))
    return {"number": pr["number"], "title": pr["title"], "author": pr["user"]["login"],
            "head_sha": pr["head"]["sha"], "head_ref": pr["head"]["ref"], "base_ref": pr["base"]["ref"],
            "clone_url": pr["head"]["repo"]["clone_url"], "html_url": pr["html_url"]}


@mcp.tool()
def get_pr_files(owner_repo: str, pr_number: int) -> dict:
    """List files changed in a PR (status, additions, deletions, patch)."""
    files, page = [], 1
    with _client(owner_repo) as c:
        while True:
            batch = _check(c.get(f"/repos/{owner_repo}/pulls/{pr_number}/files", params={"per_page": 100, "page": page}))
            files += [{"filename": f["filename"], "status": f["status"], "additions": f["additions"],
                       "deletions": f["deletions"], "patch": f.get("patch", "")[:20000]} for f in batch]
            if len(batch) < 100 or page >= 30:
                break
            page += 1
    return {"files": files}


@mcp.tool()
def get_pr_diff(owner_repo: str, pr_number: int) -> dict:
    """Return the unified diff of a PR."""
    with _client(owner_repo, accept="application/vnd.github.v3.diff") as c:
        r = c.get(f"/repos/{owner_repo}/pulls/{pr_number}")
        if r.status_code >= 400:
            raise RuntimeError(f"GitHub diff error {r.status_code}")
    return {"diff": r.text[:500000]}


@mcp.tool()
def create_check_run(owner_repo: str, head_sha: str, details_url: str = "") -> dict:
    """Create the 'CodeGuardian AI' check run with status in_progress."""
    body = {"name": CHECK_NAME, "head_sha": head_sha, "status": "in_progress",
            "output": {"title": "CodeGuardian AI scan in progress", "summary": "Scanning changed files..."}}
    if details_url:
        body["details_url"] = details_url
    with _client(owner_repo) as c:
        r = _check(c.post(f"/repos/{owner_repo}/check-runs", json=body))
    return {"check_run_id": r["id"], "html_url": r.get("html_url")}


@mcp.tool()
def update_check_run(owner_repo: str, check_run_id: int, conclusion: str, title: str, summary: str,
                     annotations: list[dict] | None = None, details_url: str = "") -> dict:
    """Complete the check run (conclusion success|failure|neutral) with summary and line annotations."""
    annotations = annotations or []
    with _client(owner_repo) as c:
        # GitHub accepts at most 50 annotations per request
        chunks = [annotations[i:i + 50] for i in range(0, len(annotations), 50)] or [[]]
        for i, chunk in enumerate(chunks):
            body = {"output": {"title": title[:255], "summary": summary[:65000], "annotations": chunk}}
            if i == len(chunks) - 1:
                body.update({"status": "completed", "conclusion": conclusion})
            if details_url:
                body["details_url"] = details_url
            r = _check(c.patch(f"/repos/{owner_repo}/check-runs/{check_run_id}", json=body))
    return {"check_run_id": r["id"], "conclusion": r.get("conclusion"), "html_url": r.get("html_url")}


@mcp.tool()
def submit_review(owner_repo: str, pr_number: int, event: str, body: str, commit_id: str = "") -> dict:
    """Submit a PR review: event APPROVE | REQUEST_CHANGES | COMMENT."""
    if event not in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
        raise ValueError("invalid review event")
    payload = {"event": event, "body": body[:65000]}
    if commit_id:
        payload["commit_id"] = commit_id
    with _client(owner_repo) as c:
        r = c.post(f"/repos/{owner_repo}/pulls/{pr_number}/reviews", json=payload)
        if r.status_code == 422 and event != "COMMENT":
            # e.g. a PAT cannot approve/request changes on its own PR: fall back to a comment review
            payload["event"] = "COMMENT"
            r = c.post(f"/repos/{owner_repo}/pulls/{pr_number}/reviews", json=payload)
        data = _check(r)
    return {"review_id": data.get("id"), "state": data.get("state"), "event_used": payload["event"]}


@mcp.tool()
def post_comment(owner_repo: str, pr_number: int, body: str) -> dict:
    """Post a comment on the PR conversation."""
    with _client(owner_repo) as c:
        r = _check(c.post(f"/repos/{owner_repo}/issues/{pr_number}/comments", json={"body": body[:65000]}))
    return {"comment_id": r["id"], "html_url": r.get("html_url")}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
