"""repo-mcp: read-only repository access exposed as MCP tools.

Tools: clone_repo, list_files, read_file (line range), search_code, get_file_hash,
get_file_info. Every path is resolved inside the sandboxed WORK_DIR; anything
outside it (path traversal, absolute paths, symlinks out) is rejected. Repository
code is never executed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from common.config import get_settings

mcp = FastMCP("repo-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True)

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}
# Files never sent to a model (section 9: deny-list for sensitive data)
DENY_PATTERNS = ["*.pem", "*.key", "*.pfx", "*.p12", "*.env", ".env*", "*secrets*.json", "*customer*data*", "*.sqlite", "*.db"]


@mcp.custom_route("/health", methods=["GET"])
async def health(request):  # container health probe
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "ok", "server": "repo-mcp"})


_REPO_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


def _root() -> Path:
    root = get_settings().work_dir
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _safe(path: str) -> Path:
    root = _root()
    if Path(path).is_absolute() or path.startswith(("/", "\\")):
        raise ValueError("Path outside workspace")
    p = (root / path).resolve()
    if root not in p.parents and p != root:
        raise ValueError("Path outside workspace")
    return p


def _repo_dir(repo: str) -> Path:
    if not _REPO_ID_RE.match(repo) or repo in (".", ".."):
        raise ValueError("Invalid repo id")
    d = _safe(repo)
    if not d.is_dir():
        raise FileNotFoundError(f"Repository {repo!r} is not cloned")
    return d


def _file(repo: str, path: str) -> Path:
    base = _repo_dir(repo)
    p = (base / path).resolve()
    if base not in p.parents:
        raise ValueError("Path outside workspace")
    return p


def is_denied(rel_path: str) -> bool:
    name = Path(rel_path).name
    return any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel_path, pat) for pat in DENY_PATTERNS)


def _auth_url(url: str) -> str:
    token = get_settings().git_clone_token
    if token and url.startswith("https://github.com/"):
        return url.replace("https://", f"https://x-access-token:{token}@", 1)
    return url


def clone_into(repo_url: str, ref: str, target: Path) -> None:
    """Shallow clone ``repo_url`` at ``ref`` (branch, tag or commit sha) into ``target``."""
    s = get_settings()
    if target.exists():
        shutil.rmtree(target)
    local = Path(repo_url)
    if not re.match(r"^(https://|git@|ssh://)", repo_url):
        if not s.allow_local_paths:
            raise ValueError("Local paths are disabled (set ALLOW_LOCAL_PATHS=true for development)")
        if not local.is_dir():
            raise FileNotFoundError(f"Local repository {repo_url!r} not found")
        shutil.copytree(local, target, ignore=shutil.ignore_patterns(*SKIP_DIRS))
        return
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    url = _auth_url(repo_url)
    if re.fullmatch(r"[0-9a-f]{40}", ref or ""):
        target.mkdir(parents=True)
        for cmd in (["git", "init", "-q"], ["git", "remote", "add", "origin", url],
                    ["git", "fetch", "-q", "--depth", "1", "origin", ref], ["git", "checkout", "-q", "FETCH_HEAD"]):
            subprocess.run(cmd, cwd=target, check=True, env=env, capture_output=True, timeout=300)
    else:
        subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", ref, url, str(target)],
                       check=True, env=env, capture_output=True, timeout=300)
    shutil.rmtree(target / ".git", ignore_errors=True)  # no history, no hooks, nothing executable by git


@mcp.tool()
def clone_repo(repo_url: str, ref: str = "main", repo_id: str = "") -> dict:
    """Clone a repository (shallow, read-only) into the sandbox. Returns its repo id and commit info."""
    repo_id = repo_id or hashlib.sha1(f"{repo_url}@{ref}".encode()).hexdigest()[:12]
    if not _REPO_ID_RE.match(repo_id):
        raise ValueError("Invalid repo id")
    target = _safe(repo_id)
    clone_into(repo_url, ref, target)
    files = list_files(repo_id, "**/*")["files"]
    return {"repo_id": repo_id, "ref": ref, "file_count": len(files)}


@mcp.tool()
def list_files(repo: str, pattern: str = "**/*.py") -> dict:
    """List files in a cloned repo matching a glob pattern (skips vendored and deny-listed files)."""
    base = _repo_dir(repo)
    max_bytes = get_settings().max_file_bytes
    out, skipped = [], []
    for f in base.glob(pattern):
        if not f.is_file() or any(part in SKIP_DIRS for part in f.relative_to(base).parts):
            continue
        rel = f.relative_to(base).as_posix()
        if is_denied(rel):
            skipped.append({"path": rel, "reason": "deny-list"})
        elif f.stat().st_size > max_bytes:
            skipped.append({"path": rel, "reason": "too large"})
        else:
            out.append(rel)
    return {"files": sorted(out), "skipped": skipped}


@mcp.tool()
def read_file(repo: str, path: str, start: int = 1, end: int = 200) -> dict:
    """Read a line range from a file. Returns numbered lines ('12: code') and the total line count."""
    if is_denied(path):
        raise ValueError("File is on the deny-list and cannot be read")
    lines = _file(repo, path).read_text(encoding="utf-8", errors="ignore").splitlines()
    start = max(1, int(start))
    end = min(len(lines), max(start, int(end)))
    numbered = "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1:end], start))
    return {"path": path, "start": start, "end": end, "total_lines": len(lines), "content": numbered}


@mcp.tool()
def get_file_info(repo: str, path: str) -> dict:
    """Return whether a file exists and how many lines it has (used by the Report Validation Agent)."""
    try:
        p = _file(repo, path)
    except (ValueError, FileNotFoundError) as exc:
        return {"path": path, "exists": False, "error": str(exc)}
    if not p.is_file():
        return {"path": path, "exists": False}
    return {"path": path, "exists": True,
            "total_lines": len(p.read_text(encoding="utf-8", errors="ignore").splitlines())}


@mcp.tool()
def search_code(repo: str, query: str, glob: str = "**/*.py", regex: bool = False, max_results: int = 50) -> dict:
    """Search the repo for a literal string (or regex). Returns file, line number and line text."""
    base = _repo_dir(repo)
    pat = re.compile(query if regex else re.escape(query))
    results = []
    for rel in list_files(repo, glob)["files"]:
        for i, line in enumerate((base / rel).read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if pat.search(line):
                results.append({"path": rel, "line": i, "text": line.strip()[:300]})
                if len(results) >= max_results:
                    return {"results": results, "truncated": True}
    return {"results": results, "truncated": False}


@mcp.tool()
def get_file_hash(repo: str, path: str) -> dict:
    """SHA-256 of a file (used to cache LLM analysis results by content)."""
    return {"path": path, "sha256": hashlib.sha256(_file(repo, path).read_bytes()).hexdigest()}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
