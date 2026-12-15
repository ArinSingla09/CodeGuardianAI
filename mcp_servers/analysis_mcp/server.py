"""analysis-mcp: static-analysis tools exposed as MCP tools.

Tools: run_semgrep, run_bandit, run_dependency_audit, run_secret_scan, run_linter
and run_all. Every tool returns ``{"findings": [Finding JSON...], "tool": ...,
"available": bool}`` - output is normalised into the Finding schema without any
LLM involvement. Analysers inspect files only; repository code is never executed.

If the repository is not in this container's WORK_DIR yet (separate containers
without a shared volume) pass ``repo_url``/``ref`` and it is cloned on demand.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from common.config import get_settings
from mcp_servers.analysis_mcp import normalisers as norm

mcp = FastMCP("analysis-mcp", host="0.0.0.0", port=int(os.getenv("PORT", "8000")), stateless_http=True)
RULES = Path(__file__).parent / "rules" / "codeguardian.yml"
TIMEOUT = 300


@mcp.custom_route("/health", methods=["GET"])
async def health(request):
    from starlette.responses import JSONResponse

    return JSONResponse({"status": "ok", "server": "analysis-mcp", "tools": tool_status()})


def _repo_dir(repo: str, repo_url: str = "", ref: str = "main") -> Path:
    from mcp_servers.repo_mcp.server import _REPO_ID_RE, clone_into

    if not _REPO_ID_RE.match(repo):
        raise ValueError("Invalid repo id")
    root = get_settings().work_dir
    d = (root / repo).resolve()
    if root.resolve() not in d.parents:
        raise ValueError("Path outside workspace")
    if not d.is_dir():
        if not repo_url:
            raise FileNotFoundError(f"Repository {repo!r} not present; pass repo_url to clone it")
        clone_into(repo_url, ref, d)
    return d


def _cmd(module: str, binary: str) -> list[str] | None:
    """Prefer `python -m <module>` (works inside venvs on any OS), else a binary on PATH."""
    if module and importlib.util.find_spec(module) is not None:
        return [sys.executable, "-m", module]
    path = shutil.which(binary)
    return [path] if path else None


def tool_status() -> dict[str, bool]:
    return {"semgrep": bool(shutil.which("semgrep")), "bandit": bool(_cmd("bandit", "bandit")),
            "ruff": bool(_cmd("ruff", "ruff")), "pip-audit": bool(_cmd("pip_audit", "pip-audit")),
            "gitleaks": bool(shutil.which("gitleaks"))}


def _run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off"}
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=TIMEOUT, env=env)


def _targets(d: Path, files: list[str] | None, suffix: str = ".py") -> list[str]:
    if files:
        safe = []
        for f in files:
            p = (d / f).resolve()
            if d in p.parents and p.is_file() and p.suffix == suffix:
                safe.append(p.relative_to(d).as_posix())
        return safe
    return ["."]


def _result(tool: str, findings: list, available: bool = True, error: str = "") -> dict:
    return {"tool": tool, "available": available, "error": error, "findings": findings, "count": len(findings)}


@mcp.tool()
def run_bandit(repo: str, files: list[str] | None = None, repo_url: str = "", ref: str = "main") -> dict:
    """Run Bandit (Python security linter) and return normalised findings."""
    d = _repo_dir(repo, repo_url, ref)
    cmd = _cmd("bandit", "bandit")
    targets = _targets(d, files)
    if not cmd:
        return _result("bandit", [], False, "bandit not installed")
    if not targets:
        return _result("bandit", [])
    p = _run([*cmd, "-f", "json", "-q", "-r", *targets], d)
    try:
        data = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        return _result("bandit", [], True, (p.stderr or p.stdout)[:500])
    return _result("bandit", norm.normalise_bandit(data, d))


@mcp.tool()
def run_semgrep(repo: str, files: list[str] | None = None, repo_url: str = "", ref: str = "main") -> dict:
    """Run Semgrep with the CodeGuardian rule pack (local rules; no registry download)."""
    d = _repo_dir(repo, repo_url, ref)
    if not shutil.which("semgrep"):
        return _result("semgrep", [], False, "semgrep not installed")
    targets = _targets(d, files)
    if not targets:
        return _result("semgrep", [])
    config = os.getenv("SEMGREP_RULES", str(RULES))
    p = _run(["semgrep", "scan", "--json", "--quiet", "--metrics=off", "--config", config, *targets], d)
    try:
        data = json.loads(p.stdout or "{}")
    except json.JSONDecodeError:
        return _result("semgrep", [], True, (p.stderr or p.stdout)[:500])
    return _result("semgrep", norm.normalise_semgrep(data, d))


@mcp.tool()
def run_linter(repo: str, files: list[str] | None = None, repo_url: str = "", ref: str = "main") -> dict:
    """Run Ruff for bugs, errors and code smells (complexity, unused code, resource leaks...)."""
    d = _repo_dir(repo, repo_url, ref)
    cmd = _cmd("ruff", "ruff")
    targets = _targets(d, files)
    if not cmd:
        return _result("ruff", [], False, "ruff not installed")
    if not targets:
        return _result("ruff", [])
    p = _run([*cmd, "check", "--no-cache", "--isolated", "--output-format", "json", "--exit-zero",
              "--select", norm.RUFF_SELECT, "--config", "lint.mccabe.max-complexity=8",
              "--config", "lint.pylint.max-args=6", *targets], d)
    try:
        data = json.loads(p.stdout or "[]")
    except json.JSONDecodeError:
        return _result("ruff", [], True, (p.stderr or p.stdout)[:500])
    return _result("ruff", norm.normalise_ruff(data, d))


@mcp.tool()
def run_secret_scan(repo: str, repo_url: str = "", ref: str = "main") -> dict:
    """Run Gitleaks over the working tree. Secrets are masked in the returned evidence."""
    d = _repo_dir(repo, repo_url, ref)
    gl = shutil.which("gitleaks")
    if not gl:
        return _result("gitleaks", [], False, "gitleaks not installed")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "gitleaks.json"
        p = _run([gl, "detect", "--no-git", "--no-banner", "--source", ".", "--report-format", "json",
                  "--report-path", str(out), "--exit-code", "0", "--redact=0"], d)
        if not out.exists():
            return _result("gitleaks", [], True, (p.stderr or "")[:500])
        data = json.loads(out.read_text("utf-8") or "[]")
    return _result("gitleaks", norm.normalise_gitleaks(data, d))


@mcp.tool()
def run_dependency_audit(repo: str, repo_url: str = "", ref: str = "main") -> dict:
    """Audit pinned Python dependencies (requirements*.txt) with pip-audit (OSV / PyPI advisories)."""
    d = _repo_dir(repo, repo_url, ref)
    cmd = _cmd("pip_audit", "pip-audit")
    if not cmd:
        return _result("pip-audit", [], False, "pip-audit not installed")
    findings, errors = [], []
    for req in sorted(d.glob("**/requirements*.txt")):
        if any(part in (".venv", "venv", "node_modules") for part in req.parts):
            continue
        rel = req.relative_to(d).as_posix()
        p = _run([*cmd, "-r", rel, "--no-deps", "--disable-pip", "--format", "json", "--progress-spinner", "off"], d)
        try:
            findings += norm.normalise_pip_audit(json.loads(p.stdout or "{}"), d, rel)
        except json.JSONDecodeError:
            errors.append((p.stderr or p.stdout)[:300])
    return _result("pip-audit", findings, True, "; ".join(errors))


@mcp.tool()
def run_all(repo: str, files: list[str] | None = None, repo_url: str = "", ref: str = "main",
            include_dependencies: bool = True, include_secrets: bool = True,
            restrict_secrets_to_files: bool = True) -> dict:
    """Run every analyser and return the merged normalised findings plus per-tool status."""
    results = [run_bandit(repo, files, repo_url, ref), run_semgrep(repo, files, repo_url, ref),
               run_linter(repo, files, repo_url, ref)]
    if include_secrets:
        results.append(run_secret_scan(repo, repo_url, ref))
    if include_dependencies:
        results.append(run_dependency_audit(repo, repo_url, ref))
    findings = [f for r in results for f in r["findings"]]
    if files and restrict_secrets_to_files:  # gitleaks covers the whole tree; keep only requested files
        wanted = set(files)
        findings = [f for f in findings if f["tool"] != "gitleaks" or f["file_path"] in wanted]
    return {"findings": findings, "tools": {r["tool"]: {"available": r["available"], "count": r["count"],
                                                         "error": r["error"]} for r in results}}


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
