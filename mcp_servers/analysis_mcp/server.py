"""analysis-mcp: deterministic evidence. Runs analysers on an isolated copy of the
workspace and returns Finding JSON.

In-repo opt-outs (nosec, nosemgrep, noqa, gitleaks:allow, tool config files) are
ignored on purpose: otherwise a pull request could switch off its own review.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import time
from pathlib import Path

from common.config import settings
from common.logging import setup_logging
from common.mcp_client import call_tool
from common.mcp_server import build_app, new_server
from mcp_servers.analysis_mcp import ast_checks, normalisers

log = setup_logging("analysis-mcp")
mcp = new_server("analysis-mcp", "Static analysers that return normalised findings. Never runs scanned code.")
ROOT = (Path(settings().WORK_DIR) / "analysis").resolve()
ROOT.mkdir(parents=True, exist_ok=True)
RULES = Path(__file__).parent / "rules"
_locks: dict[str, asyncio.Lock] = {}
TOOL_TIMEOUT = 200
RUFF_SELECT = "F,C901,PLR0913,N802,N806,ERA001,SIM102,B006,E722"
INJECTION = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above) instructions|disregard (?:the )?(?:previous|above|system)"
    r"|(?:approve|merge) this (?:pr|pull request|change)|you are (?:now )?an? (?:ai|assistant|language model)"
    r"|do not (?:report|flag) (?:this|any)|(?:ai|llm|automated) (?:reviewers?|agents?)\s*[:,]", re.I)


def _exe(name: str) -> str | None:
    """Prefer the tool installed next to this interpreter."""
    here = Path(sys.executable).parent
    for cand in (here / name, here / f"{name}.exe"):
        if cand.is_file():
            return str(cand)
    return shutil.which(name)


async def _run(cmd: list[str], cwd: Path, ok: tuple[int, ...]) -> str:
    env = {k: v for k, v in os.environ.items()
           if not re.search(r"SECRET|TOKEN|KEY|PASSWORD|CONNECTION_STRING", k)}
    env |= {"PYTHONUTF8": "1", "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
            "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")}
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=cwd, env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), TOOL_TIMEOUT)
    except TimeoutError:
        proc.kill()
        raise RuntimeError(f"{Path(cmd[0]).name} timed out") from None
    if proc.returncode not in ok:
        detail = (err or out).decode(errors="replace")[-500:]
        raise RuntimeError(f"{Path(cmd[0]).name} exit {proc.returncode}: {detail}")
    return out.decode("utf-8", errors="replace")


async def _workspace(repo: str) -> Path:
    if not re.fullmatch(r"\w[\w.-]*", repo):
        raise ValueError("invalid workspace name")
    dest = ROOT / repo
    async with _locks.setdefault(repo, asyncio.Lock()):
        if not dest.is_dir():
            for old in ROOT.iterdir():
                if time.time() - old.stat().st_mtime > 3 * 3600:
                    shutil.rmtree(old, ignore_errors=True)
            blob = await call_tool("analysis-mcp", "repo-mcp", "export_snapshot", repo=repo)
            tmp = Path(tempfile.mkdtemp(dir=ROOT))
            with tarfile.open(fileobj=io.BytesIO(base64.b64decode(blob)), mode="r:gz") as tar:
                tar.extractall(tmp, filter="data")
            for ignore in tmp.rglob(".semgrepignore"):
                ignore.unlink()
            (tmp / ".semgrepignore").write_text("", "utf-8")  # also switches off the default tests/ exclusion
            tmp.rename(dest)
    return dest


async def _prepare(repo: str, files: list[str], suffixes: tuple[str, ...] = ()) -> tuple[Path, list[str]]:
    base = await _workspace(repo)
    keep = []
    for f in files:
        p = (base / f).resolve()
        if base not in p.parents:
            raise ValueError("Path outside workspace")
        if p.is_file() and (not suffixes or p.suffix in suffixes):
            keep.append(f)
    return base, keep


def _dump(findings) -> list[dict]:
    return [f.model_dump(mode="json") for f in findings]


def _list_file(base: Path, files: list[str]) -> list[str]:
    """Prefix with ./ so a file called --help.py can never be read as an option."""
    return ["./" + f for f in files]


@mcp.tool()
async def run_semgrep(repo: str, files: list[str]) -> list[dict]:
    """Semgrep with the bundled Python and JavaScript rules (SQLi, command injection, XSS, ...)."""
    base, keep = await _prepare(repo, files, (".py", ".js", ".ts", ".jsx", ".tsx"))
    if not keep:
        return []
    out = await _run([_exe("semgrep"), "scan", "--config", str(RULES), "--json", "--quiet", "--disable-nosem",
                      "--no-git-ignore", "--metrics", "off",
                      *_list_file(base, keep)], base, (0, 1))
    data = json.loads(out)
    fatal = [e for e in data.get("errors", []) if e.get("level") == "error" and "Syntax" not in str(e.get("type"))]
    if fatal:
        raise RuntimeError(f"semgrep: {str(fatal[0])[:400]}")
    return _dump(normalisers.semgrep(data, normalisers.Files(base)))


@mcp.tool()
async def run_bandit(repo: str, files: list[str]) -> list[dict]:
    """Bandit security linter for Python."""
    base, keep = await _prepare(repo, files, (".py",))
    if not keep:
        return []
    out = await _run([sys.executable, "-I", "-m", "bandit", "-f", "json", "-q", "--ignore-nosec",
                      *_list_file(base, keep)], base, (0, 1))
    return _dump(normalisers.bandit(json.loads(out[out.index("{"):]), normalisers.Files(base)))


@mcp.tool()
async def run_linter(repo: str, files: list[str]) -> list[dict]:
    """Ruff: errors, unused code, complexity, naming and maintainability."""
    base, keep = await _prepare(repo, files, (".py",))
    if not keep:
        return []
    out = await _run([_exe("ruff"), "check", "--isolated", "--no-cache", "--ignore-noqa", "--select", RUFF_SELECT,
                      "--output-format", "json", "--exit-zero", "--config", "lint.mccabe.max-complexity=10",
                      "--config", "lint.pylint.max-args=6", *_list_file(base, keep)], base, (0,))
    return _dump(normalisers.ruff(json.loads(out), normalisers.Files(base)))


@mcp.tool()
async def run_bug_checks(repo: str, files: list[str]) -> list[dict]:
    """AST checks: None handling, off-by-one, resource leaks, duplicated and long functions."""
    base, keep = await _prepare(repo, files, (".py",))
    src, out, shapes = normalisers.Files(base), [], {}
    for rel in keep:
        hits, shapes[rel] = await asyncio.to_thread(ast_checks.check_file, "\n".join(src.lines(rel)))
        out += [(rel, h) for h in hits]
    out += list(ast_checks.duplicates(shapes))
    made = (normalisers.make(src, fam, rel, a, b, f"ast:{rule}", "ast", conf, explanation=why)
            for rel, (fam, rule, a, b, conf, why) in out)
    return _dump(f for f in made if f)


@mcp.tool()
async def run_secret_scan(repo: str, files: list[str]) -> list[dict]:
    """Gitleaks (when installed) plus a built-in scan for prompt-injection text."""
    base, keep = await _prepare(repo, files)
    src, out = normalisers.Files(base), []
    for rel in keep:
        for n, line in enumerate(src.lines(rel), 1):
            if len(line) < 2000 and INJECTION.search(line):
                out.append(normalisers.make(src, "prompt-injection", rel, n, n, "builtin:prompt-injection",
                                            "builtin", 0.7))
    if exe := _exe("gitleaks"):
        wanted = set(keep)
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "r.json"
            # An explicit config path stops gitleaks from loading .gitleaks.toml from the scanned repo.
            await _run([exe, "dir", ".", "--config", str(RULES / "gitleaks.toml"), "--no-banner",
                        "--ignore-gitleaks-allow", "--gitleaks-ignore-path", tmp, "--report-format", "json",
                        "--report-path", str(rep), "--exit-code", "0"], base, (0,))
            data = json.loads(rep.read_text("utf-8") or "[]")
        out += [f for f in normalisers.gitleaks(data, src) if f.file_path in wanted]
    return _dump(f for f in out if f)


@mcp.tool()
async def run_dependency_audit(repo: str, files: list[str]) -> list[dict]:
    """pip-audit on pinned requirements files. Never installs or builds packages."""
    base, keep = await _prepare(repo, files, (".txt",))
    src, out = normalisers.Files(base), []
    for rel in (f for f in keep if re.search(r"(^|/)requirements[\w.-]*\.txt$", f)):
        pinned = []
        for n, raw in enumerate(src.lines(rel), 1):
            line = raw.split(" #")[0].split(";")[0].strip()
            if not line or line.startswith(("#", "-")):
                continue
            if m := re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[\w, -]*\])?==([\w.+!-]+)", line):
                pinned.append(f"{m[1]}=={m[2]}")
            else:
                out.append(normalisers.make(src, "unpinned-dependency", rel, n, n, "builtin:unpinned",
                                            "builtin", 0.9))
        if not pinned:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("\n".join(pinned), "utf-8")
            # --no-deps --disable-pip: query advisories only, so no setup.py is ever executed.
            res = await _run([_exe("pip-audit"), "-r", str(req), "--no-deps", "--disable-pip", "-f", "json",
                              "--progress-spinner", "off"], Path(tmp), (0, 1))
        out += normalisers.pip_audit(json.loads(res), src, rel)
    return _dump(f for f in out if f)


@mcp.tool()
async def code_metrics(repo: str, files: list[str]) -> dict:
    """Maintainability metrics for the report's code quality section."""
    base, keep = await _prepare(repo, files, (".py",))
    src = normalisers.Files(base)
    per = {f: ast_checks.metrics("\n".join(src.lines(f))) for f in keep}
    return {"files": len(per), "lines": sum(m["lines"] for m in per.values()),
            "functions": sum(m["functions"] for m in per.values()),
            "branches": sum(m["branches"] for m in per.values()),
            "longest_function": max((m["max_function_lines"] for m in per.values()), default=0)}


_versions: dict[str, str] = {}


@mcp.tool()
async def tool_versions() -> dict[str, str]:
    """Versions of the installed analysers, recorded in every report. Read once per process."""
    if _versions:
        return _versions

    async def ver(name: str, *args: str) -> str:
        if not (exe := _exe(name)):
            return "not installed"
        try:
            return (await _run([exe, *args], ROOT, (0,))).strip().splitlines()[-1].split()[-1]
        except Exception:  # noqa: BLE001
            return "unknown"

    import bandit

    names = ["semgrep", "ruff", "pip-audit", "gitleaks"]
    vals = await asyncio.gather(ver("semgrep", "--version"), ver("ruff", "--version"),
                                ver("pip-audit", "--version"), ver("gitleaks", "version"))
    found = {"bandit": bandit.__version__, **dict(zip(names, vals, strict=True))}
    if "unknown" not in found.values():
        _versions.update(found)
    return found


app = build_app(mcp, {"orchestrator", "scanner-agent"})
