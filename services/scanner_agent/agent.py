"""Repo Scanner Agent.

Plan    rank the files by risk
Act     run every analyser through analysis-mcp, then let the LLM review the riskiest files
Observe check each LLM claim against the real file; drop what is not there
Reflect merge duplicate reports, attach knowledge-base citations
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path, PurePosixPath

from pydantic import BaseModel, Field

from common import tracing
from common.catalog import FAMILIES
from common.config import settings
from common.masking import mask_for, mask_secrets
from common.mcp_client import McpSession, auth_headers, mcp_session, server_url
from common.models import Category, Citation, Finding, Severity
from rag.retrieve import citations, retrieve, security_knowledge_search
from services.scanner_agent.merge import merge

log = logging.getLogger("codeguardian.scanner-agent")
NAME = "scanner-agent"
TOOLS = ("run_semgrep", "run_bandit", "run_linter", "run_bug_checks", "run_secret_scan", "run_dependency_audit")
RISK = {
    r"auth|login|session|permission|token|jwt": 5, r"execute\(|cursor|query|sqlalchemy|sqlite3": 5,
    r"subprocess|os\.system|popen|eval\(|exec\(": 5, r"request\.|@\w+\.route|@app\.(get|post)": 4,
    r"upload|open\(|send_file|Path\(": 3, r"crypto|hashlib|cipher|random": 3, r"pickle|yaml|marshal": 4,
    r"requests\.|httpx|urllib": 2,
}
LLM_DENY = re.compile(r"(^|/)(\.env[^/]*|.*\.(pem|key|pfx|p12)|id_rsa[^/]*|secrets?[^/]*\.(ya?ml|json|toml))$", re.I)
LANG = {".py": "python", ".js": "javascript", ".ts": "javascript", ".jsx": "javascript", ".tsx": "javascript"}
PROMPTS = Path(__file__).parent / "prompts"


class Draft(BaseModel):
    """One defect seen by the reviewer."""
    category: Category
    severity: Severity
    title: str = Field(description="Short name of the defect")
    start_line: int
    end_line: int
    evidence: str = Field(description="Exact copy of the consecutive lines that show the defect")
    explanation: str = Field(description="What can go wrong and why, in plain language")
    cwe: str = Field(description="CWE id such as CWE-89, or an empty string")
    suggested_fix: str = Field(description="Concrete fix, with code")


class DraftList(BaseModel):
    """All defects found in the file. Empty when the code is clean."""
    findings: list[Draft]


def risk_score(path: str, text: str) -> int:
    return sum(w for pat, w in RISK.items() if re.search(pat, text, re.I)) \
        + (2 if re.search(r"auth|db|api|view|route|upload|admin", path, re.I) else 0)


def locate(evidence: str, lines: list[str], hint: int) -> tuple[int, int] | None:
    """Find the quoted snippet in the file, ignoring indentation. Nearest match to the hint wins."""
    want = [x.strip() for x in evidence.strip().splitlines() if x.strip()]
    if not want:
        return None
    real = [(i, x.strip()) for i, x in enumerate(lines, 1) if x.strip()]
    hits = [(real[k][0], real[k + len(want) - 1][0]) for k in range(len(real) - len(want) + 1)
            if [t for _, t in real[k:k + len(want)]] == want]
    return min(hits, key=lambda h: abs(h[0] - hint)) if hits else None


def to_finding(d: Draft, path: str, lines: list[str]) -> Finding | None:
    where = locate(d.evidence, lines, d.start_line)
    if where is None:
        return None
    cwe = d.cwe if re.fullmatch(r"CWE-\d{1,5}", d.cwe) else None
    fam = next((f for f in FAMILIES.values() if cwe and f.cwe == cwe), None)
    start, end = where
    return Finding(
        id="draft", category=d.category, severity=d.severity, title=d.title[:140], file_path=path,
        start_line=start, end_line=end, evidence=mask_for(cwe, "\n".join(lines[start - 1:end])),
        explanation=mask_secrets(d.explanation), rule_id=f"llm:{cwe or d.category.value}", cwe=cwe,
        owasp=fam.owasp if fam else None, suggested_fix=mask_secrets(d.suggested_fix), confidence=0.6,
        family=fam.key if fam else f"llm-{re.sub(r'[^a-z0-9]+', '-', d.title.lower())[:40]}", sources=["llm"])


async def _llm_review(ws: str, path: str, text: str, known: list[Finding], opts: dict) -> list[Finding]:
    from langchain.agents import create_agent
    from langchain.agents.middleware import ModelCallLimitMiddleware, ToolCallLimitMiddleware
    from langchain.agents.structured_output import StructuredOutputError
    from langchain_core.callbacks import UsageMetadataCallbackHandler
    from langchain_mcp_adapters.client import MultiServerMCPClient

    from common.llm import _gate, chat_model, record_usage, retry_malformed, untrusted

    s = settings()

    async def pin_workspace(request, handler):
        # The model never chooses which workspace it reads.
        return await handler(request.override(args={**request.args, "repo": ws}))

    client = MultiServerMCPClient(
        {"repo": {"transport": "streamable_http", "url": server_url("repo-mcp"),
                  "headers": auth_headers(NAME, "repo-mcp")}},
        tool_interceptors=[pin_workspace])
    tools = [t for t in await client.get_tools() if t.name in ("read_file", "search_code")]
    if opts.get("use_rag", True):
        tools.append(security_knowledge_search)
    version = opts.get("prompt_version") or s.PROMPT_VERSION
    if not re.fullmatch(r"v\d+", version):
        raise ValueError("invalid prompt_version")
    agent = create_agent(
        chat_model(), tools, system_prompt=(PROMPTS / f"{version}.md").read_text("utf-8"),
        response_format=DraftList,
        middleware=[ToolCallLimitMiddleware(run_limit=s.MAX_TOOL_CALLS),
                    ModelCallLimitMiddleware(run_limit=s.MAX_TOOL_CALLS + 2)])
    limit = s.MAX_TOKENS_PER_FILE * 4
    numbered = "\n".join(f"{i}: {ln}" for i, ln in enumerate(mask_secrets(text).splitlines(), 1))[:limit]
    seen = "\n".join(f"- line {f.start_line}: {f.title}" for f in known) or "- none"
    cb = UsageMetadataCallbackHandler()
    async with _gate():
        with tracing.span("review_file", "llm", NAME, path):
            try:
                res = await retry_malformed(lambda: agent.ainvoke(
                    {"messages": [("user", f"File: {path}\nAlready reported by analysers:\n{seen}\n\n"
                                           + untrusted("FILE", numbered))]},
                    config={"callbacks": [cb], "recursion_limit": 60}), path, StructuredOutputError)
            finally:
                record_usage(cb)
    drafts = res.get("structured_response")
    if drafts is None:
        raise RuntimeError(f"no structured answer for {path}")
    lines = text.splitlines()
    out = [to_finding(d, path, lines) for d in drafts.findings]
    if dropped := sum(f is None for f in out):
        log.info("dropped %d unsupported LLM claims in %s", dropped, path)
    return [f for f in out if f]


async def _read(repo: McpSession, ws: str, path: str) -> str:
    return (await repo("read_file", repo=ws, path=path, start=1, end=100_000))["text"]


async def _cite(findings: list[Finding], opts: dict) -> None:
    if not opts.get("use_rag", True):
        return
    cache: dict[tuple, list] = {}
    for f in findings:
        lang = LANG.get(PurePosixPath(f.file_path).suffix, "python")
        key = (f.family, f.cwe, lang)
        if key not in cache:
            topic = f"{f.title} {f.family.replace('-', ' ')}"
            cache[key] = citations(await retrieve(topic, lang, opts.get("top_k"), f.cwe), topic, f.cwe)
        f.citations = [Citation(**c) for c in cache[key]]


async def scan_files(p: dict) -> dict:
    """Scan a group of files. Tool failures are returned, never hidden."""
    ws, files, opts = p["workspace"], p["files"], p.get("options", {})
    errors: list[str] = []
    limits: list[str] = []
    found: list[Finding] = []
    started = time.monotonic()

    async with mcp_session(NAME, "analysis-mcp") as analysis:
        async def run(tool: str):
            try:
                return [Finding(**f) for f in await analysis(tool, repo=ws, files=files)]
            except Exception as e:  # noqa: BLE001
                errors.append(f"{tool}: {e}"[:400])
                return []

        wanted = p.get("tools") or TOOLS  # a caller may ask for part of the analysers
        for batch in await asyncio.gather(*(run(t) for t in TOOLS if t in wanted)):
            found += batch

    reviewed: list[str] = []
    if settings().llm_enabled and opts.get("use_llm", True):
        async with mcp_session(NAME, "repo-mcp") as repo:
            code = [f for f in files if PurePosixPath(f).suffix in LANG and not LLM_DENY.search(f)]
            texts = dict(zip(code, await asyncio.gather(*(_read(repo, ws, f) for f in code)), strict=True))
        ranked = sorted(((risk_score(f, t), f) for f, t in texts.items()), reverse=True)
        top = [f for score, f in ranked if score > 0][:p.get("max_llm_files", settings().MAX_LLM_FILES)]
        budget = p.get("token_budget", settings().MAX_TOKENS_PER_SCAN)

        async def review(path: str):
            if tracing.tokens_so_far() >= budget or time.monotonic() - started > settings().AGENT_TIMEOUT_SECONDS * .7:
                limits.append(f"LLM review skipped for {path}: token or time budget reached")
                return []
            try:
                res = await _llm_review(ws, path, texts[path], [f for f in found if f.file_path == path], opts)
                reviewed.append(path)
                return res
            except Exception as e:  # noqa: BLE001
                errors.append(f"llm_review {path}: {type(e).__name__}: {e}"[:400])
                return []

        for i in range(0, len(top), settings().LLM_CONCURRENCY):
            for batch in await asyncio.gather(*(review(f) for f in top[i:i + settings().LLM_CONCURRENCY])):
                found += batch

    merged = merge(found)
    await _cite(merged, opts)
    return {"findings": [f.model_dump(mode="json") for f in merged], "errors": errors, "limits": limits,
            "llm_reviewed": reviewed, "raw_count": len(found)}


async def scan_diff(p: dict) -> dict:
    """PR mode: changed files are scanned in full; findings in neighbours are informative only."""
    changed = set(p["changed"])
    out = await scan_files({**p, "files": p["files"]})
    for f in out["findings"]:
        f["gating"] = f["file_path"] in changed
    return out
