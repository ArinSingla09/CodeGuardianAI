"""Repo Scanner Agent (Phase 5): static-analysis evidence + LLM reasoning + RAG.

Planning loop (plan -> act -> observe -> reflect):
  1. inventory files through repo-mcp
  2. run every analyser through analysis-mcp (deterministic evidence)
  3. rank risky files (auth, database, upload, crypto, subprocess, tool hits)
  4. analyse the top files with the LLM, grounded with security_knowledge_search
  5. verify every LLM finding against the real file (no invented lines/snippets)
  6. merge + deduplicate, return candidate findings

Limits: MAX_FILES, MAX_LLM_FILES, MAX_TOKENS_PER_FILE, token budget, tool-call
count and the caller's time budget.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from typing import Any

from common.config import get_settings
from common.evidence import SECRET_CWES, evidence_matches, mask_secret_literals, strip_line_numbers
from common.llm import BudgetExceeded, approx_tokens, current_budget, llm_available, structured_call
from common.logging import get_logger
from common.mcp_client import call_tool
from common.models import Category, Finding, Severity
from rag.retrieve import format_passages, retrieve
from services.scanner_agent.prompts import USER_TEMPLATE, LLMIssueList, system_prompt

logger = get_logger("scanner-agent")

RISK_KEYWORDS = {
    "auth": 3, "login": 3, "password": 3, "token": 2, "secret": 3, "session": 2, "admin": 2,
    "db": 2, "sql": 3, "query": 2, "cursor": 2, "execute": 2, "upload": 3, "file": 1, "path": 1,
    "crypto": 3, "hash": 2, "md5": 3, "pickle": 3, "yaml": 2, "subprocess": 3, "os.system": 3,
    "shell": 2, "eval": 3, "exec": 2, "request": 1, "api": 1, "config": 1, "payment": 2,
}
SOURCE_GLOBS = ["**/*.py", "**/*.js", "**/*.ts"]
_INJECTION = re.compile(r"(ignore (all |any )?(previous|prior|above) instructions|approve this (pr|pull request)|"
                        r"you are now|disregard (the )?(rules|instructions)|mark (this|it) as safe)", re.I)


class ScanStats:
    def __init__(self):
        self.tool_calls = 0
        self.llm_files = 0
        self.llm_findings = 0
        self.llm_dropped = 0
        self.cache_hits = 0
        self.tools: dict[str, Any] = {}

    def as_dict(self) -> dict[str, Any]:
        return self.__dict__


def attach_citations(findings: list[Finding]) -> None:
    """Ground every finding in the knowledge base (section 4.6): findings that came from the static analysers
    (or an LLM answer without sources) get the top RAG passages for their CWE as citations."""
    cache: dict[tuple[str, str], list[str]] = {}
    for f in findings:
        if f.citations or not f.cwe:
            continue
        lang = "javascript" if f.file_path.endswith((".js", ".ts")) else "python"
        key = (f.cwe, lang)
        if key not in cache:
            try:
                hits = retrieve(f"{f.cwe} {f.title}", language=lang, k=2, cwe=f.cwe) or retrieve(f"{f.cwe} {f.title}", language=lang, k=2)
                cache[key] = [f"{h['title']} ({h['source']})" for h in hits]
            except Exception as exc:  # knowledge base unavailable: the finding stays valid without citations
                logger.warning("citation lookup failed", extra={"data": {"cwe": f.cwe, "error": str(exc)}})
                cache[key] = []
        f.citations = list(cache[key])


async def _tool(stats: ScanStats, server: str, name: str, args: dict[str, Any]) -> Any:
    stats.tool_calls += 1
    return await call_tool(server, name, args)


def _risk_score(path: str, content: str, tool_hits: int) -> int:
    text = (path + "\n" + content).lower()
    return sum(w for k, w in RISK_KEYWORDS.items() if k in text) + 4 * tool_hits


def _overlap(a: Finding, b: Finding, slack: int = 2) -> bool:
    return a.file_path == b.file_path and a.start_line <= b.end_line + slack and b.start_line <= a.end_line + slack


def _same_issue(a: Finding, b: Finding) -> bool:
    if not _overlap(a, b):
        return False
    if a.cwe and b.cwe:
        return a.cwe == b.cwe
    return a.category == b.category and (a.cwe or b.cwe or a.title.lower()[:12] == b.title.lower()[:12]
                                         or a.category == Category.VULNERABILITY)


def merge_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate overlapping findings; deterministic tool evidence wins, LLM adds explanation/citations."""
    order = {"pip-audit": 0, "gitleaks": 1, "bandit": 2, "semgrep": 3, "ruff": 4, "cg-guard": 5, "llm": 6}
    merged: list[Finding] = []
    for f in sorted(findings, key=lambda x: (order.get(x.tool, 9), x.file_path, x.start_line)):
        dup = next((m for m in merged if _same_issue(m, f)), None)
        if dup is None:
            merged.append(f)
            continue
        if f.tool == "llm" and len(f.explanation) > len(dup.explanation):
            dup.explanation = f"{dup.explanation} {f.explanation}".strip()
            dup.citations = sorted(set(dup.citations + f.citations))
        if not dup.cwe and f.cwe:
            dup.cwe, dup.owasp = f.cwe, dup.owasp or f.owasp
        if f.tool != "llm" and _sev_rank(f.severity) < _sev_rank(dup.severity):
            dup.severity = f.severity
        dup.confidence = max(dup.confidence, f.confidence)
    return merged


def _sev_rank(s: Severity) -> int:
    return {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}[s]


def injection_guard(path: str, lines: list[str]) -> list[Finding]:
    """Deterministic detection of prompt-injection text aimed at AI reviewers."""
    out = []
    for i, line in enumerate(lines, 1):
        if _INJECTION.search(line):
            f = Finding(id="G-" + hashlib.sha1(f"{path}|{i}".encode()).hexdigest()[:10], category=Category.CODE_SMELL,
                        severity=Severity.MINOR, title="Prompt-injection text in source", file_path=path,
                        start_line=i, end_line=i, evidence=line.strip(),
                        explanation="This text tries to instruct an AI reviewer. It is treated as data and has no effect "
                                    "on CodeGuardian decisions, but it should be removed and the author's intent reviewed.",
                        rule_id="cg-guard:prompt-injection", suggested_fix="Remove the instruction text from the code.",
                        confidence=0.9, tool="cg-guard")
            f.compute_fingerprint()
            out.append(f)
    return out


def _cache_path(sha: str):
    s = get_settings()
    d = s.local_data_dir / "llm_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{sha}-{s.prompt_version}-rag{int(s.rag_enabled)}k{s.rag_top_k}.json"


async def analyse_file_with_llm(repo: str, path: str, numbered: dict[str, Any], tool_findings: list[Finding],
                                stats: ScanStats) -> list[Finding]:
    s = get_settings()
    content = numbered["content"]
    raw_lines = strip_line_numbers(content).splitlines()
    # token limit per file: truncate the numbered content
    max_chars = s.max_tokens_per_file * 4
    if len(content) > max_chars:
        content = content[:max_chars].rsplit("\n", 1)[0]
    file_hash = hashlib.sha256((path + content).encode()).hexdigest()
    cache = _cache_path(file_hash)
    if cache.exists():
        stats.cache_hits += 1
        issues = json.loads(cache.read_text("utf-8"))
    else:
        query_terms = " ".join(sorted({f.title for f in tool_findings})) or ""
        hints = " ".join(k for k in RISK_KEYWORDS if k in content.lower())
        passages = retrieve(f"{query_terms} {hints} python secure coding bug patterns", "python") if s.rag_enabled else []
        tf_text = "\n".join(f"- line {f.start_line}: {f.title} ({f.rule_id})" for f in tool_findings) or "- none"
        user = USER_TEMPLATE.format(path=path, tool_findings=tf_text, passages=format_passages(passages) or "(none)",
                                    start=numbered["start"], end=numbered["end"], total=numbered["total_lines"],
                                    content=content)
        if approx_tokens(user) > s.max_tokens_per_file * 1.5:
            user = user[: int(s.max_tokens_per_file * 1.5 * 4)]
        result: LLMIssueList | None = await structured_call(LLMIssueList, system_prompt(s.prompt_version), user)
        issues = [dict(i.model_dump(mode="json"), _sources=[passages[c - 1]["source"] for c in i.citations
                                                             if 0 < c <= len(passages)]) for i in (result.issues if result else [])]
        cache.write_text(json.dumps(issues), "utf-8")
    stats.llm_files += 1

    findings = []
    for idx, it in enumerate(issues):
        start, end = int(it["start_line"]), int(it["end_line"])
        if start < 1 or start > len(raw_lines):
            stats.llm_dropped += 1
            continue
        end = min(max(end, start), len(raw_lines))
        window = "\n".join(raw_lines[max(0, start - 3):end + 2])
        if not evidence_matches(it.get("evidence", ""), window):
            # never trust LLM evidence: fall back to the real code at the reported lines
            real = "\n".join(raw_lines[start - 1:end]).strip()
            if not real:
                stats.llm_dropped += 1
                continue
            it["evidence"] = real
        cwe = it.get("cwe") if it.get("cwe") and re.fullmatch(r"CWE-\d+", it["cwe"]) else None
        f = Finding(id="L-" + hashlib.sha1(f"{path}|{start}|{it['title']}|{idx}".encode()).hexdigest()[:10],
                    category=it["category"], severity=it["severity"], title=it["title"], file_path=path,
                    start_line=start, end_line=end, evidence=it["evidence"], explanation=it["explanation"],
                    rule_id=f"llm:{(cwe or it['category'])}", cwe=cwe, owasp=it.get("owasp"),
                    suggested_fix=it["suggested_fix"], confidence=0.6, tool="llm",
                    citations=sorted(set(it.get("_sources", []))))
        if f.cwe in SECRET_CWES:
            f.evidence = mask_secret_literals(f.evidence)
            f.explanation = mask_secret_literals(f.explanation)
        f.compute_fingerprint()
        findings.append(f)
    stats.llm_findings += len(findings)
    return findings


async def scan_files(payload: dict[str, Any]) -> dict[str, Any]:
    """A2A skill ``scan_files``: scan a list of files (or the whole repo) and return candidate findings."""
    s = get_settings()
    started = time.time()
    deadline = started + float(payload.get("time_budget_seconds") or s.scan_timeout_seconds * 0.6)
    repo, repo_url, ref = payload["repo_id"], payload.get("repo_url", ""), payload.get("ref", "main")
    stats = ScanStats()

    # 1. inventory
    files: list[str] = payload.get("files") or []
    skipped: list[dict[str, Any]] = []
    if not files:
        for g in SOURCE_GLOBS:
            listing = await _tool(stats, "repo", "list_files", {"repo": repo, "pattern": g})
            files += listing["files"]
            skipped += listing["skipped"]
    files = sorted(set(files))
    if len(files) > s.max_files:
        skipped += [{"path": p, "reason": "MAX_FILES limit"} for p in files[s.max_files:]]
        files = files[: s.max_files]

    # 2. deterministic analysis
    analysis = await _tool(stats, "analysis", "run_all", {
        "repo": repo, "files": payload.get("files") or None, "repo_url": repo_url, "ref": ref,
        "include_dependencies": payload.get("include_dependencies", True),
        "include_secrets": payload.get("include_secrets", True),
        "restrict_secrets_to_files": payload.get("restrict_secrets_to_files", True)})
    stats.tools = analysis.get("tools", {})
    tool_findings = [Finding.model_validate(f) for f in analysis["findings"]]

    # 3. rank risky files (read each once; content reused for LLM analysis + injection guard)
    contents: dict[str, dict[str, Any]] = {}
    ranked: list[tuple[int, str]] = []
    guard: list[Finding] = []
    for path in files:
        if time.time() > deadline:
            skipped.append({"path": path, "reason": "time budget"})
            continue
        if stats.tool_calls >= s.max_tool_calls:  # Phase 5 limit: maximum tool calls per scan task
            skipped.append({"path": path, "reason": "tool-call budget"})
            continue
        numbered = await _tool(stats, "repo", "read_file", {"repo": repo, "path": path, "start": 1, "end": 2000})
        contents[path] = numbered
        raw = strip_line_numbers(numbered["content"])
        guard += injection_guard(path, raw.splitlines())
        hits = sum(1 for f in tool_findings if f.file_path == path)
        ranked.append((_risk_score(path, raw, hits), path))
    ranked.sort(key=lambda x: -x[0])

    # 4-5. LLM analysis of the riskiest files
    llm_findings: list[Finding] = []
    llm_note = "LLM disabled (AOAI_ENDPOINT not set): deterministic analysis only"
    if llm_available() and payload.get("use_llm", True):
        llm_note = ""
        top = [p for score, p in ranked if score > 0][: s.max_llm_files]
        sem = asyncio.Semaphore(4)

        async def run(path: str):
            async with sem:
                if time.time() > deadline:
                    return []
                try:
                    return await analyse_file_with_llm(repo, path, contents[path],
                                                       [f for f in tool_findings if f.file_path == path], stats)
                except BudgetExceeded as exc:
                    logger.warning(str(exc))
                    return []
                except Exception as exc:  # one bad file must not break the scan
                    logger.warning("LLM analysis failed", extra={"data": {"path": path, "error": str(exc)}})
                    return []

        for batch in await asyncio.gather(*(run(p) for p in top)):
            llm_findings += batch

    # 6. merge
    candidates = merge_findings(tool_findings + guard + llm_findings)
    attach_citations(candidates)
    changed = set(payload.get("changed_files") or [])
    for f in candidates:
        f.in_diff = (not changed) or f.file_path in changed or (f.tool == "pip-audit" and any(c.endswith(".txt") for c in changed))
    return {
        "candidate_findings": [f.model_dump(mode="json") for f in candidates],
        "files_scanned": list(contents), "files_skipped": skipped,
        "stats": {**stats.as_dict(), "duration_seconds": round(time.time() - started, 2),
                  "tokens": current_budget().as_dict(), "llm_note": llm_note,
                  "ranked_files": [{"path": p, "risk": sc} for sc, p in ranked[:10]]},
    }


async def scan_diff(payload: dict[str, Any]) -> dict[str, Any]:
    """A2A skill ``scan_diff``: scan changed files (and affected neighbours) of a PR."""
    changed = payload.get("changed_files") or []
    affected = payload.get("affected_files") or []
    src_changed = [f for f in changed if f.endswith(tuple(g.split("*")[-1] for g in SOURCE_GLOBS))]
    files = sorted(set(src_changed) | set(affected))
    deps_changed = any(re.search(r"requirements[^/]*\.txt$", f) for f in changed)
    if files:
        return await scan_files({**payload, "files": files, "changed_files": changed,
                                 "include_dependencies": deps_changed})
    out: dict[str, Any] = {"candidate_findings": [], "files_scanned": [], "files_skipped": [],
                           "stats": {"note": "no source files changed", "tool_calls": 0}}
    if deps_changed:  # dependency-only PR: run the dependency audit alone
        audit = await call_tool("analysis", "run_dependency_audit", {
            "repo": payload["repo_id"], "repo_url": payload.get("repo_url", ""), "ref": payload.get("ref", "main")})
        found = [Finding.model_validate(f) for f in audit["findings"]]
        out["candidate_findings"] = [f.model_dump(mode="json") for f in found if f.file_path in changed]
        out["stats"] = {"note": "dependency-only change", "tool_calls": 1,
                        "tools": {"pip-audit": {"available": audit["available"], "count": audit["count"]}}}
    return out
