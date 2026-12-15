"""Read-mostly API behind the React dashboard (frontend/).

  GET  /dashboard/status                      live health of every agent, MCP server and Azure integration
  GET  /dashboard/tools                       MCP tool catalogue, discovered over MCP
  GET  /dashboard/scans                       recent runs (full scans and PR gates)
  GET  /dashboard/scenarios                   the 10-PR test set
  POST /dashboard/pr-simulations              run a PR scenario through the real workflow with a GitHub stand-in
  GET  /dashboard/pr-simulations/{pr}/github  what the PR gate sent to "GitHub" for that simulated PR

PR simulation needs the agents in-process and ALLOW_LOCAL_PATHS=true (local development).
In Azure the dashboard shows real PRs instead (they arrive through the webhook).
"""

from __future__ import annotations

import asyncio
import importlib
import os
import shutil
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from common.a2a import LOCAL_AGENTS
from common.config import get_settings
from common.mcp_client import _SERVERS, _url, list_tools
from common.memory import get_memory
from services.orchestrator import demo_github
from services.orchestrator.security import report_token, require_api_key

router = APIRouter(prefix="/dashboard", dependencies=[Depends(require_api_key)])
ROOT = Path(__file__).resolve().parents[2]
SEEDED = ROOT / "evaluation" / "seeded_repo"
AGENT_LABELS = {"scanner": "Code Scanner Agent", "validator": "Code Validation Agent", "report": "Report Generation Agent",
                "report_validator": "Report Validation Agent", "pr_gate": "PR Gate Agent"}
MCP_LABELS = {"repo": "repo-mcp", "analysis": "analysis-mcp", "github": "github-mcp"}


def _agents_in_process() -> bool:
    return not any(os.getenv(env, "").strip() for _, env in LOCAL_AGENTS.values())


def pr_simulation_available() -> tuple[bool, str]:
    if not _agents_in_process() or _url("repo") or _url("analysis"):
        return False, "agents run as separate services: open real pull requests instead"
    if not get_settings().allow_local_paths:
        return False, "set ALLOW_LOCAL_PATHS=true to simulate PRs locally"
    if not SEEDED.exists():
        return False, "evaluation/seeded_repo is not present in this deployment"
    return True, "ok"


async def _probe(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        resp = await client.get(url, timeout=4)
        ok = resp.status_code == 200
        return {"status": "up" if ok else "down", "latency_ms": round((time.perf_counter() - started) * 1000),
                "detail": "" if ok else f"HTTP {resp.status_code}", "body": resp.json() if ok else None}
    except Exception as exc:  # unreachable service is reported, not raised
        return {"status": "down", "latency_ms": None, "detail": type(exc).__name__, "body": None}


async def _agent_status(name: str) -> dict[str, Any]:
    module_name, env = LOCAL_AGENTS[name]
    url = os.getenv(env, "").strip().rstrip("/")
    entry = {"id": name, "name": AGENT_LABELS[name], "kind": "agent", "protocol": "A2A"}
    if url:
        base = url[:-4] if url.endswith("/a2a") else url
        async with httpx.AsyncClient() as client:
            health = await _probe(client, f"{base}/health")
            card = await _probe(client, f"{base}/.well-known/agent-card.json")
        return {**entry, "transport": "http", "url": base, **health, "card": card["body"]}
    started = time.perf_counter()
    try:  # same A2A app, served through an in-memory transport
        app = importlib.import_module(module_name).app
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://agent") as client:
            card = await _probe(client, "/.well-known/agent-card.json")
        return {**entry, "transport": "in-process", "url": None, "status": card["status"], "card": card["body"],
                "latency_ms": round((time.perf_counter() - started) * 1000), "detail": card["detail"]}
    except Exception as exc:
        return {**entry, "transport": "in-process", "url": None, "status": "down", "card": None,
                "latency_ms": None, "detail": f"{type(exc).__name__}: {exc}"}


async def _mcp_status(server: str) -> dict[str, Any]:
    url = _url(server).rstrip("/")
    entry = {"id": server, "name": MCP_LABELS[server], "kind": "mcp", "protocol": "MCP"}
    if url:
        base = url[:-4] if url.endswith("/mcp") else url
        async with httpx.AsyncClient() as client:
            health = await _probe(client, f"{base}/health")
        return {**entry, "transport": "http", "url": url, **{k: v for k, v in health.items() if k != "body"}}
    try:
        importlib.import_module(_SERVERS[server])
        return {**entry, "transport": "in-process", "url": None, "status": "up", "latency_ms": 0, "detail": ""}
    except Exception as exc:
        return {**entry, "transport": "in-process", "url": None, "status": "down", "latency_ms": None,
                "detail": f"{type(exc).__name__}: {exc}"}


def _integrations() -> list[dict[str, Any]]:
    s = get_settings()
    github = "GitHub App" if s.github_app_id else ("token" if s.github_token else "")
    foundry = s.report_validator_mode == "foundry" and bool(s.foundry_project_endpoint and s.foundry_agent_id)
    return [
        {"id": "aoai", "name": "Azure OpenAI", "configured": bool(s.aoai_endpoint),
         "detail": f"deployment '{s.chat_deployment}'" if s.aoai_endpoint else "offline: deterministic analysers only"},
        {"id": "search", "name": "Azure AI Search (RAG)", "configured": bool(s.search_endpoint),
         "detail": s.search_index if s.search_endpoint else "local BM25 over rag/data"},
        {"id": "cosmos", "name": "Cosmos DB (memory)", "configured": bool(s.cosmos_endpoint),
         "detail": s.cosmos_db if s.cosmos_endpoint else "local JSON store"},
        {"id": "blob", "name": "Blob Storage (reports)", "configured": bool(s.blob_account_url),
         "detail": s.report_container if s.blob_account_url else "local .local_data/reports"},
        {"id": "foundry", "name": "Foundry Agent Service", "configured": foundry,
         "detail": "report-validator agent" if foundry else f"validator mode '{s.report_validator_mode}'"},
        {"id": "github", "name": "GitHub", "configured": bool(github),
         "detail": github or "not connected: PR simulation only"},
        {"id": "appinsights", "name": "Application Insights", "configured": bool(s.appinsights_connection_string),
         "detail": "OpenTelemetry export" if s.appinsights_connection_string else "JSON logs to stdout"},
        {"id": "webhook", "name": "Webhook signature", "configured": bool(s.webhook_secret),
         "detail": "HMAC SHA-256" if s.webhook_secret else "no secret: webhooks rejected"},
    ]


@router.get("/status")
async def status():
    s = get_settings()
    services = await asyncio.gather(*(_agent_status(n) for n in LOCAL_AGENTS), *(_mcp_status(m) for m in _SERVERS))
    analysers = []
    if not _url("analysis"):  # only meaningful when analysis-mcp runs in this process
        from mcp_servers.analysis_mcp.server import tool_status

        analysers = [{"name": t, "available": ok} for t, ok in tool_status().items()]
    sim_ok, sim_reason = pr_simulation_available()
    return {
        "service": "orchestrator", "version": "1.0.0", "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "topology": "single-process" if _agents_in_process() and not any(_url(m) for m in _SERVERS) else "distributed",
        "services": [{"id": "orchestrator", "name": "Orchestrator (LangGraph)", "kind": "api", "protocol": "REST",
                      "transport": "http", "status": "up", "latency_ms": 0, "detail": ""}, *services],
        "integrations": _integrations(),
        "analysers": analysers,
        "config": {"prompt_version": s.prompt_version, "rag_enabled": s.rag_enabled, "rag_top_k": s.rag_top_k,
                   "report_validator_mode": s.report_validator_mode, "max_files": s.max_files,
                   "max_llm_files": s.max_llm_files, "max_tokens_per_scan": s.max_tokens_per_scan,
                   "scan_timeout_seconds": s.scan_timeout_seconds, "max_report_retries": s.max_report_retries,
                   "fault_injection": s.debug_allow_fault_injection, "allow_local_paths": s.allow_local_paths},
        "pr_simulation": {"available": sim_ok, "reason": sim_reason},
    }


@router.get("/tools")
async def tools():
    out = {}
    for server in _SERVERS:
        try:
            out[MCP_LABELS[server]] = await asyncio.wait_for(list_tools(server), timeout=10)
        except Exception as exc:
            out[MCP_LABELS[server]] = {"error": f"{type(exc).__name__}: {exc}"}
    return out


def _brief(run: dict[str, Any]) -> dict[str, Any]:
    req = run.get("request") or {}
    keys = ("id", "status", "mode", "repository", "decision", "step", "created_at", "updated_at", "duration_seconds",
            "validated_count", "severity_counts", "report_attempts", "errors", "changes", "simulation", "trail",
            "decision_detail", "override", "candidate_count", "rejected_count", "suppressed_count", "tool_calls", "tokens")
    return {**{k: run.get(k) for k in keys}, "pr_number": req.get("pr_number"),
            "report_token": report_token(run["id"]) if run.get("report_url") else None}


@router.get("/scans")
async def scans(limit: int = 30):
    runs = [r for r in get_memory().list_runs(min(max(limit, 1), 200)) if r.get("id", "").startswith(("scan-", "pr-", "sim-", "eval-"))]
    runs.sort(key=lambda r: r.get("created_at") or r.get("updated_at") or "", reverse=True)
    return [_brief(r) for r in runs]


@router.get("/scans/{scan_id}/token")
async def scan_token(scan_id: str):
    """Signed link token so the browser can open the HTML/PDF report in a new tab."""
    if not get_memory().get_run(scan_id):
        raise HTTPException(404, "scan not found")
    return {"token": report_token(scan_id)}


@router.get("/scenarios")
async def scenarios():
    from evaluation.pr_scenarios.scenarios import SCENARIOS

    return [{"name": s["name"], "title": s["title"], "expected": s["expected"],
             "files": {**s.get("files", {}), **{k: "# appended\n" + v for k, v in s.get("append", {}).items()}}}
            for s in SCENARIOS]


class SimulationRequest(BaseModel):
    scenario: str


@router.post("/pr-simulations", status_code=202)
async def simulate_pr(body: SimulationRequest, request: Request):
    ok, reason = pr_simulation_available()
    if not ok:
        raise HTTPException(409, reason)
    from evaluation.pr_scenarios.scenarios import SCENARIOS

    sc = next((s for s in SCENARIOS if s["name"] == body.scenario), None)
    if sc is None:
        raise HTTPException(404, "unknown scenario")
    work = Path(get_settings().work_dir).resolve() / "demo-prs" / uuid.uuid4().hex[:10]
    shutil.copytree(SEEDED, work)
    for rel, content in sc.get("files", {}).items():
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        (work / rel).write_text(content, encoding="utf-8")
    for rel, content in sc.get("append", {}).items():
        with (work / rel).open("a", encoding="utf-8") as fh:
            fh.write(content)
    changed = list(sc.get("files", {})) + list(sc.get("append", {}))
    pr = demo_github.register(str(work), changed, sc["title"])
    demo_github.create_check_run(f"{demo_github.DEMO_OWNER}/seeded-repo", f"{pr:040d}")
    scan_id = f"sim-{sc['name']}-{uuid.uuid4().hex[:6]}"
    get_memory().update_run(scan_id, simulation={"scenario": sc["name"], "expected": sc["expected"], "title": sc["title"],
                                                 "changed_files": changed}, status="queued", mode="pr")
    request.app.state.enqueue(scan_id, {"repo": str(work), "mode": "pr", "owner_repo": f"{demo_github.DEMO_OWNER}/seeded-repo",
                                        "pr_number": pr, "head_sha": f"{pr:040d}", "check_run_id": pr})
    return {"scan_id": scan_id, "pr_number": pr, "status_url": f"/scans/{scan_id}"}


@router.get("/pr-simulations/{pr_number}/github")
async def simulated_github(pr_number: int):
    return {"pr_number": pr_number, "calls": demo_github.calls(pr_number)}
