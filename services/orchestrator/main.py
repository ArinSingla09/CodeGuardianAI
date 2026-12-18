"""Orchestrator: public API, GitHub webhook and web console."""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

import httpx
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.staticfiles import StaticFiles
from langgraph.types import Command
from pydantic import BaseModel, Field

from common import memory, monitoring, slack
from common.a2a import CARD_PATH
from common.checkpointer import StoreCheckpointer
from common.config import settings
from common.logging import event, setup_logging
from common.mcp_client import call_tool, mcp_session, server_url
from common.security import Principal, check_api_config, require
from common.storage import blobs, store
from rag.retrieve import retrieve
from services.orchestrator import runs, webhook
from services.orchestrator.graph import build_graph

log = setup_logging("orchestrator")
ROOT = Path(__file__).resolve().parents[2]


@asynccontextmanager
async def lifespan(app: FastAPI):
    check_api_config()
    app.state.graph = build_graph(StoreCheckpointer(store()))
    jobs = [asyncio.create_task(runs.reap_stale()), asyncio.create_task(monitoring.watch_runs())]
    yield
    for job in jobs:
        job.cancel()
    await slack.drain()


app = FastAPI(title="CodeGuardian AI", version="1.0.0", lifespan=lifespan)
app.include_router(webhook.router)
app.add_middleware(monitoring.HttpMetrics)
Viewer, Developer, Reviewer = (Depends(require(r)) for r in ("viewer", "developer", "reviewer"))


@app.middleware("http")
async def headers(request, call_next):
    res = await call_next(request)
    res.headers["X-Content-Type-Options"] = "nosniff"
    res.headers["Referrer-Policy"] = "no-referrer"
    res.headers.setdefault("Content-Security-Policy", (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        if not request.url.path.startswith(("/docs", "/redoc")) else "frame-ancestors 'none'")
    return res


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "orchestrator"}


# ---------------------------------------------------------------------- scans
class ScanOptions(BaseModel):
    use_rag: bool = True
    use_llm: bool = True
    validate_candidates: bool = Field(True, alias="validate", description="Off gives the single-agent baseline")
    top_k: int | None = Field(None, ge=1, le=20)
    prompt_version: Literal["v1", "v2"] | None = None
    fault: Literal["corrupt_report"] | None = None


class ScanRequest(BaseModel):
    repo: str = Field(min_length=3, max_length=200, examples=["demo/seeded-repo"])
    ref: str = Field("main", max_length=200)
    options: ScanOptions = ScanOptions()


@app.post("/scans", status_code=202)
async def start_scan(req: ScanRequest, who: Principal = Developer) -> dict:
    if req.options.fault and not settings().fault_injection:
        raise HTTPException(400, "fault injection is disabled")
    opts = req.options.model_dump(exclude_none=True, by_alias=True)
    repo = req.repo.removeprefix("https://github.com/").removesuffix(".git").strip("/")
    run = await runs.create(repo, req.ref, "full", opts, who.name)
    runs.spawn(runs.execute(app.state.graph, run["scan_id"], {
        "scan_id": run["scan_id"], "repo": repo, "ref": req.ref, "mode": "full", "options": opts}))
    return {"scan_id": run["scan_id"], "status": "queued"}


@app.get("/scans")
async def list_scans(limit: int = 50, _: Principal = Viewer) -> list[dict]:
    rows = await store().query("runs", limit=min(limit, 200))
    rows.sort(key=lambda r: -r["created_at"])
    return [{k: v for k, v in r.items() if k not in ("rejected", "gate")} for r in rows]


async def _run(scan_id: str) -> dict:
    if not (run := await runs.get(scan_id)):
        raise HTTPException(404, "no such scan")
    return run


@app.get("/scans/{scan_id}")
async def get_scan(scan_id: str, _: Principal = Viewer) -> dict:
    run = dict(await _run(scan_id))
    if run.get("report_path"):
        run["report_links"] = {f: f"/scans/{scan_id}/report.{f}" for f in ("html", "pdf", "json")}
    return run


@app.get("/scans/{scan_id}/report.{fmt}")
async def get_report(scan_id: str, fmt: Literal["html", "pdf", "json"], _: Principal = Viewer) -> Response:
    run = await _run(scan_id)
    data = await blobs().load(f"{run['report_path']}/report.{fmt}") if run.get("report_path") else None
    if data is None:
        raise HTTPException(404, "the report is not ready")
    kind = {"html": "text/html; charset=utf-8", "pdf": "application/pdf", "json": "application/json"}[fmt]
    return Response(data, media_type=kind, headers={
        "Content-Disposition": f'inline; filename="codeguardian-{scan_id}.{fmt}"',
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


@app.get("/scans/{scan_id}/trace")
async def get_trace(scan_id: str, _: Principal = Viewer) -> dict:
    return await store().get("traces", scan_id, scan_id) or {"scan_id": scan_id, "spans": []}


class Override(BaseModel):
    reason: str = Field(min_length=10, max_length=1000)


@app.post("/scans/{scan_id}/override")
async def override(scan_id: str, req: Override, who: Principal = Reviewer) -> dict:
    """Human-in-the-loop: approve a blocked PR. Recorded before anything is published."""
    run = await _run(scan_id)
    if run["status"] != "awaiting_override":
        raise HTTPException(409, "only a pull request blocked by findings can be overridden")
    now = time.time()
    doc = {"repository": run["repository"], "scan_id": scan_id, "pr": run["pr"]["number"], "sha": run["pr"]["sha"],
           "user": who.name, "reason": req.reason, "at": now,
           "at_text": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)), "blocked_by": run["gate"]["reasons"]}
    if not await store().create("overrides", scan_id, doc):
        raise HTTPException(409, "this scan was already overridden")
    # The reviewer's name stays in the store (audit); telemetry gets the role only (guide 7.12).
    event(log, "pr.override", f"blocked pull request overridden: {scan_id}", scan_id=scan_id,
          repository=run["repository"], pr_number=run["pr"]["number"], reason=req.reason, by_role=who.role,
          blocked_by=len(run["gate"]["reasons"]))
    slack.pr_override(scan_id, run["repository"], run["pr"]["number"], req.reason, who.role,
                      len(run["gate"]["reasons"]))
    await runs.update(scan_id, status="queued")
    runs.spawn(runs.execute(app.state.graph, scan_id, Command(resume=doc)))
    return {"status": "accepted", "override": doc}


@app.post("/scans/{scan_id}/rerun", status_code=202)
async def rerun(scan_id: str, who: Principal = Developer) -> dict:
    run = await _run(scan_id)
    if run["status"] in runs.ACTIVE:
        raise HTTPException(409, "the scan is still running")
    if run["mode"] == "pr":
        pr = {k: v for k, v in run["pr"].items() if k not in ("check_id", "changed")}
        new = await webhook.start_pr_scan(app.state.graph, pr, who.name)
        return {"scan_id": new["scan_id"], "status": "queued"}
    opts = {k: v for k, v in run["options"].items() if k != "fault"}
    return await start_scan(ScanRequest(repo=run["repository"], ref=run["ref"], options=ScanOptions(**opts)), who)


# --------------------------------------------------------------------- memory
class Feedback(BaseModel):
    scan_id: str
    finding_id: str
    verdict: Literal["false_positive", "accepted_risk", "fixed", "confirmed"]
    reason: str = Field(min_length=5, max_length=1000)


@app.post("/feedback")
async def post_feedback(req: Feedback, who: Principal = Developer) -> dict:
    """Suppressing a finding weakens the gate, so it needs the reviewer role."""
    if req.verdict in memory.SUPPRESSING and who.role != "reviewer":
        raise HTTPException(403, "suppressing a finding needs the reviewer role")
    run = await _run(req.scan_id)
    data = await blobs().load(f"{run['report_path']}/report.json") if run.get("report_path") else None
    f = next((x for x in json.loads(data or b'{"findings":[]}')["findings"] if x["id"] == req.finding_id), None)
    if f is None:
        raise HTTPException(404, "no such finding in this scan")
    saved = await memory.add_feedback(run["repository"], f["fingerprint"], req.verdict, req.reason, who.name, f)
    monitoring.feedback(type=req.verdict)
    event(log, "feedback.recorded", repository=run["repository"], feedback_type=req.verdict,
          finding=req.finding_id, file_path=f["file_path"], severity=f["severity"], category=f["category"])
    return saved


@app.get("/feedback")
async def get_feedback(repository: str | None = None, _: Principal = Viewer) -> list[dict]:
    return await store().query("feedback", repository)


@app.delete("/feedback/{fingerprint}")
async def delete_feedback(fingerprint: str, repository: str, _: Principal = Reviewer) -> dict:
    await store().delete("feedback", repository, fingerprint)
    return {"status": "deleted"}


@app.get("/history")
async def history(repository: str, _: Principal = Viewer) -> list[dict]:
    return await store().query("findings", repository)


@app.get("/overrides")
async def overrides(_: Principal = Viewer) -> list[dict]:
    return await store().query("overrides")


# ------------------------------------------------------------- service console
def _agents() -> dict[str, str]:
    s = settings()
    return {"scanner-agent": s.SCANNER_A2A_URL, "validator-agent": s.VALIDATOR_A2A_URL,
            "report-agent": s.REPORT_A2A_URL, "report-validator-agent": s.REPORT_VALIDATOR_A2A_URL,
            "pr-gate-agent": s.PRGATE_A2A_URL}


@app.get("/services")
async def services(_: Principal = Viewer) -> dict:
    async def probe(name: str, url: str, kind: str) -> dict:
        t, out = time.perf_counter(), {"name": name, "kind": kind, "status": "down"}
        try:
            async with httpx.AsyncClient(timeout=6) as c:
                (await c.get(url + "/health")).raise_for_status()
                if kind == "agent":
                    card = (await c.get(url + CARD_PATH)).json()
                    out |= {"description": card["description"], "card_url": url + CARD_PATH,
                            "skills": [{"name": k["id"], "description": k["description"]} for k in card["skills"]]}
            if kind == "mcp":
                async with asyncio.timeout(8), mcp_session("orchestrator", name) as m:
                    out["tools"] = await m.list_tools()
            out["status"] = "up"
        except Exception as e:  # noqa: BLE001
            out["error"] = f"{type(e).__name__}: {e}"[:200]
        return out | {"latency_ms": round((time.perf_counter() - t) * 1000)}

    s = settings()
    jobs = [probe(n, u.rstrip("/"), "agent") for n, u in _agents().items()]
    jobs += [probe(n, server_url(n).removesuffix("/mcp"), "mcp") for n in ("repo-mcp", "analysis-mcp", "github-mcp")]
    return {"services": await asyncio.gather(*jobs), "backends": {
        "Reasoning": f"Azure OpenAI ({s.CHAT_DEPLOYMENT})" if s.llm_enabled else "Offline: rules only, no model",
        "Knowledge (RAG)": "Azure AI Search" if s.SEARCH_ENDPOINT else "Local hybrid index",
        "Memory": "Cosmos DB" if s.COSMOS_ENDPOINT else "SQLite",
        "Reports": "Blob Storage" if s.BLOB_ACCOUNT_URL else "Local files",
        "Report validator": f"Foundry agent {s.FOUNDRY_AGENT_ID}" if s.FOUNDRY_PROJECT_ENDPOINT else "Local agent",
        "GitHub": "Live" if s.GITHUB_MODE == "live" else "Simulator",
        "Telemetry": "Application Insights" if s.APPLICATIONINSIGHTS_CONNECTION_STRING else "Local trace store",
    }, "fault_injection": s.fault_injection}


PLAYGROUND = {"repo-mcp": {"clone_repo", "list_files", "read_file", "search_code", "get_file_hash"},
              "analysis-mcp": {"run_semgrep", "run_bandit", "run_linter", "run_bug_checks", "run_secret_scan",
                               "run_dependency_audit", "code_metrics", "tool_versions"},
              "github-mcp": {"list_demo_prs", "get_pr_files", "get_pr_diff"}}


class ToolCall(BaseModel):
    server: Literal["repo-mcp", "analysis-mcp", "github-mcp"]
    tool: str
    args: dict = {}


@app.post("/playground/tool")
async def playground(req: ToolCall, _: Principal = Developer) -> dict:
    """Call a read-only MCP tool from the console."""
    if req.tool not in PLAYGROUND[req.server]:
        raise HTTPException(403, "this tool is not available in the playground")
    t = time.perf_counter()
    try:
        result = await call_tool("orchestrator", req.server, req.tool, **req.args)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, str(e)[:600]) from None
    return {"result": result, "ms": round((time.perf_counter() - t) * 1000)}


@app.get("/knowledge")
async def knowledge(q: str, k: int = 5, language: Literal["python", "javascript"] = "python",
                    _: Principal = Viewer) -> list[dict]:
    rows = await retrieve(q[:400], language, max(1, min(k, 10)))
    return [{k2: r[k2] for k2 in ("title", "source", "url", "content", "cwe_id", "owasp_id", "score")} for r in rows]


# ---------------------------------------------------------------- PR simulator
@app.get("/demo/prs")
async def demo_prs(_: Principal = Viewer) -> list[dict]:
    if not settings().ALLOW_DEMO_REPOS:
        return []
    prs = await call_tool("orchestrator", "github-mcp", "list_demo_prs")
    mock = await store().query("github_mock", "demo/seeded-repo")
    latest: dict[int, dict] = {}
    for r in await store().query("runs", limit=200):
        if r["mode"] == "pr" and r["repository"] == "demo/seeded-repo":
            n = r["pr"]["number"]
            if n not in latest or r["created_at"] > latest[n]["created_at"]:
                latest[n] = r
    for p in prs:
        run = latest.get(p["number"])
        p["run"] = {k: run.get(k) for k in ("scan_id", "status", "stage", "decision", "duration")} if run else None
        cid = ((run or {}).get("pr") or {}).get("check_id")
        p["check"] = next((m for m in mock if m["kind"] == "check" and m["id"] == cid), None)
        p["reviews"] = sorted((m for m in mock if m["kind"] == "review" and m["number"] == p["number"]
                               and run and m["at"] >= run["created_at"]), key=lambda m: m["at"])
    return prs


@app.post("/demo/prs/{number}/open", status_code=202)
async def open_demo_pr(number: int, _: Principal = Developer) -> dict:
    """Send a signed pull_request webhook to this service, exactly as GitHub would."""
    prs = await call_tool("orchestrator", "github-mcp", "list_demo_prs")
    pr = next((p for p in prs if p["number"] == number), None)
    if pr is None:
        raise HTTPException(404, "no such demo pull request")
    body = json.dumps({"action": "opened", "repository": {"full_name": "demo/seeded-repo"}, "pull_request": {
        "number": number, "title": pr["title"], "head": {"sha": pr["sha"]}, "user": {"login": pr["author"]}}}).encode()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url="http://orchestrator") as c:
        r = await c.post("/webhooks/github", content=body, headers={
            "X-Hub-Signature-256": webhook.sign(body), "X-GitHub-Event": "pull_request",
            "X-GitHub-Delivery": str(uuid.uuid4()), "Content-Type": "application/json"})
    return r.json()


# -------------------------------------------------------------------- metrics
@app.get("/metrics")
async def metrics(_: Principal = Viewer) -> dict:
    rows = [r for r in await store().query("runs", limit=1000) if r["status"] not in runs.ACTIVE]
    prs = [r for r in rows if r["mode"] == "pr"]
    counted = [r for r in rows if r.get("counts")]
    cand = sum(r["counts"]["candidates"] for r in counted)
    tokens = [r["usage"]["input_tokens"] + r["usage"]["output_tokens"] for r in rows
              if r.get("usage") and r["usage"]["llm_calls"]]
    costs = [r["cost"] for r in rows if r.get("cost") is not None]
    days = Counter(time.strftime("%Y-%m-%d", time.gmtime(r["created_at"])) for r in rows)
    sev: Counter = Counter()
    for r in counted:
        sev.update(r["counts"]["by_severity"])

    def mean(v):
        return round(sum(v) / len(v), 2) if v else None

    return {
        "grafana": settings().GRAFANA_URL,
        "scans": len(rows), "failed": sum(r["status"] == "failed" for r in rows), "pr_scans": len(prs),
        "avg_duration": mean([r["duration"] for r in rows if r.get("duration")]),
        "avg_pr_duration": mean([r["duration"] for r in prs if r.get("duration")]),
        "block_rate": round(sum(r["decision"] == "block" for r in prs) / len(prs), 3) if prs else None,
        "rejection_rate": round(sum(r["counts"]["rejected"] for r in counted) / cand, 3) if cand else None,
        "avg_tokens": mean(tokens), "avg_cost": mean(costs), "per_day": sorted(days.items())[-14:],
        "by_severity": {k: sev[k] for k in ("critical", "major", "minor", "info")},
        "decisions": dict(Counter(r["decision"] for r in prs if r["decision"])),
        "durations": [{"scan_id": r["scan_id"], "mode": r["mode"], "duration": r["duration"], "at": r["created_at"]}
                      for r in sorted(rows, key=lambda r: r["created_at"])[-30:] if r.get("duration")]}


@app.get("/evaluation")
async def evaluation(_: Principal = Viewer) -> dict:
    p = ROOT / "evaluation" / "results" / "latest.json"
    return json.loads(p.read_text("utf-8")) if p.is_file() else {}


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="ui")
