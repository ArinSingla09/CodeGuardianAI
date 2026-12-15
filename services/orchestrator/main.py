"""Orchestrator service: REST API + GitHub webhook in front of the LangGraph workflow.

Endpoints
  POST /scans                       start a full-repository scan          (x-api-key)
  GET  /scans/{id}                  run status, decision, metrics          (x-api-key)
  GET  /scans/{id}/report.{html,json,pdf}  report (x-api-key or signed ?token=)
  POST /scans/{id}/override         reviewer override of a blocked PR      (x-api-key)
  POST /feedback                    mark a finding false_positive / accepted_risk / fixed
  POST /webhooks/github             PR gate (HMAC signature)
  GET  /health
  /dashboard/*                      data for the React dashboard (frontend/), served at /ui
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from common.config import _env, get_settings
from common.logging import get_logger
from common.memory import FEEDBACK_DECISIONS, get_memory
from common.models import ScanRequest
from common.storage import get_report_store
from common.telemetry import instrument_app
from services.orchestrator.dashboard import router as dashboard_router
from services.orchestrator.graph import build_graph, checkpointer_ctx, resume_review, run_scan
from services.orchestrator.security import allowed_overrider, require_api_key, require_report_access
from services.orchestrator.webhook import router as webhook_router

logger = get_logger("orchestrator")
_tasks: set[asyncio.Task] = set()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    async with checkpointer_ctx() as saver:
        app.state.graph = build_graph().compile(checkpointer=saver)

        def enqueue(scan_id: str, request: dict) -> None:
            task = asyncio.create_task(_run(app, scan_id, request))
            _tasks.add(task)
            task.add_done_callback(_tasks.discard)

        app.state.enqueue = enqueue
        yield


async def _run(app: FastAPI, scan_id: str, request: dict) -> None:
    try:
        await run_scan(app.state.graph, scan_id, request)
    except Exception as exc:  # never lose a run silently
        logger.exception("scan crashed")
        get_memory().update_run(scan_id, status="failed", errors=[str(exc)])


app = FastAPI(title="CodeGuardian AI - Orchestrator", version="1.0.0", lifespan=lifespan)
app.include_router(webhook_router)
app.include_router(dashboard_router)
# The dashboard is normally served from /ui (same origin). CORS_ORIGINS allows a separately hosted copy.
_origins = [o.strip() for o in _env("CORS_ORIGINS", "http://localhost:5173").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["GET", "POST"],
                   allow_headers=["content-type", "x-api-key"])
_UI_DIR = Path(os.getenv("UI_DIR", Path(__file__).resolve().parents[2] / "frontend" / "dist"))
if _UI_DIR.is_dir():
    app.mount("/ui", StaticFiles(directory=_UI_DIR, html=True), name="ui")

    @app.get("/", include_in_schema=False)
    async def root():
        return RedirectResponse("/ui/")
instrument_app(app, "orchestrator")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "orchestrator"}


@app.post("/scans", status_code=202, dependencies=[Depends(require_api_key)])
async def create_scan(req: ScanRequest, request: Request):
    if req.mode != "full":
        raise HTTPException(400, "Use the GitHub webhook for PR scans")
    if req.force_report_defect and not get_settings().debug_allow_fault_injection:
        raise HTTPException(400, "fault injection disabled")
    scan_id = f"scan-{uuid.uuid4().hex[:12]}"
    request.app.state.enqueue(scan_id, req.model_dump())
    return {"scan_id": scan_id, "status_url": f"/scans/{scan_id}"}


@app.get("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
async def get_scan(scan_id: str):
    run = get_memory().get_run(scan_id)
    if not run:
        raise HTTPException(404, "scan not found")
    return run


@app.get("/scans/{scan_id}/report.{fmt}")
async def get_report(scan_id: str, fmt: str, request: Request):
    require_report_access(scan_id, request)
    if fmt not in ("html", "json", "pdf"):
        raise HTTPException(404)
    data = get_report_store().load(scan_id, f"report.{fmt}")
    if data is None:
        raise HTTPException(404, "report not found")
    media = {"html": "text/html; charset=utf-8", "json": "application/json", "pdf": "application/pdf"}[fmt]
    return Response(content=data, media_type=media)


class OverrideRequest(BaseModel):
    user: str
    reason: str
    approve: bool = True


@app.post("/scans/{scan_id}/override", dependencies=[Depends(require_api_key)])
async def override(scan_id: str, body: OverrideRequest, request: Request):
    run = get_memory().get_run(scan_id)
    if not run or run.get("status") != "awaiting_review":
        raise HTTPException(409, "scan is not awaiting a review decision")
    if not body.reason.strip() or len(body.reason.strip()) < 10:
        raise HTTPException(400, "a meaningful reason (>= 10 characters) is mandatory")
    if not allowed_overrider(body.user):
        raise HTTPException(403, f"{body.user} is not an authorised reviewer")
    return await resume_review(request.app.state.graph, scan_id, body.model_dump())


class FeedbackRequest(BaseModel):
    repository: str
    fingerprint: str
    decision: str
    user: str
    reason: str = ""


@app.post("/feedback", dependencies=[Depends(require_api_key)])
async def feedback(body: FeedbackRequest):
    if body.decision not in FEEDBACK_DECISIONS:
        raise HTTPException(400, f"decision must be one of {sorted(FEEDBACK_DECISIONS)}")
    return get_memory().add_feedback(body.repository, body.fingerprint, body.decision, body.user, body.reason)
