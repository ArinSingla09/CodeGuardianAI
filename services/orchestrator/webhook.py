"""POST /webhooks/github - Pull Request gate entry point (Phase 10).

1. verify the HMAC signature over the raw body before anything else
2. ignore everything except pull_request opened / synchronize / reopened
3. deduplicate by X-GitHub-Delivery
4. create the 'CodeGuardian AI' check run (in_progress)
5. enqueue the scan in PR mode and return quickly (202)
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from common.logging import get_logger
from common.mcp_client import call_tool
from common.memory import get_memory
from services.orchestrator.security import verify_github_signature

router = APIRouter()
logger = get_logger("webhook")
PR_ACTIONS = ("opened", "synchronize", "reopened")


@router.post("/webhooks/github")
async def github_webhook(req: Request):
    body = await req.body()
    if not verify_github_signature(body, req.headers.get("X-Hub-Signature-256", "")):
        raise HTTPException(status_code=401, detail="bad signature")
    event = req.headers.get("X-GitHub-Event", "")
    delivery = req.headers.get("X-GitHub-Delivery", "")
    if event == "ping":
        return {"status": "pong"}
    payload = json.loads(body)
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return {"status": "ignored", "event": event, "action": payload.get("action")}
    if get_memory().seen_delivery(delivery):
        return {"status": "duplicate", "delivery": delivery}

    pr = payload["pull_request"]
    owner_repo = payload["repository"]["full_name"]
    head_sha = pr["head"]["sha"]
    scan_id = f"pr{pr['number']}-{head_sha[:7]}-{uuid.uuid4().hex[:6]}"
    from common.config import get_settings

    details_url = f"{get_settings().public_base_url.rstrip('/')}/scans/{scan_id}"
    check = await call_tool("github", "create_check_run", {"owner_repo": owner_repo, "head_sha": head_sha,
                                                           "details_url": details_url})
    request = {"repo": pr["head"]["repo"]["clone_url"], "ref": head_sha, "mode": "pr", "pr_number": pr["number"],
               "owner_repo": owner_repo, "head_sha": head_sha, "check_run_id": check["check_run_id"]}
    req.app.state.enqueue(scan_id, request)
    logger.info("PR scan enqueued", extra={"data": {"scan_id": scan_id, "pr": pr["number"], "repo": owner_repo}})
    return JSONResponse({"status": "accepted", "scan_id": scan_id}, status_code=202)
