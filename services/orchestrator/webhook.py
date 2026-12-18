"""GitHub webhook: verify, filter, de-duplicate, then start a PR scan in the background."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import time

from fastapi import APIRouter, HTTPException, Request

from common import monitoring
from common.config import settings
from common.logging import event
from common.storage import store
from services.orchestrator import runs

log = logging.getLogger("codeguardian.orchestrator")
router = APIRouter()
ACTIONS = ("opened", "synchronize", "reopened")
MAX_BODY = 5 * 1024 * 1024


def sign(body: bytes) -> str:
    return "sha256=" + hmac.new(settings().webhook_secret.encode(), body, hashlib.sha256).hexdigest()


@router.post("/webhooks/github")
async def github_webhook(req: Request) -> dict:
    if int(req.headers.get("content-length") or 0) > MAX_BODY:
        raise HTTPException(413, "payload too large")
    body = await req.body()
    kind, delivery = req.headers.get("X-GitHub-Event") or "", req.headers.get("X-GitHub-Delivery", "")
    if not hmac.compare_digest(req.headers.get("X-Hub-Signature-256", "").encode(), sign(body).encode()):
        _seen(kind, "bad_signature", delivery, logging.WARNING, error_code="WEBHOOK_BAD_SIGNATURE",
              security_event=True)
        monitoring.errors(error_code="WEBHOOK_BAD_SIGNATURE")
        raise HTTPException(401, "bad signature")
    payload = json.loads(body)
    if kind != "pull_request" or payload.get("action") not in ACTIONS:
        _seen(kind, "ignored", delivery, action=str(payload.get("action", "")))
        return {"status": "ignored", "event": kind}
    if not delivery:
        raise HTTPException(400, "missing X-GitHub-Delivery")
    pr = payload["pull_request"]
    info = {"repository": payload["repository"]["full_name"], "number": int(pr["number"]), "sha": pr["head"]["sha"],
            "title": str(pr.get("title", ""))[:200], "author": pr.get("user", {}).get("login", "")}
    if not re.fullmatch(r"[0-9a-f]{40}", info["sha"]):
        raise HTTPException(400, "invalid head sha")
    if not await store().create("deliveries", delivery, {"delivery_id": delivery, "at": time.time()}):
        _seen(kind, "duplicate", delivery, repository=info["repository"], pr_number=info["number"])
        return {"status": "duplicate", "delivery": delivery}
    run = await start_pr_scan(req.app.state.graph, info, f"webhook:{info['author']}")
    _seen(kind, "accepted", delivery, repository=info["repository"], pr_number=info["number"],
          scan_id=run["scan_id"])
    return {"status": "accepted", "scan_id": run["scan_id"]}


def _seen(kind: str, outcome: str, delivery: str, level: int = logging.INFO, **ctx) -> None:
    """Count every delivery; a bad signature is a security event (alert: webhook anomaly)."""
    kind = kind if kind in ("pull_request", "ping", "push", "check_run", "check_suite") else "other"
    monitoring.webhook_events(event=kind, outcome=outcome)
    event(log, "webhook.received", f"webhook {kind}: {outcome}", level, github_event=kind, outcome=outcome,
          delivery_id=delivery[:64], **ctx)


async def start_pr_scan(graph, pr: dict, user: str, options: dict | None = None) -> dict:
    ref = f"pull/{pr['number']}/head"
    run = await runs.create(pr["repository"], ref, "pr", options or {}, user, pr)
    runs.spawn(runs.execute(graph, run["scan_id"], {
        "scan_id": run["scan_id"], "repo": pr["repository"], "ref": ref, "mode": "pr", "pr": pr,
        "options": options or {}}))
    return run
