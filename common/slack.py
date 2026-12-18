"""Slack notifications through an Incoming Webhook (https://api.slack.com/messaging/webhooks).

Off while SLACK_WEBHOOK_URL is empty. A message never delays or fails a scan: it is sent in the
background with a short timeout, and a failure is only logged and counted.

Sent: repository, pull request number, decision, finding titles with file and line, error code, and
links back to the console, Kibana and Grafana. Never sent: source code, evidence snippets, prompts or
user names (an override names the reviewer's role only). Every text is masked like a log line.

Prometheus alerts reach Slack separately, through Alertmanager (monitoring/alertmanager/).
"""
from __future__ import annotations

import asyncio
import logging
import time
from urllib.parse import quote

import httpx

from common import monitoring
from common.config import settings
from common.logging import event
from common.masking import mask_log

log = logging.getLogger("codeguardian.slack")
EVENTS = ("pr_blocked", "pr_failed", "pr_override", "pr_approved", "scan_failed", "critical_findings", "test")
HOOK_PREFIX = "https://hooks.slack.com/"
MAX_LINES = 8
_tasks: set[asyncio.Task] = set()
_transport: httpx.AsyncBaseTransport | None = None  # tests replace it


def enabled(kind: str) -> bool:
    cfg = settings()
    if not cfg.SLACK_WEBHOOK_URL:
        return False
    if kind == "test":
        return True
    return kind in {k.strip() for k in cfg.SLACK_NOTIFY.split(",")}


# ------------------------------------------------------------------- message
def _esc(text: object, limit: int = 300) -> str:
    """Slack mrkdwn: escape the three control characters, mask secrets, keep it short."""
    s = mask_log(str(text)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def links(scan_id: str, dashboard: str = "cg-errors-logs") -> list[tuple[str, str]]:
    cfg = settings()
    out = [("Open in console", f"{cfg.PUBLIC_URL.rstrip('/')}/#/scans/{scan_id}")]
    if cfg.KIBANA_URL:
        query = quote(f"(query:(language:kuery,query:'scan_id:\"{scan_id}\"'))", safe="(),:'")
        out.append(("Logs in Kibana", f"{cfg.KIBANA_URL.rstrip('/')}/app/discover#/view/cg-scan-timeline"
                                      f"?_g=(time:(from:now-7d,to:now))&_a={query}"))
    if cfg.GRAFANA_URL:
        out.append(("Dashboard in Grafana", f"{cfg.GRAFANA_URL.rstrip('/')}/d/{dashboard}"))
    return out


def message(title: str, emoji: str, fields: dict[str, object], lines: list[str] | tuple[str, ...] = (),
            buttons: list[tuple[str, str]] | tuple = (), footer: str = "") -> dict:
    """A Block Kit message, with a plain-text fallback for notifications and old clients."""
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"{emoji} {title}"[:150], "emoji": True}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{_esc(v, 200)}"}
                                       for k, v in fields.items() if v not in (None, "")][:10]},
    ]
    if lines:
        shown = [f"• {_esc(x)}" for x in lines[:MAX_LINES]]
        if len(lines) > MAX_LINES:
            shown.append(f"_…and {len(lines) - MAX_LINES} more_")
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(shown)[:2900]}})
    if buttons:
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": label}, "url": url} for label, url in buttons]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": _esc(
        f"CodeGuardian AI · {footer + ' · ' if footer else ''}"
        f"{time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())}")}]})
    return {"text": mask_log(f"{emoji} {title}")[:300], "blocks": blocks}


# ------------------------------------------------------------------- sending
async def send(kind: str, payload: dict, scan_id: str = "") -> bool:
    """Post one message; one retry after a rate limit or a server error. Never raises."""
    url = settings().SLACK_WEBHOOK_URL
    if not url.startswith(HOOK_PREFIX):
        log.warning("SLACK_WEBHOOK_URL must start with %s; message not sent", HOOK_PREFIX)
        monitoring.notifications(channel="slack", kind=kind, outcome="failed")
        return False
    status, detail = 0, ""
    for attempt in (1, 2):
        try:
            async with httpx.AsyncClient(timeout=5, transport=_transport) as c:
                r = await c.post(url, json=payload)
            status, detail = r.status_code, r.text[:200]
            if status == 200:
                break
            if attempt == 1 and (status == 429 or status >= 500):
                await asyncio.sleep(min(float(r.headers.get("Retry-After", 1) or 1), 5))
                continue
            break
        except httpx.HTTPError as e:
            status, detail = 0, type(e).__name__
            if attempt == 1:
                await asyncio.sleep(1)
    ok = status == 200
    monitoring.notifications(channel="slack", kind=kind, outcome="sent" if ok else "failed")
    if not ok:
        monitoring.errors(error_code="NOTIFY_FAILED")
    # The webhook URL is a secret, so it is never logged; Slack's reply (e.g. "invalid_token") is.
    event(log, "notification.sent" if ok else "notification.failed",
          f"slack {kind} {'sent' if ok else 'not sent'}", logging.INFO if ok else logging.WARNING,
          channel="slack", kind=kind, scan_id=scan_id, http_status=status, detail="" if ok else detail,
          error_code="" if ok else "NOTIFY_FAILED")
    return ok


def _post(kind: str, payload: dict, scan_id: str = "") -> None:
    """Fire and forget, from inside a running event loop."""
    if not enabled(kind):
        return
    try:
        task = asyncio.get_running_loop().create_task(send(kind, payload, scan_id))
    except RuntimeError:
        return
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)


async def drain() -> None:
    """Wait for messages still being sent (tests, shutdown)."""
    if _tasks:
        await asyncio.gather(*list(_tasks), return_exceptions=True)


# -------------------------------------------------------------- what is sent
def pr_blocked(scan_id: str, repo: str, pr_number: int, reasons: list[str]) -> None:
    _post("pr_blocked", message(
        f"Pull request #{pr_number} blocked", ":no_entry:",
        {"Repository": repo, "Pull request": f"#{pr_number}", "Decision": "block",
         "Blocking findings": len(reasons)},
        reasons, links(scan_id, "cg-pr-gate-quality"),
        "A reviewer can override it in the console, with a reason"), scan_id)


def pr_failed(scan_id: str, repo: str, pr_number: int, why: str) -> None:
    _post("pr_failed", message(
        f"Pull request #{pr_number} failed closed", ":rotating_light:",
        {"Repository": repo, "Pull request": f"#{pr_number}", "Decision": "fail closed (blocked)"},
        [f"The check could not complete: {why}", "Re-run the check once the cause is fixed."],
        links(scan_id)), scan_id)


def pr_override(scan_id: str, repo: str, pr_number: int, reason: str, role: str, blocked_by: int) -> None:
    _post("pr_override", message(
        f"Block on pull request #{pr_number} overridden", ":warning:",
        {"Repository": repo, "Pull request": f"#{pr_number}", "Overridden by": f"a {role}",
         "Findings overridden": blocked_by},
        [f"Reason: {reason}"], links(scan_id, "cg-pr-gate-quality"), "Recorded in the audit log"), scan_id)


def pr_approved(scan_id: str, repo: str, pr_number: int, decision: str, warnings: int) -> None:
    title = "approved" if decision == "approve" else "approved with warnings"
    _post("pr_approved", message(
        f"Pull request #{pr_number} {title}", ":white_check_mark:",
        {"Repository": repo, "Pull request": f"#{pr_number}", "Decision": decision, "Warnings": warnings},
        (), links(scan_id, "cg-pr-gate-quality")), scan_id)


def scan_failed(scan_id: str, repo: str, ref: str, code: str, error: str, step: str) -> None:
    _post("scan_failed", message(
        f"Scan of {repo} failed", ":x:",
        {"Repository": repo, "Branch": ref, "Error code": code, "Failed step": step or "unknown"},
        [error] if error else (), links(scan_id)), scan_id)


def critical_findings(scan_id: str, repo: str, ref: str, by_severity: dict, titles: list[str]) -> None:
    n = by_severity.get("critical", 0)
    _post("critical_findings", message(
        f"{n} critical finding{'s' if n != 1 else ''} in {repo}", ":red_circle:",
        {"Repository": repo, "Branch": ref, "Critical": n, "Major": by_severity.get("major", 0)},
        titles, links(scan_id, "cg-pr-gate-quality")), scan_id)


async def test_message() -> bool:
    """Sent by `python check.py slack`."""
    cfg = settings()
    buttons = [(label, url) for label, url in (("Console", cfg.PUBLIC_URL), ("Grafana", cfg.GRAFANA_URL),
                                               ("Kibana", cfg.KIBANA_URL)) if url]
    return await send("test", message(
        "CodeGuardian AI is connected to this channel", ":white_check_mark:",
        {"Sends": cfg.SLACK_NOTIFY.replace(",", ", ")}, (), buttons, "test message"))
