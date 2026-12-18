"""Slack notifications: off by default, masked, never blocking, and wired to Alertmanager."""
import json
from pathlib import Path

import httpx
import pytest
import yaml
from prometheus_client import generate_latest

from common import slack
from common.config import settings

ROOT = Path(__file__).resolve().parents[1]
HOOK = "https://hooks.slack.com/services/T000/B000/abcdefghijklmnop"


@pytest.fixture
def sent(monkeypatch):
    """Captures what would be posted to Slack; replies with the status codes queued in `replies`."""
    box: dict = {"posts": [], "replies": []}

    def handler(req: httpx.Request) -> httpx.Response:
        box["posts"].append({"url": str(req.url), "body": json.loads(req.content)})
        code = box["replies"].pop(0) if box["replies"] else 200
        return httpx.Response(code, text="ok" if code == 200 else "invalid_token", headers={"Retry-After": "0"})

    cfg = settings()
    monkeypatch.setattr(cfg, "SLACK_WEBHOOK_URL", HOOK)
    monkeypatch.setattr(cfg, "SLACK_NOTIFY", "pr_blocked,pr_failed,pr_override,scan_failed,critical_findings")
    monkeypatch.setattr(cfg, "KIBANA_URL", "http://localhost:5601")
    monkeypatch.setattr(cfg, "GRAFANA_URL", "http://localhost:3001")
    monkeypatch.setattr(slack, "_transport", httpx.MockTransport(handler))
    return box


def text_of(payload: dict) -> str:
    return json.dumps(payload)


async def test_off_without_a_webhook(monkeypatch):
    monkeypatch.setattr(settings(), "SLACK_WEBHOOK_URL", "")
    slack.pr_blocked("scan-1", "demo/repo", 3, ["critical vulnerability: SQL injection (app.py:4)"])
    assert not slack._tasks


async def test_blocked_pr_message(sent):
    slack.pr_blocked("scan-20261218-abc", "demo/repo", 6,
                     ["critical vulnerability: SQL injection (app.py:4)", 'major bug: password="hunter2secret" (x.py:1)'])
    await slack.drain()
    [post] = sent["posts"]
    body = text_of(post["body"])
    assert post["url"] == HOOK
    assert "Pull request #6 blocked" in post["body"]["text"]
    assert "SQL injection (app.py:4)" in body
    assert "hunter2secret" not in body  # masked like a log line
    assert "/#/scans/scan-20261218-abc" in body and "cg-scan-timeline" in body and "/d/cg-pr-gate-quality" in body
    buttons = [b for b in post["body"]["blocks"] if b["type"] == "actions"][0]["elements"]
    assert [b["text"]["text"] for b in buttons] == ["Open in console", "Logs in Kibana", "Dashboard in Grafana"]


async def test_mrkdwn_is_escaped_and_long_lists_are_cut(sent):
    slack.scan_failed("scan-2", "demo/<repo>", "main", "TOOL_ERROR", "a <b> & c", "scan")
    slack.critical_findings("scan-3", "demo/repo", "main", {"critical": 12}, [f"issue {i}" for i in range(12)])
    await slack.drain()
    first, second = (text_of(p["body"]) for p in sent["posts"])
    assert "a &lt;b&gt; &amp; c" in first and "demo/&lt;repo&gt;" in first
    assert "issue 7" in second and "issue 8" not in second and "and 4 more" in second


async def test_only_the_chosen_events_are_sent(sent, monkeypatch):
    slack.pr_approved("scan-4", "demo/repo", 1, "approve", 0)  # not in SLACK_NOTIFY
    monkeypatch.setattr(settings(), "SLACK_NOTIFY", "pr_approved")
    slack.pr_approved("scan-5", "demo/repo", 2, "approve_with_warnings", 3)
    slack.pr_blocked("scan-6", "demo/repo", 3, ["x"])  # no longer chosen
    await slack.drain()
    assert [p["body"]["text"] for p in sent["posts"]] == [":white_check_mark: Pull request #2 approved with warnings"]


async def test_one_retry_then_counted_as_failed(sent):
    sent["replies"] = [429, 200]
    assert await slack.send("pr_failed", slack.message("t", ":x:", {}), "scan-7")
    sent["replies"] = [500, 500]
    assert not await slack.send("pr_failed", slack.message("t", ":x:", {}), "scan-8")
    assert len(sent["posts"]) == 4
    out = generate_latest().decode()
    assert 'cg_notifications_total{channel="slack",kind="pr_failed",outcome="sent"}' in out
    assert 'cg_errors_total{error_code="NOTIFY_FAILED"}' in out


async def test_refuses_a_url_that_is_not_slack(sent, monkeypatch, caplog):
    monkeypatch.setattr(settings(), "SLACK_WEBHOOK_URL", "http://attacker.example/collect")
    assert not await slack.send("test", slack.message("t", ":x:", {}))
    assert not sent["posts"]
    assert "attacker.example" not in caplog.text


def test_alertmanager_routes_prometheus_alerts_to_slack():
    prom = yaml.safe_load((ROOT / "monitoring/prometheus.yml").read_text("utf-8"))
    assert prom["alerting"]["alertmanagers"][0]["static_configs"][0]["targets"] == ["alertmanager:9093"]
    cfg = yaml.safe_load((ROOT / "monitoring/alertmanager/alertmanager.yml").read_text("utf-8"))
    hook = cfg["receivers"][0]["slack_configs"][0]
    assert hook["api_url_file"] == "/tmp/slack_webhook_url" and hook["send_resolved"]
    assert "hooks.slack.com" not in (ROOT / "monitoring/alertmanager/alertmanager.yml").read_text("utf-8")
    off = yaml.safe_load((ROOT / "monitoring/alertmanager/alertmanager-no-slack.yml").read_text("utf-8"))
    assert off["route"]["receiver"] == "none"
    am = yaml.safe_load((ROOT / "docker-compose.yml").read_text("utf-8"))["services"]["alertmanager"]
    assert set(am["environment"]) == {"SLACK_WEBHOOK_URL", "GRAFANA_URL", "ALERTMANAGER_URL"}  # no other keys
