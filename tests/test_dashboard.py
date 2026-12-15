"""Dashboard API: live status, MCP catalogue, PR simulation end to end, override, scan list."""

import time

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ALLOW_LOCAL_PATHS", "true")
    from common.config import reset_settings

    reset_settings()
    from services.orchestrator.main import app

    with TestClient(app) as c:
        yield c


def _wait(client, scan_id, until=("completed", "failed", "awaiting_review"), timeout=120):
    deadline = time.time() + timeout
    while time.time() < deadline:
        run = client.get(f"/scans/{scan_id}").json()
        if run.get("status") in until and "duration_seconds" in run:
            return run
        time.sleep(0.5)
    raise AssertionError(f"scan {scan_id} did not finish: {run}")


def test_status_reports_every_service(client):
    body = client.get("/dashboard/status").json()
    ids = {s["id"] for s in body["services"]}
    assert {"orchestrator", "scanner", "validator", "report", "report_validator", "pr_gate", "repo", "analysis", "github"} <= ids
    assert all(s["status"] == "up" for s in body["services"]), body["services"]
    scanner = next(s for s in body["services"] if s["id"] == "scanner")
    assert scanner["card"]["name"] == "scanner-agent" and scanner["card"]["skills"]
    assert body["pr_simulation"]["available"] is True
    assert any(i["id"] == "aoai" for i in body["integrations"])


def test_mcp_tool_catalogue(client):
    tools = client.get("/dashboard/tools").json()
    assert any(t["name"] == "run_bandit" for t in tools["analysis-mcp"])
    assert any(t["name"] == "submit_review" for t in tools["github-mcp"])


def test_pr_simulation_blocks_then_override_approves(client):
    assert len(client.get("/dashboard/scenarios").json()) == 10
    started = client.post("/dashboard/pr-simulations", json={"scenario": "sqli-endpoint"}).json()
    run = _wait(client, started["scan_id"])
    assert run["decision"] == "BLOCK" and run["status"] == "awaiting_review"
    trail = [t["node"] for t in run["trail"]]
    assert trail[:2] == ["prepare_repo", "scan"] and trail[-1] == "human_review" and "decide_pr" in trail
    calls = client.get(f"/dashboard/pr-simulations/{started['pr_number']}/github").json()["calls"]
    check = [c for c in calls if c["tool"] == "update_check_run"][-1]
    assert check["conclusion"] == "failure" and check["annotations"]
    assert [c for c in calls if c["tool"] == "submit_review"][-1]["event"] == "REQUEST_CHANGES"

    out = client.post(f"/scans/{started['scan_id']}/override",
                      json={"user": "lead", "reason": "hotfix approved by security", "approve": True}).json()
    assert out["status"] == "overridden"
    calls = client.get(f"/dashboard/pr-simulations/{started['pr_number']}/github").json()["calls"]
    assert any(c["tool"] == "post_comment" for c in calls)

    listed = client.get("/dashboard/scans").json()
    assert any(r["id"] == started["scan_id"] and r["simulation"]["expected"] == "BLOCK" for r in listed)


def test_docs_only_simulation_is_approved(client):
    started = client.post("/dashboard/pr-simulations", json={"scenario": "docs-only"}).json()
    run = _wait(client, started["scan_id"])
    assert run["decision"] == "APPROVE"
    token = client.get(f"/dashboard/scans/{started['scan_id']}/token").json()["token"]
    assert client.get(f"/scans/{started['scan_id']}/report.json?token={token}").status_code == 200
