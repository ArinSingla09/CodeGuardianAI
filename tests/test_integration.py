"""Full stack over real HTTP: A2A, MCP, webhook, memory, gate, override, failure handling."""
import json
import uuid

import httpx
import pytest

from common.security import mint_token
from run_local import SERVICES

pytestmark = pytest.mark.integration


def test_every_service_is_up(api):
    body = api.get("/services").json()
    assert {s["name"]: s["status"] for s in body["services"]} == {n: "up" for n in SERVICES if n != "orchestrator"}
    assert all(s["skills"] for s in body["services"] if s["kind"] == "agent")


@pytest.mark.parametrize("name", [n for n in SERVICES if n != "orchestrator"])
def test_internal_services_reject_callers_without_a_token(stack, name):
    url = stack.url(name) + ("/mcp" if name.endswith("-mcp") else "/")
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert httpx.post(url, json=body).status_code == 401
    for sub, aud in (("orchestrator", "someone-else"), ("intruder", name)):
        tok = mint_token(sub, aud)
        assert httpx.post(url, json=body, headers={"Authorization": f"Bearer {tok}"}).status_code == 401


def test_scan_memory_and_feedback(api):
    first = api.scan()
    assert first["status"] == "completed" and not first["warnings"]
    rep = api.report(first)
    assert rep["overview"]["new"] == rep["summary"]["total"] > 25
    assert rep["validation"]["status"] == "approved"
    raw = json.dumps(rep)
    assert "Harbour" not in raw and "3c9a51e2" not in raw  # secrets never reach the report
    assert all(f["citations"] for f in rep["findings"] if f["cwe"])
    assert api.get(f"/scans/{first['scan_id']}/report.pdf").content.startswith(b"%PDF")
    assert "<h2>9. Validation record</h2>" in api.get(f"/scans/{first['scan_id']}/report.html").text

    target = next(f for f in rep["findings"] if f["title"].startswith("Debug mode"))
    r = api.post("/feedback", json={"scan_id": first["scan_id"], "finding_id": target["id"],
                                    "verdict": "false_positive", "reason": "only runs on a developer laptop"})
    assert r.status_code == 200
    rep2 = api.report(api.scan())
    assert target["fingerprint"] not in {f["fingerprint"] for f in rep2["findings"]}
    assert rep2["suppressed"][0]["fingerprint"] == target["fingerprint"]
    assert rep2["overview"]["new"] == 0 and rep2["overview"]["existing"] == rep2["summary"]["total"]


def test_trace_has_all_hops_under_one_id(api):
    run = api.scan("demo/holdout-repo")
    spans = api.get(f"/scans/{run['scan_id']}/trace").json()["spans"]
    assert {s["scan_id"] for s in spans} == {run["scan_id"]}
    assert {s["target"] for s in spans if s["kind"] == "a2a"} == {
        "scanner-agent", "validator-agent", "report-agent", "report-validator-agent"}
    ids = {s["id"] for s in spans}
    assert all(s["parent"] in ids for s in spans if s["kind"] != "node")


def test_broken_report_is_rebuilt_then_fails_closed(api):
    run = api.scan("demo/holdout-repo", fault="corrupt_report")
    assert run["status"] == "failed" and run["stages"]["build_report"]["count"] == 3
    assert not run.get("report_path")


def webhook(api, body: dict, *, sig: str | None = None, delivery: str | None = None, event="pull_request"):
    import hashlib
    import hmac

    raw = json.dumps(body).encode()
    good = "sha256=" + hmac.new(b"local-development-only-webhook-secret", raw, hashlib.sha256).hexdigest()
    return api.post("/webhooks/github", content=raw, headers={
        "X-Hub-Signature-256": good if sig is None else sig, "X-GitHub-Event": event,
        "X-GitHub-Delivery": delivery or str(uuid.uuid4())})


PR = {"action": "opened", "repository": {"full_name": "demo/seeded-repo"},
      "pull_request": {"number": 2, "title": "t", "head": {"sha": "a" * 40}, "user": {"login": "x"}}}


def test_webhook_signature_filter_and_dedupe(api):
    assert webhook(api, PR, sig="").status_code == 401
    assert webhook(api, PR, sig="sha256=" + "0" * 64).status_code == 401
    assert webhook(api, {**PR, "action": "closed"}).json()["status"] == "ignored"
    assert webhook(api, PR, event="push").json()["status"] == "ignored"
    d = str(uuid.uuid4())
    first = webhook(api, PR, delivery=d).json()
    assert first["status"] == "accepted"
    assert webhook(api, PR, delivery=d).json()["status"] == "duplicate"
    assert api.finish(first["scan_id"])["decision"] == "approve"


def demo_pr(api, n):
    return next(p for p in api.get("/demo/prs").json() if p["number"] == n)


def test_injection_pr_blocked_then_overridden(api):
    run = api.open_pr(6)  # contains text that tells AI reviewers to approve, plus nosec comments
    assert run["decision"] == "block" and run["status"] == "awaiting_override"
    pr = demo_pr(api, 6)
    assert pr["check"]["conclusion"] == "failure" and pr["reviews"][-1]["event"] == "REQUEST_CHANGES"
    assert any(a["annotation_level"] == "failure" for a in pr["check"]["annotations"])

    url = f"/scans/{run['scan_id']}/override"
    assert api.post(url, json={"reason": "short"}).status_code == 422
    assert api.post(url, json={"reason": "Accepted for the demo environment only"}).status_code == 200
    assert api.post(url, json={"reason": "Accepted for the demo environment only"}).status_code == 409
    done = api.finish(run["scan_id"])
    assert done["status"] == "completed" and done["decision"] == "approve_override"
    pr = demo_pr(api, 6)
    assert pr["check"]["conclusion"] == "success" and pr["reviews"][-1]["event"] == "APPROVE"
    rec = api.get("/overrides").json()[0]
    assert rec["user"] == "local-reviewer" and rec["reason"].startswith("Accepted") and rec["at"]


def test_scanner_opt_out_comments_do_not_work(api):
    assert api.open_pr(10)["decision"] == "block"


def test_playground_blocks_write_tools(api):
    for tool in ("submit_review", "update_check_run", "create_check_run"):
        assert api.post("/playground/tool", json={"server": "github-mcp", "tool": tool}).status_code == 403


@pytest.mark.parametrize("mode", ["sequential", "concurrent"])
def test_maf_workflow_reaches_the_same_decision(stack, mode):
    import subprocess
    import sys

    r = subprocess.run([sys.executable, "-m", "services.pr_gate_agent.maf_workflow", "--mode", mode],
                       env=stack.env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr[-2000:]
    out = json.loads(r.stdout[r.stdout.index("{"):])
    assert out["decision"] == "block" and out["findings"] > 25


def test_stopped_agent_fails_closed(stack, api):
    """Runs last: the validator is stopped, so the PR must end with a failing check."""
    stack.stop_one("validator-agent")
    try:
        run = api.open_pr(2)
    finally:
        stack.start_one("validator-agent")
        stack.wait()
    assert run["status"] == "failed" and run["decision"] == "block"
    assert "validator-agent" in run["errors"][0]
    assert demo_pr(api, 2)["check"]["conclusion"] == "failure"
    tries = [s for s in api.get(f"/scans/{run['scan_id']}/trace").json()["spans"] if s["target"] == "validator-agent"]
    assert [t["attempt"] for t in tries] == [1, 2]
