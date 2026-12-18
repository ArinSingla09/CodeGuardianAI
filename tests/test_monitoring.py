"""Metrics, logs, dashboards and the monitoring stack agree with each other and with guide section 7."""
import io
import json
import logging
import re
from pathlib import Path

import pytest
import yaml
from prometheus_client import generate_latest

from common import monitoring, tracing
from common.errors import CODES, classify, classify_text, llm_code
from common.logging import _Json, event

ROOT = Path(__file__).resolve().parents[1]
DASH_DIR = ROOT / "monitoring/grafana/dashboards"
DASHES = {p.stem: json.loads(p.read_text("utf-8")) for p in sorted(DASH_DIR.glob("*.json"))}
MONITORING = {"prometheus", "alertmanager", "grafana", "elasticsearch", "logstash", "kibana", "filebeat", "monitoring-setup"}


def run(mode="pr", status="completed", decision="approve", **kw):
    return {"mode": mode, "status": status, "decision": decision, "created_at": 1_700_000_000, "duration": 10.0,
            "usage": {"input_tokens": 90, "output_tokens": 10}, "cost": None, "repository": "secret-org/secret-repo",
            "counts": {"by_severity": {"critical": 1}, "candidates": 4, "rejected": 1}, **kw}


def exported() -> str:
    return generate_latest().decode()


def test_run_store_becomes_gauges():
    monitoring.record_runs([run(), run(decision="block", duration=30.0), run("full", "failed", None, counts=None),
                            run(status="running", decision=None, counts=None, duration=None)])
    out = exported()
    for line in ('codeguardian_scans{mode="pr",status="completed"} 2.0', 'codeguardian_scans{mode="full",status="failed"} 1.0',
                 'codeguardian_pr_decisions{decision="block"} 1.0', 'codeguardian_findings{severity="critical"} 2.0',
                 'codeguardian_candidates{result="rejected"} 2.0', 'codeguardian_candidates{result="kept"} 6.0',
                 'codeguardian_scan_duration_avg_seconds{mode="pr"} 20.0', "codeguardian_tokens_per_scan 100.0"):
        assert line in out, line
    assert "secret-" not in out  # repositories are log fields, never metric labels


def test_catalogue_names_follow_section_7_3():
    out = exported()
    for name in ("cg_scans_total", "cg_scan_duration_ms_bucket", "cg_step_duration_ms", "cg_findings_total",
                 "cg_validator_rejected_total", "cg_report_validation_total", "cg_pr_decisions_total",
                 "cg_pr_time_to_decision_ms", "cg_llm_tokens_total", "cg_llm_latency_ms", "cg_llm_errors_total",
                 "cg_tool_calls_total", "cg_retries_total", "cg_rag_latency_ms", "cg_rag_empty_total",
                 "cg_webhook_events_total", "cg_feedback_total"):
        assert f"# TYPE {name.removesuffix('_bucket').removesuffix('_total')}" in out or name in out, name
    # Known label sets start at zero, so increase() counts the first event of each.
    assert 'cg_pr_decisions_total{decision="fail_closed"}' in out
    assert 'cg_webhook_events_total{event="pull_request",outcome="bad_signature"}' in out


def test_spans_feed_the_catalogue_and_the_logs(caplog):
    caplog.set_level(logging.INFO, "codeguardian.span")
    with pytest.raises(ValueError), tracing.span("metric_test", "llm", "t"):
        raise ValueError("429 Too Many Requests")
    with tracing.span("read_file", "mcp", "scanner-agent", "repo-mcp"):
        pass
    out = exported()
    assert 'codeguardian_operation_seconds_count{kind="llm",name="metric_test",status="error"} 1.0' in out
    assert 'cg_llm_errors_total{code="429"}' in out
    assert re.search(r'cg_tool_calls_total\{status="ok",tool="read_file"\} [1-9]', out) or \
        re.search(r'cg_tool_calls_total\{tool="read_file",status="ok"\} [1-9]', out)
    assert 'cg_dependency_calls_total{kind="mcp",status="ok",target="repo-mcp"}' in out or \
        'cg_dependency_calls_total{kind="mcp",target="repo-mcp",status="ok"}' in out
    ctx = [r.ctx for r in caplog.records if getattr(r, "ctx", None)]
    assert {"event": "llm.call", "error_code": "LLM_RATE_LIMIT"}.items() <= ctx[0].items()
    assert ctx[1]["event"] == "tool.call" and ctx[1]["tool"] == "read_file" and "duration_ms" in ctx[1]


def test_log_lines_follow_section_7_4_and_mask_secrets():
    buf = io.StringIO()
    h = logging.StreamHandler(buf)
    h.setFormatter(_Json())
    log = logging.getLogger("codeguardian.test-schema")
    log.addHandler(h)
    log.propagate = False
    log.setLevel(logging.INFO)
    event(log, "scan.finished", "done", repository="demo/x", duration_ms=12, note="password=hunter2hunter2")
    try:
        raise TimeoutError("scan exceeded its time budget")
    except TimeoutError:
        log.exception("boom")
    first, second = (json.loads(x) for x in buf.getvalue().splitlines())
    for key in ("ts", "level", "service", "event", "trace_id", "scan_id"):
        assert key in first, key
    assert first["event"] == "scan.finished" and first["repository"] == "demo/x" and first["duration_ms"] == 12
    assert "hunter2" not in buf.getvalue()
    assert second["level"] == "ERROR" and second["error_code"] == "SCAN_TIMEOUT"
    assert second["exception_type"] == "TimeoutError" and "exception" in second


@pytest.mark.parametrize(("text", "kind", "code"), [
    ("scan exceeded its time budget", "", "SCAN_TIMEOUT"),
    ("RateLimitError: Error code: 429", "llm", "LLM_RATE_LIMIT"),
    ("scan: AgentCallError: scanner-agent unavailable or failed: ConnectError", "", "A2A_UNREACHABLE"),
    ("ToolError: analysis-mcp.run_bandit: crashed", "", "TOOL_ERROR"),
    ("ConnectError: All connection attempts failed", "mcp", "TOOL_ERROR"),
    ("NotFoundError: The API deployment for this resource does not exist", "llm", "CONFIG_ERROR"),
    ("the report could not be validated after the allowed rebuilds", "", "VALIDATION_FAILED"),
    ("token budget of 1000 reached", "", "BUDGET_EXCEEDED"),
    ("something odd", "", "UNKNOWN"),
])
def test_error_taxonomy(text, kind, code):
    assert classify_text(text, kind) == code
    assert code in CODES


def test_llm_error_dimension():
    assert llm_code(RuntimeError("Error code: 429 rate limit")) == "429"
    assert llm_code(RuntimeError("content_filter triggered")) == "content_filter"
    assert classify(None) == "UNKNOWN"


def test_every_service_is_scraped_and_logged():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text("utf-8"))["services"]
    prom = yaml.safe_load((ROOT / "monitoring/prometheus.yml").read_text("utf-8"))
    targets = prom["scrape_configs"][0]["static_configs"][0]["targets"]
    apps = set(compose) - MONITORING
    assert {t.split(":")[0] for t in targets} == apps
    for s in apps:  # Filebeat reads only containers that carry this label
        assert compose[s]["labels"] == {"codeguardian.logs": "true"}, s
    for s in MONITORING:
        assert "env_file" not in compose[s], s  # no Azure or GitHub keys in the monitoring stack
        for port in compose[s].get("ports", []):
            assert port.startswith("127.0.0.1:"), (s, port)


def test_five_dashboards_with_the_panels_of_section_7_6():
    assert set(DASHES) == {"cg-platform-health", "cg-agent-performance", "cg-llm-usage-cost", "cg-pr-gate-quality",
                           "cg-errors-logs"}
    required = {
        "cg-platform-health": ["Replicas, restarts", "CPU", "Memory", "Request rate", "Failure rate per service",
                               "availability", "ingress status codes", "Application map"],
        "cg-agent-performance": ["Scans per hour", "p50 and p95", "Slowest steps", "Tool-call success", "Retries",
                                 "Timeouts", "Validator rejection rate", "Report rebuilds"],
        "cg-llm-usage-cost": ["Tokens by deployment and agent", "cost per scan", "cost per day", "latency p50",
                              "429", "RAG latency", "RAG empty-result", "Budget vs actual"],
        "cg-pr-gate-quality": ["PRs scanned", "Gate decisions", "Overrides with reason", "Time to decision",
                               "Findings by severity", "Findings by category", "New, existing and fixed",
                               "False-positive feedback", "Top vulnerable files"],
        "cg-errors-logs": ["Errors by code", "Errors by service", "Top exceptions", "Failed scans",
                           "Recent ERROR", "Bad webhook signatures", "Log search by scan id"],
    }
    health = ["Scan failure rate", "p95 scan duration", "PR block rate", "Tokens per scan"]
    for uid, d in DASHES.items():
        titles = [p["title"] for p in d["panels"]]
        assert titles[:4] == health, uid  # same headline tiles on every dashboard
        for want in required[uid]:
            assert any(want.lower() in t.lower() for t in titles), (uid, want)
        names = {v["name"] for v in d["templating"]["list"]}
        assert {"service", "repository"} <= names, uid
        assert d["time"]["from"].startswith("now-") and "codeguardian" in d["tags"]
        for p in d["panels"]:
            if p["type"] == "stat" and p["title"] in health:
                assert len(p["fieldConfig"]["defaults"]["thresholds"]["steps"]) == 3, (uid, p["title"])


def test_dashboard_queries_use_metrics_that_exist():
    monitoring.record_runs([run()])
    out = exported()
    exprs = " ".join(t.get("expr", "") for d in DASHES.values() for p in d["panels"] for t in p["targets"])
    exprs += (ROOT / "monitoring/alerts.yml").read_text("utf-8")
    for name in set(re.findall(r"\b(?:cg|codeguardian)_[a-z_]+", exprs)):
        base = re.sub(r"_(bucket|sum|count)$", "", name)
        assert re.search(rf"^{base}", out, re.M) or f"# TYPE {base}" in out, name


def test_es_queries_use_fields_the_services_log():
    fields = set(json.loads((ROOT / "monitoring/elk/elasticsearch/index-template.json").read_text("utf-8"))
                 ["template"]["mappings"]["properties"])
    logged = fields | {"mode", "status", "decision", "category", "severity", "outcome", "feedback_type", "level",
                       "failed_step", "error_code"}
    for d in DASHES.values():
        for p in d["panels"]:
            for t in p["targets"]:
                for agg in t.get("bucketAggs", []):
                    if agg["type"] == "terms":
                        assert agg["field"] in logged, (p["title"], agg["field"])


def test_exported_copy_matches_the_provisioned_one():
    for f in DASH_DIR.glob("*.json"):
        assert (ROOT / "infra/monitoring/grafana/dashboards" / f.name).read_text("utf-8") == f.read_text("utf-8")
    kib = ROOT / "monitoring/elk/kibana/saved_objects.ndjson"
    assert (ROOT / "infra/monitoring/elk/kibana/saved_objects.ndjson").read_text("utf-8") == kib.read_text("utf-8")
    kinds = [json.loads(x)["type"] for x in kib.read_text("utf-8").splitlines()]
    assert kinds.count("dashboard") == 1 and "index-pattern" in kinds
