"""Metrics. Each service serves Prometheus metrics on METRICS_PORT, a port that is never published.

Every measurement in the telemetry catalogue (guide section 7.3) is recorded twice through one call:
- to Prometheus, where '.' becomes '_' (cg.scans.total -> cg_scans_total), for Grafana;
- to OpenTelemetry under the catalogue name, which Azure Monitor stores in AppMetrics when
  APPLICATIONINSIGHTS_CONNECTION_STRING is set (otherwise the OpenTelemetry side does nothing).

Dimensions are small fixed sets. Scan ids, repositories, file paths and user names are never
dimensions; they go to the structured logs (Elasticsearch) instead.

Scan totals are also read from the run store into codeguardian_* gauges, so they survive restarts.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter

from opentelemetry import metrics as otel
from prometheus_client import Counter as PromCounter
from prometheus_client import Gauge, Histogram, start_http_server

from common.config import settings
from common.errors import CODES

log = logging.getLogger("codeguardian.monitoring")
SEVERITIES = ("critical", "major", "minor", "info")
CATEGORIES = ("vulnerability", "bug", "code_smell", "error")
DECISIONS = ("approve", "approve_with_warnings", "block", "approve_override")
STATUSES = ("queued", "running", "completed", "awaiting_override", "failed")
# Gate decisions as the catalogue names them.
GATE = {"approve": "approve", "approve_with_warnings": "warn", "block": "block",
        "approve_override": "override", "fail_closed": "fail_closed"}
MS = (25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 20_000, 30_000, 60_000, 120_000, 300_000, 600_000, 900_000)
_meter = otel.get_meter("codeguardian")


class Metric:
    """One catalogue entry, written to Prometheus and to OpenTelemetry."""

    def __init__(self, name: str, kind: str, doc: str, labels: tuple[str, ...] = (), unit: str = "",
                 seed: list[tuple[str, ...]] | None = None):
        self.name, self.kind, self.labels = name, kind, labels
        prom = name.replace(".", "_")
        if kind == "counter":
            self._prom = PromCounter(prom.removesuffix("_total"), doc, list(labels))
            self._otel = _meter.create_counter(name, unit=unit, description=doc)
        else:
            self._prom = Histogram(prom, doc, list(labels), buckets=MS)
            self._otel = _meter.create_histogram(name, unit=unit or "ms", description=doc)
        self.prom_name = prom if kind == "histogram" else prom.removesuffix("_total") + "_total"
        # Known label sets start at zero, so the first event of each one is counted by increase().
        for values in seed or ([()] if not labels else []):
            self._child(values)

    def _child(self, values: tuple[str, ...]):
        return self._prom.labels(*values) if self.labels else self._prom

    def __call__(self, value: float = 1, **dims: str) -> None:
        values = tuple(str(dims.get(k, "")) for k in self.labels)
        try:
            child = self._child(values)
            child.inc(value) if self.kind == "counter" else child.observe(value)
            (self._otel.add if self.kind == "counter" else self._otel.record)(value, dict(zip(self.labels, values)))
        except Exception:  # noqa: BLE001 - monitoring must never stop a scan
            log.debug("metric %s not recorded", self.name, exc_info=True)


def _grid(*axes: tuple[str, ...]) -> list[tuple[str, ...]]:
    out: list[tuple[str, ...]] = [()]
    for axis in axes:
        out = [o + (v,) for o in out for v in axis]
    return out


# ------------------------------------------------------------- catalogue (7.3)
scans = Metric("cg.scans.total", "counter", "Scans finished", ("mode", "status"),
               seed=_grid(("full", "pr"), ("ok", "failed", "timeout")))
scan_duration = Metric("cg.scan.duration_ms", "histogram", "End-to-end scan duration", ("mode",))
step_duration = Metric("cg.step.duration_ms", "histogram", "Duration of one agent step", ("agent", "step"))
findings = Metric("cg.findings.total", "counter", "Validated findings reported", ("severity", "category"),
                  seed=_grid(SEVERITIES, CATEGORIES))
validator_checked = Metric("cg.validator.checked", "counter", "Candidate findings the validator examined")
validator_rejected = Metric("cg.validator.rejected", "counter", "Candidate findings rejected", ("reason",),
                            seed=_grid(("not_real", "no_evidence", "mitigated")))
report_validation = Metric("cg.report.validation", "counter", "Report validation results", ("result",),
                           seed=_grid(("approved", "defects")))
pr_decisions = Metric("cg.pr.decisions", "counter", "Pull request gate decisions", ("decision",),
                      seed=_grid(tuple(GATE.values())))
pr_time_to_decision = Metric("cg.pr.time_to_decision_ms", "histogram", "Webhook to gate decision")
llm_tokens = Metric("cg.llm.tokens", "counter", "Model tokens", ("deployment", "kind", "agent"))
llm_latency = Metric("cg.llm.latency_ms", "histogram", "Model call duration", ("deployment", "agent"))
llm_errors = Metric("cg.llm.errors", "counter", "Failed model calls", ("code",),
                    seed=_grid(("429", "timeout", "content_filter", "other")))
llm_cost = Metric("cg.llm.cost", "counter", "Estimated model cost in the billing currency", ("agent",))
tool_calls = Metric("cg.tool.calls", "counter", "MCP tool calls", ("tool", "status"))
dependency_calls = Metric("cg.dependency.calls", "counter", "Calls from one service to another (application map)",
                          ("kind", "target", "status"))
retries = Metric("cg.retries.total", "counter", "Retries of transient failures", ("component", "error_code"),
                 seed=_grid(("a2a", "llm"), ("A2A_UNREACHABLE", "LLM_ERROR")))
rag_latency = Metric("cg.rag.latency_ms", "histogram", "Knowledge retrieval duration", ("index",))
rag_empty = Metric("cg.rag.empty", "counter", "Retrievals that returned nothing", ("index",))
webhook_events = Metric("cg.webhook.events", "counter", "GitHub webhook deliveries", ("event", "outcome"),
                        seed=_grid(("pull_request",), ("accepted", "bad_signature", "ignored", "duplicate")))
feedback = Metric("cg.feedback.total", "counter", "Developer feedback on findings", ("type",),
                  seed=_grid(("false_positive", "accepted_risk", "fixed", "confirmed")))
notifications = Metric("cg.notifications.total", "counter", "Chat notifications", ("channel", "kind", "outcome"),
                       seed=_grid(("slack",), ("pr_blocked", "pr_failed", "pr_override", "pr_approved",
                                              "scan_failed", "critical_findings"), ("sent", "failed")))
errors = Metric("cg.errors", "counter", "Classified errors (section 7.9)", ("error_code",))
http_requests = Metric("cg.http.requests", "counter", "HTTP requests served, health probes excluded",
                       ("method", "status"))
http_duration = Metric("cg.http.duration_ms", "histogram", "HTTP request duration, health probes excluded")
for _code in CODES:
    errors(0, error_code=_code)

# Budgets, so that dashboards can draw the limit next to the actual value.
_budget = Gauge("cg_budget", "Configured limits", ["kind"])

# ------------------------------------------------- run store gauges (existing)
operations = Histogram(
    "codeguardian_operation_seconds", "Duration of agent, tool, model and workflow calls", ["kind", "name", "status"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 40, 80, 160, 320))
_scans = Gauge("codeguardian_scans", "Scans in the run store", ["mode", "status"])
_decisions = Gauge("codeguardian_pr_decisions", "Pull request decisions in the run store", ["decision"])
_findings = Gauge("codeguardian_findings", "Validated findings across all scans", ["severity"])
_candidates = Gauge("codeguardian_candidates", "Findings before validation", ["result"])
_duration = Gauge("codeguardian_scan_duration_avg_seconds", "Average scan duration", ["mode"])
_last = Gauge("codeguardian_last_scan_seconds", "Duration of the latest finished scan", ["mode"])
_per_scan = Gauge("codeguardian_tokens_per_scan", "Average model tokens per scan that used the model")
_cost = Gauge("codeguardian_cost_per_scan_dollars", "Average model cost per scan, when token prices are set", [])
_days = Gauge("codeguardian_scans_per_day", "Finished scans per UTC day, last 14 days", ["day"])


# ------------------------------------------------------------------- recording
def on_span(kind: str, name: str, service: str, target: str, status: str, ms: float,
            exc: BaseException | None) -> None:
    """Called by tracing.span for every finished span."""
    from common.errors import classify, llm_code

    if kind in ("node", "agent"):
        step_duration(ms, agent=service, step=name)
    elif kind == "mcp":
        tool_calls(tool=name, status=status)
        dependency_calls(kind="mcp", target=target, status=status)
    elif kind == "a2a":
        dependency_calls(kind="a2a", target=target, status=status)
    elif kind == "llm":
        deployment = "foundry-agent" if target.startswith("foundry:") else settings().CHAT_DEPLOYMENT
        llm_latency(ms, deployment=deployment, agent=service)
        if exc is not None:
            llm_errors(code=llm_code(exc))
    elif kind == "rag":
        rag_latency(ms, index=target)
    if exc is not None and kind != "node":  # node failures are counted once, by the scan
        errors(error_code=classify(exc, kind))


def add_tokens(inp: int, out: int, agent: str) -> None:
    s = settings()
    llm_tokens(inp, deployment=s.CHAT_DEPLOYMENT, kind="prompt", agent=agent)
    llm_tokens(out, deployment=s.CHAT_DEPLOYMENT, kind="completion", agent=agent)
    if s.TOKEN_PRICE_IN_PER_M or s.TOKEN_PRICE_OUT_PER_M:
        llm_cost(inp / 1e6 * s.TOKEN_PRICE_IN_PER_M + out / 1e6 * s.TOKEN_PRICE_OUT_PER_M, agent=agent)


class HttpMetrics:
    """ASGI middleware: request count, status and duration for every service."""

    SKIP = ("/health", "/ready")

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"] in self.SKIP:
            return await self.app(scope, receive, send)
        start, status = time.perf_counter(), [500]

        async def watch(message):
            if message["type"] == "http.response.start":
                status[0] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            http_requests(method=scope.get("method", ""), status=str(status[0]))
            http_duration((time.perf_counter() - start) * 1000)


def serve(service: str) -> None:
    s = settings()
    _budget.labels("tokens_per_scan").set(s.MAX_TOKENS_PER_SCAN)
    _budget.labels("tokens_per_day").set(s.DAILY_TOKEN_BUDGET)
    _budget.labels("scan_timeout_ms").set(s.SCAN_TIMEOUT_SECONDS * 1000)
    for kind in ("prompt", "completion"):
        llm_tokens(0, deployment=s.CHAT_DEPLOYMENT, kind=kind, agent=service)
    llm_cost(0, agent=service)
    rag_empty(0, index=s.SEARCH_INDEX if s.SEARCH_ENDPOINT else "local-index")
    if port := s.METRICS_PORT:
        try:
            start_http_server(port)
        except OSError:  # monitoring must never stop a scan
            log.exception("metrics port %d is not available for %s", port, service)


def record_runs(rows: list[dict]) -> None:
    """Turn the run store into gauges. Known labels are always set, so an absent value reads as zero."""
    done = [r for r in rows if r["status"] not in ("queued", "running")]
    scans_ = Counter((r["mode"], r["status"]) for r in rows)
    decisions = Counter(r["decision"] for r in done if r["mode"] == "pr" and r.get("decision"))
    counts = [r["counts"] for r in done if r.get("counts")]
    for mode in ("full", "pr"):
        for status in STATUSES:
            _scans.labels(mode, status).set(scans_[mode, status])
        timed = sorted((r["created_at"], r["duration"]) for r in done if r["mode"] == mode and r.get("duration"))
        if timed:
            _duration.labels(mode).set(sum(d for _, d in timed) / len(timed))
            _last.labels(mode).set(timed[-1][1])
    for d in DECISIONS:
        _decisions.labels(d).set(decisions[d])
    for s in SEVERITIES:
        _findings.labels(s).set(sum(c["by_severity"].get(s, 0) for c in counts))
    rejected = sum(c["rejected"] for c in counts)
    _candidates.labels("rejected").set(rejected)
    _candidates.labels("kept").set(sum(c["candidates"] for c in counts) - rejected)
    used = [n for r in done if (u := r.get("usage")) and (n := u["input_tokens"] + u["output_tokens"])]
    _per_scan.set(sum(used) / len(used) if used else 0)
    costs = [r["cost"] for r in done if r.get("cost")]
    _cost.set(sum(costs) / len(costs) if costs else float("nan"))
    days = Counter(time.strftime("%Y-%m-%d", time.gmtime(r["created_at"])) for r in done)
    _days.clear()
    for day in sorted(days)[-14:]:
        _days.labels(day).set(days[day])


async def watch_runs(every: float = 10) -> None:
    from common.storage import store

    while settings().METRICS_PORT:
        try:
            record_runs(await store().query("runs", limit=10_000))
        except Exception:  # noqa: BLE001
            log.exception("scan metrics were not refreshed")
        await asyncio.sleep(every)
