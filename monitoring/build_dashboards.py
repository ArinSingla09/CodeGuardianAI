"""Builds the monitoring pack from one specification (guide Phase 16 and section 7.6).

    python monitoring/build_dashboards.py

Writes
  monitoring/grafana/dashboards/*.json        five Grafana dashboards, provisioned by docker compose
  monitoring/elk/kibana/saved_objects.ndjson  Kibana data view, saved searches and logs dashboard
  infra/monitoring/                           the same files, exported for redeployment (Phase 16 step 7)

Sources: Prometheus holds the low-cardinality metrics of section 7.3 (filter: service).
Elasticsearch holds the structured logs and business events of section 7.4 (filter: repository).
Every dashboard starts with the same four health tiles and uses the same thresholds and colours.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "monitoring" / "grafana" / "dashboards"
KIBANA = ROOT / "monitoring" / "elk" / "kibana" / "saved_objects.ndjson"
EXPORT = ROOT / "infra" / "monitoring"

PROM = {"type": "prometheus", "uid": "prometheus"}
ES = {"type": "elasticsearch", "uid": "elasticsearch"}
MIXED = {"type": "datasource", "uid": "-- Mixed --"}
CONSOLE, KIBANA_URL = "http://localhost:8088", "http://localhost:5601"
TAG = "codeguardian"

# Same colours everywhere: green is healthy, amber needs a look, red needs action.
GREEN, AMBER, RED = "green", "#EAB839", "red"


def steps(amber: float, red: float, *, high_is_good: bool = False) -> dict:
    if high_is_good:
        return {"mode": "absolute", "steps": [{"color": RED, "value": None}, {"color": AMBER, "value": red},
                                              {"color": GREEN, "value": amber}]}
    return {"mode": "absolute", "steps": [{"color": GREEN, "value": None}, {"color": AMBER, "value": amber},
                                          {"color": RED, "value": red}]}


NEUTRAL = {"mode": "absolute", "steps": [{"color": "blue", "value": None}]}


# ------------------------------------------------------------------- queries
def prom(expr: str, legend: str = "", *, instant: bool = False, fmt: str = "time_series", ref: str = "A") -> dict:
    return {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend or "__auto",
            "instant": instant, "range": not instant, "format": fmt}


def _es(query: str, metrics: list, aggs: list, ref: str = "A", alias: str = "") -> dict:
    return {"refId": ref, "datasource": ES, "query": query, "alias": alias, "metrics": metrics,
            "bucketAggs": aggs, "timeField": "@timestamp"}


def hist(interval: str = "auto") -> dict:
    return {"id": "9", "type": "date_histogram", "field": "@timestamp",
            "settings": {"interval": interval, "min_doc_count": "0", "trimEdges": "0"}}


def terms(field: str, size: int = 10, id_: str = "2", order_by: str = "_count") -> dict:
    return {"id": id_, "type": "terms", "field": field,
            "settings": {"size": str(size), "order": "desc", "orderBy": order_by, "min_doc_count": "1"}}


def es_count(query: str, aggs: list | None = None, ref: str = "A", alias: str = "") -> dict:
    return _es(query, [{"id": "1", "type": "count"}], aggs if aggs is not None else [hist()], ref, alias)


def es_metric(query: str, kind: str, field: str, aggs: list | None = None, ref: str = "A", alias: str = "",
              **settings) -> dict:
    m = {"id": "1", "type": kind, "field": field}
    if settings:
        m["settings"] = settings
    return _es(query, [m], aggs if aggs is not None else [hist()], ref, alias)


def es_raw(query: str, size: int = 100) -> dict:
    return _es(query, [{"id": "1", "type": "raw_data", "settings": {"size": str(size)}}], [])


def es_logs(query: str, limit: int = 200) -> dict:
    return _es(query, [{"id": "1", "type": "logs", "settings": {"limit": str(limit)}}], [])


SVC = 'service=~"${service:regex}"'
JOB = f'job="codeguardian",{SVC}'
REPO = "repository:${repository:lucene}"
SVC_ES = "service:${service:lucene}"
SCAN_DONE = f'event:"scan.finished" AND NOT resumed:true AND {REPO}'


def ratio(num: str, den: str) -> str:
    """num / den that reads 0, not 'No data', when nothing happened."""
    return f"({num} or vector(0)) / clamp_min(({den} or vector(0)), 1)"


# -------------------------------------------------------------------- panels
def panel(kind: str, title: str, targets: list, w: int, h: int, *, desc: str = "", unit: str = "",
          thresholds: dict | None = None, options: dict | None = None, overrides: list | None = None,
          transformations: list | None = None, datasource: dict | None = None, decimals: int | None = None,
          mappings: list | None = None, no_value: str = "", custom: dict | None = None, links: list | None = None):
    defaults: dict = {"color": {"mode": "thresholds" if thresholds else "palette-classic"}}
    if thresholds:
        defaults["thresholds"] = thresholds
    if unit:
        defaults["unit"] = unit
    if decimals is not None:
        defaults["decimals"] = decimals
    if mappings:
        defaults["mappings"] = mappings
    if no_value:
        defaults["noValue"] = no_value
    if custom:
        defaults["custom"] = custom
    if links:
        defaults["links"] = links
    ds = datasource or (targets[0]["datasource"] if len({t["datasource"]["uid"] for t in targets}) == 1 else MIXED)
    return {"type": kind, "title": title, "description": desc, "datasource": ds, "targets": targets,
            "fieldConfig": {"defaults": defaults, "overrides": overrides or []}, "options": options or {},
            "transformations": transformations or [], "_size": (w, h)}


def stat(title, targets, *, unit="", thresholds=None, desc="", w=6, h=4, decimals=None, reduce="lastNotNull",
         no_value="0", text_mode="value_and_name"):
    return panel("stat", title, targets, w, h, desc=desc, unit=unit, thresholds=thresholds or NEUTRAL,
                 decimals=decimals, no_value=no_value, options={
                     "reduceOptions": {"calcs": [reduce], "fields": "", "values": False},
                     "colorMode": "background" if thresholds else "value", "graphMode": "none",
                     "textMode": text_mode if len(targets) > 1 else "value", "justifyMode": "center"})


def series(title, targets, *, unit="", desc="", w=12, h=8, bars=False, stack=False, thresholds=None,
           decimals=None, no_value=""):
    custom = {"drawStyle": "bars" if bars else "line", "fillOpacity": 70 if bars else 12, "lineWidth": 2,
              "showPoints": "auto", "spanNulls": True, "stacking": {"mode": "normal" if stack else "none"},
              "thresholdsStyle": {"mode": "line" if thresholds else "off"}}
    p = panel("timeseries", title, targets, w, h, desc=desc, unit=unit, thresholds=thresholds, custom=custom,
                 decimals=decimals, no_value=no_value,
                 options={"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                          "tooltip": {"mode": "multi", "sort": "desc"}})
    if unit == "percentunit":
        p["fieldConfig"]["defaults"].update({"min": 0, "max": 1})
    return p


def bars(title, targets, *, unit="", desc="", w=12, h=8, thresholds=None, decimals=None, no_value="",
         orientation="horizontal"):
    return panel("bargauge", title, targets, w, h, desc=desc, unit=unit, thresholds=thresholds or NEUTRAL,
                 decimals=decimals, no_value=no_value, options={
                     "orientation": orientation, "displayMode": "gradient", "showUnfilled": True,
                     "valueMode": "color", "namePlacement": "left", "sizing": "auto",
                     "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}})


def barchart(title, targets, x_field, *, desc="", w=12, h=8, unit="", no_value="", stack=False):
    return panel("barchart", title, targets, w, h, desc=desc, unit=unit, no_value=no_value, custom={
        "fillOpacity": 80, "lineWidth": 1}, options={
        "xField": x_field, "orientation": "horizontal", "showValue": "always", "barWidth": 0.7,
        "stacking": "normal" if stack else "none", "legend": {"showLegend": True, "displayMode": "list",
                                                              "placement": "bottom"},
        "tooltip": {"mode": "single"}})


def table(title, targets, *, desc="", w=24, h=8, columns: list[str] | None = None, rename: dict | None = None,
          overrides=None, merge=False, no_value="", sort: str | None = None):
    tx: list = []
    if merge:
        tx.append({"id": "merge", "options": {}})
    if columns:
        tx.append({"id": "organize", "options": {
            "includeByName": {c: True for c in columns},
            "indexByName": {c: i for i, c in enumerate(columns)},
            "renameByName": rename or {}}})
    elif rename:
        tx.append({"id": "organize", "options": {"renameByName": rename, "excludeByName": {"Time": True}}})
    opts = {"showHeader": True, "cellHeight": "sm", "footer": {"show": False}}
    if sort:
        opts["sortBy"] = [{"displayName": sort, "desc": True}]
    return panel("table", title, targets, w, h, desc=desc, overrides=overrides, transformations=tx,
                 no_value=no_value, options=opts, custom={"align": "auto", "cellOptions": {"type": "auto"},
                                                          "inspect": True})


def logs(title, query, *, desc="", w=24, h=12):
    return panel("logs", title, [es_logs(query)], w, h, desc=desc, options={
        "showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True,
        "dedupStrategy": "none", "prettifyLogMessage": False, "showLabels": False, "showCommonLabels": False})


def text(content: str, w=24, h=3):
    return panel("text", "", [], w, h, datasource={"type": "grafana", "uid": "grafana"},
                 options={"mode": "markdown", "content": content})


def scan_links(field: str = "scan_id") -> list:
    """Data links from a scan id to its end-to-end trace (Phase 16 step 4) and its logs."""
    return [{"matcher": {"id": "byName", "options": field}, "properties": [
        {"id": "links", "value": [
            {"title": "End-to-end trace (console)", "url": "${console_url}/#/scans/${__value.raw}/trace",
             "targetBlank": True},
            {"title": "All logs of this scan (Grafana)",
             "url": "/d/cg-errors-logs/errors-and-logs?var-scan_id=${__value.raw}&${__url_time_range}"},
            {"title": "All logs of this scan (Kibana)", "targetBlank": True,
             "url": "${kibana_url}/app/discover#/view/cg-scan-timeline?_g=(time:(from:now-7d,to:now))"
                    "&_a=(query:(language:kuery,query:'scan_id:\"${__value.raw}\"'))"},
        ]}]}]


# ------------------------------------------------------------- health strip
def health_strip() -> list:
    """The four numbers that answer 'is it healthy?', identical on every dashboard."""
    r = "[$__range]"
    return [
        stat("Scan failure rate", [prom(ratio(f'sum(increase(cg_scans_total{{status!="ok"}}{r}))',
                                              f"sum(increase(cg_scans_total{r}))"), instant=True)],
             unit="percentunit", decimals=1, thresholds=steps(0.05, 0.10),
             desc="Failed or timed-out scans / all scans in the time range. SLO: 95% complete without error."),
        stat("p95 scan duration", [prom(f"histogram_quantile(0.95, sum by (le) (increase(cg_scan_duration_ms_bucket{r})))",
                                        instant=True)],
             unit="ms", thresholds=steps(120_000, 300_000), no_value="no scans",
             desc="95th percentile end-to-end scan time. Amber at 2 minutes, red at the 5-minute PR target."),
        stat("PR block rate", [prom(ratio(f'sum(increase(cg_pr_decisions_total{{decision=~"block|fail_closed"}}{r}))',
                                          f"sum(increase(cg_pr_decisions_total{r}))"), instant=True)],
             unit="percentunit", decimals=1, thresholds=steps(0.30, 0.60),
             desc="Blocked or failed-closed pull requests / all gate decisions."),
        stat("Tokens per scan", [prom(ratio(f"sum(increase(cg_llm_tokens_total{r}))",
                                            f"sum(increase(cg_scans_total{r}))"), instant=True)],
             unit="short", decimals=0, thresholds=steps(100_000, 300_000),
             desc="Model tokens / finished scans. Red well before the per-scan budget."),
    ]


# -------------------------------------------------------------- dashboards
def platform_health() -> list:
    r, ri = "[$__range]", "[$__rate_interval]"
    return health_strip() + [
        stat("Services up", [prom(f"sum(up{{{JOB}}}) / count(up{{{JOB}}})", instant=True)], unit="percentunit",
             thresholds=steps(1, 0.99, high_is_good=True), w=6,
             desc="Containers answering the Prometheus scrape (liveness)."),
        stat("Orchestrator availability", [prom(f'avg(avg_over_time(up{{job="codeguardian",service="orchestrator"}}{r}))',
                                                instant=True)], unit="percentunit", decimals=2,
             thresholds=steps(0.999, 0.99, high_is_good=True), w=6,
             desc="Share of successful health checks in the time range. SLO: 99% or higher."),
        stat("Restarts in range", [prom(f"sum(changes(process_start_time_seconds{{{JOB}}}{r}))", instant=True)],
             thresholds=steps(1, 4), decimals=0, w=6, desc="Container restarts. Alert: more than 3 in 15 minutes."),
        stat("HTTP 5xx in range", [prom(f'sum(increase(cg_http_requests_total{{{SVC},status=~"5.."}}{r})) or vector(0)',
                                        instant=True)], thresholds=steps(1, 10), decimals=0, w=6),
        panel("state-timeline", "Service health (scrape)", [prom(f"up{{{JOB}}}", "{{service}}")], 24, 7,
              thresholds=steps(1, 0.5, high_is_good=True), mappings=[
                  {"type": "value", "options": {"1": {"text": "Up", "color": GREEN}, "0": {"text": "Down", "color": RED}}}],
              options={"showValue": "never", "mergeValues": True, "rowHeight": 0.8, "legend": {"showLegend": False}}),
        table("Replicas, restarts, CPU and memory per container", [
            prom(f"count by (service) (up{{{JOB}}} == 1)", instant=True, fmt="table", ref="A"),
            prom(f"changes(process_start_time_seconds{{{JOB}}}{r})", instant=True, fmt="table", ref="B"),
            prom(f"sum by (service) (rate(process_cpu_seconds_total{{{JOB}}}[5m]))", instant=True, fmt="table", ref="C"),
            prom(f"sum by (service) (process_resident_memory_bytes{{{JOB}}})", instant=True, fmt="table", ref="D"),
        ], merge=True, columns=["service", "Value #A", "Value #B", "Value #C", "Value #D"],
            rename={"Value #A": "Replicas", "Value #B": "Restarts", "Value #C": "CPU (cores)", "Value #D": "Memory"},
            overrides=[
                {"matcher": {"id": "byName", "options": "Memory"}, "properties": [{"id": "unit", "value": "bytes"}]},
                {"matcher": {"id": "byName", "options": "CPU (cores)"}, "properties": [{"id": "decimals", "value": 3}]},
                {"matcher": {"id": "byName", "options": "Restarts"}, "properties": [
                    {"id": "thresholds", "value": steps(1, 4)},
                    {"id": "color", "value": {"mode": "thresholds"}},
                    {"id": "custom.cellOptions", "value": {"type": "color-background"}}]}],
            h=10, w=12),
        series("CPU per service", [prom(f"sum by (service) (rate(process_cpu_seconds_total{{{JOB}}}{ri}))",
                                        "{{service}}")], unit="short", w=12, h=10, decimals=3),
        series("Memory per service", [prom(f"sum by (service) (process_resident_memory_bytes{{{JOB}}})", "{{service}}")],
               unit="bytes", w=12),
        series("Request rate per service", [prom(f"sum by (service) (rate(cg_http_requests_total{{{SVC}}}{ri}))",
                                                 "{{service}}")], unit="reqps", w=12,
               desc="Requests served by each container, health probes excluded."),
        series("Failure rate per service (HTTP 5xx)", [prom(
            f'(sum by (service) (rate(cg_http_requests_total{{{SVC},status=~"5.."}}{ri})) '
            f"or sum by (service) (rate(cg_http_requests_total{{{SVC}}}{ri})) * 0) "
            f"/ clamp_min(sum by (service) (rate(cg_http_requests_total{{{SVC}}}{ri})), 1e-9)", "{{service}}")],
            unit="percentunit", w=12, thresholds=steps(0.05, 0.10), desc="Alert: above 5% for 5 minutes."),
        bars("Orchestrator ingress status codes", [prom(
            'sum by (status) (increase(cg_http_requests_total{service="orchestrator"}[$__range]))', "HTTP {{status}}",
            instant=True)], decimals=0, w=12, h=8),
        table("Application map: who calls whom", [
            prom(f"sum by (service, kind, target) (increase(cg_dependency_calls_total{{{SVC}}}{r})) > 0",
                 instant=True, fmt="table", ref="A"),
            prom(f'sum by (service, kind, target) (increase(cg_dependency_calls_total{{{SVC},status="error"}}{r})) '
                 f"or sum by (service, kind, target) (increase(cg_dependency_calls_total{{{SVC}}}{r})) * 0",
                 instant=True, fmt="table", ref="B"),
        ], merge=True, columns=["service", "kind", "target", "Value #A", "Value #B"],
            rename={"service": "Caller", "kind": "Protocol", "target": "Callee", "Value #A": "Calls",
                    "Value #B": "Failed calls"},
            overrides=[{"matcher": {"id": "byName", "options": "Failed calls"}, "properties": [
                {"id": "thresholds", "value": steps(1, 5)},
                {"id": "color", "value": {"mode": "thresholds"}},
                    {"id": "custom.cellOptions", "value": {"type": "color-background"}}]},
                {"matcher": {"id": "byType", "options": "number"}, "properties": [{"id": "decimals", "value": 0}]}],
            sort="Calls", w=12, h=8,
            desc="Every A2A and MCP hop in the time range. The per-scan trace is on the console (Errors and Logs links)."),
        table("Active alerts (Prometheus rules)", [prom('ALERTS{alertstate="firing"}', instant=True, fmt="table")],
              columns=["alertname", "severity", "service", "alertstate"], no_value="No alerts firing", w=24, h=5),
    ]


def agent_performance() -> list:
    r = "[$__range]"
    return health_strip() + [
        series("Scans per hour by mode and status", [prom(
            "sum by (mode, status) (increase(cg_scans_total[1h]))", "{{mode}} · {{status}}")], bars=True, stack=True,
            decimals=0, w=12),
        bars("Scan duration p50 and p95 by mode", [
            prom(f"histogram_quantile(0.50, sum by (le, mode) (increase(cg_scan_duration_ms_bucket{r})))",
                 "{{mode}} p50", instant=True, ref="A"),
            prom(f"histogram_quantile(0.95, sum by (le, mode) (increase(cg_scan_duration_ms_bucket{r})))",
                 "{{mode}} p95", instant=True, ref="B")], unit="ms", thresholds=steps(120_000, 300_000), w=12),
        bars("Slowest steps by agent (p95)", [prom(
            f"topk(12, histogram_quantile(0.95, sum by (agent, step, le) (increase(cg_step_duration_ms_bucket{r}))) > 0)",
            "{{agent}} · {{step}}", instant=True)], unit="ms", thresholds=steps(60_000, 180_000), w=12, h=10),
        bars("Tool-call success rate by tool", [prom(
            f'sum by (tool) (increase(cg_tool_calls_total{{status="ok"}}{r})) '
            f"/ (sum by (tool) (increase(cg_tool_calls_total{r})) > 0)", "{{tool}}", instant=True)],
            unit="percentunit", thresholds=steps(0.99, 0.90, high_is_good=True), decimals=1, w=12, h=10),
        stat("Tool calls succeeding", [prom(ratio(f'sum(increase(cg_tool_calls_total{{status="ok"}}{r}))',
                                                  f"sum(increase(cg_tool_calls_total{r}))"), instant=True)],
             unit="percentunit", decimals=1, thresholds=steps(0.99, 0.95, high_is_good=True)),
        stat("Validator rejection rate", [prom(ratio(f"sum(increase(cg_validator_rejected_total{r}))",
                                                     f"sum(increase(cg_validator_checked_total{r}))"), instant=True)],
             unit="percentunit", decimals=1, thresholds=NEUTRAL,
             desc="Candidate findings the Code Validation Agent rejected: the false-positive filter at work."),
        stat("Report rebuilds", [prom(f'sum(increase(cg_report_validation_total{{result="defects"}}{r})) or vector(0)',
                                      instant=True)], decimals=0, thresholds=steps(1, 5),
             desc="Reports sent back by the Report Validation Agent (loop count)."),
        stat("Timeouts", [prom(f'sum(increase(cg_scans_total{{status="timeout"}}{r})) or vector(0)', instant=True)],
             decimals=0, thresholds=steps(1, 3), desc="Scans that hit SCAN_TIMEOUT_SECONDS and failed closed."),
        bars("Rejections by reason", [prom(f"sum by (reason) (increase(cg_validator_rejected_total{r}))", "{{reason}}",
                                           instant=True)], decimals=0, w=8),
        bars("Retries by component and error", [prom(
            f"sum by (component, error_code) (increase(cg_retries_total{r}))", "{{component}} · {{error_code}}",
            instant=True)], decimals=0, thresholds=steps(1, 10), w=8),
        bars("Report validation results", [prom(f"sum by (result) (increase(cg_report_validation_total{r}))",
                                                "{{result}}", instant=True)], decimals=0, w=8),
        series("Agent call latency p95 (A2A)", [prom(
            'histogram_quantile(0.95, sum by (le, name) (rate(codeguardian_operation_seconds_bucket{kind="a2a"}[15m])))',
            "{{name}}")], unit="s", w=24),
    ]


def llm_usage() -> list:
    r = "[$__range]"
    return health_strip() + [
        bars("Tokens by deployment and agent", [prom(
            f"sum by (deployment, agent, kind) (increase(cg_llm_tokens_total{r})) > 0",
            "{{deployment}} · {{agent}} · {{kind}}", instant=True)], decimals=0, w=12, h=9,
            no_value="No model calls (offline mode)"),
        series("Tokens per minute by agent", [prom(
            "sum by (agent) (rate(cg_llm_tokens_total[$__rate_interval])) * 60", "{{agent}}")], w=12, h=9),
        stat("Estimated cost per scan", [prom(ratio(f"sum(increase(cg_llm_cost_total{r}))",
                                                    f"sum(increase(cg_scans_total{r}))"), instant=True)],
             unit="currencyUSD", decimals=4, thresholds=NEUTRAL,
             desc="Set TOKEN_PRICE_IN_PER_M and TOKEN_PRICE_OUT_PER_M from your price sheet; 0 means not set."),
        stat("Estimated cost in range", [prom(f"sum(increase(cg_llm_cost_total{r})) or vector(0)", instant=True)],
             unit="currencyUSD", decimals=4, thresholds=NEUTRAL),
        stat("Model calls failing (429, timeout, filter)", [prom(ratio(
            f"sum(increase(cg_llm_errors_total{r}))", f"sum(increase(cg_llm_latency_ms_count{r}))"), instant=True)],
            unit="percentunit", decimals=1, thresholds=steps(0.01, 0.10),
            desc="Alert: 429 rate above 10% for 10 minutes."),
        stat("Daily tokens vs budget", [prom(
            'sum(increase(cg_llm_tokens_total[1d])) / max(cg_budget{kind="tokens_per_day"})', instant=True)],
            unit="percentunit", decimals=1, thresholds=steps(0.8, 1.0),
            desc="Tokens in the last 24 hours as a share of DAILY_TOKEN_BUDGET."),
        series("Estimated cost per day", [prom("sum(increase(cg_llm_cost_total[1d]))", "cost")], unit="currencyUSD",
               bars=True, w=12, desc="Zero until TOKEN_PRICE_IN_PER_M and TOKEN_PRICE_OUT_PER_M are set."),
        series("Budget vs actual: tokens per day", [
            prom("sum(increase(cg_llm_tokens_total[1d]))", "tokens, last 24 h", ref="A"),
            prom('max(cg_budget{kind="tokens_per_day"})', "daily budget", ref="B")], w=12),
        bars("Model latency p50 and p95", [
            prom(f"histogram_quantile(0.50, sum by (le, deployment, agent) (increase(cg_llm_latency_ms_bucket{r})))",
                 "{{agent}} · {{deployment}} p50", instant=True, ref="A"),
            prom(f"histogram_quantile(0.95, sum by (le, deployment, agent) (increase(cg_llm_latency_ms_bucket{r})))",
                 "{{agent}} · {{deployment}} p95", instant=True, ref="B")], unit="ms",
            thresholds=steps(20_000, 60_000), w=12, h=10, no_value="No model calls (offline mode)"),
        bars("Model errors by code (rate)", [prom(
            f"sum by (code) (increase(cg_llm_errors_total{r})) / scalar(clamp_min(sum(increase(cg_llm_latency_ms_count{r})), 1))",
            "{{code}}", instant=True)], unit="percentunit", decimals=1, thresholds=steps(0.01, 0.10), w=12, h=10),
        stat("RAG latency p95", [prom(
            f"histogram_quantile(0.95, sum by (le) (increase(cg_rag_latency_ms_bucket{r})))", instant=True)],
            unit="ms", thresholds=steps(1000, 3000), no_value="no retrievals"),
        stat("RAG empty-result rate", [prom(ratio(f"sum(increase(cg_rag_empty_total{r}))",
                                                  f"sum(increase(cg_rag_latency_ms_count{r}))"), instant=True)],
             unit="percentunit", decimals=1, thresholds=steps(0.05, 0.20)),
        stat("Largest scan vs per-scan budget", [
            es_metric(SCAN_DONE, "max", "tokens", ref="A", alias="largest scan"),
            prom('max(cg_budget{kind="tokens_per_scan"})', "per-scan budget", instant=True, ref="B")],
            reduce="max", decimals=0, thresholds=NEUTRAL, text_mode="value_and_name",
            desc="A = most tokens used by one scan (Elasticsearch), B = MAX_TOKENS_PER_SCAN."),
        stat("Retrievals in range", [prom(f"sum(increase(cg_rag_latency_ms_count{r})) or vector(0)", instant=True)],
             decimals=0, thresholds=NEUTRAL),
        barchart("Average tokens per scan by repository", [es_metric(
            SCAN_DONE, "avg", "tokens", aggs=[terms("repository", 10, order_by="1")])], "repository", w=24, h=7),
    ]


def pr_gate() -> list:
    r = "[$__range]"
    pr_done = f"{SCAN_DONE} AND mode:pr"
    return health_strip() + [
        stat("PRs scanned", [es_count(pr_done)], reduce="sum", decimals=0, thresholds=NEUTRAL),
        stat("Time to decision p50", [prom(
            f"histogram_quantile(0.50, sum by (le) (increase(cg_pr_time_to_decision_ms_bucket{r})))", instant=True)],
            unit="ms", thresholds=steps(120_000, 300_000), no_value="no PRs"),
        stat("Time to decision p95", [prom(
            f"histogram_quantile(0.95, sum by (le) (increase(cg_pr_time_to_decision_ms_bucket{r})))", instant=True)],
            unit="ms", thresholds=steps(120_000, 300_000), no_value="no PRs",
            desc="SLO: 95% of PR decisions within 5 minutes."),
        stat("False-positive feedback rate", [prom(ratio(
            f'sum(increase(cg_feedback_total{{type="false_positive"}}{r}))', f"sum(increase(cg_findings_total{r}))"),
            instant=True)], unit="percentunit", decimals=1, thresholds=steps(0.10, 0.20),
            desc="Findings marked false positive by developers / findings reported."),
        barchart("Gate decisions", [es_count(f'event:"pr.decision" AND {REPO}', aggs=[terms("decision", 10)])],
                 "decision", w=8, desc="approve, warn (approve with warnings), block, override, fail_closed"),
        series("Decisions over time", [es_count(f'event:"pr.decision" AND {REPO}', aggs=[
            terms("decision", 10), hist()])], bars=True, stack=True, w=16, decimals=0),
        barchart("Findings by severity", [es_count(f'event:"finding.reported" AND {REPO}', aggs=[
            terms("severity", 4)])], "severity", w=8),
        barchart("Findings by category", [es_count(f'event:"finding.reported" AND {REPO}', aggs=[
            terms("category", 4)])], "category", w=8),
        stat("New, existing and fixed findings", [
            es_metric(f"{SCAN_DONE} AND mode:full", "sum", "new_findings", ref="A", alias="New"),
            es_metric(f"{SCAN_DONE} AND mode:full", "sum", "existing_findings", ref="B", alias="Existing"),
            es_metric(f"{SCAN_DONE} AND mode:full", "sum", "fixed_findings", ref="C", alias="Fixed")],
            reduce="sum", decimals=0, w=8, h=8, thresholds=NEUTRAL,
            desc="Change since the previous full scan of the same repository."),
        table("Top vulnerable files", [es_count(f'event:"finding.reported" AND category:vulnerability AND {REPO}',
                                                aggs=[terms("file_path", 10)])],
              rename={"file_path": "File", "Count": "Vulnerabilities"}, w=12, h=9, sort="Vulnerabilities"),
        barchart("Developer feedback by type", [es_count(f'event:"feedback.recorded" AND {REPO}', aggs=[
            terms("feedback_type", 4)])], "feedback_type", w=12, h=9, no_value="No feedback recorded yet"),
        table("Overrides with reason", [es_raw(f'event:"pr.override" AND {REPO}', 50)],
              columns=["@timestamp", "repository", "pr_number", "reason", "blocked_by", "scan_id"],
              rename={"@timestamp": "When", "pr_number": "PR", "blocked_by": "Blocking reasons",
                      "scan_id": "Scan"}, overrides=scan_links("Scan"), no_value="No overrides in this period",
              desc="Who approved stays in the Cosmos DB audit record; telemetry keeps the reason only."),
    ]


def errors_logs() -> list:
    r = "[$__range]"
    failed = f'event:"scan.finished" AND status:(failed OR timeout) AND {REPO}'
    return health_strip() + [
        text("**What failed in the last hour, why, and for which repository?** Set the time picker to *Last 1 hour*, "
             "read *Failed scans* (repository, step, error code, message), then click a scan id for its end-to-end "
             "trace or all of its logs. Error codes are listed in `monitoring/error_catalogue.md`.", h=2),
        table("Failed scans", [es_raw(failed, 100)],
              columns=["@timestamp", "scan_id", "repository", "mode", "failed_step", "error_code", "error"],
              rename={"@timestamp": "When", "scan_id": "Scan", "failed_step": "Failed step", "error_code": "Error code"},
              overrides=scan_links("Scan"), no_value="No failed scans in this period", h=8),
        barchart("Errors by code", [es_count(f'_exists_:error_code AND NOT error_code:"" AND {SVC_ES}', aggs=[
            terms("error_code", 15)])], "error_code", w=8, h=9, no_value="No errors in this period"),
        barchart("Errors by service", [es_count(f'level:(ERROR OR CRITICAL OR WARNING) AND {SVC_ES}', aggs=[
            terms("service", 15)])], "service", w=8, h=9, no_value="No errors in this period"),
        table("Top exceptions", [es_count(f"_exists_:exception_type AND {SVC_ES}", aggs=[
            terms("exception_type", 10), terms("service", 5, id_="3")])],
              rename={"exception_type": "Exception", "service": "Service", "Count": "Occurrences"},
              w=8, h=9, no_value="No exceptions in this period", sort="Occurrences"),
        series("Log volume by level", [es_count(SVC_ES, aggs=[terms("level", 5), hist()])], bars=True, stack=True,
               w=12, h=7, decimals=0),
        series("Webhook deliveries by outcome", [prom(
            'sum by (outcome) (increase(cg_webhook_events_total[$__rate_interval]))', "{{outcome}}")],
            bars=True, stack=True, w=8, h=7, decimals=0),
        stat("Bad webhook signatures", [prom(
            f'sum(increase(cg_webhook_events_total{{outcome="bad_signature"}}{r})) or vector(0)', instant=True)],
            decimals=0, thresholds=steps(1, 5), w=4, h=7, desc="Alert: more than 5 in 10 minutes (security event)."),
        logs("Recent ERROR and CRITICAL logs", f"level:(ERROR OR CRITICAL) AND {SVC_ES}", h=10),
        logs("Log search by scan id (pick or type a scan id above)", f"scan_id:${{scan_id:lucene}} AND {SVC_ES}", h=14),
    ]


DASHBOARDS = [
    ("cg-platform-health", "1. Platform Health", "Engineers on call: is every container up and serving?",
     platform_health),
    ("cg-agent-performance", "2. Agent Performance", "Engineers and trainers: how fast and how reliable are the agents?",
     agent_performance),
    ("cg-llm-usage-cost", "3. LLM Usage and Cost", "Tech lead and finance: tokens, latency, errors and budget.",
     llm_usage),
    ("cg-pr-gate-quality", "4. PR Gate and Quality", "Tech lead and managers: what the gate decides and why.", pr_gate),
    ("cg-errors-logs", "5. Errors and Logs", "Everyone debugging: what failed, why, and where.", errors_logs),
]


# ---------------------------------------------------------------- assembly
def variables(uid: str) -> list:
    out = [
        {"type": "query", "name": "service", "label": "Service", "datasource": PROM,
         "query": {"query": 'label_values(up{job="codeguardian"}, service)', "refId": "service"},
         "definition": 'label_values(up{job="codeguardian"}, service)', "includeAll": True, "multi": True,
         "current": {"text": ["All"], "value": ["$__all"]}, "refresh": 2, "sort": 1},
        {"type": "query", "name": "repository", "label": "Repository", "datasource": ES,
         "query": '{"find": "terms", "field": "repository", "query": "event:\\"scan.finished\\""}',
         "definition": '{"find": "terms", "field": "repository"}', "includeAll": True, "multi": True,
         "current": {"text": ["All"], "value": ["$__all"]}, "refresh": 2, "sort": 1},
        {"type": "constant", "name": "console_url", "query": CONSOLE, "hide": 2},
        {"type": "constant", "name": "kibana_url", "query": KIBANA_URL, "hide": 2},
    ]
    if uid == "cg-errors-logs":
        out.insert(2, {"type": "query", "name": "scan_id", "label": "Scan id", "datasource": ES,
                       "query": '{"find": "terms", "field": "scan_id", "query": "event:\\"scan.finished\\"", "size": 200}',
                       "definition": '{"find": "terms", "field": "scan_id"}', "includeAll": True, "allValue": "*",
                       "multi": False, "current": {"text": "All", "value": "$__all"}, "refresh": 2, "sort": 2})
    return out


def layout(panels: list) -> list:
    x = y = row_h = 0
    for i, p in enumerate(panels, 1):
        w, h = p.pop("_size")
        if x + w > 24:
            x, y, row_h = 0, y + row_h, 0
        p["gridPos"] = {"x": x, "y": y, "w": w, "h": h}
        p["id"] = i
        x, row_h = x + w, max(row_h, h)
    return panels


def dashboard(uid: str, title: str, desc: str, build) -> dict:
    return {
        "uid": uid, "title": title, "description": desc, "tags": [TAG], "editable": True, "graphTooltip": 1,
        "schemaVersion": 41, "version": 1, "timezone": "browser", "refresh": "30s",
        "time": {"from": "now-24h", "to": "now"}, "timepicker": {},
        "templating": {"list": variables(uid)},
        "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                                  "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)",
                                  "name": "Annotations & Alerts", "type": "dashboard"}]},
        "links": [
            {"type": "dashboards", "tags": [TAG], "asDropdown": False, "includeVars": True, "keepTime": True,
             "title": "Dashboards"},
            {"type": "link", "title": "Kibana logs", "url": f"{KIBANA_URL}/app/dashboards#/view/cg-logs-dashboard",
             "targetBlank": True, "icon": "doc"},
            {"type": "link", "title": "Console", "url": CONSOLE, "targetBlank": True, "icon": "external link"},
        ],
        "panels": layout(build()),
    }


# ------------------------------------------------------------------ Kibana
def kibana_objects() -> list[dict]:
    view = {"type": "index-pattern", "id": "codeguardian-logs", "attributes": {
        "title": "codeguardian-logs-*", "name": "CodeGuardian logs", "timeFieldName": "@timestamp"}}

    def search(id_: str, title: str, query: str, columns: list[str], asc: bool = False) -> dict:
        src = {"query": {"query": query, "language": "kuery"}, "filter": [],
               "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}
        return {"type": "search", "id": id_, "attributes": {
            "title": title, "description": "", "columns": columns, "sort": [["@timestamp", "asc" if asc else "desc"]],
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(src)}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern",
                            "id": "codeguardian-logs"}]}

    searches = [
        search("cg-failed-scans", "CodeGuardian: failed scans",
               'event:"scan.finished" and status:(failed or timeout)',
               ["repository", "mode", "scan_id", "failed_step", "error_code", "error"]),
        search("cg-errors", "CodeGuardian: errors and critical logs", "level:(ERROR or CRITICAL)",
               ["service", "event", "error_code", "scan_id", "msg"]),
        search("cg-webhook", "CodeGuardian: webhook deliveries not accepted",
               'event:"webhook.received" and not outcome:accepted',
               ["outcome", "github_event", "delivery_id", "msg"]),
        search("cg-gate", "CodeGuardian: gate decisions and overrides", 'event:("pr.decision" or "pr.override")',
               ["repository", "pr_number", "decision", "blocking_findings", "reason"]),
        search("cg-calls", "CodeGuardian: model and tool calls", 'event:("llm.call" or "tool.call" or "a2a.call")',
               ["service", "event", "name", "target", "duration_ms", "status", "error_code"]),
        search("cg-scan-timeline", "CodeGuardian: one scan, every service (type scan_id:\"...\")", "scan_id:*",
               ["service", "event", "name", "duration_ms", "status", "msg"], asc=True),
    ]
    grid = [(0, 0, 24, 12), (0, 12, 24, 12), (0, 24, 12, 12), (12, 24, 12, 12), (0, 36, 24, 14), (0, 50, 24, 14)]
    panels = [{"type": "search", "panelIndex": str(i), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(i)},
               "embeddableConfig": {}, "panelRefName": f"panel_{i}"}
              for i, (x, y, w, h) in enumerate(grid)]
    dash = {"type": "dashboard", "id": "cg-logs-dashboard", "attributes": {
        "title": "CodeGuardian AI: logs and events", "description": "Errors and Logs (guide 7.6, dashboard 5) in Kibana",
        "panelsJSON": json.dumps(panels), "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
        "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"},
                                                                  "filter": []})}},
        "references": [{"name": f"panel_{i}", "type": "search", "id": s["id"]} for i, s in enumerate(searches)]}
    return [view, *searches, dash]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    for uid, title, desc, build in DASHBOARDS:
        (OUT / f"{uid}.json").write_text(json.dumps(dashboard(uid, title, desc, build), indent=2) + "\n", "utf-8")
    KIBANA.parent.mkdir(parents=True, exist_ok=True)
    KIBANA.write_text("".join(json.dumps(o) + "\n" for o in kibana_objects()), "utf-8")
    # Exported copy for a new environment (Phase 16 step 7).
    target = EXPORT / "grafana"
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(OUT, target / "dashboards")
    shutil.copytree(ROOT / "monitoring" / "grafana" / "provisioning", target / "provisioning")
    shutil.copytree(ROOT / "monitoring" / "elk", EXPORT / "elk", dirs_exist_ok=True)
    print(f"{len(DASHBOARDS)} Grafana dashboards, {len(kibana_objects())} Kibana objects -> {OUT}, {EXPORT}")


if __name__ == "__main__":
    main()
