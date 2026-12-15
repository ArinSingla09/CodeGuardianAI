"""Observability: Application Insights through OpenTelemetry (Phase 13).

``configure_telemetry`` is a no-op when APPLICATIONINSIGHTS_CONNECTION_STRING is
empty. Custom metrics recorded: scan duration, tokens used, tool calls, findings
by severity, gate decisions and validator rejections. FastAPI/httpx
instrumentation propagates W3C trace context, so one scan is one distributed
trace across Orchestrator -> agents -> MCP servers.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

from common.config import get_settings
from common.logging import get_logger

logger = get_logger("telemetry")
_configured = False


def configure_telemetry(service_name: str) -> None:
    global _configured
    if _configured:
        return
    _configured = True
    conn = get_settings().appinsights_connection_string
    if not conn:
        return
    try:
        import os

        os.environ.setdefault("OTEL_SERVICE_NAME", service_name)
        from azure.monitor.opentelemetry import configure_azure_monitor

        configure_azure_monitor(connection_string=conn)
        logger.info("Application Insights telemetry enabled")
    except Exception as exc:  # pragma: no cover
        logger.warning(f"telemetry disabled: {exc}")


def instrument_app(app: Any, service_name: str) -> None:
    configure_telemetry(service_name)
    if not get_settings().appinsights_connection_string:
        return
    try:  # pragma: no cover
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

        FastAPIInstrumentor.instrument_app(app)
        HTTPXClientInstrumentor().instrument()
    except Exception as exc:  # pragma: no cover
        logger.warning(f"instrumentation unavailable: {exc}")


class _NoopInstrument:
    def add(self, *a, **k):
        pass

    def record(self, *a, **k):
        pass


@lru_cache
def _meter():
    try:
        from opentelemetry import metrics

        return metrics.get_meter("codeguardian")
    except Exception:  # pragma: no cover
        return None


@lru_cache
def instrument(name: str, kind: str = "counter", unit: str = "1"):
    m = _meter()
    if m is None:
        return _NoopInstrument()
    if kind == "histogram":
        return m.create_histogram(name, unit=unit)
    return m.create_counter(name, unit=unit)


def record_scan_metrics(run: dict[str, Any]) -> None:
    attrs = {"mode": run.get("mode", "full"), "repository": run.get("repository", "")}
    instrument("codeguardian.scan.duration", "histogram", "s").record(run.get("duration_seconds", 0), attrs)
    instrument("codeguardian.tokens.used").add(run.get("tokens", {}).get("total_tokens", 0), attrs)
    instrument("codeguardian.tool.calls").add(run.get("tool_calls", 0), attrs)
    instrument("codeguardian.validator.rejections").add(run.get("rejected_count", 0), attrs)
    for sev, n in (run.get("severity_counts") or {}).items():
        instrument("codeguardian.findings").add(n, {**attrs, "severity": sev})
    if run.get("decision"):
        instrument("codeguardian.gate.decisions").add(1, {**attrs, "decision": run["decision"]})
    # also emit as a structured log line -> queryable in Log Analytics (see infra/observability)
    logger.info("scan_metrics", extra={"data": {"event": "scan_metrics", **{k: v for k, v in run.items() if k in (
        "id", "mode", "repository", "status", "duration_seconds", "tokens", "tool_calls", "rejected_count",
        "severity_counts", "decision", "candidate_count", "validated_count")}}})
