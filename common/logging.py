"""Structured JSON logs (one object per line, queryable in Log Analytics) and
Application Insights wiring."""
from __future__ import annotations

import json
import logging
import os
import sys
import time

from common.config import settings
from common.masking import mask_log


class _Json(logging.Formatter):
    """Structured log schema (guide section 7.4). Context goes in extra={"ctx": {...}}."""

    def format(self, r: logging.LogRecord) -> str:
        from opentelemetry import trace

        from common.errors import classify
        from common.tracing import current_scan_id

        span = trace.get_current_span().get_span_context()
        out = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(r.created)) + f".{int(r.msecs):03d}Z",
            "level": r.levelname,
            "service": settings().SERVICE_NAME,
            "event": "log",
            "trace_id": format(span.trace_id, "032x") if span.is_valid else "",
            "scan_id": current_scan_id(),
            "logger": r.name,
            "msg": mask_log(r.getMessage()),
        }
        for k, v in (getattr(r, "ctx", None) or {}).items():
            out[k] = mask_log(v) if isinstance(v, str) else v
        if r.exc_info and r.exc_info[1] is not None:
            out["exception_type"] = type(r.exc_info[1]).__name__
            out.setdefault("error_code", classify(r.exc_info[1]))
            out["exception"] = mask_log(self.formatException(r.exc_info))[-4000:]
        elif r.levelno >= logging.ERROR:
            out.setdefault("error_code", _code(out["msg"]))
        return json.dumps(out, default=str)


def _code(text: str) -> str:
    from common.errors import classify_text

    return classify_text(text)


def event(logger: logging.Logger, name: str, msg: str = "", level: int = logging.INFO, **ctx) -> None:
    """A business event, e.g. scan.finished. Fields become searchable columns in Elasticsearch."""
    logger.log(level, msg or name, extra={"ctx": {"event": name, **ctx}})


_done = False


def setup_logging(service: str) -> logging.Logger:
    global _done
    settings().SERVICE_NAME = service
    if not _done:
        _done = True
        h = logging.StreamHandler(sys.stdout)
        h.setFormatter(_Json())
        logging.basicConfig(level=logging.INFO, handlers=[h], force=True)
        for noisy in ("httpx", "httpx2", "azure", "mcp", "a2a", "uvicorn.access", "opentelemetry",
                      "agent_framework"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        if conn := settings().APPLICATIONINSIGHTS_CONNECTION_STRING:
            os.environ.setdefault("OTEL_SERVICE_NAME", service)
            from azure.monitor.opentelemetry import configure_azure_monitor

            configure_azure_monitor(connection_string=conn, logger_name="codeguardian")
        else:  # no exporter, but real trace ids, so log lines of one request can be joined
            from opentelemetry import trace
            from opentelemetry.sdk.trace import TracerProvider

            trace.set_tracer_provider(TracerProvider())
        from common.monitoring import serve

        serve(service)
    return logging.getLogger(f"codeguardian.{service}")
