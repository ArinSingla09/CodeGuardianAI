"""Correlation ids and spans.

Every hop (A2A task, MCP tool call, LLM call) records a span under one scan_id.
Agents return their spans inside the A2A artifact, so only the orchestrator needs
write access to the trace store. The same spans go to Application Insights through
OpenTelemetry when it is configured.
"""
from __future__ import annotations

import logging
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar

from opentelemetry import trace

from common import monitoring

_scan: ContextVar[str] = ContextVar("scan_id", default="")
_spans: ContextVar[list | None] = ContextVar("spans", default=None)
_parent: ContextVar[str] = ContextVar("parent_span", default="")
_usage: ContextVar[dict | None] = ContextVar("usage", default=None)

_tracer = trace.get_tracer("codeguardian")
_log = logging.getLogger("codeguardian.span")
# Span kind -> log event name (structured log schema, guide section 7.4).
EVENTS = {"node": "workflow.node", "agent": "agent.step", "mcp": "tool.call", "a2a": "a2a.call",
          "llm": "llm.call", "rag": "rag.retrieve"}


def current_scan_id() -> str:
    return _scan.get()


def current_span_id() -> str:
    return _parent.get()


def begin(scan_id: str, parent: str = "") -> tuple[list, dict]:
    """Start collecting spans and token usage in the current context."""
    spans: list = []
    usage = {"input_tokens": 0, "output_tokens": 0, "llm_calls": 0, "tool_calls": 0}
    _scan.set(scan_id)
    _spans.set(spans)
    _parent.set(parent)
    _usage.set(usage)
    return spans, usage


def absorb(spans: list, usage: dict) -> None:
    """Merge spans and usage returned by another agent."""
    if (mine := _spans.get()) is not None:
        mine.extend(spans)
    if (u := _usage.get()) is not None:
        for k, v in usage.items():
            u[k] = u.get(k, 0) + v


def add_tokens(inp: int, out: int) -> None:
    from common.config import settings

    if (u := _usage.get()) is not None:
        u["input_tokens"] += inp
        u["output_tokens"] += out
        u["llm_calls"] += 1
    monitoring.add_tokens(inp, out, settings().SERVICE_NAME)


def tokens_so_far() -> int:
    u = _usage.get() or {}
    return u.get("input_tokens", 0) + u.get("output_tokens", 0)


@contextmanager
def span(name: str, kind: str, service: str, target: str = ""):
    sid = uuid.uuid4().hex[:12]
    rec = {
        "id": sid, "parent": _parent.get(), "scan_id": _scan.get(), "name": name, "kind": kind,
        "service": service, "target": target, "start": time.time(), "status": "ok", "error": "",
    }
    token = _parent.set(sid)
    if kind == "mcp" and (u := _usage.get()) is not None:
        u["tool_calls"] += 1
    failure: BaseException | None = None
    with _tracer.start_as_current_span(f"{kind}:{name}") as otel:
        otel.set_attribute("cg.scan_id", rec["scan_id"])
        otel.set_attribute("cg.target", target)
        try:
            yield rec
        except BaseException as e:
            failure = e
            rec["status"], rec["error"] = "error", f"{type(e).__name__}: {e}"[:300]
            raise
        finally:
            rec["duration_ms"] = round((time.time() - rec["start"]) * 1000, 1)
            monitoring.operations.labels(kind, name, rec["status"]).observe(rec["duration_ms"] / 1000)
            monitoring.on_span(kind, name, service, target, rec["status"], rec["duration_ms"], failure)
            _log_span(rec, kind, failure)
            _parent.reset(token)
            if (lst := _spans.get()) is not None:
                lst.append(rec)


def _log_span(rec: dict, kind: str, failure: BaseException | None) -> None:
    """One line per call: names, duration and outcome. Never prompts, code or arguments."""
    from common.errors import classify

    ctx = {"event": EVENTS.get(kind, f"{kind}.call"), "kind": kind, "name": rec["name"], "target": rec["target"],
           "duration_ms": rec["duration_ms"], "status": rec["status"], "span_id": rec["id"]}
    if kind in ("node", "agent"):
        ctx["step"] = rec["name"]
    if kind == "mcp":
        ctx["tool"] = rec["name"]
    if failure is not None and not isinstance(failure, GeneratorExit):
        ctx["error_code"] = classify(failure, kind)
        ctx["error"] = rec["error"]
        _log.warning("%s %s failed", kind, rec["name"], extra={"ctx": ctx})
    else:
        _log.info("%s %s %s", kind, rec["name"], rec["status"], extra={"ctx": ctx})
