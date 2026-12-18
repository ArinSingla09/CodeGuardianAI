"""Error taxonomy (guide section 7.9). One code per failure, so dashboards can group errors.

Codes are derived from the exception type, the kind of call that failed, or the error text a
workflow node recorded. Nothing here raises; an unknown failure is UNKNOWN, never dropped.
"""
from __future__ import annotations

import re

CODES = (
    "LLM_RATE_LIMIT", "LLM_TIMEOUT", "LLM_CONTENT_FILTER", "LLM_ERROR",
    "TOOL_TIMEOUT", "TOOL_ERROR", "A2A_UNREACHABLE", "A2A_AUTH", "GITHUB_API_ERROR",
    "WEBHOOK_BAD_SIGNATURE", "VALIDATION_FAILED", "SCAN_TIMEOUT", "BUDGET_EXCEEDED",
    "CONFIG_ERROR", "RUN_ABANDONED", "NOTIFY_FAILED", "UNKNOWN",
)

# Checked in order; the first match wins. Patterns run on "ExceptionType: message".
_TEXT = (
    (r"token budget|BudgetExceeded", "BUDGET_EXCEEDED"),
    (r"time budget|scan exceeded", "SCAN_TIMEOUT"),
    (r"restarted during the scan", "RUN_ABANDONED"),
    (r"report could not be validated|report_status.*defects", "VALIDATION_FAILED"),
    (r"RateLimitError|\b429\b|rate limit", "LLM_RATE_LIMIT"),
    (r"content_filter|content filter|ContentFilter", "LLM_CONTENT_FILTER"),
    (r"APITimeoutError", "LLM_TIMEOUT"),
    (r"DeploymentNotFound|NotFoundError.*deployment|deployment.*does not exist|is required outside local mode|"
     r"missing configuration", "CONFIG_ERROR"),
    (r"unauthorised|unauthorized|\b401\b|\b403\b", "A2A_AUTH"),
    (r"github", "GITHUB_API_ERROR"),
    (r"AgentCallError|unavailable or failed|-agent\.\w+ (failed|timed out)", "A2A_UNREACHABLE"),
    (r"ToolError|-mcp\.", "TOOL_ERROR"),
    (r"ConnectError|ConnectTimeout|Connection refused|Name or service not known|nodename nor servname",
     "A2A_UNREACHABLE"),
    (r"TimeoutError|timed out|ReadTimeout", "TOOL_TIMEOUT"),
)
_COMPILED = [(re.compile(p, re.I), c) for p, c in _TEXT]

# What a failed call of a given span kind means when its text says nothing more specific.
_BY_KIND = {"llm": "LLM_ERROR", "mcp": "TOOL_ERROR", "a2a": "A2A_UNREACHABLE", "rag": "TOOL_ERROR"}


def classify_text(text: str, kind: str = "") -> str:
    for rx, code in _COMPILED:
        if rx.search(text or ""):
            if kind == "llm" and code == "TOOL_TIMEOUT":
                return "LLM_TIMEOUT"
            if kind == "mcp" and code == "A2A_UNREACHABLE":
                return "TOOL_ERROR"
            return code
    return _BY_KIND.get(kind, "UNKNOWN")


def classify(exc: BaseException | None, kind: str = "") -> str:
    if exc is None:
        return "UNKNOWN"
    return classify_text(f"{type(exc).__name__}: {exc}", kind)


def llm_code(exc: BaseException) -> str:
    """The cg.llm.errors dimension: 429, timeout, content_filter or other."""
    return {"LLM_RATE_LIMIT": "429", "LLM_TIMEOUT": "timeout", "TOOL_TIMEOUT": "timeout",
            "LLM_CONTENT_FILTER": "content_filter"}.get(classify(exc, "llm"), "other")
