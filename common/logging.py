"""Structured JSON logging with a correlation id (scan_id) carried across services."""

from __future__ import annotations

import contextvars
import json
import logging as _logging
import re
import sys
import time

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")

_SECRET_KEY_RE = re.compile(r"(secret|password|authorization|api_key|private_key|access_token|^token$|_token$)", re.I)


class JsonFormatter(_logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        import os

        self.service = os.getenv("SERVICE_NAME", service)

    def format(self, record: _logging.LogRecord) -> str:
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "service": self.service,
            "correlation_id": correlation_id.get(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "data", None)
        if isinstance(extra, dict):
            payload.update({k: ("***" if _SECRET_KEY_RE.search(k) else v) for k, v in extra.items()})
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


_configured = False


def get_logger(service: str = "codeguardian") -> _logging.Logger:
    global _configured
    if not _configured:
        from common.config import get_settings

        handler = _logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter(service))
        root = _logging.getLogger()
        root.handlers = [handler]
        root.setLevel(get_settings().log_level.upper())
        for noisy in ("httpx", "azure", "urllib3", "openai", "httpcore", "mcp"):
            _logging.getLogger(noisy).setLevel(_logging.WARNING)
        _configured = True
    return _logging.getLogger(service)


def log(logger: _logging.Logger, msg: str, **data) -> None:
    logger.info(msg, extra={"data": data})
