"""Secret masking. Deterministic, so a masked snippet can be re-derived from the
file and compared during evidence checks without ever storing the secret."""
from __future__ import annotations

import re

_KNOWN = re.compile(
    r"(AKIA[0-9A-Z]{4})[0-9A-Z]{12}|(gh[pousr]_)[A-Za-z0-9]{20,}|(github_pat_)[A-Za-z0-9_]{20,}"
    r"|(sk_live_|sk-|xox[bap]-)[A-Za-z0-9_-]{12,}"
    r"|(eyJ[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
)
_ASSIGN = re.compile(
    r"((?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)\w*"
    r"[\"']?\s*[:=]\s*[rbuf]?[\"'])([^\"'\n]{4,})([\"'])",
    re.I,
)
_LITERAL = re.compile(r"([\"'])([^\"'\n]{6,})\1")
_PEM_BODY = re.compile(r"^[A-Za-z0-9+/=]{40,}$", re.M)
_BARE = re.compile(r"^(\s*[\w.-]+\s*[:=]\s*)([^\s\"'#]{8,})\s*$", re.M)


def _short(value: str) -> str:
    return value[:2] + "****"


def mask_secrets(text: str) -> str:
    text = _KNOWN.sub(lambda m: next(g for g in m.groups() if g) + "****", text)
    text = _ASSIGN.sub(lambda m: m[1] + _short(m[2]) + m[3], text)
    return _PEM_BODY.sub("****", text)


_LOG_ASSIGN = re.compile(
    r"\b((?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|client[_-]?secret)\w*"
    r"\s*[:=]\s*)([^\s\"',;&]{4,})",
    re.I,
)
_BEARER = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.I)


def mask_log(text: str) -> str:
    """For log text (guide 7.12): also hides unquoted assignments such as password=... and bearer tokens."""
    text = mask_secrets(text)
    text = _LOG_ASSIGN.sub(lambda m: m[1] + _short(m[2]) if not m[2].endswith("****") else m[0], text)
    return _BEARER.sub(lambda m: m[1] + "****", text)


def mask_strict(text: str) -> str:
    """For lines known to hold a secret: hide every literal, quoted or not."""
    text = _LITERAL.sub(lambda m: m[1] + _short(m[2]) + m[1], text)
    text = _BARE.sub(lambda m: m[1] + _short(m[2]), text)
    return mask_secrets(text)


def mask_for(cwe: str | None, text: str) -> str:
    return mask_strict(text) if cwe in ("CWE-798", "CWE-321") else mask_secrets(text)
