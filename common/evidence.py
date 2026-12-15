"""Evidence helpers: secret masking and "does this snippet really exist here?" checks.

These are deliberately plain Python so that hallucinated paths, line numbers
and snippets are caught without asking an LLM.
"""

from __future__ import annotations

import re

MASK = "****"

_QUOTED = re.compile(r"""(["'])([^"'\n]{4})([^"'\n]{2,})\1""")
_SECRET_PATTERNS = [
    re.compile(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{12}"),  # AWS access key id
    re.compile(r"(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]{20,}"),  # GitHub tokens
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*", re.S),
]
SECRET_CWES = {"CWE-798", "CWE-259", "CWE-321"}


def mask_secret_literals(text: str) -> str:
    """Mask quoted string literals (keep first 4 chars) - used for secret findings."""
    text = _QUOTED.sub(lambda m: f"{m.group(1)}{m.group(2)}{MASK}{m.group(1)}", text)
    return mask_known_patterns(text)


def mask_known_patterns(text: str) -> str:
    for pat in _SECRET_PATTERNS:
        text = pat.sub(lambda m: m.group(1) + MASK, text)
    return text


def mask_value(text: str, secret: str) -> str:
    if secret and len(secret) > 4:
        text = text.replace(secret, secret[:4] + MASK)
    return text


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def evidence_matches(evidence: str, window_text: str) -> bool:
    """True if every (unmasked) fragment of the evidence appears, in order, in the window.

    Whitespace is normalised; masked secrets (``****``) act as wildcards.
    """
    if not evidence or not evidence.strip():
        return False
    hay = _norm(window_text)
    pos = 0
    for fragment in evidence.split(MASK):
        frag = _norm(fragment)
        if not frag:
            continue
        # evidence may span several lines; compare line by line fragments
        for piece in [p for p in (_norm(x) for x in fragment.splitlines()) if p]:
            idx = hay.find(piece, pos)
            if idx < 0:
                return False
            pos = idx + len(piece)
    return True


def strip_line_numbers(numbered: str) -> str:
    """Convert repo-mcp read_file output ('12: code') back to raw code."""
    out = []
    for line in numbered.splitlines():
        m = re.match(r"^\s*\d+: ?(.*)$", line)
        out.append(m.group(1) if m else line)
    return "\n".join(out)


CWE_RE = re.compile(r"^CWE-\d{1,4}$")
OWASP_RE = re.compile(r"^A(0[1-9]|10):20(17|21|25)( .+)?$")
