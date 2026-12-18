"""Evidence check shared by both validation agents."""
from __future__ import annotations

import re

from common.masking import mask_for
from common.models import Finding


def squash(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def evidence_matches(f: Finding, lines: list[str]) -> bool:
    """The (masked) snippet must be exactly what is in the file at those lines."""
    if f.end_line > len(lines):
        return False
    return squash(f.evidence) == squash(mask_for(f.cwe, "\n".join(lines[f.start_line - 1:f.end_line])))
