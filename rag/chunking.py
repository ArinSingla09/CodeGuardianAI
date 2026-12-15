"""Heading-based chunking with metadata (section 4.6).

Each ``## heading`` section becomes one chunk (section/rule/weakness level). Long
sections are split into ~700-token windows with ~12% overlap. Metadata comes
from the file front matter plus an optional ``<!-- meta: k=v ... -->`` line.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).parent / "data"
MAX_TOKENS = 700
OVERLAP = 0.12


def _front_matter(text: str) -> tuple[dict[str, str], str]:
    m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    if not m:
        return {}, text
    meta = {}
    for line in m.group(1).splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta, text[m.end():]


def _split_long(text: str) -> list[str]:
    words = text.split()
    size = MAX_TOKENS * 3 // 4  # ~0.75 words per token
    if len(words) <= size:
        return [text]
    step = int(size * (1 - OVERLAP))
    return [" ".join(words[i:i + size]) for i in range(0, len(words), step)]


def chunk_file(path: Path) -> list[dict[str, Any]]:
    fm, body = _front_matter(path.read_text(encoding="utf-8"))
    chunks = []
    sections = re.split(r"(?m)^## ", body)
    for sec in sections[1:]:
        heading, _, content = sec.partition("\n")
        meta = {}
        mm = re.search(r"<!--\s*meta:(.*?)-->", content)
        if mm:
            meta = dict(kv.split("=", 1) for kv in mm.group(1).split() if "=" in kv)
            content = content.replace(mm.group(0), "")
        for i, part in enumerate(_split_long(content.strip())):
            cid = hashlib.sha1(f"{path.name}|{heading}|{i}".encode()).hexdigest()[:16]
            chunks.append({
                "id": cid,
                "title": heading.strip(),
                "content": f"{heading.strip()}\n{part}",
                "source": fm.get("source", path.name),
                "topic": fm.get("topic", ""),
                "language": fm.get("language", "any"),
                "cwe_id": meta.get("cwe_id", ""),
                "owasp_id": meta.get("owasp_id", ""),
                "rule_id": meta.get("rule_id", ""),
                "mandatory": meta.get("mandatory", "false") == "true",
            })
    return chunks


def load_chunks(data_dir: Path = DATA_DIR) -> list[dict[str, Any]]:
    return [c for f in sorted(data_dir.glob("*.md")) for c in chunk_file(f)]
