"""Long-term memory (guide section 4.5): findings history, developer feedback and
semantic memory of confirmed findings."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import time

from common.config import settings
from common.models import Finding, fingerprint
from common.storage import store

log = logging.getLogger("codeguardian.memory")
VERDICTS = ("false_positive", "accepted_risk", "fixed", "confirmed")
SUPPRESSING = ("false_positive", "accepted_risk")


# ------------------------------------------------------------------- feedback
async def add_feedback(repository: str, fp: str, verdict: str, reason: str, user: str, finding: dict) -> dict:
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    doc = {"repository": repository, "fingerprint": fp, "verdict": verdict, "reason": reason, "user": user,
           "at": time.time(), "finding": {k: finding.get(k) for k in
                                          ("title", "file_path", "rule_id", "family", "severity", "evidence")}}
    await store().upsert("feedback", fp, doc)
    return doc


async def suppressions(repository: str) -> dict[str, dict]:
    return {d["fingerprint"]: d for d in await store().query("feedback", repository)
            if d["verdict"] in SUPPRESSING}


# ------------------------------------------------------------ findings history
async def tag_status(repository: str, findings: list[Finding]) -> None:
    """Mark findings already known from the last full scan as 'existing'."""
    known = {d["fingerprint"] for d in await store().query("findings", repository, 5000) if d["state"] == "open"}
    for f in findings:
        f.fingerprint = f.fingerprint or fingerprint(f)
        f.status = "existing" if f.fingerprint in known else "new"


async def fixed_since_last(repository: str, present: set[str]) -> list[dict]:
    return [d for d in await store().query("findings", repository, 5000)
            if d["state"] == "open" and d["fingerprint"] not in present]


async def remember_scan(repository: str, scan_id: str, findings: list[Finding], suppressed: list[Finding]) -> None:
    """Full scans only. A pull request must not rewrite the baseline of the main branch."""
    now = time.time()
    seen = {f.fingerprint for f in (*findings, *suppressed)}
    old = {d["fingerprint"]: d for d in await store().query("findings", repository, 5000)}
    for f in findings:
        first = old.get(f.fingerprint, {}).get("first_seen", now)
        await store().upsert("findings", f.fingerprint, {
            "repository": repository, "fingerprint": f.fingerprint, "state": "open", "first_seen": first,
            "last_seen": now, "scan_id": scan_id, "finding": f.model_dump(mode="json")})
    for fp, d in old.items():
        if d["state"] == "open" and fp not in seen:
            await store().upsert("findings", fp, {**d, "state": "fixed", "fixed_at": now, "scan_id": scan_id})


# ------------------------------------------------------------- semantic memory
async def index_confirmed(repository: str, findings: list[Finding]) -> None:
    """Embed confirmed findings and fixes into the separate memory index (Azure only;
    local mode searches the findings container directly)."""
    s = settings()
    if not (s.SEARCH_ENDPOINT and s.AOAI_ENDPOINT and findings):
        return
    from rag.ingest import embed
    from rag.retrieve import _search_client

    docs = [{
        "id": _memory_id(repository, f.fingerprint), "title": f.title, "content": _memory_text(f.model_dump(mode="json")),
        "source": repository, "url": f.file_path, "topic": f.family, "language": "python",
        "cwe_id": f.cwe or "", "owasp_id": (f.owasp or "")[:8], "rule_id": f.rule_id or "", "mandatory": False,
    } for f in findings]

    def push():
        vecs = embed([d["content"] for d in docs])
        _search_client(s.MEMORY_INDEX).upload_documents(
            [{**d, "content_vector": v} for d, v in zip(docs, vecs, strict=True)])

    try:
        await asyncio.to_thread(push)
    except Exception:  # noqa: BLE001 - memory is an enhancement; the scan result stands without it
        log.exception("semantic memory update failed")


def _memory_id(repository: str, fp: str) -> str:
    return hashlib.sha256(f"{repository}|{fp}".encode()).hexdigest()[:24]


def _memory_text(f: dict) -> str:
    return f"{f['title']} in {f['file_path']}\n{f['evidence']}\nFix: {f['suggested_fix']}"


async def similar_confirmed(repository: str, f: Finding, k: int = 2) -> list[dict]:
    """Past confirmed findings of this repository that resemble f."""
    from rag.retrieve import LocalIndex, _azure_search, _quote

    s, text = settings(), _memory_text(f.model_dump(mode="json"))
    if s.SEARCH_ENDPOINT and s.AOAI_ENDPOINT:
        rows = await asyncio.to_thread(_azure_search, s.MEMORY_INDEX, text, k + 1, f"source eq {_quote(repository)}")
        own = _memory_id(repository, f.fingerprint)
    else:
        own = f.fingerprint
        past = [d for d in await store().query("findings", repository, 500)]
        if not past:
            return []
        rows = LocalIndex([{"id": d["fingerprint"], "title": d["finding"]["title"],
                            "content": _memory_text(d["finding"])} for d in past]).search(text, k + 1)
    return [{"fingerprint": r["id"], "title": r["title"], "content": r["content"][:400]}
            for r in rows if r["id"] != own][:k]
