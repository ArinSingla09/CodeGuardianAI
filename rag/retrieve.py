"""Hybrid retrieval over the security knowledge base (Phase 4).

``retrieve(query, language, k)`` runs keyword + vector (hybrid) search on Azure
AI Search and returns passages with their sources. Without SEARCH_ENDPOINT, a
local BM25 search over rag/data is used so agents and tests still get grounded,
citable passages offline.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache
from typing import Any

from common.config import get_settings
from rag.chunking import load_chunks

_TOKEN = re.compile(r"[a-z0-9_]+")


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower().replace("-", "_"))


class _LocalBM25:
    def __init__(self, chunks: list[dict[str, Any]]):
        self.chunks = chunks
        self.docs = [_tokens(c["content"] + " " + c["cwe_id"] + " " + c["owasp_id"]) for c in chunks]
        self.avgdl = sum(map(len, self.docs)) / max(1, len(self.docs))
        df = Counter(t for d in self.docs for t in set(d))
        n = len(self.docs)
        self.idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int, language: str | None, cwe: str | None) -> list[dict[str, Any]]:
        q = _tokens(query)
        scored = []
        for chunk, doc in zip(self.chunks, self.docs, strict=True):
            if language and chunk["language"] not in (language, "any"):
                continue
            tf = Counter(doc)
            score = sum(self.idf.get(t, 0) * tf[t] * 2.2 / (tf[t] + 1.2 * (0.25 + 0.75 * len(doc) / self.avgdl))
                        for t in q if t in tf)
            if cwe and chunk["cwe_id"] == cwe:
                score += 5
            if score > 0:
                scored.append((score, chunk))
        scored.sort(key=lambda x: -x[0])
        return [{**c, "score": round(s, 3)} for s, c in scored[:k]]


@lru_cache
def _local_index() -> _LocalBM25:
    return _LocalBM25(load_chunks())


def retrieve(query: str, language: str | None = "python", k: int | None = None, cwe: str | None = None) -> list[dict[str, Any]]:
    s = get_settings()
    k = k or s.rag_top_k
    if not s.rag_enabled:
        return []
    if not s.search_endpoint:
        hits = _local_index().search(query, k, language, cwe)
    else:
        hits = _azure_search(query, k, language, cwe)
    return [{"title": h["title"], "content": h["content"], "source": h["source"], "cwe_id": h.get("cwe_id", ""),
             "owasp_id": h.get("owasp_id", ""), "rule_id": h.get("rule_id", ""), "score": h.get("score")} for h in hits]


def _azure_search(query: str, k: int, language: str | None, cwe: str | None) -> list[dict[str, Any]]:
    from azure.identity import DefaultAzureCredential
    from azure.search.documents import SearchClient
    from azure.search.documents.models import VectorizedQuery

    from rag.ingest import embed_texts

    s = get_settings()
    client = SearchClient(s.search_endpoint, s.search_index, DefaultAzureCredential())
    vector = embed_texts([query])[0]
    filt = f"(language eq '{language}' or language eq 'any')" if language else None
    if cwe and re.fullmatch(r"CWE-\d+", cwe):
        query = f"{query} {cwe}"
    results = client.search(
        search_text=query,  # keyword part of hybrid search
        vector_queries=[VectorizedQuery(vector=vector, k_nearest_neighbors=k, fields="content_vector")],
        filter=filt, top=k,
        select=["title", "content", "source", "cwe_id", "owasp_id", "rule_id", "language"],
    )
    return [{**r, "score": r.get("@search.score")} for r in results]


def format_passages(passages: list[dict[str, Any]]) -> str:
    return "\n\n".join(f"[{i}] {p['title']} (source: {p['source']}; {p['cwe_id']} {p['owasp_id']})\n{p['content'][:1200]}"
                       for i, p in enumerate(passages, 1))


def security_knowledge_tool():
    """LangChain tool wrapper: ``security_knowledge_search``."""
    from langchain_core.tools import tool

    @tool("security_knowledge_search")
    def security_knowledge_search(query: str, language: str = "python") -> str:
        """Search OWASP, CWE, secure-coding and organisation standards. Returns cited passages."""
        return format_passages(retrieve(query, language))

    return security_knowledge_search
