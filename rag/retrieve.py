"""Hybrid retrieval: keyword (BM25) and vector results fused by reciprocal rank.

Azure AI Search with Azure OpenAI embeddings when configured. Otherwise a local index
over the same chunks, using character-trigram TF-IDF vectors in place of embeddings.
"""
from __future__ import annotations

import asyncio
import math
import re
from collections import Counter
from functools import lru_cache

from langchain_core.tools import tool

from common import tracing
from common.config import azure_credential, settings
from rag.ingest import embed, load_chunks

STOP = set(["a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "how", "i", "in", "is", "it", "of", "on", "or", "should", "that", "the", "this", "to", "what", "when", "with", "do", "does", "my", "can", "you", "not"])


def _words(text: str) -> list[str]:
    out = []
    for w in re.findall(r"[a-z0-9]+(?:[-.][a-z0-9]+)*", text.lower()):
        if w not in STOP:
            w = re.sub(r"(?<=[a-z]{3})(ies|ing|ed|es|s)$", lambda m: "y" if m[0] == "ies" else "", w)
            out.append(w)
    return out


def _grams(text: str) -> list[str]:
    t = " " + " ".join(_words(text)) + " "
    return [t[i:i + 4] for i in range(len(t) - 3)]


class LocalIndex:
    def __init__(self, docs: list[dict]):
        self.docs = docs
        self.tf = [Counter(_words(d["title"] + " " + d["title"] + " " + d["content"])) for d in docs]
        self.len = [sum(c.values()) for c in self.tf]
        self.avg = sum(self.len) / max(1, len(docs))
        self.df = Counter(w for c in self.tf for w in c)
        grams = [Counter(_grams(d["content"])) for d in docs]
        gdf = Counter(g for c in grams for g in c)
        n = len(docs)
        self.idf = {g: math.log((1 + n) / (1 + v)) + 1 for g, v in gdf.items()}
        self.vec = [self._unit(c) for c in grams]

    def _unit(self, c: Counter) -> dict[str, float]:
        v = {g: (1 + math.log(x)) * self.idf[g] for g, x in c.items() if g in self.idf}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1
        return {g: x / norm for g, x in v.items()}

    def search(self, query: str, k: int, keep=lambda d: True, mode: str = "hybrid") -> list[dict]:
        q, n = _words(query), len(self.docs)
        qv = self._unit(Counter(_grams(query)))
        idx = [i for i in range(n) if keep(self.docs[i])]

        def bm25(i):
            return sum(math.log(1 + (n - self.df[w] + .5) / (self.df[w] + .5)) * self.tf[i][w] * 2.2
                       / (self.tf[i][w] + 1.2 * (.25 + .75 * self.len[i] / self.avg)) for w in q if self.tf[i][w])

        def cosine(i):
            return sum(x * self.vec[i].get(g, 0) for g, x in qv.items())

        fused: Counter = Counter()
        for name, score in (("keyword", bm25), ("vector", cosine)):
            if mode in ("hybrid", name):
                ranked = sorted(((score(i), -i) for i in idx), reverse=True)
                for rank, (_, i) in enumerate(r for r in ranked if r[0] > 0):
                    fused[-i] += 1 / (60 + rank)
        return [{**self.docs[i], "score": round(s, 4)} for i, s in fused.most_common(k)]


@lru_cache
def _local() -> LocalIndex:
    return LocalIndex(load_chunks())


@lru_cache
def _search_client(index: str):
    from azure.search.documents import SearchClient

    return SearchClient(settings().SEARCH_ENDPOINT, index, azure_credential())


def _azure_search(index: str, query: str, k: int, flt: str | None) -> list[dict]:
    from azure.search.documents.models import VectorizedQuery

    vec = embed([query])[0]
    rows = _search_client(index).search(
        search_text=query, top=k, filter=flt,
        vector_queries=[VectorizedQuery(vector=vec, k_nearest_neighbors=max(k, 20), fields="content_vector")],
        select=["id", "content", "title", "source", "url", "topic", "language", "cwe_id", "owasp_id",
                "rule_id", "mandatory"])
    return [{**r, "score": round(r["@search.score"], 4)} for r in rows]


def _quote(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


async def retrieve(query: str, language: str = "python", k: int | None = None, cwe: str | None = None) -> list[dict]:
    """Top passages with source metadata. A CWE filter is preferred, then relaxed."""
    k = k or settings().RAG_TOP_K
    index = settings().SEARCH_INDEX if settings().SEARCH_ENDPOINT else "local-index"
    with tracing.span("knowledge_search", "rag", settings().SERVICE_NAME, index):
        if settings().SEARCH_ENDPOINT:
            flt = f"(language eq 'any' or language eq {_quote(language)})"
            if cwe:
                flt += f" and cwe_id eq {_quote(cwe)}"
            rows = await asyncio.to_thread(_azure_search, settings().SEARCH_INDEX, query, k, flt)
        else:
            rows = _local().search(query, k, lambda d: d["language"] in ("any", language)
                                   and (not cwe or d["cwe_id"] == cwe))
    if not rows and not cwe:
        from common import monitoring

        monitoring.rag_empty(index=index)
    return rows or (await retrieve(query, language, k) if cwe else [])


def _stems(text: str) -> set[str]:
    return {w[:5] for w in re.findall(r"[a-z]{4,}", text.lower())}


def citations(rows: list[dict], topic: str, cwe: str | None, n: int = 2) -> list[dict]:
    """Only sources about this weakness: the same CWE, or a title that shares a word with the topic."""
    about = [r for r in rows if (cwe and r["cwe_id"] == cwe)
             or (_stems(r["title"]) & _stems(topic) and not (r["cwe_id"] and not cwe))]
    return [{"source": r["source"], "title": r["title"], "url": r["url"]} for r in about[:n]]


@tool
async def security_knowledge_search(query: str, language: str = "python") -> str:
    """Search OWASP, CWE, secure coding guides and organisation standards. Cite the returned source titles."""
    rows = await retrieve(query, language)
    return "\n\n".join(f"[{r['source']}: {r['title']}] ({r['cwe_id']} {r['owasp_id']})\n{r['content']}" for r in rows)
