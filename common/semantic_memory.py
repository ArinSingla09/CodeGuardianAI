"""Semantic memory (section 4.5): embeddings of confirmed findings in an Azure AI Search index that is
separate from the knowledge base (SEARCH_MEMORY_INDEX, default ``codeguardian-memory``).

* ``index_findings`` stores the validated findings of a full scan (called from the publish node).
* ``annotate_similar`` looks up similar, previously confirmed findings (any repository) and records
  them in the finding's validation note, so reviewers see recurring issues and earlier fixes.

Both are best-effort: they need SEARCH_ENDPOINT and AOAI_ENDPOINT, never fail a scan, and are
no-ops in local mode. The index itself is created by ``python -m rag.ingest`` (needs Search
Service Contributor); at runtime the managed identity only uploads and queries documents.
"""

from __future__ import annotations

import hashlib
from typing import Any

from common.config import get_settings
from common.logging import get_logger
from common.models import Finding

logger = get_logger("semantic-memory")
VECTOR_DIMS = 1536


def enabled() -> bool:
    s = get_settings()
    return bool(s.search_endpoint and s.aoai_endpoint and s.search_memory_index)


def _text(f: Finding) -> str:
    return f"{f.title}\n{f.cwe or ''} {f.rule_id or ''}\n{f.explanation}\nEvidence: {f.evidence}\nFix: {f.suggested_fix}"


def _embed(texts: list[str]) -> list[list[float]]:
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider
    from openai import AzureOpenAI

    s = get_settings()
    kwargs: dict[str, Any] = {"azure_endpoint": s.aoai_endpoint, "api_version": s.aoai_api_version}
    if s.aoai_api_key:
        kwargs["api_key"] = s.aoai_api_key
    else:
        kwargs["azure_ad_token_provider"] = get_bearer_token_provider(
            DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")
    client = AzureOpenAI(**kwargs)
    out: list[list[float]] = []
    for i in range(0, len(texts), 16):
        out += [d.embedding for d in client.embeddings.create(model=s.embed_deployment, input=texts[i:i + 16]).data]
    return out


def _client():
    from azure.identity import DefaultAzureCredential
    from azure.search.documents import SearchClient

    s = get_settings()
    return SearchClient(s.search_endpoint, s.search_memory_index, DefaultAzureCredential())


def build_memory_index(name: str, dims: int = VECTOR_DIMS):
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SimpleField(name="repository", type=SearchFieldDataType.String, filterable=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dims, vector_search_profile_name="hnsw-profile"),
        SimpleField(name="file_path", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="severity", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="fingerprint", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="suggested_fix", type=SearchFieldDataType.String),
        SimpleField(name="scan_id", type=SearchFieldDataType.String, filterable=True),
    ]
    return SearchIndex(name=name, fields=fields, vector_search=VectorSearch(
        algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
        profiles=[VectorSearchProfile(name="hnsw-profile", algorithm_configuration_name="hnsw")]))


def index_findings(repository: str, scan_id: str, findings: list[Finding]) -> int:
    if not enabled() or not findings:
        return 0
    try:
        vectors = _embed([_text(f) for f in findings])
        docs = [{
            "id": hashlib.sha256(f"{repository}|{f.fingerprint}".encode()).hexdigest(),
            "repository": repository, "title": f.title, "content": _text(f), "content_vector": v,
            "file_path": f.file_path, "cwe_id": f.cwe or "", "severity": f.severity.value,
            "fingerprint": f.fingerprint, "suggested_fix": f.suggested_fix, "scan_id": scan_id,
        } for f, v in zip(findings, vectors, strict=True)]
        res = _client().merge_or_upload_documents(docs)
        return sum(1 for r in res if r.succeeded)
    except Exception as exc:
        logger.warning("semantic memory indexing skipped", extra={"data": {"error": str(exc)[:300]}})
        return 0


def annotate_similar(repository: str, findings: list[Finding], k: int = 3, min_score: float = 0.85) -> int:
    """Add 'similar to N previously confirmed finding(s)' to validation notes. Returns findings annotated."""
    if not enabled() or not findings:
        return 0
    try:
        from azure.search.documents.models import VectorizedQuery

        client = _client()
        annotated = 0
        for f, vector in zip(findings, _embed([_text(f) for f in findings]), strict=True):
            hits = [h for h in client.search(
                search_text=None, top=k, select=["repository", "file_path", "fingerprint", "title"],
                vector_queries=[VectorizedQuery(vector=vector, k_nearest_neighbors=k, fields="content_vector")])
                if h.get("fingerprint") != f.fingerprint and (h.get("@search.score") or 0) >= min_score]
            if hits:
                where = ", ".join(f"{h['repository']}:{h['file_path']}" for h in hits[:2])
                f.validation_note = f"{f.validation_note or ''} Similar to {len(hits)} previously confirmed finding(s) ({where}).".strip()
                annotated += 1
        return annotated
    except Exception as exc:
        logger.warning("semantic memory lookup skipped", extra={"data": {"error": str(exc)[:300]}})
        return 0
