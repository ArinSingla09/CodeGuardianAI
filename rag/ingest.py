"""Create the Azure AI Search index and upload embedded knowledge chunks (Phase 4).

Usage (after `az login` with Search Index Data Contributor + Search Service
Contributor + Cognitive Services OpenAI User roles):

    python -m rag.ingest            # create/update index and upload
    python -m rag.ingest --dry-run  # only show the chunks
"""

from __future__ import annotations

import argparse

from common.config import get_settings
from rag.chunking import load_chunks

VECTOR_DIMS = 1536  # text-embedding-3-small / ada-002; 3072 for text-embedding-3-large


def embed_texts(texts: list[str]) -> list[list[float]]:
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider
    from openai import AzureOpenAI

    s = get_settings()
    kwargs = {"azure_endpoint": s.aoai_endpoint, "api_version": s.aoai_api_version}
    if s.aoai_api_key:
        kwargs["api_key"] = s.aoai_api_key
    else:
        kwargs["azure_ad_token_provider"] = get_bearer_token_provider(
            DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")
    client = AzureOpenAI(**kwargs)
    out: list[list[float]] = []
    for i in range(0, len(texts), 16):
        resp = client.embeddings.create(model=s.embed_deployment, input=texts[i:i + 16])
        out += [d.embedding for d in resp.data]
    return out


def build_index(name: str, dims: int):
    from azure.search.documents.indexes.models import (
        HnswAlgorithmConfiguration,
        SearchableField,
        SearchField,
        SearchFieldDataType,
        SearchIndex,
        SemanticConfiguration,
        SemanticField,
        SemanticPrioritizedFields,
        SemanticSearch,
        SimpleField,
        VectorSearch,
        VectorSearchProfile,
    )

    fields = [
        SimpleField(name="id", type=SearchFieldDataType.String, key=True),
        SearchableField(name="title", type=SearchFieldDataType.String),
        SearchableField(name="content", type=SearchFieldDataType.String),
        SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                    searchable=True, vector_search_dimensions=dims, vector_search_profile_name="hnsw-profile"),
        SimpleField(name="source", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="topic", type=SearchFieldDataType.String, filterable=True, facetable=True),
        SimpleField(name="language", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="cwe_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="owasp_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="rule_id", type=SearchFieldDataType.String, filterable=True),
        SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
    ]
    return SearchIndex(
        name=name, fields=fields,
        vector_search=VectorSearch(algorithms=[HnswAlgorithmConfiguration(name="hnsw")],
                                   profiles=[VectorSearchProfile(name="hnsw-profile", algorithm_configuration_name="hnsw")]),
        semantic_search=SemanticSearch(configurations=[SemanticConfiguration(
            name="default", prioritized_fields=SemanticPrioritizedFields(
                title_field=SemanticField(field_name="title"), content_fields=[SemanticField(field_name="content")]))]),
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--dims", type=int, default=VECTOR_DIMS)
    args = ap.parse_args()

    chunks = load_chunks()
    print(f"{len(chunks)} chunks from rag/data")
    if args.dry_run:
        for c in chunks:
            print(f"- [{c['topic']}] {c['title']} cwe={c['cwe_id']} owasp={c['owasp_id']} rule={c['rule_id']}")
        return

    from azure.identity import DefaultAzureCredential
    from azure.search.documents import SearchClient
    from azure.search.documents.indexes import SearchIndexClient

    s = get_settings()
    if not s.search_endpoint:
        raise SystemExit("SEARCH_ENDPOINT is not set")
    cred = DefaultAzureCredential()
    SearchIndexClient(s.search_endpoint, cred).create_or_update_index(build_index(s.search_index, args.dims))
    vectors = embed_texts([c["content"] for c in chunks])
    docs = [{**c, "content_vector": v} for c, v in zip(chunks, vectors, strict=True)]
    client = SearchClient(s.search_endpoint, s.search_index, cred)
    for i in range(0, len(docs), 100):
        res = client.upload_documents(docs[i:i + 100])
        print(f"uploaded {sum(r.succeeded for r in res)}/{len(res)}")
    print(f"Index {s.search_index!r} ready.")
    from common.semantic_memory import build_memory_index

    SearchIndexClient(s.search_endpoint, cred).create_or_update_index(build_memory_index(s.search_memory_index, args.dims))
    print(f"Semantic memory index {s.search_memory_index!r} ready (filled by scans).")


if __name__ == "__main__":
    main()
