"""Chunk the knowledge documents and, when Azure is configured, build the search index.

    python -m rag.ingest            # creates/updates both indexes and uploads all chunks
    python -m rag.ingest --dry-run  # prints the chunks only
"""
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

from common.config import azure_credential, settings

DATA = Path(__file__).parent / "data"
MAX_WORDS, OVERLAP = 480, 60  # about 650 tokens with 12 % overlap


def load_chunks(folder: Path = DATA) -> list[dict]:
    """One chunk per heading; long sections are split with overlap."""
    chunks = []
    for path in sorted(folder.glob("*.md")):
        _, front, body = path.read_text("utf-8").split("---", 2)
        meta = dict(re.findall(r"^(\w+):\s*(.+)$", front, re.M))
        for section in re.split(r"^## ", body, flags=re.M)[1:]:
            title, text = section.split("\n", 1)
            tags = dict(re.findall(r"(\w+)=(\S+)", (re.search(r"<!--(.*?)-->", text) or [""])[0]))
            text = re.sub(r"<!--.*?-->\s*", "", text).strip()
            words = text.split(" ")
            url = meta["url"]
            if meta["source"] == "CWE":
                url += tags["cwe_id"].split("-")[1] + ".html"
            for i in range(0, max(1, len(words) - OVERLAP), MAX_WORDS - OVERLAP):
                cid = hashlib.sha256(f"{path.name}|{title}|{i}".encode()).hexdigest()[:24]
                chunks.append({
                    "id": cid, "content": f"{title}\n{' '.join(words[i:i + MAX_WORDS])}",
                    "title": title.strip(), "source": meta["source"], "url": url,
                    "topic": tags.get("topic", ""), "language": meta["language"],
                    "cwe_id": tags.get("cwe_id", ""), "owasp_id": tags.get("owasp_id", ""),
                    "rule_id": tags.get("rule_id", ""), "mandatory": tags.get("mandatory") == "true",
                })
    return chunks


def embed(texts: list[str]) -> list[list[float]]:
    from openai import AzureOpenAI

    from common.llm import aoai_auth

    s = settings()
    client = AzureOpenAI(azure_endpoint=s.AOAI_ENDPOINT, api_version=s.AOAI_API_VERSION, **aoai_auth())
    out: list[list[float]] = []
    for i in range(0, len(texts), 16):
        res = client.embeddings.create(model=s.EMBED_DEPLOYMENT, input=texts[i:i + 16])
        out += [d.embedding for d in res.data]
    return out


def build_index(name: str, dims: int) -> None:
    from azure.search.documents.indexes import SearchIndexClient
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

    def flt(n):
        return SimpleField(name=n, type=SearchFieldDataType.String, filterable=True, facetable=True)

    index = SearchIndex(
        name=name,
        fields=[
            SimpleField(name="id", type=SearchFieldDataType.String, key=True),
            SearchableField(name="content", type=SearchFieldDataType.String),
            SearchableField(name="title", type=SearchFieldDataType.String),
            SearchField(name="content_vector", type=SearchFieldDataType.Collection(SearchFieldDataType.Single),
                        searchable=True, vector_search_dimensions=dims, vector_search_profile_name="hnsw"),
            *map(flt, ("source", "url", "topic", "language", "cwe_id", "owasp_id", "rule_id")),
            SimpleField(name="mandatory", type=SearchFieldDataType.Boolean, filterable=True),
        ],
        vector_search=VectorSearch(algorithms=[HnswAlgorithmConfiguration(name="hnsw-config")],
                                   profiles=[VectorSearchProfile(name="hnsw",
                                                                 algorithm_configuration_name="hnsw-config")]),
    )
    SearchIndexClient(settings().SEARCH_ENDPOINT, azure_credential()).create_or_update_index(index)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    chunks = load_chunks()
    print(f"{len(chunks)} chunks from {len(list(DATA.glob('*.md')))} documents")
    if args.dry_run:
        for c in chunks:
            print(f"  {c['source']:<42} {c['title']}")
        return
    s = settings()
    if not (s.SEARCH_ENDPOINT and s.AOAI_ENDPOINT):
        raise SystemExit("Set SEARCH_ENDPOINT and AOAI_ENDPOINT, or use --dry-run. "
                         "Local mode reads rag/data directly and needs no index.")
    from azure.search.documents import SearchClient

    vectors = embed([c["content"] for c in chunks])
    for name in (s.SEARCH_INDEX, s.MEMORY_INDEX):
        build_index(name, len(vectors[0]))
    docs = [{**c, "content_vector": v} for c, v in zip(chunks, vectors, strict=True)]
    res = SearchClient(s.SEARCH_ENDPOINT, s.SEARCH_INDEX, azure_credential()).upload_documents(docs)
    failed = [r.key for r in res if not r.succeeded]
    if failed:
        raise SystemExit(f"{len(failed)} chunks failed to upload")
    print(f"Uploaded {len(docs)} chunks to {s.SEARCH_INDEX}; created {s.MEMORY_INDEX}")


if __name__ == "__main__":
    main()
