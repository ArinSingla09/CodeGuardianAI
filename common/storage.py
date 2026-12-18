"""Document and report storage.

Cosmos DB + Blob Storage when their endpoints are configured, otherwise SQLite +
local files. Both document stores expose the same interface, so memory, the
checkpointer and the UI behave identically in either mode.
"""
from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import time
from functools import lru_cache
from pathlib import Path

from common.config import azure_credential_async, settings

# container -> partition key field. infra/main.bicep creates the same set.
CONTAINERS = {
    "findings": "repository",
    "feedback": "repository",
    "runs": "scan_id",
    "traces": "scan_id",
    "overrides": "repository",
    "deliveries": "delivery_id",
    "checkpoints": "thread_id",
    "github_mock": "repository",
}


def _id(value: str) -> str:
    return re.sub(r"[/\\?#]", "_", value)[:250]


class SqliteStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._run("create table if not exists docs(container text, pk text, id text, ts real,"
                  " doc text, primary key(container, pk, id))")

    def _run(self, sql, args=(), fetch=False):
        db = sqlite3.connect(self.path, timeout=30)
        try:
            with db:
                cur = db.execute(sql, args)
                return cur.fetchall() if fetch else cur.rowcount
        finally:
            db.close()

    async def upsert(self, container: str, id: str, doc: dict) -> None:
        pk = str(doc[CONTAINERS[container]])
        await asyncio.to_thread(self._run, "insert or replace into docs values(?,?,?,?,?)",
                                (container, pk, _id(id), time.time(), json.dumps(doc)))

    async def create(self, container: str, id: str, doc: dict) -> bool:
        """Insert only if absent. Returns False when the id already exists."""
        pk = str(doc[CONTAINERS[container]])
        n = await asyncio.to_thread(self._run, "insert or ignore into docs values(?,?,?,?,?)",
                                    (container, pk, _id(id), time.time(), json.dumps(doc)))
        return n == 1

    async def get(self, container: str, pk: str, id: str) -> dict | None:
        rows = await asyncio.to_thread(
            self._run, "select doc from docs where container=? and pk=? and id=?",
            (container, pk, _id(id)), True)
        return json.loads(rows[0][0]) if rows else None

    async def query(self, container: str, pk: str | None = None, limit: int = 1000) -> list[dict]:
        """Newest first."""
        sql, args = "select doc from docs where container=?", [container]
        if pk is not None:
            sql, args = sql + " and pk=?", [*args, pk]
        rows = await asyncio.to_thread(self._run, sql + " order by ts desc limit ?",
                                       (*args, limit), True)
        return [json.loads(r[0]) for r in rows]

    async def delete(self, container: str, pk: str, id: str) -> None:
        await asyncio.to_thread(self._run, "delete from docs where container=? and pk=? and id=?",
                                (container, pk, _id(id)))


class CosmosStore:
    def __init__(self, endpoint: str, db: str, client=None):
        if client is None:
            from azure.cosmos.aio import CosmosClient

            client = CosmosClient(endpoint, credential=azure_credential_async())
        self.db = client.get_database_client(db)

    def _c(self, name):
        return self.db.get_container_client(name)

    # Cosmos owns "id" and the "_*" system fields, so the document is nested intact.
    @staticmethod
    def _wrap(container: str, id: str, doc: dict) -> dict:
        pk = CONTAINERS[container]
        return {"id": _id(id), pk: str(doc[pk]), "ts": time.time(), "doc": doc}

    async def upsert(self, container, id, doc):
        await self._c(container).upsert_item(self._wrap(container, id, doc))

    async def create(self, container, id, doc):
        from azure.cosmos.exceptions import CosmosResourceExistsError

        try:
            await self._c(container).create_item(self._wrap(container, id, doc))
            return True
        except CosmosResourceExistsError:
            return False

    async def get(self, container, pk, id):
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            return (await self._c(container).read_item(_id(id), partition_key=pk))["doc"]
        except CosmosResourceNotFoundError:
            return None

    async def query(self, container, pk=None, limit=1000):
        kw = {"partition_key": pk} if pk is not None else {}
        items = self._c(container).query_items(
            "select * from c order by c.ts desc offset 0 limit @n",
            parameters=[{"name": "@n", "value": int(limit)}], **kw)
        return [i["doc"] async for i in items]

    async def delete(self, container, pk, id):
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            await self._c(container).delete_item(_id(id), partition_key=pk)
        except CosmosResourceNotFoundError:
            pass


class LocalBlobs:
    def __init__(self, root: Path):
        self.root = root.resolve()

    def _p(self, name: str) -> Path:
        p = (self.root / name).resolve()
        if self.root not in p.parents:
            raise ValueError("blob name outside container")
        return p

    async def save(self, name: str, data: bytes, content_type: str) -> None:
        p = self._p(name)
        p.parent.mkdir(parents=True, exist_ok=True)
        await asyncio.to_thread(p.write_bytes, data)

    async def load(self, name: str) -> bytes | None:
        p = self._p(name)
        return await asyncio.to_thread(p.read_bytes) if p.is_file() else None


class AzureBlobs:
    def __init__(self, url: str, container: str):
        from azure.storage.blob.aio import BlobServiceClient

        svc = BlobServiceClient(url, credential=azure_credential_async())
        self.c = svc.get_container_client(container)

    async def save(self, name, data, content_type):
        from azure.storage.blob import ContentSettings

        await self.c.upload_blob(name, data, overwrite=True,
                                 content_settings=ContentSettings(content_type=content_type))

    async def load(self, name):
        from azure.core.exceptions import ResourceNotFoundError

        try:
            return await (await self.c.download_blob(name)).readall()
        except ResourceNotFoundError:
            return None


@lru_cache
def store() -> SqliteStore | CosmosStore:
    s = settings()
    if s.COSMOS_ENDPOINT:
        return CosmosStore(s.COSMOS_ENDPOINT, s.COSMOS_DB)
    return SqliteStore(Path(s.DATA_DIR) / "codeguardian.db")


@lru_cache
def blobs() -> LocalBlobs | AzureBlobs:
    s = settings()
    if s.BLOB_ACCOUNT_URL:
        return AzureBlobs(s.BLOB_ACCOUNT_URL, s.REPORT_CONTAINER)
    return LocalBlobs(Path(s.DATA_DIR) / s.REPORT_CONTAINER)
