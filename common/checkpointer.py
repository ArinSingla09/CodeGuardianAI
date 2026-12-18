"""LangGraph checkpointer on top of common.storage (Cosmos DB or SQLite), so a run
paused for human review survives a restart or moves to another replica."""
from __future__ import annotations

import base64
import zlib
from collections.abc import AsyncIterator, Sequence
from typing import Any

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    CheckpointTuple,
    get_checkpoint_id,
)

CHUNK = 1_200_000  # Cosmos items are limited to 2 MB


def _conf(tid: str, ns: str, cid: str) -> dict:
    return {"configurable": {"thread_id": tid, "checkpoint_ns": ns, "checkpoint_id": cid}}


class StoreCheckpointer(BaseCheckpointSaver[str]):
    def __init__(self, store):
        super().__init__()
        self.store = store

    def get_next_version(self, current: str | None, channel: None) -> str:
        n = int(str(current).split(".")[0]) if current else 0
        return f"{n + 1:032}"

    def _dump(self, value: Any) -> tuple[str, str]:
        kind, data = self.serde.dumps_typed(value)
        return kind, base64.b64encode(zlib.compress(data)).decode()

    def _load(self, kind: str, data: str) -> Any:
        return self.serde.loads_typed((kind, zlib.decompress(base64.b64decode(data))))

    async def aput(self, config, checkpoint, metadata, new_versions):
        c = config["configurable"]
        tid, ns, cid = c["thread_id"], c.get("checkpoint_ns", ""), checkpoint["id"]
        kind, data = self._dump(checkpoint)
        mkind, mdata = self._dump(metadata)
        parts = [data[i:i + CHUNK] for i in range(0, len(data), CHUNK)]
        for i, p in enumerate(parts[1:], 1):  # head last: a reader never sees a partial set
            await self.store.upsert("checkpoints", f"cpx|{ns}|{cid}|{i}",
                                    {"thread_id": tid, "type": "chunk", "data": p})
        await self.store.upsert("checkpoints", f"cp|{ns}|{cid}", {
            "thread_id": tid, "type": "checkpoint", "ns": ns, "cid": cid,
            "parent": c.get("checkpoint_id"), "kind": kind, "data": parts[0],
            "chunks": len(parts), "mkind": mkind, "mdata": mdata,
        })
        return _conf(tid, ns, cid)

    async def aput_writes(self, config, writes: Sequence[tuple[str, Any]], task_id, task_path=""):
        c = config["configurable"]
        ns, cid = c.get("checkpoint_ns", ""), c["checkpoint_id"]
        for idx, (channel, value) in enumerate(writes):
            i = WRITES_IDX_MAP.get(channel, idx)
            kind, data = self._dump(value)
            doc = {"thread_id": c["thread_id"], "type": "write", "ns": ns, "cid": cid,
                   "task": task_id, "idx": i, "channel": channel, "path": task_path,
                   "kind": kind, "data": data}
            put = self.store.upsert if i < 0 else self.store.create
            await put("checkpoints", f"w|{ns}|{cid}|{task_id}|{i}", doc)

    async def _tuple(self, head: dict, docs: list[dict]) -> CheckpointTuple:
        tid, ns, cid = head["thread_id"], head["ns"], head["cid"]
        data = head["data"]
        for i in range(1, head["chunks"]):
            data += (await self.store.get("checkpoints", tid, f"cpx|{ns}|{cid}|{i}"))["data"]
        writes = sorted(
            (d for d in docs if d["type"] == "write" and d["cid"] == cid and d["ns"] == ns),
            key=lambda d: (d["path"], d["task"], d["idx"]))
        return CheckpointTuple(
            config=_conf(tid, ns, cid),
            checkpoint=self._load(head["kind"], data),
            metadata=self._load(head["mkind"], head["mdata"]),
            parent_config=_conf(tid, ns, head["parent"]) if head["parent"] else None,
            pending_writes=[(w["task"], w["channel"], self._load(w["kind"], w["data"])) for w in writes],
        )

    async def aget_tuple(self, config) -> CheckpointTuple | None:
        c = config["configurable"]
        docs = await self.store.query("checkpoints", c["thread_id"], limit=5000)
        ns, want = c.get("checkpoint_ns", ""), get_checkpoint_id(config)
        heads = [d for d in docs if d["type"] == "checkpoint" and d["ns"] == ns
                 and (want is None or d["cid"] == want)]
        return await self._tuple(max(heads, key=lambda d: d["cid"]), docs) if heads else None

    async def alist(self, config, *, filter=None, before=None, limit=None) -> AsyncIterator[CheckpointTuple]:
        if not config:
            return
        c = config["configurable"]
        docs = await self.store.query("checkpoints", c["thread_id"], limit=5000)
        cut = get_checkpoint_id(before) if before else None
        heads = sorted(
            (d for d in docs if d["type"] == "checkpoint" and d["ns"] == c.get("checkpoint_ns", "")
             and (not cut or d["cid"] < cut)),
            key=lambda d: d["cid"], reverse=True)
        n = 0
        for h in heads:
            t = await self._tuple(h, docs)
            if filter and any(t.metadata.get(k) != v for k, v in filter.items()):
                continue
            yield t
            n += 1
            if limit and n >= limit:
                return
