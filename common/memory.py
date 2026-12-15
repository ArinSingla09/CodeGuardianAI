"""Long-term memory (section 4.5).

Containers (Cosmos DB, NoSQL API):
  * findings   (pk /repository)  - findings history per repository + latest snapshot
  * feedback   (pk /repository)  - false positive / accepted risk / fixed decisions
  * runs       (pk /id)          - scan runs, status, metrics, report links
  * overrides  (pk /repository)  - human override decisions on blocked PRs (audit)
  * deliveries (pk /id)          - GitHub webhook delivery ids (dedupe)

When COSMOS_ENDPOINT is empty a JSON-file store under LOCAL_DATA_DIR is used,
with exactly the same interface.
"""

from __future__ import annotations

import json
import re
import threading
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

from common.config import get_settings
from common.models import Finding

CONTAINERS = {"findings": "/repository", "feedback": "/repository", "runs": "/id",
              "overrides": "/repository", "deliveries": "/id"}
FEEDBACK_DECISIONS = {"false_positive", "accepted_risk", "fixed"}


def repo_key(repo: str) -> str:
    """Normalise a repository identifier ('https://github.com/o/r.git' -> 'o/r')."""
    m = re.search(r"github\.com[/:]([^/]+/[^/]+?)(\.git)?/?$", repo)
    if m:
        return m.group(1).lower()
    if Path(repo).is_dir():  # local folder (development)
        return Path(repo).resolve().name.lower()
    if re.fullmatch(r"[\w.-]+/[\w.-]+", repo):  # already "owner/name"
        return repo.lower()
    return Path(repo.rstrip("/\\")).name.lower() if ("/" in repo or "\\" in repo) else repo.lower()


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class _LocalBackend:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _file(self, container: str) -> Path:
        return self.root / f"{container}.json"

    def _load(self, container: str) -> dict[str, Any]:
        f = self._file(container)
        return json.loads(f.read_text("utf-8")) if f.exists() else {}

    def upsert(self, container: str, doc: dict[str, Any]) -> None:
        with self._lock:
            data = self._load(container)
            pk = doc.get(CONTAINERS[container].strip("/"), "")
            data[f"{pk}|{doc['id']}"] = doc
            self._file(container).write_text(json.dumps(data, indent=1, default=str), "utf-8")

    def get(self, container: str, doc_id: str, pk: str) -> dict[str, Any] | None:
        return self._load(container).get(f"{pk}|{doc_id}")

    def query_pk(self, container: str, pk: str) -> list[dict[str, Any]]:
        return [d for k, d in self._load(container).items() if k.startswith(f"{pk}|")]

    def recent(self, container: str, limit: int) -> list[dict[str, Any]]:
        docs = sorted(self._load(container).values(), key=lambda d: d.get("updated_at", ""), reverse=True)
        return docs[:limit]


class _CosmosBackend:
    def __init__(self, endpoint: str, db: str):
        from azure.cosmos import CosmosClient, PartitionKey
        from azure.identity import DefaultAzureCredential

        client = CosmosClient(endpoint, credential=DefaultAzureCredential())
        database = client.get_database_client(db)
        self._containers = {}
        for name, pk in CONTAINERS.items():
            try:
                self._containers[name] = database.create_container_if_not_exists(id=name, partition_key=PartitionKey(path=pk))
            except Exception:  # data-plane RBAC cannot create containers; deploy.sh creates them
                self._containers[name] = database.get_container_client(name)

    def upsert(self, container: str, doc: dict[str, Any]) -> None:
        self._containers[container].upsert_item(json.loads(json.dumps(doc, default=str)))

    def get(self, container: str, doc_id: str, pk: str) -> dict[str, Any] | None:
        from azure.cosmos.exceptions import CosmosResourceNotFoundError

        try:
            return self._containers[container].read_item(doc_id, partition_key=pk)
        except CosmosResourceNotFoundError:
            return None

    def query_pk(self, container: str, pk: str) -> list[dict[str, Any]]:
        field = CONTAINERS[container].strip("/")
        return list(self._containers[container].query_items(
            f"SELECT * FROM c WHERE c.{field} = @pk", parameters=[{"name": "@pk", "value": pk}], partition_key=pk))

    def recent(self, container: str, limit: int) -> list[dict[str, Any]]:
        return list(self._containers[container].query_items(
            "SELECT TOP @n * FROM c ORDER BY c._ts DESC", parameters=[{"name": "@n", "value": int(limit)}],
            enable_cross_partition_query=True))


class MemoryStore:
    def __init__(self, backend):
        self.b = backend

    # ---------------------------------------------------------------- runs
    def save_run(self, run: dict[str, Any]) -> None:
        run = {**run, "updated_at": _now()}
        self.b.upsert("runs", run)

    def get_run(self, scan_id: str) -> dict[str, Any] | None:
        return self.b.get("runs", scan_id, scan_id)

    def update_run(self, scan_id: str, **fields) -> dict[str, Any]:
        run = self.get_run(scan_id) or {"id": scan_id, "created_at": _now()}
        run.update(fields)
        self.save_run(run)
        return run

    def list_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        return self.b.recent("runs", limit)

    # ------------------------------------------------------------ findings
    def previous_fingerprints(self, repo: str) -> set[str]:
        snap = self.b.get("findings", "snapshot", repo_key(repo))
        return set(snap.get("fingerprints", [])) if snap else set()

    def save_findings(self, repo: str, scan_id: str, findings: list[Finding], full_scan: bool,
                      extra_fingerprints: set[str] | None = None) -> None:
        key = repo_key(repo)
        for f in findings:
            fp = f.fingerprint or f.compute_fingerprint()
            prev = self.b.get("findings", fp, key) or {}
            self.b.upsert("findings", {
                "id": fp, "repository": key, "first_seen": prev.get("first_seen", _now()), "last_seen": _now(),
                "last_scan_id": scan_id, "times_seen": int(prev.get("times_seen", 0)) + 1,
                "finding": f.model_dump(mode="json"),
            })
        if full_scan:  # snapshot drives new / existing / fixed tagging
            self.b.upsert("findings", {"id": "snapshot", "repository": key, "scan_id": scan_id,
                                       "fingerprints": sorted({f.fingerprint for f in findings if f.fingerprint}
                                                              | set(extra_fingerprints or ())),
                                       "at": _now()})

    def tag_changes(self, repo: str, findings: list[Finding], also_present: set[str] | None = None) -> dict[str, Any]:
        """Mark each finding new/existing and return fixed fingerprints since the last full scan.

        ``also_present``: fingerprints still in the code but suppressed (not 'fixed').
        """
        prev = self.previous_fingerprints(repo)
        current = set(also_present or ())
        for f in findings:
            fp = f.fingerprint or f.compute_fingerprint()
            current.add(fp)
            f.status = "existing" if fp in prev else "new"
        fixed = sorted(prev - current)
        fixed_details = []
        for fp in fixed:
            doc = self.b.get("findings", fp, repo_key(repo))
            if doc:
                fd = doc.get("finding", {})
                fixed_details.append({"fingerprint": fp, "title": fd.get("title"), "file_path": fd.get("file_path")})
        return {"new": sum(f.status == "new" for f in findings),
                "existing": sum(f.status == "existing" for f in findings),
                "fixed": len(fixed), "fixed_findings": fixed_details, "first_scan": not prev}

    # ------------------------------------------------------------ feedback
    def add_feedback(self, repo: str, fingerprint: str, decision: str, user: str, reason: str = "") -> dict[str, Any]:
        if decision not in FEEDBACK_DECISIONS:
            raise ValueError(f"decision must be one of {sorted(FEEDBACK_DECISIONS)}")
        doc = {"id": fingerprint, "repository": repo_key(repo), "fingerprint": fingerprint,
               "decision": decision, "user": user, "reason": reason, "timestamp": _now()}
        self.b.upsert("feedback", doc)
        return doc

    def get_feedback(self, repo: str) -> dict[str, dict[str, Any]]:
        return {d["fingerprint"]: d for d in self.b.query_pk("feedback", repo_key(repo))}

    # ----------------------------------------------------------- overrides
    def record_override(self, repo: str, scan_id: str, pr_number: int | None, user: str, reason: str) -> dict[str, Any]:
        doc = {"id": f"{scan_id}", "repository": repo_key(repo), "scan_id": scan_id, "pr_number": pr_number,
               "user": user, "reason": reason, "timestamp": _now(), "decision": "APPROVE_OVERRIDE"}
        self.b.upsert("overrides", doc)
        return doc

    # ---------------------------------------------------------- deliveries
    def seen_delivery(self, delivery_id: str) -> bool:
        """Return True if this webhook delivery was already processed; otherwise record it."""
        if not delivery_id:
            return False
        if self.b.get("deliveries", delivery_id, delivery_id):
            return True
        self.b.upsert("deliveries", {"id": delivery_id, "at": _now(), "ttl": 7 * 24 * 3600})
        return False


@lru_cache
def get_memory() -> MemoryStore:
    s = get_settings()
    if s.cosmos_endpoint:
        return MemoryStore(_CosmosBackend(s.cosmos_endpoint, s.cosmos_db))
    return MemoryStore(_LocalBackend(s.local_data_dir / "memory"))
