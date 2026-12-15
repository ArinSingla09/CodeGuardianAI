"""Report storage: Azure Blob Storage (managed identity) or a local folder."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from common.config import get_settings

CONTENT_TYPES = {".html": "text/html; charset=utf-8", ".json": "application/json", ".pdf": "application/pdf"}


class ReportStore:
    def __init__(self):
        s = get_settings()
        self._container = None
        if s.blob_account_url:
            from azure.identity import DefaultAzureCredential
            from azure.storage.blob import BlobServiceClient

            svc = BlobServiceClient(s.blob_account_url, credential=DefaultAzureCredential())
            self._container = svc.get_container_client(s.report_container)
        self._local = s.local_data_dir / "reports"

    def save(self, scan_id: str, name: str, data: bytes) -> str:
        path = f"{scan_id}/{name}"
        if self._container is not None:
            from azure.storage.blob import ContentSettings

            ct = CONTENT_TYPES.get(Path(name).suffix, "application/octet-stream")
            self._container.upload_blob(path, data, overwrite=True, content_settings=ContentSettings(content_type=ct))
        else:
            target = self._local / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        return path

    def load(self, scan_id: str, name: str) -> bytes | None:
        path = f"{scan_id}/{name}"
        if self._container is not None:
            try:
                return self._container.download_blob(path).readall()
            except Exception:
                return None
        target = self._local / path
        return target.read_bytes() if target.exists() else None


@lru_cache
def get_report_store() -> ReportStore:
    return ReportStore()
