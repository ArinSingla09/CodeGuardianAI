import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SEEDED = ROOT / "evaluation" / "seeded_repo"

# Offline, isolated test configuration (set before any settings are cached)
for key in ("AOAI_ENDPOINT", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "APPLICATIONINSIGHTS_CONNECTION_STRING",
            "REPO_MCP_URL", "ANALYSIS_MCP_URL", "GITHUB_MCP_URL", "SCANNER_A2A_URL", "VALIDATOR_A2A_URL", "REPORT_A2A_URL",
            "REPORT_VALIDATOR_A2A_URL", "PRGATE_A2A_URL", "API_KEY"):
    os.environ[key] = ""
os.environ["ALLOW_LOCAL_PATHS"] = "true"
os.environ["WEBHOOK_SECRET"] = "test-secret"
os.environ["A2A_SHARED_SECRET"] = "test-a2a-secret"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("WORK_DIR", str(tmp_path / "work"))
    monkeypatch.setenv("LOCAL_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CHECKPOINT_DB", str(tmp_path / "data" / "cp.sqlite"))
    monkeypatch.setenv("DEBUG_ALLOW_FAULT_INJECTION", "false")
    _reset()
    yield tmp_path
    _reset()


def _reset():
    from common.config import reset_settings
    from common.memory import get_memory
    from common.storage import get_report_store

    reset_settings()
    get_memory.cache_clear()
    get_report_store.cache_clear()


@pytest.fixture
def cloned_seeded(isolated):
    """The seeded repo cloned into the sandbox as repo id 'seed'."""
    from mcp_servers.repo_mcp.server import clone_repo

    clone_repo(str(SEEDED), "main", "seed")
    return "seed"


@pytest.fixture
def seeded_copy(tmp_path):
    dst = tmp_path / "seeded_copy"
    shutil.copytree(SEEDED, dst)
    return dst
