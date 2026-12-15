"""Configuration loader. Values come from environment variables (Appendix B).

Secrets are never hard-coded: in Azure they arrive as Key Vault references on
the Container App; locally they may come from a git-ignored .env file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

try:  # optional for local development
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass


def _env(name: str, default: str = "") -> str:
    value = os.getenv(name, default)
    if value is None:
        return default
    # strip inline comments accidentally copied from .env.example
    value = value.split(" #")[0].strip()
    return "" if value.lower() == "none" else value  # Key Vault placeholder for "not configured"


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)) or default)
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    return _env(name, str(default)).lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    aoai_endpoint: str = field(default_factory=lambda: _env("AOAI_ENDPOINT"))
    aoai_api_version: str = field(default_factory=lambda: _env("AOAI_API_VERSION", "2024-10-21"))
    aoai_api_key: str = field(default_factory=lambda: _env("AOAI_API_KEY"))
    chat_deployment: str = field(default_factory=lambda: _env("CHAT_DEPLOYMENT", "chat"))
    embed_deployment: str = field(default_factory=lambda: _env("EMBED_DEPLOYMENT", "embed"))

    search_endpoint: str = field(default_factory=lambda: _env("SEARCH_ENDPOINT"))
    search_index: str = field(default_factory=lambda: _env("SEARCH_INDEX", "codeguardian-knowledge"))
    search_memory_index: str = field(default_factory=lambda: _env("SEARCH_MEMORY_INDEX", "codeguardian-memory"))
    rag_enabled: bool = field(default_factory=lambda: _bool("RAG_ENABLED", True))
    rag_top_k: int = field(default_factory=lambda: _int("RAG_TOP_K", 5))

    cosmos_endpoint: str = field(default_factory=lambda: _env("COSMOS_ENDPOINT"))
    cosmos_db: str = field(default_factory=lambda: _env("COSMOS_DB", "codeguardian"))

    blob_account_url: str = field(default_factory=lambda: _env("BLOB_ACCOUNT_URL"))
    report_container: str = field(default_factory=lambda: _env("REPORT_CONTAINER", "reports"))
    public_base_url: str = field(default_factory=lambda: _env("PUBLIC_BASE_URL", "http://localhost:8000"))

    webhook_secret: str = field(default_factory=lambda: _env("WEBHOOK_SECRET"))
    github_app_id: str = field(default_factory=lambda: _env("GITHUB_APP_ID"))
    github_private_key: str = field(default_factory=lambda: _env("GITHUB_PRIVATE_KEY"))
    github_installation_id: str = field(default_factory=lambda: _env("GITHUB_INSTALLATION_ID"))
    github_token: str = field(default_factory=lambda: _env("GITHUB_TOKEN"))
    github_api_url: str = field(default_factory=lambda: _env("GITHUB_API_URL", "https://api.github.com"))
    git_clone_token: str = field(default_factory=lambda: _env("GIT_CLONE_TOKEN"))

    a2a_shared_secret: str = field(default_factory=lambda: _env("A2A_SHARED_SECRET"))

    report_validator_mode: str = field(default_factory=lambda: _env("REPORT_VALIDATOR_MODE", "local"))
    foundry_project_endpoint: str = field(default_factory=lambda: _env("FOUNDRY_PROJECT_ENDPOINT"))
    foundry_agent_id: str = field(default_factory=lambda: _env("FOUNDRY_AGENT_ID"))

    appinsights_connection_string: str = field(
        default_factory=lambda: _env("APPLICATIONINSIGHTS_CONNECTION_STRING")
    )
    log_level: str = field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))

    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 200))
    max_llm_files: int = field(default_factory=lambda: _int("MAX_LLM_FILES", 25))
    max_tokens_per_file: int = field(default_factory=lambda: _int("MAX_TOKENS_PER_FILE", 6000))
    max_tokens_per_scan: int = field(default_factory=lambda: _int("MAX_TOKENS_PER_SCAN", 250000))
    max_file_bytes: int = field(default_factory=lambda: _int("MAX_FILE_BYTES", 300000))
    scan_timeout_seconds: int = field(default_factory=lambda: _int("SCAN_TIMEOUT_SECONDS", 600))
    max_report_retries: int = field(default_factory=lambda: _int("MAX_REPORT_RETRIES", 2))
    scan_group_size: int = field(default_factory=lambda: _int("SCAN_GROUP_SIZE", 20))
    max_tool_calls: int = field(default_factory=lambda: _int("MAX_TOOL_CALLS", 300))

    prompt_version: str = field(default_factory=lambda: _env("PROMPT_VERSION", "v2"))
    work_dir: Path = field(default_factory=lambda: Path(_env("WORK_DIR", "./work")).resolve())
    local_data_dir: Path = field(default_factory=lambda: Path(_env("LOCAL_DATA_DIR", "./.local_data")).resolve())
    allow_local_paths: bool = field(default_factory=lambda: _bool("ALLOW_LOCAL_PATHS", False))
    checkpoint_db: str = field(default_factory=lambda: _env("CHECKPOINT_DB", "./.local_data/checkpoints.sqlite"))
    debug_allow_fault_injection: bool = field(
        default_factory=lambda: _bool("DEBUG_ALLOW_FAULT_INJECTION", False)
    )

    @property
    def llm_enabled(self) -> bool:
        return bool(self.aoai_endpoint)


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> None:
    """Used by tests after changing environment variables."""
    get_settings.cache_clear()
