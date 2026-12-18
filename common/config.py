"""Configuration loader. Keys follow Appendix B of the guide; see .env.example."""
from __future__ import annotations

import os
from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=os.environ.get("ENV_FILE", ".env") or None, env_file_encoding="utf-8", extra="ignore", env_ignore_empty=True
    )

    APP_ENV: str = "local"  # local | azure
    SERVICE_NAME: str = "codeguardian"
    PUBLIC_URL: str = "http://localhost:8000"
    AZURE_CLIENT_ID: str = ""  # user-assigned managed identity

    # Azure OpenAI. Empty endpoint = offline mode (static analysis + rules only).
    AOAI_ENDPOINT: str = ""
    AOAI_API_VERSION: str = "2025-04-01-preview"
    AOAI_API_KEY: str = ""  # local development only; Azure uses managed identity
    CHAT_DEPLOYMENT: str = "chat"
    EMBED_DEPLOYMENT: str = "embed"
    CHAT_TEMPERATURE: float | None = None  # reasoning models reject this parameter
    PROMPT_VERSION: str = "v2"

    SEARCH_ENDPOINT: str = ""
    SEARCH_INDEX: str = "codeguardian-knowledge"
    MEMORY_INDEX: str = "codeguardian-memory"
    RAG_TOP_K: int = 5

    COSMOS_ENDPOINT: str = ""
    COSMOS_DB: str = "codeguardian"
    BLOB_ACCOUNT_URL: str = ""
    REPORT_CONTAINER: str = "reports"
    DATA_DIR: str = "./.data"
    WORK_DIR: str = "./.work"

    KEYVAULT_URL: str = ""
    WEBHOOK_SECRET: str = ""
    INTERNAL_AUTH_SECRET: str = ""
    API_KEYS: str = ""  # "alice:reviewer:<key>,ci:developer:<key>"

    GITHUB_MODE: str = "mock"  # mock | live
    GITHUB_APP_ID: str = ""
    GITHUB_PRIVATE_KEY: str = ""
    GITHUB_TOKEN: str = ""  # PAT fallback for testing; a GitHub App is recommended
    GITHUB_API_URL: str = "https://api.github.com"
    ALLOWED_GIT_HOSTS: str = "github.com"
    ALLOW_DEMO_REPOS: bool = True

    REPO_MCP_URL: str = "http://localhost:8101/mcp"
    ANALYSIS_MCP_URL: str = "http://localhost:8102/mcp"
    GITHUB_MCP_URL: str = "http://localhost:8103/mcp"
    SCANNER_A2A_URL: str = "http://localhost:8001"
    VALIDATOR_A2A_URL: str = "http://localhost:8002"
    REPORT_A2A_URL: str = "http://localhost:8003"
    REPORT_VALIDATOR_A2A_URL: str = "http://localhost:8004"
    PRGATE_A2A_URL: str = "http://localhost:8005"
    SELF_A2A_URL: str = ""  # advertised in this service's own agent card

    FOUNDRY_PROJECT_ENDPOINT: str = ""
    FOUNDRY_AGENT_ID: str = "report-validator"

    MAX_FILES: int = 400
    MAX_LLM_FILES: int = 12
    MAX_FILE_BYTES: int = 400_000
    MAX_TOKENS_PER_FILE: int = 6000
    MAX_TOKENS_PER_SCAN: int = 400_000
    DAILY_TOKEN_BUDGET: int = 3_000_000  # drawn on the LLM Usage and Cost dashboard
    MAX_TOOL_CALLS: int = 8
    LLM_CONCURRENCY: int = 4
    SCAN_TIMEOUT_SECONDS: int = 900
    AGENT_TIMEOUT_SECONDS: int = 400
    SCAN_GROUP_SIZE: int = 25
    MAX_REPORT_RETRIES: int = 2
    TOKEN_PRICE_IN_PER_M: float = 0.0  # set from your price sheet to show cost per scan
    TOKEN_PRICE_OUT_PER_M: float = 0.0
    ENABLE_FAULT_INJECTION: bool = False

    APPLICATIONINSIGHTS_CONNECTION_STRING: str = ""
    METRICS_PORT: int = 0  # Prometheus metrics; 0 turns them off
    GRAFANA_URL: str = ""  # shown as a link on the Metrics page
    KIBANA_URL: str = ""  # linked from Slack messages

    # Slack Incoming Webhook. Empty turns Slack off. SLACK_NOTIFY picks the messages (common/slack.py).
    SLACK_WEBHOOK_URL: str = ""
    SLACK_NOTIFY: str = "pr_blocked,pr_failed,pr_override,scan_failed,critical_findings"

    @field_validator("AOAI_ENDPOINT")
    @classmethod
    def _host_only(cls, v: str) -> str:
        """The portals show several URLs for one resource. Only the host is needed, so accept any of them."""
        u = urlsplit(v.strip())
        return f"{u.scheme}://{u.netloc}/" if u.netloc else v.strip()

    @property
    def is_local(self) -> bool:
        return self.APP_ENV == "local"

    @property
    def llm_enabled(self) -> bool:
        return bool(self.AOAI_ENDPOINT)

    @property
    def fault_injection(self) -> bool:
        return self.is_local or self.ENABLE_FAULT_INJECTION

    @property
    def internal_secret(self) -> str:
        if self.INTERNAL_AUTH_SECRET:
            return self.INTERNAL_AUTH_SECRET
        if self.is_local:
            return "local-development-only-internal-secret"
        raise RuntimeError("INTERNAL_AUTH_SECRET is required outside local mode")

    @property
    def webhook_secret(self) -> str:
        if self.WEBHOOK_SECRET:
            return self.WEBHOOK_SECRET
        if self.is_local:
            return "local-development-only-webhook-secret"
        raise RuntimeError("WEBHOOK_SECRET is required outside local mode")


@lru_cache
def settings() -> Settings:
    return Settings()


@lru_cache
def azure_credential():
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential(managed_identity_client_id=settings().AZURE_CLIENT_ID or None)


@lru_cache
def azure_credential_async():
    from azure.identity.aio import DefaultAzureCredential

    return DefaultAzureCredential(managed_identity_client_id=settings().AZURE_CLIENT_ID or None)
