"""Azure OpenAI access through LangChain, with managed identity and a token budget.

* No keys in code: DefaultAzureCredential (managed identity in Azure, ``az login``
  locally). AOAI_API_KEY is accepted only as a local-development fallback.
* Every call is counted against a per-scan token budget (cost control, section 9).
* When AOAI_ENDPOINT is not configured, ``llm_available()`` is False and agents
  fall back to deterministic behaviour so the pipeline still runs (offline mode).
"""

from __future__ import annotations

import contextvars
import threading
from functools import lru_cache
from typing import Any

from common.config import get_settings
from common.logging import get_logger

logger = get_logger("llm")


class BudgetExceeded(RuntimeError):
    pass


class TokenBudget:
    def __init__(self, limit: int):
        self.limit = limit
        self.prompt = 0
        self.completion = 0
        self.calls = 0
        self._lock = threading.Lock()

    @property
    def used(self) -> int:
        return self.prompt + self.completion

    def check(self) -> None:
        if self.used >= self.limit:
            raise BudgetExceeded(f"Token budget exhausted ({self.used}/{self.limit})")

    def add(self, prompt: int, completion: int) -> None:
        with self._lock:
            self.prompt += prompt
            self.completion += completion
            self.calls += 1

    def as_dict(self) -> dict[str, int]:
        return {"prompt_tokens": self.prompt, "completion_tokens": self.completion,
                "total_tokens": self.used, "llm_calls": self.calls}


_budget: contextvars.ContextVar[TokenBudget | None] = contextvars.ContextVar("token_budget", default=None)


def start_budget(limit: int | None = None) -> TokenBudget:
    b = TokenBudget(limit or get_settings().max_tokens_per_scan)
    _budget.set(b)
    return b


def current_budget() -> TokenBudget:
    b = _budget.get()
    if b is None:
        b = start_budget()
    return b


def llm_available() -> bool:
    return get_settings().llm_enabled


@lru_cache
def _token_provider():
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    return get_bearer_token_provider(DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default")


@lru_cache
def get_chat_model(temperature: float = 0.0):
    from langchain_openai import AzureChatOpenAI

    s = get_settings()
    kwargs: dict[str, Any] = dict(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.chat_deployment,
        api_version=s.aoai_api_version,
        temperature=temperature,
        max_retries=4,  # retry with backoff on 429
        timeout=120,
    )
    if s.aoai_api_key:
        kwargs["api_key"] = s.aoai_api_key
    else:
        kwargs["azure_ad_token_provider"] = _token_provider()
    return AzureChatOpenAI(**kwargs)


def _record_usage(msg: Any) -> None:
    usage = getattr(msg, "usage_metadata", None) or {}
    current_budget().add(int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0)))


async def structured_call(schema: type, system: str, user: str, temperature: float = 0.0):
    """Call the chat model and parse the answer into ``schema`` (a Pydantic model).

    Uses ``with_structured_output(..., include_raw=True)`` so token usage can be recorded.
    """
    budget = current_budget()
    budget.check()
    model = get_chat_model(temperature).with_structured_output(schema, include_raw=True, method="function_calling")
    result = await model.ainvoke([("system", system), ("human", user)])
    raw = result.get("raw") if isinstance(result, dict) else None
    if raw is not None:
        _record_usage(raw)
    if isinstance(result, dict):
        if result.get("parsing_error"):
            logger.warning("structured output parsing error", extra={"data": {"error": str(result["parsing_error"])}})
        return result.get("parsed")
    return result


def approx_tokens(text: str) -> int:
    return max(1, len(text) // 4)
