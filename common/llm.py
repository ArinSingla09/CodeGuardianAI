"""Azure OpenAI access through LangChain. Managed identity by default, no keys in code."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from functools import lru_cache
from typing import TypeVar

from langchain_core.callbacks import UsageMetadataCallbackHandler
from langchain_core.exceptions import OutputParserException
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel, ValidationError

from common import tracing
from common.config import azure_credential, settings

log = logging.getLogger("codeguardian.llm")
SCOPE = "https://cognitiveservices.azure.com/.default"
T = TypeVar("T", bound=BaseModel)


class BudgetExceeded(RuntimeError):
    pass


def aoai_auth() -> dict:
    s = settings()
    if s.AOAI_API_KEY:
        return {"api_key": s.AOAI_API_KEY}
    from azure.identity import get_bearer_token_provider

    return {"azure_ad_token_provider": get_bearer_token_provider(azure_credential(), SCOPE)}


@lru_cache
def chat_model():
    from langchain_openai import AzureChatOpenAI

    s = settings()
    extra = {} if s.CHAT_TEMPERATURE is None else {"temperature": s.CHAT_TEMPERATURE}
    return AzureChatOpenAI(
        azure_endpoint=s.AOAI_ENDPOINT, azure_deployment=s.CHAT_DEPLOYMENT,
        api_version=s.AOAI_API_VERSION, max_retries=5, timeout=120, **aoai_auth(), **extra,
    )


@lru_cache
def _gate() -> asyncio.Semaphore:
    return asyncio.Semaphore(settings().LLM_CONCURRENCY)


def check_budget() -> None:
    if tracing.tokens_so_far() >= settings().MAX_TOKENS_PER_SCAN:
        raise BudgetExceeded(f"token budget of {settings().MAX_TOKENS_PER_SCAN} reached")


def record_usage(cb: UsageMetadataCallbackHandler) -> None:
    for u in cb.usage_metadata.values():
        tracing.add_tokens(u.get("input_tokens", 0), u.get("output_tokens", 0))


async def retry_malformed(call: Callable[[], Awaitable[T]], what: str,
                          also: type[Exception] = OutputParserException, attempts: int = 3) -> T:
    """Models sometimes return broken JSON, or the same JSON twice. Ask again; never guess what was meant."""
    for n in range(1, attempts + 1):
        try:
            return await call()
        except (also, OutputParserException, ValidationError) as e:
            if n == attempts:
                raise
            log.warning("malformed model answer for %s, attempt %d: %s", what, n, type(e).__name__,
                        extra={"ctx": {"event": "llm.retry", "error_code": "LLM_ERROR", "attempt": n}})
            from common import monitoring

            monitoring.retries(component="llm", error_code="LLM_ERROR")
    raise AssertionError("unreachable")


async def structured(system: str, user: str, schema: type[T], name: str) -> T:
    """One schema-constrained completion."""
    check_budget()
    cb = UsageMetadataCallbackHandler()
    model = chat_model().with_structured_output(schema, method="json_schema")
    async with _gate():
        with tracing.span(name, "llm", settings().SERVICE_NAME, settings().CHAT_DEPLOYMENT):
            try:
                return await retry_malformed(
                    lambda: model.ainvoke([SystemMessage(system), HumanMessage(user)], config={"callbacks": [cb]}), name)
            finally:
                record_usage(cb)


def untrusted(label: str, text: str) -> str:
    """Fence repository content. The delimiter cannot be forged from inside."""
    safe = text.replace("<<<", "< < <").replace(">>>", "> > >")
    return f"<<<UNTRUSTED {label}\n{safe}\nUNTRUSTED {label}>>>"
