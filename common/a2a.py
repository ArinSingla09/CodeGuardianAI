"""A2A protocol helpers (a2a-sdk 1.x): one server builder, one client.

Server: publishes an agent card at /.well-known/agent-card.json and runs each
message as an A2A task whose single artifact holds the JSON result.
Client: discovers the card, sends the message with return_immediately, then polls
tasks/get. Polling keeps long scans clear of the 240 s ingress request limit on
Azure Container Apps.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from a2a.client import ClientConfig, create_client
from a2a.helpers import (
    get_data_parts,
    get_message_text,
    new_data_message,
    new_data_part,
    new_task_from_user_message,
    new_text_message,
)
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types.a2a_pb2 import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentSkill,
    GetTaskRequest,
    HTTPAuthSecurityScheme,
    Role,
    SecurityRequirement,
    SecurityScheme,
    SendMessageRequest,
    StringList,
    TaskState,
)
from fastapi import FastAPI

from common import monitoring, tracing
from common.config import settings
from common.security import InternalAuthMiddleware, mint_token

log = logging.getLogger("codeguardian.a2a")
CARD_PATH = "/.well-known/agent-card.json"
Handler = Callable[[dict], Awaitable[dict]]


class AgentCallError(RuntimeError):
    pass


def tidy(v: Any) -> Any:
    """protobuf Value stores every number as a double; narrow whole ones back to int."""
    if isinstance(v, float) and v.is_integer():
        return int(v)
    if isinstance(v, dict):
        return {k: tidy(x) for k, x in v.items()}
    if isinstance(v, list):
        return [tidy(x) for x in v]
    return v


# --------------------------------------------------------------------- server
class _Executor(AgentExecutor):
    def __init__(self, agent: str, handlers: dict[str, Handler]):
        self.agent, self.handlers = agent, handlers

    async def execute(self, context: RequestContext, event_queue) -> None:
        task = context.current_task or new_task_from_user_message(context.message)
        if context.current_task is None:
            # Use the ids the framework generated so tasks/get can find the task.
            task.id, task.context_id = context.task_id, context.context_id
            await event_queue.enqueue_event(task)
        up = TaskUpdater(event_queue, task.id, task.context_id)
        await up.start_work()
        req = tidy((get_data_parts(context.message.parts) or [{}])[0])
        spans, usage = tracing.begin(req.get("scan_id", ""), req.get("parent_span", ""))
        skill = req.get("skill", "")
        try:
            handler = self.handlers.get(skill)
            if handler is None:
                raise ValueError(f"unknown skill {skill!r}")
            with tracing.span(skill, "agent", self.agent):
                result = await handler(req.get("payload", {}))
        except Exception as e:  # noqa: BLE001 - reported to the caller as a failed task
            log.exception("skill %s failed", skill)
            await up.failed(new_text_message(f"{type(e).__name__}: {e}"[:1500]))
            return
        await up.add_artifact(
            [new_data_part({"result": result, "spans": spans, "usage": usage},
                           media_type="application/json")],
            name=f"{skill}-result",
        )
        await up.complete()

    async def cancel(self, context: RequestContext, event_queue) -> None:
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def build_agent_app(
    *, name: str, description: str, skills: dict[str, tuple[str, Handler]],
    callers: set[str], default_port: int,
) -> FastAPI:
    url = settings().SELF_A2A_URL or f"http://localhost:{default_port}"
    card = AgentCard(
        name=name, description=description, version="1.0.0",
        supported_interfaces=[AgentInterface(url=url.rstrip("/") + "/", protocol_binding="JSONRPC",
                                             protocol_version="1.0")],
        capabilities=AgentCapabilities(streaming=False),
        default_input_modes=["application/json"], default_output_modes=["application/json"],
        security_schemes={"internal": SecurityScheme(http_auth_security_scheme=HTTPAuthSecurityScheme(
            scheme="Bearer", bearer_format="JWT",
            description="Short-lived internal token minted for this agent"))},
        security_requirements=[SecurityRequirement(schemes={"internal": StringList()})],
        skills=[AgentSkill(id=k, name=k, description=d, tags=["codeguardian"])
                for k, (d, _) in skills.items()],
    )
    handler = DefaultRequestHandler(
        agent_executor=_Executor(name, {k: h for k, (_, h) in skills.items()}),
        task_store=InMemoryTaskStore(), agent_card=card,
    )
    app = FastAPI(title=name, description=description, docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health() -> dict:
        return {"status": "ok", "service": name}

    app.router.routes.extend(create_agent_card_routes(card))
    app.router.routes.extend(create_jsonrpc_routes(handler, rpc_url="/"))
    app.add_middleware(InternalAuthMiddleware, audience=name, callers=callers,
                       public=("/health", CARD_PATH))
    app.add_middleware(monitoring.HttpMetrics)
    return app


# --------------------------------------------------------------------- client
TERMINAL_BAD = {TaskState.TASK_STATE_FAILED, TaskState.TASK_STATE_CANCELED,
                TaskState.TASK_STATE_REJECTED}


async def _call_once(caller: str, agent: str, url: str, skill: str, payload: dict,
                     timeout: float) -> dict:
    deadline = time.monotonic() + timeout
    headers = {"Authorization": f"Bearer {mint_token(caller, agent, int(timeout) + 120)}",
               "X-Correlation-Id": tracing.current_scan_id()}
    # One client per call keeps the sticky-session cookie, so polls reach the same replica.
    async with httpx.AsyncClient(headers=headers, timeout=60) as http:
        client = await create_client(
            url, ClientConfig(httpx_client=http, streaming=False, polling=True))
        msg = new_data_message(
            {"skill": skill, "payload": payload, "scan_id": tracing.current_scan_id(),
             "parent_span": tracing.current_span_id()},
            media_type="application/json", role=Role.ROLE_USER)
        task = None
        async for event in client.send_message(SendMessageRequest(message=msg)):
            task = event.task
        delay = 0.1
        while True:
            state = task.status.state
            if state == TaskState.TASK_STATE_COMPLETED:
                return tidy(get_data_parts(task.artifacts[0].parts)[0])
            if state in TERMINAL_BAD:
                raise AgentCallError(f"{agent}.{skill} failed: {get_message_text(task.status.message)}")
            if time.monotonic() > deadline:
                raise TimeoutError(f"{agent}.{skill} timed out after {timeout:.0f}s")
            await asyncio.sleep(delay)
            delay = min(delay * 1.5, 2.0)
            task = await client.get_task(GetTaskRequest(id=task.id))


async def call_agent(caller: str, agent: str, url: str, skill: str, payload: dict,
                     *, timeout: float | None = None, retries: int = 1) -> dict:
    """Send one A2A task. Retries once on transport errors, then raises."""
    timeout = timeout or settings().AGENT_TIMEOUT_SECONDS
    for attempt in range(retries + 1):
        try:
            with tracing.span(f"{agent}.{skill}", "a2a", caller, agent) as rec:
                rec["attempt"] = attempt + 1
                out = await _call_once(caller, agent, url, skill, payload, timeout)
            tracing.absorb(out["spans"], out["usage"])
            return out["result"]
        except Exception as e:  # noqa: BLE001
            from common.errors import classify

            code = classify(e, "a2a")
            log.warning("A2A %s.%s attempt %d: %s", agent, skill, attempt + 1, e,
                        extra={"ctx": {"event": "a2a.retry" if attempt < retries else "a2a.gave_up", "error_code": code,
                                       "target": agent, "attempt": attempt + 1}})
            if attempt < retries:
                monitoring.retries(component="a2a", error_code=code)
            if attempt == retries:
                raise AgentCallError(f"{agent} unavailable or failed: {e}") from e
            await asyncio.sleep(1)
    raise AssertionError("unreachable")
