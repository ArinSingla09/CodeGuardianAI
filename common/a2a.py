"""Lightweight implementation of the A2A (Agent2Agent) protocol.

Each agent service publishes an **agent card** at ``/.well-known/agent-card.json``
(and the older ``/.well-known/agent.json``) and accepts JSON-RPC 2.0 requests
(``message/send``, ``tasks/get``) whose messages carry a ``data`` part. Results come
back as a completed ``Task`` with a data ``artifact``. This follows the A2A
specification's core objects; the official ``a2a-sdk`` package can be swapped in
without changing the agents' handlers (see docs/design_note.md).

Security: calls carry a short-lived HS256 token (audience = agent name) signed
with A2A_SHARED_SECRET from Key Vault, and internal agents have internal-only
ingress so only the Orchestrator (inside the environment) can reach them.

Local mode: when ``<AGENT>_A2A_URL`` is empty the client calls the agent's handler
in-process, so the same orchestration code runs in tests and on a laptop.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from common.config import get_settings
from common.logging import correlation_id, get_logger

logger = get_logger("a2a")

Handler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]

LOCAL_AGENTS = {
    "scanner": ("services.scanner_agent.a2a_server", "SCANNER_A2A_URL"),
    "validator": ("services.validator_agent.a2a_server", "VALIDATOR_A2A_URL"),
    "report": ("services.report_agent.a2a_server", "REPORT_A2A_URL"),
    "report_validator": ("services.report_validator_agent.a2a_server", "REPORT_VALIDATOR_A2A_URL"),
    "pr_gate": ("services.pr_gate_agent.a2a_server", "PRGATE_A2A_URL"),
}


# --------------------------------------------------------------------------- auth
def make_token(audience: str) -> str | None:
    secret = get_settings().a2a_shared_secret
    if not secret:
        return None
    now = int(time.time())
    return jwt.encode({"iss": "orchestrator", "aud": audience, "iat": now, "exp": now + 300}, secret, algorithm="HS256")


def verify_token(auth_header: str, audience: str) -> None:
    secret = get_settings().a2a_shared_secret
    if not secret:
        return  # auth disabled (local development only)
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    try:
        jwt.decode(auth_header[7:], secret, algorithms=["HS256"], audience=audience)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"invalid token: {exc}") from exc


# ------------------------------------------------------------------------- server
def build_agent_card(name: str, description: str, skills: list[dict[str, str]], url: str) -> dict[str, Any]:
    return {
        "protocolVersion": "0.3.0",
        "name": name,
        "description": description,
        "url": url,
        "version": "1.0.0",
        "preferredTransport": "JSONRPC",
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "capabilities": {"streaming": False, "pushNotifications": False},
        "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},
        "security": [{"bearer": []}],
        "skills": [
            {"id": s["id"], "name": s["id"], "description": s["description"], "tags": s.get("tags", [])}
            for s in skills
        ],
    }


def create_a2a_app(
    agent_name: str,
    description: str,
    handlers: dict[str, Handler],
    skill_descriptions: dict[str, str],
) -> FastAPI:
    from common.telemetry import instrument_app

    app = FastAPI(title=agent_name)
    tasks: dict[str, dict[str, Any]] = {}
    skills = [{"id": k, "description": v} for k, v in skill_descriptions.items()]

    @app.get("/health")
    async def health():
        return {"status": "ok", "agent": agent_name}

    async def card(request: Request):
        base = os.getenv("AGENT_PUBLIC_URL") or str(request.base_url).rstrip("/")
        return build_agent_card(agent_name, description, skills, f"{base}/a2a")

    app.add_api_route("/.well-known/agent-card.json", card, methods=["GET"])
    app.add_api_route("/.well-known/agent.json", card, methods=["GET"])

    @app.post("/a2a")
    async def rpc(request: Request):
        verify_token(request.headers.get("authorization", ""), agent_name)
        body = await request.json()
        rpc_id = body.get("id")
        method = body.get("method")
        params = body.get("params") or {}
        try:
            if method == "tasks/get":
                task = tasks.get(params.get("id", ""))
                if not task:
                    return _rpc_error(rpc_id, -32001, "Task not found")
                return {"jsonrpc": "2.0", "id": rpc_id, "result": task}
            if method != "message/send":
                return _rpc_error(rpc_id, -32601, f"Method not found: {method}")
            message = params.get("message") or {}
            meta = message.get("metadata") or {}
            correlation_id.set(meta.get("correlation_id", "-"))
            data = next((p.get("data") for p in message.get("parts", []) if p.get("kind") == "data"), {}) or {}
            skill = meta.get("skill") or data.get("skill")
            if skill not in handlers:
                return _rpc_error(rpc_id, -32602, f"Unknown skill {skill!r}")
            task_id = str(uuid.uuid4())
            started = time.time()
            output = await handlers[skill](data.get("input", {}))
            task = {
                "kind": "task",
                "id": task_id,
                "contextId": message.get("contextId") or meta.get("correlation_id") or task_id,
                "status": {"state": "completed", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
                "artifacts": [{"artifactId": str(uuid.uuid4()), "name": f"{skill}-result",
                               "parts": [{"kind": "data", "data": output}]}],
                "metadata": {"skill": skill, "duration_ms": int((time.time() - started) * 1000)},
            }
            tasks[task_id] = task
            if len(tasks) > 500:
                tasks.pop(next(iter(tasks)))
            return {"jsonrpc": "2.0", "id": rpc_id, "result": task}
        except HTTPException:
            raise
        except Exception as exc:  # report as a failed task, never crash the service
            logger.exception("A2A task failed")
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {
                "kind": "task", "id": str(uuid.uuid4()),
                "status": {"state": "failed", "message": {"role": "agent", "parts": [{"kind": "text", "text": str(exc)}]}},
                "artifacts": []}}

    instrument_app(app, agent_name)
    return app


def _rpc_error(rpc_id: Any, code: int, message: str) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": code, "message": message}})


# ------------------------------------------------------------------------- client
class A2AError(RuntimeError):
    pass


_card_cache: dict[str, dict[str, Any]] = {}


async def _discover(base_url: str, client: httpx.AsyncClient) -> dict[str, Any]:
    if base_url not in _card_cache:
        r = await client.get(f"{base_url.rstrip('/')}/.well-known/agent-card.json")
        r.raise_for_status()
        _card_cache[base_url] = r.json()
    return _card_cache[base_url]


async def send_task(agent: str, skill: str, payload: dict[str, Any], timeout: float = 600, retries: int = 1) -> dict[str, Any]:
    """Send an A2A task to ``agent`` and return the data artifact of the completed task."""
    module_name, env_name = LOCAL_AGENTS[agent]
    base_url = os.getenv(env_name, "").strip()
    if not base_url:
        module = importlib.import_module(module_name)
        return await asyncio.wait_for(module.HANDLERS[skill](payload), timeout=timeout)

    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            async with httpx.AsyncClient(timeout=timeout) as client:
                card = await _discover(base_url, client)
                endpoint = f"{base_url.rstrip('/')}/a2a"  # internal URL; card['url'] may be the public one
                headers = {"x-correlation-id": correlation_id.get()}
                token = make_token(card.get("name", agent))
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                body = {
                    "jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "message/send",
                    "params": {"message": {
                        "kind": "message", "role": "user", "messageId": str(uuid.uuid4()),
                        "contextId": correlation_id.get(),
                        "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}],
                        "metadata": {"skill": skill, "correlation_id": correlation_id.get()},
                    }},
                }
                r = await client.post(endpoint, json=body, headers=headers)
                r.raise_for_status()
                resp = r.json()
            if "error" in resp:
                raise A2AError(f"{agent}.{skill}: {resp['error']}")
            task = resp["result"]
            if task["status"]["state"] != "completed":
                msg = task["status"].get("message", {}).get("parts", [{}])[0].get("text", "unknown error")
                raise A2AError(f"{agent}.{skill} task {task['status']['state']}: {msg}")
            return task["artifacts"][0]["parts"][0]["data"]
        except (httpx.HTTPError, A2AError, KeyError) as exc:
            last_exc = exc
            logger.warning("A2A call failed", extra={"data": {"agent": agent, "skill": skill, "attempt": attempt + 1, "error": str(exc)}})
            if attempt < retries:
                await asyncio.sleep(2)
    raise A2AError(f"A2A call to {agent}.{skill} failed after {retries + 1} attempt(s): {last_exc}")
