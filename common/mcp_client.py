"""MCP client over streamable HTTP with internal auth, correlation ids and spans."""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from common import tracing
from common.config import settings
from common.security import mint_token


class ToolError(RuntimeError):
    pass


def server_url(server: str) -> str:
    s = settings()
    return {"repo-mcp": s.REPO_MCP_URL, "analysis-mcp": s.ANALYSIS_MCP_URL,
            "github-mcp": s.GITHUB_MCP_URL}[server]


def auth_headers(caller: str, server: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {mint_token(caller, server)}",
            "X-Correlation-Id": tracing.current_scan_id()}


class McpSession:
    def __init__(self, session: ClientSession, caller: str, server: str):
        self.session, self.caller, self.server = session, caller, server

    async def __call__(self, tool: str, **args: Any) -> Any:
        with tracing.span(tool, "mcp", self.caller, self.server):
            res = await self.session.call_tool(tool, args, read_timeout_seconds=timedelta(seconds=230))
            text = "\n".join(getattr(c, "text", "") for c in res.content)
            if res.isError:
                raise ToolError(f"{self.server}.{tool}: {text[:800]}")
            sc = res.structuredContent
            if sc is not None:
                return sc["result"] if set(sc) == {"result"} else sc
            try:
                return json.loads(text)
            except ValueError:
                return text

    async def list_tools(self) -> list[dict]:
        return [{"name": t.name, "description": (t.description or "").strip(), "schema": t.inputSchema}
                for t in (await self.session.list_tools()).tools]


@asynccontextmanager
async def mcp_session(caller: str, server: str):
    timeout = httpx.Timeout(30, read=240)
    try:
        async with httpx.AsyncClient(headers=auth_headers(caller, server), timeout=timeout) as http:
            async with streamable_http_client(server_url(server), http_client=http) as (r, w, _):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    yield McpSession(session, caller, server)
    except BaseExceptionGroup as group:  # the SDK's task groups wrap errors; show the real one
        e: BaseException = group
        while isinstance(e, BaseExceptionGroup):
            e = e.exceptions[0]
        raise e from None


async def call_tool(caller: str, server: str, tool: str, **args: Any) -> Any:
    async with mcp_session(caller, server) as call:
        return await call(tool, **args)
