"""Minimal MCP client used by every agent to reach its tools.

* If ``<SERVER>_MCP_URL`` is set (e.g. REPO_MCP_URL=http://repo-mcp/mcp) the call
  goes over the MCP streamable-HTTP transport - the deployed configuration.
* Otherwise the tool function is imported and called in-process. This keeps unit
  tests, evaluation runs and single-process development simple, while the code
  path in the agents is identical.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
import os
from typing import Any

from common.logging import correlation_id

_SERVERS = {
    "repo": "mcp_servers.repo_mcp.server",
    "analysis": "mcp_servers.analysis_mcp.server",
    "github": "mcp_servers.github_mcp.server",
}
_DEMO_PREFIX = "codeguardian-demo/"
_DEMO_GITHUB = "services.orchestrator.demo_github"


class ToolError(RuntimeError):
    pass


def _url(server: str) -> str:
    return os.getenv(f"{server.upper()}_MCP_URL", "").strip()


async def call_tool(server: str, tool: str, args: dict[str, Any] | None = None, timeout: float = 300) -> Any:
    args = dict(args or {})
    module_name = _SERVERS[server]
    url = _url(server)
    if server == "github" and str(args.get("owner_repo", "")).startswith(_DEMO_PREFIX):
        # dashboard PR simulation: never reaches GitHub (services/orchestrator/demo_github.py)
        module_name, url = _DEMO_GITHUB, ""
    if url:
        return await asyncio.wait_for(_call_remote(url, tool, args), timeout=timeout)
    module = importlib.import_module(module_name)
    fn = getattr(module, tool)
    if inspect.iscoroutinefunction(fn):
        return await asyncio.wait_for(fn(**args), timeout=timeout)
    return await asyncio.wait_for(asyncio.to_thread(fn, **args), timeout=timeout)


async def _call_remote(url: str, tool: str, args: dict[str, Any]) -> Any:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    headers = {"x-correlation-id": correlation_id.get()}
    async with streamablehttp_client(url, headers=headers) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool, args)
    if getattr(result, "isError", False):
        text = " ".join(getattr(c, "text", "") for c in result.content)
        raise ToolError(f"{tool} failed: {text}")
    structured = getattr(result, "structuredContent", None)
    if structured is not None:
        # FastMCP wraps non-dict return values as {"result": value}
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured
    texts = [getattr(c, "text", "") for c in result.content]
    joined = "".join(texts)
    try:
        return json.loads(joined)
    except json.JSONDecodeError:
        return joined


async def list_tools(server: str) -> list[dict[str, Any]]:
    """Return tool names/descriptions (used to show the agent which tools exist)."""
    url = _url(server)
    if not url:
        module = importlib.import_module(_SERVERS[server])
        return [{"name": t.name, "description": t.description} for t in module.mcp._tool_manager.list_tools()]
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with streamablehttp_client(url) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
    return [{"name": t.name, "description": t.description} for t in tools.tools]
