"""Shared MCP server setup: streamable HTTP, stateless, authenticated, /health."""
from __future__ import annotations

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse

from common.monitoring import HttpMetrics
from common.security import InternalAuthMiddleware


def new_server(name: str, instructions: str) -> FastMCP:
    return FastMCP(
        name, instructions=instructions, stateless_http=True, json_response=True,
        # Host checks guard browser-reachable localhost servers. These servers require a
        # signed token on every request and run behind internal ingress with varying hosts.
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        max_request_body_size=64 * 1024 * 1024,
    )


def build_app(mcp: FastMCP, callers: set[str]):
    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "service": mcp.name})

    app = mcp.streamable_http_app()
    app.add_middleware(InternalAuthMiddleware, audience=mcp.name, callers=callers, public=("/health",))
    app.add_middleware(HttpMetrics)
    return app
