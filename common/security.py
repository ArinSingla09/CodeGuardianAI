"""Internal service tokens and public API keys."""
from __future__ import annotations

import hmac
import time
from dataclasses import dataclass

import jwt
from fastapi import HTTPException, Request
from starlette.responses import JSONResponse

from common.config import settings

ISSUER = "codeguardian-internal"


def mint_token(subject: str, audience: str, ttl: int = 900) -> str:
    now = int(time.time())
    return jwt.encode(
        {"iss": ISSUER, "sub": subject, "aud": audience, "iat": now, "exp": now + ttl},
        settings().internal_secret, algorithm="HS256",
    )


def verify_token(token: str, audience: str, callers: set[str] | None = None) -> str:
    claims = jwt.decode(token, settings().internal_secret, algorithms=["HS256"],
                        audience=audience, issuer=ISSUER)
    if callers is not None and claims.get("sub") not in callers:
        raise jwt.InvalidTokenError(f"caller {claims.get('sub')} is not allowed")
    return claims["sub"]


class InternalAuthMiddleware:
    """Rejects any request without a signed token minted for this service."""

    def __init__(self, app, audience: str, callers: set[str], public: tuple[str, ...] = ()):
        self.app, self.audience, self.callers, self.public = app, audience, callers, public

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] not in self.public:
            auth = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
            try:
                verify_token(auth.removeprefix("Bearer ").strip(), self.audience, self.callers)
            except jwt.PyJWTError as e:
                return await JSONResponse({"error": f"unauthorised: {e}"}, 401)(scope, receive, send)
        await self.app(scope, receive, send)


@dataclass
class Principal:
    name: str
    role: str  # viewer < developer < reviewer


_RANK = {"viewer": 0, "developer": 1, "reviewer": 2}


def check_api_config() -> None:
    """Refuse to start half-secured."""
    s = settings()
    if not s.is_local and not s.API_KEYS:
        raise RuntimeError("API_KEYS is required outside local mode")
    _ = s.internal_secret, s.webhook_secret


def require(role: str):
    """FastAPI dependency: X-API-Key must map to a principal with at least `role`."""

    def dep(request: Request) -> Principal:
        s = settings()
        if not s.API_KEYS and s.is_local:
            return Principal("local-reviewer", "reviewer")
        given = request.headers.get("X-API-Key", "")
        for entry in s.API_KEYS.split(","):
            name, r, key = (entry.strip().split(":", 2) + ["", ""])[:3]
            if key and hmac.compare_digest(given.encode(), key.encode()):
                if _RANK.get(r, -1) < _RANK[role]:
                    raise HTTPException(403, f"{name} needs the {role} role")
                return Principal(name, r)
        raise HTTPException(401, "missing or invalid API key")

    return dep
