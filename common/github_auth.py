"""GitHub App installation tokens, down-scoped per service.

repo-mcp asks for contents:read only. github-mcp asks for checks and pull request
write. A personal access token is accepted as a fallback for testing.
"""
from __future__ import annotations

import time

import httpx
import jwt

from common.config import settings

READ = {"contents": "read"}
WRITE = {"checks": "write", "pull_requests": "write", "contents": "read"}
_cache: dict[tuple, tuple[str, float]] = {}


def has_app() -> bool:
    s = settings()
    return bool(s.GITHUB_APP_ID and s.GITHUB_PRIVATE_KEY)


async def github_token(repo: str, permissions: dict[str, str]) -> str:
    s = settings()
    if not has_app():
        return s.GITHUB_TOKEN
    key = (repo, tuple(sorted(permissions.items())))
    if key in _cache and _cache[key][1] > time.time() + 120:
        return _cache[key][0]
    now = int(time.time())
    app_jwt = jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.GITHUB_APP_ID},
                         s.GITHUB_PRIVATE_KEY.replace("\\n", "\n"), algorithm="RS256")
    hdr = {"Authorization": f"Bearer {app_jwt}", "Accept": "application/vnd.github+json"}
    async with httpx.AsyncClient(base_url=s.GITHUB_API_URL, headers=hdr, timeout=30) as c:
        inst = await c.get(f"/repos/{repo}/installation")
        inst.raise_for_status()
        tok = await c.post(f"/app/installations/{inst.json()['id']}/access_tokens",
                           json={"repositories": [repo.split("/")[1]], "permissions": permissions})
        tok.raise_for_status()
    _cache[key] = (tok.json()["token"], time.time() + 3300)
    return _cache[key][0]
