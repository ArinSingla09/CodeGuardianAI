"""API security helpers: GitHub webhook HMAC, API key, signed report links, overriders."""

from __future__ import annotations

import hashlib
import hmac
import os

from fastapi import Header, HTTPException, Request

from common.config import get_settings


def verify_github_signature(body: bytes, signature: str) -> bool:
    """Verify X-Hub-Signature-256 over the RAW request body."""
    secret = get_settings().webhook_secret
    if not secret or not signature:
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def _api_key() -> str:
    return os.getenv("API_KEY", "").strip()


def require_api_key(x_api_key: str = Header(default="")) -> None:
    key = _api_key()
    if not key:
        return  # local development without an API key
    if not hmac.compare_digest(x_api_key or "", key):
        raise HTTPException(status_code=401, detail="invalid or missing x-api-key")


def report_token(scan_id: str) -> str:
    secret = (_api_key() or get_settings().webhook_secret or "local").encode()
    return hmac.new(secret, f"report:{scan_id}".encode(), hashlib.sha256).hexdigest()[:40]


def require_report_access(scan_id: str, request: Request) -> None:
    token = request.query_params.get("token", "")
    if token and hmac.compare_digest(token, report_token(scan_id)):
        return
    require_api_key(request.headers.get("x-api-key", ""))


def allowed_overrider(user: str) -> bool:
    allowed = [u.strip().lower() for u in os.getenv("ALLOWED_OVERRIDERS", "").split(",") if u.strip()]
    return not allowed or user.lower() in allowed
