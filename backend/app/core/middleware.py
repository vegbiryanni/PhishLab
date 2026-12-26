"""ASGI middleware: security headers and coarse request-body limits."""

from __future__ import annotations

import json
import logging

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import settings

logger = logging.getLogger("phishlab.middleware")

API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
DOCS_CSP = (
    "default-src 'self'; img-src 'self' data: https://fastapi.tiangolo.com; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "font-src 'self' https://fonts.gstatic.com; connect-src 'self'; frame-ancestors 'none'"
)
DOCS_PATHS = {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}
JSON_BODY_LIMIT = 2 * 1024 * 1024
MULTIPART_OVERHEAD = 512 * 1024


def _is_docs_path(path: str) -> bool:
    return path in DOCS_PATHS or path.startswith("/docs/")


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, docs_enabled: bool = False) -> None:
        self.app = app
        self.docs_enabled = docs_enabled

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        docs = self.docs_enabled and _is_docs_path(path)
        hsts = settings.is_production or settings.cookie_secure

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("X-Frame-Options", "DENY")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
                headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
                headers.setdefault("Content-Security-Policy", DOCS_CSP if docs else API_CSP)
                headers.setdefault("Cache-Control", "no-store")
                if hsts:
                    headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            await send(message)

        await self.app(scope, receive, send_with_headers)


def _upload_limit_bytes() -> int:
    try:
        from app.core.database import SessionLocal
        from app.services.settings_service import get_runtime_settings

        db = SessionLocal()
        try:
            runtime = get_runtime_settings(db)
            return int(runtime.get("max_upload_mb", settings.max_upload_mb)) * 1024 * 1024
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - fall back to the static setting when the DB is unavailable
        logger.debug("Could not read runtime upload limit; using static setting")
        return int(settings.max_upload_mb) * 1024 * 1024


class BodySizeLimitMiddleware:
    """Reject oversized request bodies early based on Content-Length.

    The upload endpoint additionally enforces the runtime byte limit while
    streaming multipart data. Chunked uploads without Content-Length are bounded
    by the reverse proxy (``client_max_body_size``) and the streaming check.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.upload_path = f"{settings.api_v1_prefix}/analysis/upload"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method", "").upper() not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        raw_length = None
        for name, value in scope.get("headers", []):
            if name == b"content-length":
                raw_length = value
                break
        if raw_length is None:
            await self.app(scope, receive, send)
            return
        try:
            length = int(raw_length)
        except ValueError:
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "").rstrip("/")
        if path == self.upload_path:
            limit = _upload_limit_bytes() + MULTIPART_OVERHEAD
            message = "Upload exceeds the configured maximum email size."
        else:
            limit = JSON_BODY_LIMIT
            message = "Request body is too large for this endpoint."
        if length > limit:
            body = json.dumps({"error": {"code": "payload_too_large", "message": message}}).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 413,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"connection", b"close"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return
        await self.app(scope, receive, send)
