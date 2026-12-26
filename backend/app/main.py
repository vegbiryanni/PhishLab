"""PhishLab FastAPI application entry point."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.database import SessionLocal
from app.core.errors import AppError, RateLimitError
from app.core.middleware import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from app.core.time import isoformat_utc, utcnow

logger = logging.getLogger("phishlab.main")


def configure_logging() -> None:
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _startup_tasks() -> None:
    # Prepare storage roots. Failures are logged; the health endpoint and API
    # errors will surface storage problems if they persist.
    try:
        from app.services.artifacts import get_storage

        get_storage()
    except Exception as exc:  # noqa: BLE001
        logger.error("Artifact storage could not be initialised: %s", type(exc).__name__)

    if not settings.bootstrap_admin_enabled:
        return
    db = SessionLocal()
    try:
        # Only attempt bootstrap when the schema is present (migrations should
        # have been applied by the entrypoint or `python -m app.cli init-db`).
        db.execute(text("SELECT 1 FROM users LIMIT 1"))
    except SQLAlchemyError:
        db.rollback()
        logger.info("User table not available yet; skipping bootstrap administrator check.")
        return
    finally:
        db.close()

    from app.services.bootstrap import ensure_bootstrap_admin

    db = SessionLocal()
    try:
        info = ensure_bootstrap_admin(db)
        if info is not None:
            if info.get("password_file"):
                logger.warning(
                    "Created initial administrator '%s'. The generated password was written to %s",
                    info["user"]["username"],
                    info["password_file"],
                )
            else:
                logger.info(
                    "Created initial administrator '%s' from environment configuration.", info["user"]["username"]
                )
    except Exception as exc:  # noqa: BLE001 - startup must not crash on bootstrap issues
        db.rollback()
        logger.warning("Bootstrap administrator was not created: %s: %s", type(exc).__name__, str(exc)[:240])
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging()
    _startup_tasks()
    yield


def _error_payload(code: str, message: str, details: Any = None) -> dict[str, Any]:
    payload: dict[str, Any] = {"error": {"code": code, "message": message}}
    if details is not None:
        payload["error"]["details"] = details
    return payload


def create_app() -> FastAPI:
    docs_available = settings.docs_available
    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        description=(
            "Email threat-intelligence, phishing detection and investigation platform. "
            "Static analysis only: attachments are never executed and URLs are never visited."
        ),
        docs_url="/docs" if docs_available else None,
        redoc_url="/redoc" if docs_available else None,
        openapi_url="/openapi.json" if docs_available else None,
        lifespan=lifespan,
    )

    allowed_hosts = settings.allowed_host_list()
    if allowed_hosts and allowed_hosts != ["*"]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)
    app.add_middleware(BodySizeLimitMiddleware)
    app.add_middleware(SecurityHeadersMiddleware, docs_enabled=docs_available)
    origins = settings.cors_origin_list()
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", "X-CSRF-Token", "Authorization", "Accept"],
            expose_headers=["Content-Disposition", "Retry-After"],
            max_age=600,
        )

    @app.exception_handler(AppError)
    async def handle_app_error(_: Request, exc: AppError) -> JSONResponse:
        headers: dict[str, str] = {}
        if isinstance(exc, RateLimitError):
            headers["Retry-After"] = str(exc.retry_after)
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(exc.code, exc.message, exc.details),
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Only field locations, messages and types are returned; raw input values
        # are deliberately omitted so secrets in rejected payloads are not echoed.
        details = []
        for error in exc.errors()[:50]:
            location = [
                str(part) for part in error.get("loc", ()) if part not in {"body", "query", "path", "header", "cookie"}
            ]
            details.append(
                {
                    "field": ".".join(location) or "request",
                    "message": str(error.get("msg", "Invalid value"))[:300],
                    "type": str(error.get("type", "value_error")),
                }
            )
        return JSONResponse(
            status_code=422, content=_error_payload("validation_error", "Request validation failed.", details)
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        messages = {
            400: "Bad request.",
            401: "Authentication required.",
            403: "You do not have permission to perform this action.",
            404: "Resource not found.",
            405: "Method not allowed for this resource.",
            413: "Request body is too large.",
        }
        detail = exc.detail if isinstance(exc.detail, str) else ""
        message = messages.get(exc.status_code) or (
            detail if detail and not detail.lower().startswith("not found") else "Request failed."
        )
        if exc.status_code == 404 and detail == "Not Found":
            message = "Resource not found."
        code = {
            400: "bad_request",
            401: "unauthorized",
            403: "forbidden",
            404: "not_found",
            405: "method_not_allowed",
            413: "payload_too_large",
        }.get(exc.status_code, f"http_{exc.status_code}")
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(code, message),
            headers=dict(exc.headers or {}),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        # Never log request bodies, headers or query strings here.
        logger.error("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content=_error_payload(
                "internal_error", "An unexpected server error occurred. The failure was logged for administrators."
            ),
        )

    @app.get("/", include_in_schema=False)
    def root() -> dict[str, Any]:
        return {
            "name": settings.app_name,
            "version": settings.app_version,
            "api": settings.api_v1_prefix,
            "docs": "/docs" if docs_available else None,
            "health": f"{settings.api_v1_prefix}/system/health",
            "time": isoformat_utc(utcnow()),
        }

    app.include_router(api_router, prefix=settings.api_v1_prefix)
    return app


app = create_app()
