"""Shared FastAPI dependencies: current user, role checks and CSRF validation."""

from __future__ import annotations

import uuid
from collections.abc import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.errors import ForbiddenError, UnauthorizedError
from app.core.security import csrf_tokens_match, decode_session_token
from app.models.user import User

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
ROLES = ("admin", "analyst", "viewer")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(settings.session_cookie_name)
    if not token:
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            token = authorization[7:].strip()
    claims = decode_session_token(token or "")
    try:
        user_id = uuid.UUID(str(claims.get("sub")))
    except (ValueError, TypeError) as exc:
        raise UnauthorizedError("Invalid session token subject.") from exc
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("Account is inactive or no longer exists.")
    request.state.user_id = user.id
    request.state.user_role = user.role
    request.state.csrf_claim = claims.get("csrf")
    return user


def enforce_csrf(request: Request, user: User = Depends(get_current_user)) -> User:
    """Authenticate the request and, for state-changing methods, validate the
    double-submit CSRF token (header == cookie == signed session claim)."""
    if request.method.upper() not in SAFE_METHODS:
        header = request.headers.get("x-csrf-token")
        cookie = request.cookies.get(settings.csrf_cookie_name)
        claim = getattr(request.state, "csrf_claim", None)
        if not csrf_tokens_match(header, cookie, claim):
            raise ForbiddenError(
                "CSRF validation failed. Reload the application and try again.",
                code="csrf_failed",
            )
    return user


def require_roles(*roles: str) -> Callable[..., User]:
    allowed = set(roles)

    def checker(user: User = Depends(enforce_csrf)) -> User:
        if user.role not in allowed:
            raise ForbiddenError("Your role does not permit this action.", code="insufficient_role")
        return user

    return checker


require_admin = require_roles("admin")
require_analyst = require_roles("admin", "analyst")
require_any_role = require_roles("admin", "analyst", "viewer")
