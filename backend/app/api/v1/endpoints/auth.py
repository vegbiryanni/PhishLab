from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, enforce_csrf, get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.core.errors import ConflictError, UnauthorizedError
from app.core.rate_limit import limiter
from app.core.security import (
    cookie_max_age,
    create_session_token,
    decode_session_token,
    generate_csrf_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.core.time import utcnow
from app.models.user import User
from app.schemas import ChangePasswordRequest, LoginRequest, LoginResponse, MessageResponse, UpdateProfileRequest
from app.services.audit import log_activity
from app.services.serializers import user_public

router = APIRouter(prefix="/auth", tags=["auth"])


def set_session_cookies(response: Response, token: str, csrf_token: str) -> None:
    max_age = cookie_max_age()
    common: dict[str, Any] = {
        "max_age": max_age,
        "path": "/",
        "samesite": settings.cookie_samesite,
        "secure": settings.cookie_secure,
    }
    if settings.cookie_domain:
        common["domain"] = settings.cookie_domain
    response.set_cookie(key=settings.session_cookie_name, value=token, httponly=True, **common)
    response.set_cookie(key=settings.csrf_cookie_name, value=csrf_token, httponly=False, **common)


def clear_session_cookies(response: Response) -> None:
    common: dict[str, Any] = {
        "path": "/",
        "samesite": settings.cookie_samesite,
        "secure": settings.cookie_secure,
    }
    if settings.cookie_domain:
        common["domain"] = settings.cookie_domain
    response.delete_cookie(key=settings.session_cookie_name, httponly=True, **common)
    response.delete_cookie(key=settings.csrf_cookie_name, httponly=False, **common)


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    limiter.check(f"login:{client_ip(request)}", limit=20, window_seconds=300)
    identifier = payload.username.strip().lower()
    user = db.execute(
        select(User).where(or_(func.lower(User.username) == identifier, func.lower(User.email) == identifier))
    ).scalar_one_or_none()
    if user is None or not verify_password(payload.password, user.password_hash):
        log_activity(
            db,
            action="login_failed",
            description="Failed sign-in attempt.",
            details={"ip": client_ip(request), "identifier": identifier[:120]},
        )
        db.commit()
        raise UnauthorizedError("Invalid username or password.")
    if not user.is_active:
        log_activity(
            db,
            action="login_blocked",
            description="Sign-in attempt for an inactive account was rejected.",
            user_id=user.id,
            details={"ip": client_ip(request)},
        )
        db.commit()
        raise UnauthorizedError("This account is inactive. Contact an administrator.")
    csrf_token = generate_csrf_token()
    token, expires_at = create_session_token(user.id, user.role, csrf_token)
    user.last_login_at = utcnow()
    log_activity(
        db,
        action="login",
        description="User signed in.",
        user_id=user.id,
        details={"ip": client_ip(request)},
    )
    db.commit()
    set_session_cookies(response, token, csrf_token)
    return {"user": user_public(user), "csrf_token": csrf_token, "expires_at": expires_at}


@router.post("/logout", response_model=MessageResponse)
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, str]:
    token = request.cookies.get(settings.session_cookie_name)
    if token:
        try:
            claims = decode_session_token(token)
            import uuid

            user_id = uuid.UUID(str(claims.get("sub")))
            if db.get(User, user_id) is not None:
                log_activity(db, action="logout", description="User signed out.", user_id=user_id, details={})
                db.commit()
        except Exception:  # noqa: BLE001 - logout must always succeed and clear cookies
            db.rollback()
    clear_session_cookies(response)
    return {"message": "Signed out."}


@router.get("/me")
def me(request: Request, user: User = Depends(get_current_user)) -> dict[str, Any]:
    payload = user_public(user) or {}
    payload["csrf_token"] = getattr(request.state, "csrf_claim", None)
    payload["permissions"] = permissions_for(user.role)
    return payload


def permissions_for(role: str) -> dict[str, bool]:
    is_admin = role == "admin"
    can_write = role in {"admin", "analyst"}
    return {
        "manage_users": is_admin,
        "manage_settings": is_admin,
        "view_audit_logs": is_admin,
        "upload_email": can_write,
        "update_investigations": can_write,
        "write_notes": can_write,
        "run_intelligence_lookup": can_write,
        "generate_reports": can_write,
        "manage_campaigns": can_write,
        "delete_data": is_admin,
    }


@router.patch("/profile")
def update_profile(
    payload: UpdateProfileRequest, user: User = Depends(enforce_csrf), db: Session = Depends(get_db)
) -> dict[str, Any]:
    if payload.email is not None:
        email = str(payload.email).strip().lower()
        existing = db.execute(
            select(User).where(func.lower(User.email) == email, User.id != user.id)
        ).scalar_one_or_none()
        if existing is not None:
            raise ConflictError("That email address is already in use.", code="email_taken")
        user.email = email
        log_activity(db, action="profile_updated", description="User updated their email address.", user_id=user.id)
        db.commit()
    return user_public(user) or {}


@router.post("/change-password", response_model=MessageResponse)
def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    user: User = Depends(enforce_csrf),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    if not verify_password(payload.current_password, user.password_hash):
        raise UnauthorizedError("Current password is incorrect.", code="invalid_current_password")
    if verify_password(payload.new_password, user.password_hash):
        raise ConflictError("The new password must differ from the current password.", code="password_reused")
    validate_password_strength(payload.new_password, username=user.username, email=user.email)
    user.password_hash = hash_password(payload.new_password)
    csrf_token = generate_csrf_token()
    token, _ = create_session_token(user.id, user.role, csrf_token)
    log_activity(
        db,
        action="password_changed",
        description="User changed their password.",
        user_id=user.id,
    )
    db.commit()
    set_session_cookies(response, token, csrf_token)
    return {"message": "Password changed. Other existing sessions remain valid until they expire."}
