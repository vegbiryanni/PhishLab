"""Password hashing, JWT session tokens, CSRF tokens and password policy."""

from __future__ import annotations

import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings
from app.core.errors import UnauthorizedError, ValidationAppError

JWT_ALGORITHM = "HS256"
JWT_TYPE = "session"

# Argon2id parameters come from configuration; tests may lower the time cost.
_hashers: dict[int, PasswordHash] = {}


def _password_hash() -> PasswordHash:
    cost = max(1, int(settings.password_hash_time_cost))
    if cost not in _hashers:
        _hashers[cost] = PasswordHash((Argon2Hasher(time_cost=cost),))
    return _hashers[cost]


def hash_password(password: str) -> str:
    return _password_hash().hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bool(_password_hash().verify(password, password_hash))
    except Exception:  # noqa: BLE001 - malformed hashes must simply fail verification
        return False


def validate_password_strength(password: str, *, username: str = "", email: str = "") -> None:
    problems: list[str] = []
    if len(password or "") < 12:
        problems.append("at least 12 characters")
    if len(password or "") > 200:
        problems.append("no more than 200 characters")
    classes = sum(
        [
            any(ch.islower() for ch in password or ""),
            any(ch.isupper() for ch in password or ""),
            any(ch.isdigit() for ch in password or ""),
            any(not ch.isalnum() for ch in password or ""),
        ]
    )
    if classes < 3:
        problems.append("at least three of lowercase, uppercase, digit and symbol characters")
    lowered = (password or "").lower()
    if username and username.lower() in lowered:
        problems.append("must not contain the username")
    if email and email.split("@")[0].lower() in lowered and len(email.split("@")[0]) >= 3:
        problems.append("must not contain the email mailbox name")
    if password and password.lower() in {"password", "password123", "phishlab123!", "changeme123!"}:
        problems.append("must not be a common password")
    if problems:
        raise ValidationAppError("Password does not meet policy: " + "; ".join(problems) + ".")


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def create_session_token(user_id: uuid.UUID, role: str, csrf_token: str) -> tuple[str, datetime]:
    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=int(settings.access_token_expire_minutes))
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "csrf": csrf_token,
        "type": JWT_TYPE,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "jti": secrets.token_urlsafe(12),
    }
    token = jwt.encode(payload, settings.resolved_secret_key(), algorithm=JWT_ALGORITHM)
    return token, expires_at


def decode_session_token(token: str) -> dict[str, Any]:
    if not token:
        raise UnauthorizedError("Authentication required.")
    try:
        claims = jwt.decode(
            token,
            settings.resolved_secret_key(),
            algorithms=[JWT_ALGORITHM],
            options={"require": ["sub", "exp", "iat", "csrf", "type"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise UnauthorizedError("Session expired. Sign in again.") from exc
    except jwt.PyJWTError as exc:
        raise UnauthorizedError("Invalid session token.") from exc
    if claims.get("type") != JWT_TYPE:
        raise UnauthorizedError("Invalid session token type.")
    return claims


def csrf_tokens_match(header_value: str | None, cookie_value: str | None, claim_value: str | None) -> bool:
    if not header_value or not cookie_value or not claim_value:
        return False
    return hmac.compare_digest(header_value, cookie_value) and hmac.compare_digest(header_value, claim_value)


def cookie_max_age() -> int:
    return int(settings.access_token_expire_minutes) * 60
