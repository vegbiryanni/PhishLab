"""Initial administrator bootstrap (first run only)."""

from __future__ import annotations

import logging
import os
import secrets
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password, validate_password_strength
from app.models.user import User
from app.services.audit import log_activity
from app.services.serializers import user_public

logger = logging.getLogger("phishlab.bootstrap")


def bootstrap_password_path() -> Path:
    return Path(settings.secret_file).resolve().parent / "bootstrap_admin_password.txt"


def ensure_bootstrap_admin(
    db: Session, *, password: str | None = None, write_password_file: bool = True
) -> dict[str, Any] | None:
    """Create the first administrator when no users exist.

    The password is taken from ``BOOTSTRAP_ADMIN_PASSWORD`` when provided. When
    it is empty a strong random password is generated and written to a file
    readable only by the server account (never to logs).
    """
    existing = int(db.execute(select(func.count()).select_from(User)).scalar_one())
    if existing > 0:
        return None
    username = settings.bootstrap_admin_username.strip().lower()
    email = settings.bootstrap_admin_email.strip().lower()
    supplied = password if password is not None else settings.bootstrap_admin_password
    generated = False
    if not supplied:
        generated = True
        supplied = f"PhishLab-{secrets.token_urlsafe(15)}!7aA"
    validate_password_strength(supplied, username=username, email=email)
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(supplied),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.flush()
    log_activity(
        db,
        action="bootstrap_admin_created",
        description=f"Initial administrator account '{username}' was created.",
        user_id=user.id,
        details={"generated_password": generated},
    )
    db.commit()
    result: dict[str, Any] = {
        "user": user_public(user),
        "generated_password": supplied if generated else None,
        "password_file": None,
    }
    if generated and write_password_file:
        path = bootstrap_password_path()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(supplied + "\n", encoding="utf-8")
            try:
                os.chmod(path, 0o600)
            except OSError:  # pragma: no cover - Windows ACL mapping
                pass
            result["password_file"] = str(path)
        except OSError:
            logger.error("Could not write bootstrap password file; the generated password was not persisted.")
    return result
