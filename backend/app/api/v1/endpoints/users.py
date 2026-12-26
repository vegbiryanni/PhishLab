from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.database import get_db
from app.core.errors import ConflictError, NotFoundError
from app.core.security import hash_password, validate_password_strength
from app.models.investigation import AnalystNote
from app.models.user import User
from app.schemas import MessageResponse, UserCreate, UserUpdate
from app.services.audit import log_activity
from app.services.serializers import user_public

router = APIRouter(prefix="/users", tags=["users"])


def _active_admin_count(db: Session, exclude_id: uuid.UUID | None = None) -> int:
    stmt = select(func.count()).select_from(User).where(User.role == "admin", User.is_active.is_(True))
    if exclude_id is not None:
        stmt = stmt.where(User.id != exclude_id)
    return int(db.execute(stmt).scalar_one())


@router.get("")
def list_users(
    q: str | None = Query(default=None, max_length=120),
    role: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(User).order_by(User.created_at.asc())
    if q:
        pattern = f"%{q.strip().lower()}%"
        stmt = stmt.where(or_(func.lower(User.username).like(pattern), func.lower(User.email).like(pattern)))
    if role:
        stmt = stmt.where(User.role == role)
    if is_active is not None:
        stmt = stmt.where(User.is_active.is_(is_active))
    users = db.execute(stmt).scalars().all()
    return {"users": [user_public(u) for u in users], "total": len(users)}


@router.post("", status_code=201)
def create_user(
    payload: UserCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    username = payload.username.strip().lower()
    email = str(payload.email).strip().lower()
    if db.execute(select(User).where(func.lower(User.username) == username)).scalar_one_or_none() is not None:
        raise ConflictError("Username already exists.", code="username_taken")
    if db.execute(select(User).where(func.lower(User.email) == email)).scalar_one_or_none() is not None:
        raise ConflictError("Email address already exists.", code="email_taken")
    validate_password_strength(payload.password, username=username, email=email)
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    log_activity(
        db,
        action="user_created",
        description=f"Administrator created user '{username}' with role {payload.role}.",
        user_id=admin.id,
        details={"target_user_id": str(user.id), "role": payload.role},
    )
    db.commit()
    return user_public(user) or {}


@router.get("/{user_id}")
def get_user(user_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")
    return user_public(user) or {}


@router.patch("/{user_id}")
def update_user(
    user_id: uuid.UUID, payload: UserUpdate, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")
    changes: dict[str, Any] = {}
    if payload.email is not None:
        email = str(payload.email).strip().lower()
        existing = db.execute(
            select(User).where(func.lower(User.email) == email, User.id != user.id)
        ).scalar_one_or_none()
        if existing is not None:
            raise ConflictError("Email address already exists.", code="email_taken")
        user.email = email
        changes["email"] = True
    if payload.role is not None and payload.role != user.role:
        if user.role == "admin" and payload.role != "admin":
            if user.id == admin.id:
                raise ConflictError("You cannot remove your own administrator role.", code="self_demotion")
            if _active_admin_count(db, exclude_id=user.id) == 0:
                raise ConflictError("At least one active administrator is required.", code="last_admin")
        user.role = payload.role
        changes["role"] = payload.role
    if payload.is_active is not None and payload.is_active != user.is_active:
        if not payload.is_active:
            if user.id == admin.id:
                raise ConflictError("You cannot deactivate your own account.", code="self_deactivation")
            if user.role == "admin" and _active_admin_count(db, exclude_id=user.id) == 0:
                raise ConflictError("At least one active administrator is required.", code="last_admin")
        user.is_active = payload.is_active
        changes["is_active"] = payload.is_active
    if payload.password is not None:
        validate_password_strength(payload.password, username=user.username, email=user.email)
        user.password_hash = hash_password(payload.password)
        changes["password_reset"] = True
    if changes:
        log_activity(
            db,
            action="user_updated",
            description=f"Administrator updated user '{user.username}'.",
            user_id=admin.id,
            details={"target_user_id": str(user.id), "changes": changes},
        )
        db.commit()
    return user_public(user) or {}


@router.delete("/{user_id}", response_model=MessageResponse)
def delete_user(
    user_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, str]:
    user = db.get(User, user_id)
    if user is None:
        raise NotFoundError("User not found.")
    if user.id == admin.id:
        raise ConflictError("You cannot delete your own account.", code="self_delete")
    if user.role == "admin" and user.is_active and _active_admin_count(db, exclude_id=user.id) == 0:
        raise ConflictError("At least one active administrator is required.", code="last_admin")
    note_count = db.execute(
        select(func.count()).select_from(AnalystNote).where(AnalystNote.user_id == user.id)
    ).scalar_one()
    if note_count:
        raise ConflictError(
            "This user has authored analyst notes and cannot be deleted. Deactivate the account instead.",
            code="user_has_notes",
        )
    username = user.username
    log_activity(
        db,
        action="user_deleted",
        description=f"Administrator deleted user '{username}'. Deactivate accounts instead when audit history must be preserved.",
        user_id=admin.id,
        details={"target_user_id": str(user_id), "target_username": username},
    )
    db.delete(user)
    db.commit()
    return {"message": "User deleted."}
