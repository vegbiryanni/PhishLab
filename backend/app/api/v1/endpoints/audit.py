from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.database import get_db
from app.core.errors import ValidationAppError
from app.models.user import ActivityLog, User
from app.services.serializers import audit_public

router = APIRouter(prefix="/audit-logs", tags=["audit"])


def _parse_dt(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationAppError(f"Invalid date filter '{value}'. Use ISO 8601 format.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    if end_of_day and len(value.strip()) <= 10:
        parsed = parsed + timedelta(days=1) - timedelta(microseconds=1)
    return parsed.astimezone(UTC)


def _parse_uuid(value: str, label: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ValidationAppError(f"{label} must be a valid UUID.") from exc


@router.get("")
def list_audit_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    action: str | None = Query(default=None, max_length=100),
    user_id: str | None = Query(default=None),
    investigation_id: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if action:
        conditions.append(ActivityLog.action == action.strip())
    if user_id:
        conditions.append(ActivityLog.user_id == _parse_uuid(user_id, "user_id"))
    if investigation_id:
        conditions.append(ActivityLog.investigation_id == _parse_uuid(investigation_id, "investigation_id"))
    if q and q.strip():
        pattern = f"%{q.strip().lower()}%"
        conditions.append(
            or_(func.lower(ActivityLog.description).like(pattern), func.lower(ActivityLog.action).like(pattern))
        )
    after = _parse_dt(date_from)
    before = _parse_dt(date_to, end_of_day=True)
    if after:
        conditions.append(ActivityLog.created_at >= after)
    if before:
        conditions.append(ActivityLog.created_at <= before)

    count_stmt = select(func.count()).select_from(ActivityLog)
    stmt = select(ActivityLog).order_by(ActivityLog.created_at.desc(), ActivityLog.id.asc())
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        stmt = stmt.where(*conditions)
    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars().all()

    facet_rows = db.execute(
        select(ActivityLog.action, func.count())
        .group_by(ActivityLog.action)
        .order_by(func.count().desc(), ActivityLog.action.asc())
        .limit(100)
    ).all()
    return {
        "items": [audit_public(entry) for entry in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
        "actions": [{"action": str(name), "count": int(count)} for name, count in facet_rows],
        "note": (
            "The audit trail records sign-ins, investigation activity, note changes, report generation and "
            "administrative actions. Passwords, session tokens, API keys and raw email bodies are never logged."
        ),
    }
