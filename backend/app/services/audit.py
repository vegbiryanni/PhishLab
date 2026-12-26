from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.user import ActivityLog


def log_activity(
    db: Session,
    *,
    action: str,
    description: str,
    investigation_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> ActivityLog:
    """Add an audit/timeline entry to the current transaction.

    Callers must never pass passwords, tokens, API keys or full email bodies.
    """
    entry = ActivityLog(
        action=action,
        description=description,
        investigation_id=investigation_id,
        user_id=user_id,
        details=details or None,
    )
    db.add(entry)
    return entry
