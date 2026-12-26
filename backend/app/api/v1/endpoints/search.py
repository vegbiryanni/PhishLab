from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_any_role
from app.core.database import get_db
from app.core.errors import ValidationAppError
from app.core.time import isoformat_utc
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator
from app.models.investigation import AnalystNote, Attachment, Investigation
from app.models.report import Report
from app.models.user import User
from app.services.serializers import (
    campaign_public,
    indicator_public,
    investigation_summary,
    user_public,
)

router = APIRouter(prefix="/search", tags=["search"])


def _pattern(q: str) -> str:
    escaped = q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _count(db: Session, stmt: Any) -> int:
    return int(db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one())


@router.get("")
def global_search(
    q: str = Query(min_length=2, max_length=120),
    limit: int = Query(default=5, ge=1, le=15),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    term = " ".join(q.split())
    if len(term) < 2:
        raise ValidationAppError("Enter at least two characters to search.")
    pattern = _pattern(term)

    # Investigations
    inv_scope = select(Investigation).where(
        or_(
            func.lower(Investigation.investigation_number).like(pattern, escape="\\"),
            func.lower(Investigation.email_subject).like(pattern, escape="\\"),
            func.lower(Investigation.sender).like(pattern, escape="\\"),
            func.lower(Investigation.sender_domain).like(pattern, escape="\\"),
            func.lower(Investigation.recipient).like(pattern, escape="\\"),
        )
    )
    inv_total = _count(db, inv_scope)
    inv_rows = (
        db.execute(inv_scope.order_by(Investigation.risk_score.desc(), Investigation.created_at.desc()).limit(limit))
        .scalars()
        .all()
    )

    # Indicators (search display value only; URL query secrets stay redacted)
    ind_pattern = _pattern(term.strip())
    ind_scope = select(Indicator).where(func.lower(Indicator.indicator_value).like(ind_pattern, escape="\\"))
    ind_total = _count(db, ind_scope)
    ind_rows = (
        db.execute(ind_scope.order_by(Indicator.occurrences.desc(), Indicator.last_seen.desc()).limit(limit))
        .scalars()
        .all()
    )

    # Campaigns
    camp_scope = select(Campaign).where(
        or_(
            func.lower(Campaign.campaign_number).like(pattern, escape="\\"),
            func.lower(Campaign.campaign_name).like(pattern, escape="\\"),
            func.lower(Campaign.description).like(pattern, escape="\\"),
        )
    )
    camp_total = _count(db, camp_scope)
    camp_rows = db.execute(camp_scope.order_by(Campaign.last_seen.desc()).limit(limit)).scalars().all()
    camp_items = []
    for campaign in camp_rows:
        count = int(
            db.execute(
                select(func.count())
                .select_from(CampaignInvestigation)
                .where(CampaignInvestigation.campaign_id == campaign.id)
            ).scalar_one()
        )
        camp_items.append(campaign_public(campaign, count))

    # Notes
    note_scope = select(AnalystNote).where(func.lower(AnalystNote.content).like(pattern, escape="\\"))
    note_total = _count(db, note_scope)
    note_rows = db.execute(note_scope.order_by(AnalystNote.created_at.desc()).limit(limit)).scalars().all()
    note_items = []
    for note in note_rows:
        investigation = db.get(Investigation, note.investigation_id)
        note_items.append(
            {
                "id": str(note.id),
                "investigation_id": str(note.investigation_id),
                "investigation_number": investigation.investigation_number if investigation else None,
                "email_subject": investigation.email_subject if investigation else None,
                "excerpt": note.content[:240],
                "author": (note.user.username if note.user else None),
                "created_at": isoformat_utc(note.created_at),
            }
        )

    # Attachments
    attach_scope = select(Attachment).where(
        or_(
            func.lower(Attachment.filename).like(pattern, escape="\\"),
            func.lower(Attachment.sha256).like(pattern, escape="\\"),
        )
    )
    attach_total = _count(db, attach_scope)
    attach_rows = (
        db.execute(attach_scope.order_by(Attachment.risk_level.desc(), Attachment.created_at.desc()).limit(limit))
        .scalars()
        .all()
    )
    attach_items = []
    for attachment in attach_rows:
        investigation = db.get(Investigation, attachment.investigation_id)
        attach_items.append(
            {
                "id": str(attachment.id),
                "investigation_id": str(attachment.investigation_id),
                "investigation_number": investigation.investigation_number if investigation else None,
                "filename": attachment.filename,
                "sha256": attachment.sha256,
                "risk_level": attachment.risk_level,
                "file_size": attachment.file_size,
                "detected_file_type": attachment.detected_file_type,
            }
        )

    # Reports
    report_scope = select(Report)
    report_items: list[dict[str, Any]] = []
    report_total = 0
    if user.role in {"admin", "analyst"}:
        # Reports have no title column; match investigation subjects/numbers via join.
        report_scope = (
            select(Report)
            .join(Investigation, Investigation.id == Report.investigation_id)
            .where(
                or_(
                    func.lower(Investigation.investigation_number).like(pattern, escape="\\"),
                    func.lower(Investigation.email_subject).like(pattern, escape="\\"),
                )
            )
        )
        report_total = _count(db, report_scope)
        for report in db.execute(report_scope.order_by(Report.created_at.desc()).limit(limit)).scalars().all():
            inv = db.get(Investigation, report.investigation_id)
            report_items.append(
                {
                    "id": str(report.id),
                    "investigation_id": str(report.investigation_id),
                    "investigation_number": inv.investigation_number if inv else None,
                    "report_type": report.report_type,
                    "created_at": isoformat_utc(report.created_at),
                    "download_url": f"/api/v1/reports/{report.id}/download",
                }
            )

    # Users (administrators only)
    user_items: list[dict[str, Any]] = []
    user_total = 0
    if user.role == "admin":
        user_scope = select(User).where(
            or_(
                func.lower(User.username).like(pattern, escape="\\"),
                func.lower(User.email).like(pattern, escape="\\"),
            )
        )
        user_total = _count(db, user_scope)
        user_items = [
            user_public(u) or {}
            for u in db.execute(user_scope.order_by(User.username.asc()).limit(limit)).scalars().all()
        ]

    groups = {
        "investigations": {"items": [investigation_summary(row) for row in inv_rows], "total": inv_total},
        "indicators": {"items": [indicator_public(row) for row in ind_rows], "total": ind_total},
        "campaigns": {"items": camp_items, "total": camp_total},
        "notes": {"items": note_items, "total": note_total},
        "attachments": {"items": attach_items, "total": attach_total},
        "reports": {"items": report_items, "total": report_total},
        "users": {"items": user_items, "total": user_total},
    }
    return {
        "query": term,
        "groups": groups,
        "total": sum(group["total"] for group in groups.values()),
        "note": "Search covers investigation metadata, indicators, campaigns, analyst notes, attachment names/hashes and generated reports. Email bodies and raw attachments are not searched.",
    }
