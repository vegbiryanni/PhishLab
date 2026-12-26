from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, case, cast, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any_role
from app.core.database import get_db
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.time import isoformat_utc, utcnow
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import (
    AnalysisJob,
    AnalysisResult,
    AnalystNote,
    Attachment,
    EmailArtifact,
    Finding,
    Investigation,
)
from app.models.report import Report
from app.models.user import ActivityLog, User
from app.schemas import InvestigationUpdate, MessageResponse, NoteCreate, NoteUpdate
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.comparison import compare_investigations
from app.services.serializers import (
    artifact_public,
    attachment_public,
    audit_public,
    campaign_brief,
    finding_public,
    indicator_public,
    investigation_summary,
    job_public,
    note_public,
)
from app.services.settings_service import get_runtime_settings

router = APIRouter(prefix="/investigations", tags=["investigations"])
notes_router = APIRouter(prefix="/notes", tags=["notes"])

STATUSES = ("new", "triage", "investigating", "resolved", "false_positive", "closed")
CLOSED_STATUSES = {"resolved", "false_positive", "closed"}
PRIORITIES = ("low", "medium", "high", "urgent")
SEVERITY_SORT = case(
    (Investigation.severity == "critical", 5),
    (Investigation.severity == "high", 4),
    (Investigation.severity == "medium", 3),
    (Investigation.severity == "low", 2),
    else_=1,
)


def get_investigation(db: Session, investigation_id: uuid.UUID) -> Investigation:
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise NotFoundError("Investigation not found.")
    return investigation


def _parse_dt(value: str | None, *, end_of_day: bool = False) -> datetime | None:
    if not value:
        return None
    try:
        text = value.strip().replace("Z", "+00:00")
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationAppError(f"Invalid date filter '{value}'. Use ISO 8601 format.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    if end_of_day and len(value.strip()) <= 10:
        parsed = parsed + timedelta(days=1) - timedelta(microseconds=1)
    return parsed.astimezone(UTC)


def _result(db: Session, investigation_id: uuid.UUID, analysis_type: str) -> dict[str, Any]:
    row = db.execute(
        select(AnalysisResult).where(
            AnalysisResult.investigation_id == investigation_id, AnalysisResult.analysis_type == analysis_type
        )
    ).scalar_one_or_none()
    return row.results_json if row is not None and isinstance(row.results_json, dict) else {}


def _findings(db: Session, investigation_id: uuid.UUID) -> list[Finding]:
    return (
        db.execute(
            select(Finding)
            .where(Finding.investigation_id == investigation_id)
            .order_by(Finding.risk_contribution.desc(), Finding.created_at.asc())
        )
        .scalars()
        .all()
    )


def _linked_indicators(db: Session, investigation_id: uuid.UUID) -> list[dict[str, Any]]:
    rows = db.execute(
        select(InvestigationIndicator, Indicator)
        .join(Indicator, Indicator.id == InvestigationIndicator.indicator_id)
        .where(InvestigationIndicator.investigation_id == investigation_id)
        .order_by(Indicator.indicator_type.asc(), Indicator.risk_level.desc(), Indicator.occurrences.desc())
    ).all()
    grouped: dict[uuid.UUID, dict[str, Any]] = {}
    for link, indicator in rows:
        entry = grouped.get(indicator.id)
        if entry is None:
            entry = {
                "indicator": indicator_public(indicator),
                "links": [],
                "sources": [],
                "detection_modules": [],
                "_rank": {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}.get(indicator.risk_level, 0),
            }
            grouped[indicator.id] = entry
        entry["links"].append(
            {
                "id": str(link.id),
                "source": link.source,
                "detection_module": link.detection_module,
                "confidence": link.confidence,
                "occurrences": link.occurrences,
                "first_seen": isoformat_utc(link.first_seen),
                "last_seen": isoformat_utc(link.last_seen),
            }
        )
        if link.source not in entry["sources"]:
            entry["sources"].append(link.source)
        if link.detection_module not in entry["detection_modules"]:
            entry["detection_modules"].append(link.detection_module)
    items = sorted(
        grouped.values(),
        key=lambda e: (-e["_rank"], e["indicator"]["indicator_type"], e["indicator"]["indicator_value"]),
    )
    for item in items:
        item.pop("_rank", None)
    return items


@router.get("")
def list_investigations(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    analysis_status: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    sender_domain: str | None = Query(default=None, max_length=255),
    campaign_id: str | None = Query(default=None),
    assigned: str | None = Query(default=None, description="'me', 'unassigned', or a user UUID"),
    created_after: str | None = Query(default=None),
    created_before: str | None = Query(default=None),
    sort: str = Query(default="created_at"),
    order: str = Query(default="desc"),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if q:
        pattern = f"%{q.strip().lower()}%"
        conditions.append(
            or_(
                func.lower(Investigation.email_subject).like(pattern),
                func.lower(Investigation.sender).like(pattern),
                func.lower(Investigation.sender_domain).like(pattern),
                func.lower(Investigation.recipient).like(pattern),
                func.lower(Investigation.investigation_number).like(pattern),
                func.lower(cast(Investigation.tags, String)).like(pattern),
            )
        )
    if severity:
        if severity not in {"informational", "low", "medium", "high", "critical"}:
            raise ValidationAppError("Invalid severity filter.")
        conditions.append(Investigation.severity == severity)
    if status:
        if status == "open":
            conditions.append(Investigation.status.notin_(CLOSED_STATUSES))
        elif status == "closed":
            conditions.append(Investigation.status.in_(CLOSED_STATUSES))
        elif status in STATUSES:
            conditions.append(Investigation.status == status)
        else:
            raise ValidationAppError("Invalid status filter.")
    if analysis_status:
        conditions.append(Investigation.analysis_status == analysis_status)
    if priority:
        conditions.append(Investigation.priority == priority)
    if sender_domain:
        conditions.append(Investigation.sender_domain == sender_domain.strip().lower())
    if assigned:
        if assigned == "me":
            conditions.append(Investigation.assigned_user_id == user.id)
        elif assigned == "unassigned":
            conditions.append(Investigation.assigned_user_id.is_(None))
        else:
            try:
                conditions.append(Investigation.assigned_user_id == uuid.UUID(assigned))
            except ValueError as exc:
                raise ValidationAppError("assigned must be 'me', 'unassigned' or a user UUID.") from exc
    after = _parse_dt(created_after)
    before = _parse_dt(created_before, end_of_day=True)
    if after:
        conditions.append(Investigation.created_at >= after)
    if before:
        conditions.append(Investigation.created_at <= before)

    join_campaign = bool(campaign_id)
    if campaign_id:
        try:
            campaign_uuid = uuid.UUID(campaign_id)
        except ValueError as exc:
            raise ValidationAppError("Invalid campaign_id filter.") from exc
        conditions.append(CampaignInvestigation.campaign_id == campaign_uuid)

    sort_map = {
        "created_at": Investigation.created_at,
        "updated_at": Investigation.updated_at,
        "risk_score": Investigation.risk_score,
        "severity": SEVERITY_SORT,
    }
    sort_column = sort_map.get(sort)
    if sort_column is None:
        raise ValidationAppError("sort must be one of created_at, updated_at, risk_score, severity.")
    if order not in {"asc", "desc"}:
        raise ValidationAppError("order must be 'asc' or 'desc'.")
    ordering = sort_column.asc() if order == "asc" else sort_column.desc()

    count_stmt = select(func.count()).select_from(Investigation)
    if join_campaign:
        count_stmt = count_stmt.join(CampaignInvestigation, CampaignInvestigation.investigation_id == Investigation.id)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
    total = int(db.execute(count_stmt).scalar_one())

    stmt = select(Investigation)
    if join_campaign:
        stmt = stmt.join(CampaignInvestigation, CampaignInvestigation.investigation_id == Investigation.id)
    if conditions:
        stmt = stmt.where(*conditions)
    stmt = stmt.order_by(ordering, Investigation.id.asc()).offset((page - 1) * page_size).limit(page_size)
    items = [investigation_summary(inv) for inv in db.execute(stmt).scalars().all()]
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
    }


@router.get("/compare")
def compare(
    left_id: uuid.UUID = Query(...),
    right_id: uuid.UUID = Query(...),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if left_id == right_id:
        raise ValidationAppError("Choose two different investigations to compare.")
    left = get_investigation(db, left_id)
    right = get_investigation(db, right_id)
    threshold = float(get_runtime_settings(db).get("correlation_threshold", 0.55))
    return compare_investigations(db, left, right, threshold)


@router.get("/{investigation_id}")
def get_investigation_detail(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    findings = _findings(db, investigation.id)
    attachments = (
        db.execute(
            select(Attachment)
            .where(Attachment.investigation_id == investigation.id)
            .order_by(Attachment.created_at.asc())
        )
        .scalars()
        .all()
    )
    latest_job = (
        db.execute(
            select(AnalysisJob)
            .where(AnalysisJob.investigation_id == investigation.id)
            .order_by(AnalysisJob.created_at.desc())
        )
        .scalars()
        .first()
    )
    risk = _result(db, investigation.id, "risk")
    campaign = None
    link = investigation.campaign_link
    if link is not None and link.campaign is not None:
        campaign = campaign_brief(link.campaign)
        if campaign is not None:
            campaign["correlation_reason"] = link.correlation_reason
            campaign["link_confidence"] = link.confidence
            campaign["signals"] = link.signals_json or {}
    return {
        "investigation": investigation_summary(investigation),
        "artifact": artifact_public(investigation.artifact),
        "risk": risk,
        "findings": [finding_public(f) for f in findings],
        "attachments": [attachment_public(a) for a in attachments],
        "campaign": campaign,
        "latest_job": job_public(latest_job) if latest_job else None,
    }


@router.get("/{investigation_id}/overview")
def investigation_overview(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    findings = _findings(db, investigation.id)
    risk = _result(db, investigation.id, "risk")
    modules = {
        analysis_type: _result(db, investigation.id, analysis_type).get("summary", {})
        for analysis_type in ("headers", "authentication", "urls", "domains", "attachments", "content", "iocs")
    }
    latest_job = (
        db.execute(
            select(AnalysisJob)
            .where(AnalysisJob.investigation_id == investigation.id)
            .order_by(AnalysisJob.created_at.desc())
        )
        .scalars()
        .first()
    )
    campaign = None
    link = investigation.campaign_link
    if link is not None and link.campaign is not None:
        campaign = campaign_brief(link.campaign)
        if campaign is not None:
            campaign["correlation_reason"] = link.correlation_reason
            campaign["link_confidence"] = link.confidence
    return {
        "investigation": investigation_summary(investigation),
        "artifact": artifact_public(investigation.artifact),
        "risk": risk,
        "findings": [finding_public(f) for f in findings],
        "module_summaries": modules,
        "campaign": campaign,
        "latest_job": job_public(latest_job) if latest_job else None,
        "note_count": int(
            db.execute(
                select(func.count()).select_from(AnalystNote).where(AnalystNote.investigation_id == investigation.id)
            ).scalar_one()
        ),
        "report_count": int(
            db.execute(
                select(func.count()).select_from(Report).where(Report.investigation_id == investigation.id)
            ).scalar_one()
        ),
    }


@router.get("/{investigation_id}/email")
def investigation_email(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "email")
    return {
        "investigation_id": str(investigation.id),
        "artifact": artifact_public(investigation.artifact),
        **result,
        "available": bool(result),
    }


@router.get("/{investigation_id}/authentication")
def investigation_authentication(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "authentication")
    auth_findings = [finding_public(f) for f in _findings(db, investigation.id) if f.rule_id.startswith("AUTH_")]
    return {"investigation_id": str(investigation.id), **result, "findings": auth_findings, "available": bool(result)}


@router.get("/{investigation_id}/urls")
def investigation_urls(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "urls")
    urls = result.get("urls", [])
    urls_sorted = sorted(
        urls,
        key=lambda u: (-int(u.get("risk_score") or 0), u.get("normalized_url") or ""),
    )
    return {
        "investigation_id": str(investigation.id),
        "summary": result.get("summary", {}),
        "urls": urls_sorted,
        "available": bool(result),
        "note": "URLs were parsed statically. PhishLab never visits, resolves or fetches any URL. Query values for sensitive parameter names are redacted.",
    }


@router.get("/{investigation_id}/domains")
def investigation_domains(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "domains")
    return {
        "investigation_id": str(investigation.id),
        "summary": result.get("summary", {}),
        "domains": result.get("domains", []),
        "suspicious_roots": result.get("suspicious_roots", []),
        "available": bool(result),
    }


@router.get("/{investigation_id}/attachments")
def investigation_attachments(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "attachments")
    rows = (
        db.execute(
            select(Attachment)
            .where(Attachment.investigation_id == investigation.id)
            .order_by(Attachment.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {
        "investigation_id": str(investigation.id),
        "summary": result.get("summary", {}),
        "attachments": result.get("attachments", []),
        "records": [attachment_public(a) for a in rows],
        "available": bool(result),
        "note": "Attachments were inspected statically in memory. They were never executed, rendered or opened through the operating system, and original files are not downloadable.",
    }


@router.get("/{investigation_id}/content")
def investigation_content(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "content")
    content_findings = [finding_public(f) for f in _findings(db, investigation.id) if f.rule_id.startswith("CONTENT_")]
    return {
        "investigation_id": str(investigation.id),
        **result,
        "findings": content_findings,
        "available": bool(result),
    }


@router.get("/{investigation_id}/iocs")
def investigation_iocs(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    result = _result(db, investigation.id, "iocs")
    items = _linked_indicators(db, investigation.id)
    return {
        "investigation_id": str(investigation.id),
        "summary": result.get("summary", {}),
        "items": items,
        "total": len(items),
        "available": bool(result),
    }


@router.get("/{investigation_id}/timeline")
def investigation_timeline(
    investigation_id: uuid.UUID,
    limit: int = Query(default=200, ge=1, le=500),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    entries = (
        db.execute(
            select(ActivityLog)
            .where(ActivityLog.investigation_id == investigation.id)
            .order_by(ActivityLog.created_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return {
        "investigation_id": str(investigation.id),
        "events": [audit_public(e) for e in entries],
        "total": len(entries),
    }


@router.get("/{investigation_id}/notes")
def list_notes(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    notes = (
        db.execute(
            select(AnalystNote)
            .where(AnalystNote.investigation_id == investigation.id)
            .order_by(AnalystNote.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {"investigation_id": str(investigation.id), "items": [note_public(n) for n in notes], "total": len(notes)}


@router.post("/{investigation_id}/notes", status_code=201)
def create_note(
    investigation_id: uuid.UUID,
    payload: NoteCreate,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    content = payload.content.strip()
    if not content:
        raise ValidationAppError("Note content cannot be empty.")
    note = AnalystNote(investigation_id=investigation.id, user_id=user.id, content=content)
    db.add(note)
    db.flush()
    log_activity(
        db,
        action="note_added",
        description="Analyst note added.",
        investigation_id=investigation.id,
        user_id=user.id,
        details={"note_id": str(note.id), "length": len(content)},
    )
    db.commit()
    db.refresh(note)
    return note_public(note)


@router.patch("/{investigation_id}")
def update_investigation(
    investigation_id: uuid.UUID,
    payload: InvestigationUpdate,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    investigation = get_investigation(db, investigation_id)
    fields = payload.model_fields_set
    changes: dict[str, Any] = {}
    events: list[tuple[str, str]] = []

    if "status" in fields and payload.status is not None and payload.status != investigation.status:
        new_status = payload.status
        closure_reason = (
            (payload.closure_reason or "").strip()
            if "closure_reason" in fields
            else (investigation.closure_reason or "")
        )
        if new_status in CLOSED_STATUSES:
            if len(closure_reason) < 3:
                raise ValidationAppError(
                    "A closure reason of at least 3 characters is required when resolving or closing an investigation."
                )
            investigation.resolved_at = utcnow()
            investigation.closure_reason = closure_reason
            events.append(("investigation_resolved", f"Investigation marked as {new_status.replace('_', ' ')}."))
        else:
            if investigation.status in CLOSED_STATUSES:
                investigation.resolved_at = None
                investigation.closure_reason = None
                events.append(
                    ("investigation_reopened", f"Investigation re-opened with status {new_status.replace('_', ' ')}.")
                )
            else:
                events.append(
                    ("investigation_updated", f"Investigation status changed to {new_status.replace('_', ' ')}.")
                )
        changes["status"] = {"from": investigation.status, "to": new_status}
        investigation.status = new_status
    elif "closure_reason" in fields and payload.closure_reason is not None and investigation.status in CLOSED_STATUSES:
        investigation.closure_reason = payload.closure_reason.strip()[:2000]
        changes["closure_reason"] = True

    if "priority" in fields and payload.priority is not None and payload.priority != investigation.priority:
        changes["priority"] = {"from": investigation.priority, "to": payload.priority}
        investigation.priority = payload.priority
        events.append(("investigation_updated", f"Priority changed to {payload.priority}."))

    if "assigned_user_id" in fields:
        raw_assignee = payload.assigned_user_id
        new_assignee: uuid.UUID | None = None
        if raw_assignee:
            try:
                new_assignee = uuid.UUID(str(raw_assignee))
            except ValueError as exc:
                raise ValidationAppError("assigned_user_id must be a user UUID or null.") from exc
            assignee = db.get(User, new_assignee)
            if assignee is None or not assignee.is_active:
                raise ValidationAppError("Assigned user must be an active user.")
        if new_assignee != investigation.assigned_user_id:
            changes["assigned_user_id"] = {
                "from": str(investigation.assigned_user_id) if investigation.assigned_user_id else None,
                "to": str(new_assignee) if new_assignee else None,
            }
            investigation.assigned_user_id = new_assignee
            events.append(
                (
                    "investigation_assigned" if new_assignee else "investigation_unassigned",
                    "Investigation assignment changed.",
                )
            )

    if "tags" in fields and payload.tags is not None and payload.tags != (investigation.tags or []):
        changes["tags"] = {"from": investigation.tags or [], "to": payload.tags}
        investigation.tags = payload.tags
        events.append(("investigation_updated", "Tags updated."))

    if changes:
        log_activity(
            db,
            action="investigation_updated",
            description="Investigation details updated.",
            investigation_id=investigation.id,
            user_id=user.id,
            details={"changes": changes},
        )
        for action, description in events:
            log_activity(
                db,
                action=action,
                description=description,
                investigation_id=investigation.id,
                user_id=user.id,
                details={"changes": changes},
            )
        db.commit()
        db.refresh(investigation)
    return investigation_summary(investigation)


@router.delete("/{investigation_id}", response_model=MessageResponse)
def delete_investigation(
    investigation_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, str]:
    investigation = get_investigation(db, investigation_id)
    number = investigation.investigation_number
    artifact = db.execute(
        select(EmailArtifact).where(EmailArtifact.investigation_id == investigation.id)
    ).scalar_one_or_none()
    storage_reference = artifact.storage_reference if artifact is not None else None
    artifact_id = artifact.id if artifact is not None else None

    # Reports: delete stored files and rows.
    reports = db.execute(select(Report).where(Report.investigation_id == investigation.id)).scalars().all()
    storage = get_storage()
    for report in reports:
        if report.storage_reference:
            storage.delete_report(report.storage_reference)
        db.delete(report)
    db.flush()

    # Detach audit entries while keeping global audit history.
    db.execute(
        ActivityLog.__table__.update()
        .where(ActivityLog.investigation_id == investigation.id)
        .values(investigation_id=None)
    )
    # Campaign membership cleanup.
    link = investigation.campaign_link
    campaign_id = link.campaign_id if link is not None else None
    if link is not None:
        db.delete(link)
        db.flush()
        # The link row is already gone; drop the stale in-session reference so the
        # delete-orphan cascade on Investigation does not issue a duplicate DELETE.
        db.expire(investigation, ["campaign_link"])
    if campaign_id is not None:
        remaining = db.execute(
            select(func.count())
            .select_from(CampaignInvestigation)
            .where(CampaignInvestigation.campaign_id == campaign_id)
        ).scalar_one()
        if remaining == 0:
            campaign = db.get(Campaign, campaign_id)
            if campaign is not None:
                db.delete(campaign)

    # Attach indicators updates: indicator.occurrences are derived from links.
    indicator_ids = [
        row[0]
        for row in db.execute(
            select(InvestigationIndicator.indicator_id).where(
                InvestigationIndicator.investigation_id == investigation.id
            )
        ).all()
    ]
    db.delete(investigation)
    db.flush()
    for indicator_id in set(indicator_ids):
        count = db.execute(
            select(func.count(func.distinct(InvestigationIndicator.investigation_id))).where(
                InvestigationIndicator.indicator_id == indicator_id
            )
        ).scalar_one()
        indicator = db.get(Indicator, indicator_id)
        if indicator is not None:
            indicator.occurrences = max(0, int(count or 0))

    if storage_reference:
        other_refs = db.execute(
            select(func.count())
            .select_from(EmailArtifact)
            .where(
                EmailArtifact.storage_reference == storage_reference,
                EmailArtifact.id != artifact_id if artifact_id is not None else True,
            )
        ).scalar_one()
        if not other_refs:
            storage.delete_email(storage_reference)

    log_activity(
        db,
        action="investigation_deleted",
        description=f"Administrator deleted investigation {number}.",
        user_id=admin.id,
        details={"investigation_number": number},
    )
    db.commit()
    return {"message": f"Investigation {number} deleted."}


@notes_router.patch("/{note_id}")
def update_note(
    note_id: uuid.UUID, payload: NoteUpdate, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, Any]:
    note = db.get(AnalystNote, note_id)
    if note is None:
        raise NotFoundError("Note not found.")
    if note.user_id != user.id and user.role != "admin":
        raise ConflictError("Only the note author or an administrator can edit this note.", code="note_not_owned")
    content = payload.content.strip()
    if not content:
        raise ValidationAppError("Note content cannot be empty.")
    note.content = content
    log_activity(
        db,
        action="note_updated",
        description="Analyst note edited.",
        investigation_id=note.investigation_id,
        user_id=user.id,
        details={"note_id": str(note.id)},
    )
    db.commit()
    db.refresh(note)
    return note_public(note)


@notes_router.delete("/{note_id}", response_model=MessageResponse)
def delete_note(
    note_id: uuid.UUID, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, str]:
    note = db.get(AnalystNote, note_id)
    if note is None:
        raise NotFoundError("Note not found.")
    if note.user_id != user.id and user.role != "admin":
        raise ConflictError("Only the note author or an administrator can delete this note.", code="note_not_owned")
    investigation_id = note.investigation_id
    log_activity(
        db,
        action="note_deleted",
        description="Analyst note deleted.",
        investigation_id=investigation_id,
        user_id=user.id,
        details={"note_id": str(note.id)},
    )
    db.delete(note)
    db.commit()
    return {"message": "Note deleted."}
