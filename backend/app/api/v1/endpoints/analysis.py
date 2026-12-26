from __future__ import annotations

import hashlib
import logging
import uuid
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Query, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_any_role
from app.core.config import settings
from app.core.database import get_db
from app.core.errors import (
    ConflictError,
    DuplicateEmailError,
    NotFoundError,
    PayloadTooLargeError,
    ValidationAppError,
)
from app.core.rate_limit import limiter
from app.core.time import utcnow
from app.models.investigation import AnalysisJob, EmailArtifact, Investigation
from app.models.user import User
from app.services.analysis.helpers import sanitize_filename
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.sequence import next_sequence
from app.services.serializers import job_public, user_public  # noqa: F401
from app.services.settings_service import get_runtime_settings

logger = logging.getLogger("phishlab.api.analysis")
router = APIRouter(prefix="/analysis", tags=["analysis"])

CHUNK_SIZE = 1024 * 1024


def dispatch_analysis(investigation_id: uuid.UUID) -> bool:
    """Queue the analysis task. Returns False when the broker rejected it."""
    from app.tasks import analyze_investigation_task

    try:
        analyze_investigation_task.delay(str(investigation_id))
        return True
    except Exception as exc:  # noqa: BLE001 - broker outages are reported to the user
        logger.error("Could not enqueue analysis task for %s: %s", investigation_id, type(exc).__name__)
        return False


def _enqueue_failure(db: Session, investigation: Investigation, job: AnalysisJob) -> None:
    investigation.analysis_status = "failed"
    investigation.analysis_error = (
        "Could not enqueue the analysis task. Ensure Redis and a Celery worker are running, then retry analysis."
    )
    job.status = "failed"
    job.stage = "enqueue_failed"
    job.error = "Task broker unavailable"
    job.completed_at = utcnow()
    log_activity(
        db,
        action="analysis_enqueue_failed",
        description="Analysis could not be queued because the task broker was unavailable.",
        investigation_id=investigation.id,
    )
    db.commit()


@router.post("/upload", status_code=201)
async def upload_email(
    file: UploadFile = File(...),
    duplicate_action: str = Form("reject"),
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    limiter.check(f"upload:{user.id}", limit=60, window_seconds=600)
    duplicate_action = (duplicate_action or "reject").strip().lower()
    if duplicate_action not in {"reject", "new"}:
        raise ValidationAppError("duplicate_action must be 'reject' or 'new'.")
    runtime = get_runtime_settings(db)
    limit_bytes = int(runtime.get("max_upload_mb", settings.max_upload_mb)) * 1024 * 1024

    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await file.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > limit_bytes:
            raise PayloadTooLargeError(
                f"Email exceeds the configured upload limit of {runtime.get('max_upload_mb', settings.max_upload_mb)} MB."
            )
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        raise ValidationAppError("The uploaded file is empty.")
    digest = hashlib.sha256(raw).hexdigest()
    original_filename = sanitize_filename(file.filename, "message.eml")
    now = utcnow()

    duplicate = db.execute(
        select(EmailArtifact, Investigation)
        .join(Investigation, Investigation.id == EmailArtifact.investigation_id)
        .where(EmailArtifact.artifact_hash == digest)
        .order_by(EmailArtifact.created_at.desc())
    ).first()
    if duplicate is not None and duplicate_action != "new":
        existing_artifact, existing_investigation = duplicate
        raise DuplicateEmailError(
            "This exact email has already been uploaded. Open the existing investigation or choose to create a new one.",
            details={
                "existing_investigation_id": str(existing_investigation.id),
                "existing_investigation_number": existing_investigation.investigation_number,
                "existing_subject": existing_investigation.email_subject,
                "existing_created_at": existing_investigation.created_at.isoformat()
                if existing_investigation.created_at
                else None,
                "existing_analysis_status": existing_investigation.analysis_status,
                "duplicate_action": "new",
            },
        )

    year = now.year
    investigation = Investigation(
        investigation_number=next_sequence(db, f"investigation:{year}", f"PHL-{year}", width=6),
        email_subject="(analysis pending)",
        sender="",
        recipient="",
        sender_domain="",
        risk_score=0,
        severity="informational",
        status="new",
        priority="medium",
        submitted_by_id=user.id,
        email_artifact_hash=digest,
        analysis_status="queued",
        tags=[],
    )
    db.add(investigation)
    db.flush()
    storage_reference = get_storage().save_email(raw, digest)
    db.add(
        EmailArtifact(
            investigation_id=investigation.id,
            artifact_hash=digest,
            storage_reference=storage_reference,
            original_filename=original_filename,
            file_size=len(raw),
            parsed_metadata=None,
        )
    )
    job = AnalysisJob(investigation_id=investigation.id, status="queued", stage="queued", progress=0)
    db.add(job)
    log_activity(
        db,
        action="email_uploaded",
        description="Email submitted for analysis.",
        investigation_id=investigation.id,
        user_id=user.id,
        details={"file_size": len(raw), "sha256": digest[:16], "duplicate_action": duplicate_action},
    )
    db.commit()

    ok = dispatch_analysis(investigation.id)
    if not ok:
        db.expire_all()
        investigation = db.get(Investigation, investigation.id)
        job = db.get(AnalysisJob, job.id)
        if investigation is not None and job is not None:
            _enqueue_failure(db, investigation, job)

    db.expire_all()
    investigation = db.get(Investigation, investigation.id)
    job = db.get(AnalysisJob, job.id)
    return {
        "investigation": _summary(investigation),
        "job": job_public(job) if job else None,
        "artifact_sha256": digest,
        "analysis_ran_synchronously": bool(settings.task_always_eager and ok),
        "message": "Email uploaded and analysis queued." if ok else "Email uploaded, but analysis could not be queued.",
    }


def _summary(investigation: Investigation) -> dict[str, Any]:
    from app.services.serializers import investigation_summary

    return investigation_summary(investigation)


@router.post("/{investigation_id}/analyze", status_code=202)
def reanalyze(
    investigation_id: uuid.UUID, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, Any]:
    limiter.check(f"reanalyze:{user.id}", limit=60, window_seconds=600)
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise NotFoundError("Investigation not found.")
    if investigation.analysis_status == "processing":
        raise ConflictError("Analysis is already in progress for this investigation.", code="analysis_in_progress")
    if investigation.artifact is None:
        raise ConflictError("This investigation has no stored email artifact to analyse.", code="artifact_missing")
    investigation.analysis_status = "queued"
    investigation.analysis_error = None
    job = AnalysisJob(investigation_id=investigation.id, status="queued", stage="queued", progress=0)
    db.add(job)
    log_activity(
        db,
        action="analysis_requested",
        description="Re-analysis requested.",
        investigation_id=investigation.id,
        user_id=user.id,
    )
    db.commit()
    ok = dispatch_analysis(investigation.id)
    if not ok:
        db.expire_all()
        investigation = db.get(Investigation, investigation.id)
        job = db.get(AnalysisJob, job.id)
        _enqueue_failure(db, investigation, job)
    db.expire_all()
    investigation = db.get(Investigation, investigation.id)
    job = db.get(AnalysisJob, job.id)
    return {
        "investigation": _summary(investigation),
        "job": job_public(job) if job else None,
        "analysis_ran_synchronously": bool(settings.task_always_eager and ok),
        "message": "Analysis queued." if ok else "Analysis could not be queued.",
    }


@router.get("/jobs")
def recent_jobs(
    limit: int = Query(default=25, ge=1, le=100),
    status_filter: str | None = Query(default=None, alias="status"),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = (
        select(AnalysisJob, Investigation)
        .join(Investigation, Investigation.id == AnalysisJob.investigation_id)
        .order_by(AnalysisJob.created_at.desc())
        .limit(limit)
    )
    if status_filter:
        stmt = stmt.where(AnalysisJob.status == status_filter)
    rows = db.execute(stmt).all()
    items = []
    for job, investigation in rows:
        item = job_public(job)
        item["investigation_number"] = investigation.investigation_number
        item["email_subject"] = investigation.email_subject
        item["investigation_analysis_status"] = investigation.analysis_status
        items.append(item)
    return {"items": items, "total": len(items)}


@router.get("/{investigation_id}/status")
def analysis_status(
    investigation_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise NotFoundError("Investigation not found.")
    job = (
        db.execute(
            select(AnalysisJob)
            .where(AnalysisJob.investigation_id == investigation_id)
            .order_by(AnalysisJob.created_at.desc())
        )
        .scalars()
        .first()
    )
    return {
        "investigation_id": str(investigation.id),
        "analysis_status": investigation.analysis_status,
        "analysis_error": investigation.analysis_error,
        "risk_score": investigation.risk_score,
        "severity": investigation.severity,
        "job": job_public(job) if job else None,
        "synchronous_mode": bool(settings.task_always_eager),
    }
