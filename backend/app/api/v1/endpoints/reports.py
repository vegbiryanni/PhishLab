from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_analyst, require_any_role
from app.core.database import get_db
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.models.investigation import Investigation
from app.models.report import Report
from app.models.user import User
from app.schemas import MessageResponse, ReportGenerateRequest
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.reporting import REPORT_TYPES, generate_reports_for_investigation
from app.services.serializers import report_public

router = APIRouter(prefix="/reports", tags=["reports"])


def _parse_uuid(value: str, label: str = "investigation_id") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ValidationAppError(f"{label} must be a valid UUID.") from exc


@router.post("/generate", status_code=201)
def generate_reports(
    payload: ReportGenerateRequest, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, Any]:
    investigation = db.get(Investigation, _parse_uuid(payload.investigation_id))
    if investigation is None:
        raise NotFoundError("Investigation not found.")
    if investigation.analysis_status not in {"completed", "completed_with_warnings"}:
        raise ConflictError(
            "Reports can only be generated after analysis has completed for this investigation.",
            code="analysis_not_complete",
        )
    formats: list[str] = []
    for item in payload.formats:
        if item not in REPORT_TYPES:
            raise ValidationAppError(f"Unsupported report format '{item}'.")
        if item not in formats:
            formats.append(item)
    reports = generate_reports_for_investigation(db, investigation, formats, user_id=user.id)
    log_activity(
        db,
        action="report_generated",
        description=f"Generated {', '.join(formats)} report(s) for investigation {investigation.investigation_number}.",
        investigation_id=investigation.id,
        user_id=user.id,
        details={
            "report_ids": [str(report.id) for report in reports],
            "formats": formats,
            "risk_score": investigation.risk_score,
            "severity": investigation.severity,
        },
    )
    db.commit()
    for report in reports:
        db.refresh(report)
    return {
        "reports": [report_public(report) for report in reports],
        "investigation_id": str(investigation.id),
        "message": (
            f"Generated {len(reports)} report(s). Downloads contain analysis output only; raw attachments and "
            "email bodies are not included."
        ),
    }


@router.get("")
def list_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    investigation_id: str | None = Query(default=None),
    report_type: str | None = Query(default=None),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if investigation_id:
        conditions.append(Report.investigation_id == _parse_uuid(investigation_id))
    if report_type:
        if report_type not in REPORT_TYPES:
            raise ValidationAppError("Unsupported report_type filter.")
        conditions.append(Report.report_type == report_type)
    count_stmt = select(func.count()).select_from(Report)
    stmt = select(Report).order_by(Report.created_at.desc(), Report.id.asc())
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        stmt = stmt.where(*conditions)
    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(stmt.offset((page - 1) * page_size).limit(page_size)).scalars().all()
    type_rows = db.execute(select(Report.report_type, func.count()).group_by(Report.report_type)).all()
    return {
        "items": [report_public(report) for report in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
        "formats": [
            {"format": key, "label": meta["label"], "media_type": meta["media_type"], "extension": meta["extension"]}
            for key, meta in REPORT_TYPES.items()
        ],
        "type_counts": {str(name): int(count) for name, count in type_rows},
    }


@router.get("/{report_id}")
def get_report(
    report_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report not found.")
    return {"report": report_public(report), "metadata": report.metadata_json or {}}


@router.get("/{report_id}/download")
def download_report(
    report_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> Response:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report not found.")
    meta = REPORT_TYPES.get(report.report_type)
    if meta is None or not report.storage_reference:
        raise ConflictError("This report is not available for download.", code="report_file_missing")
    try:
        content = get_storage().read_report(report.storage_reference)
    except (FileNotFoundError, ValueError) as exc:
        raise NotFoundError("The generated report file is no longer available. Generate it again.") from exc

    investigation_number = (
        report.investigation.investigation_number if report.investigation is not None else "investigation"
    )
    filename = f"phishlab-{investigation_number}-{report.report_type}-{str(report.id)[:8]}.{meta['extension']}"
    log_activity(
        db,
        action="report_downloaded",
        description=f"Report {report.report_type.upper()} for {investigation_number} downloaded.",
        investigation_id=report.investigation_id,
        user_id=user.id,
        details={"report_id": str(report.id), "report_type": report.report_type},
    )
    db.commit()
    return Response(
        content=content,
        media_type=meta["media_type"]
        + ("; charset=utf-8" if meta["media_type"].startswith("text/") or meta["extension"] == "json" else ""),
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/{report_id}", response_model=MessageResponse)
def delete_report(
    report_id: uuid.UUID, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, str]:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report not found.")
    investigation_id = report.investigation_id
    report_type = report.report_type
    reference = report.storage_reference
    if reference:
        get_storage().delete_report(reference)
    db.delete(report)
    log_activity(
        db,
        action="report_deleted",
        description=f"Generated {report_type.upper()} report deleted.",
        investigation_id=investigation_id,
        user_id=user.id,
        details={"report_id": str(report_id), "report_type": report_type},
    )
    db.commit()
    return {"message": "Report deleted."}
