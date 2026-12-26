from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_any_role
from app.core.config import settings
from app.core.database import get_db
from app.core.errors import ProviderError
from app.core.time import isoformat_utc, utcnow
from app.models.campaign import Campaign
from app.models.indicator import Indicator
from app.models.investigation import AnalysisJob, Investigation
from app.models.report import Report
from app.models.user import User
from app.services.audit import log_activity
from app.services.intelligence_service import all_providers
from app.services.maintenance import retention_preview, run_retention_cleanup
from app.services.settings_service import get_runtime_settings

logger = logging.getLogger("phishlab.api.system")
router = APIRouter(prefix="/system", tags=["system"])


@router.get("/health")
def health(db: Session = Depends(get_db)) -> JSONResponse:
    """Unauthenticated liveness/readiness probe for containers and load balancers."""
    database_ok = True
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        database_ok = False
    payload = {
        "status": "ok" if database_ok else "degraded",
        "database": "ok" if database_ok else "unavailable",
        "version": settings.app_version,
        "timestamp": isoformat_utc(utcnow()),
    }
    return JSONResponse(payload, status_code=200 if database_ok else 503)


@router.get("/info")
def system_info(user: User = Depends(require_any_role), db: Session = Depends(get_db)) -> dict[str, Any]:
    runtime = get_runtime_settings(db)
    providers = all_providers()

    def count(model: Any, *conditions: Any) -> int:
        stmt = select(func.count()).select_from(model)
        if conditions:
            stmt = stmt.where(*conditions)
        return int(db.execute(stmt).scalar_one())

    return {
        "app": {
            "name": settings.app_name,
            "version": settings.app_version,
            "environment": settings.app_env,
            "api_prefix": settings.api_v1_prefix,
        },
        "capabilities": {
            "upload_limit_mb": int(runtime.get("max_upload_mb", settings.max_upload_mb)),
            "upload_limit_bytes": int(runtime.get("max_upload_mb", settings.max_upload_mb)) * 1024 * 1024,
            "synchronous_analysis_mode": bool(settings.task_always_eager),
            "auto_enrich": bool(runtime.get("auto_enrich", False)),
            "rate_limit_enabled": bool(settings.rate_limit_enabled),
            "score_cap": int(runtime.get("score_cap", 100)),
            "correlation_threshold": float(runtime.get("correlation_threshold", 0.55)),
            "retention_days": int(runtime.get("retention_days", 90)),
            "audit_log_retention_days": int(runtime.get("audit_log_retention_days", 365)),
        },
        "providers": {
            "configured": sorted(p.name for p in providers if p.is_configured()),
            "not_configured": sorted(p.name for p in providers if not p.is_configured()),
            "note": "Providers without API keys or network access are skipped; analysis never depends on them.",
        },
        "counts": {
            "users": count(User),
            "active_users": count(User, User.is_active.is_(True)),
            "investigations": count(Investigation),
            "completed_investigations": count(
                Investigation, Investigation.analysis_status.in_(["completed", "completed_with_warnings"])
            ),
            "indicators": count(Indicator),
            "campaigns": count(Campaign),
            "reports": count(Report),
            "pending_jobs": count(AnalysisJob, AnalysisJob.status.in_(["queued", "processing"])),
            "failed_jobs": count(AnalysisJob, AnalysisJob.status == "failed"),
        },
        "analysis_guarantees": {
            "attachments_executed": False,
            "urls_visited": False,
            "email_body_logged": False,
            "authentication_headers_verified": False,
        },
    }


@router.get("/retention")
def retention_status(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return retention_preview(db)


@router.post("/retention/cleanup")
def retention_cleanup(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return run_retention_cleanup(db, user_id=admin.id)


@router.post("/reprocess-pending")
def reprocess_pending(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    pending = int(
        db.execute(
            select(func.count())
            .select_from(Investigation)
            .where(Investigation.analysis_status.in_(["queued", "processing"]))
        ).scalar_one()
    )
    if pending == 0:
        return {"pending": 0, "message": "No investigations are waiting for analysis."}
    from app.tasks import reanalyze_pending_task

    try:
        result = reanalyze_pending_task.delay()
        if settings.task_always_eager:
            outcome: Any = result.result
            if isinstance(outcome, Exception):
                raise outcome
        else:
            outcome = {"queued": pending}
    except Exception as exc:  # noqa: BLE001 - broker failures are surfaced clearly
        logger.error("Could not dispatch reanalysis task: %s", type(exc).__name__)
        raise ProviderError(
            "Could not queue pending investigations for re-analysis. Ensure Redis and a Celery worker are running, "
            "then try again.",
            code="task_dispatch_failed",
        ) from exc
    log_activity(
        db,
        action="pending_analysis_reprocessed",
        description=f"Administrator requested re-analysis of {pending} pending investigation(s).",
        user_id=admin.id,
        details={"pending": pending},
    )
    db.commit()
    return {"pending": pending, "result": outcome, "message": "Pending investigations were queued for analysis."}
