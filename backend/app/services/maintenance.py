"""Data-retention preview and cleanup.

Retention removes whole investigations older than ``retention_days`` together
with their reports, stored email artifacts and campaign links. Global audit
entries older than ``audit_log_retention_days`` are deleted separately. Audit
history for investigations is preserved by detaching the investigation link.
"""

from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.time import isoformat_utc, utcnow
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import AnalysisJob, EmailArtifact, Investigation
from app.models.report import Report
from app.models.user import ActivityLog
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.settings_service import get_runtime_settings

logger = logging.getLogger("phishlab.maintenance")

ACTIVE_ANALYSIS_STATES = {"queued", "processing"}


def _oldest(value: Any, cutoff: Any) -> bool:
    from app.core.time import ensure_utc

    if value is None:
        return False
    return ensure_utc(value) < cutoff


def retention_preview(db: Session, runtime: dict[str, Any] | None = None) -> dict[str, Any]:
    runtime = runtime or get_runtime_settings(db)
    now = utcnow()
    retention_days = int(runtime.get("retention_days", 90))
    audit_days = int(runtime.get("audit_log_retention_days", 365))
    inv_cutoff = now - timedelta(days=retention_days)
    audit_cutoff = now - timedelta(days=audit_days)

    investigations = db.execute(
        select(Investigation.id, Investigation.created_at, Investigation.analysis_status).where(
            Investigation.created_at < inv_cutoff
        )
    ).all()
    eligible_inv_ids = [row[0] for row in investigations if row[2] not in ACTIVE_ANALYSIS_STATES]
    skipped_active = len(investigations) - len(eligible_inv_ids)

    reports_count = 0
    artifacts_count = 0
    if eligible_inv_ids:
        reports_count = int(
            db.execute(
                select(func.count()).select_from(Report).where(Report.investigation_id.in_(eligible_inv_ids))
            ).scalar_one()
        )
        artifacts_count = int(
            db.execute(
                select(func.count())
                .select_from(EmailArtifact)
                .where(EmailArtifact.investigation_id.in_(eligible_inv_ids))
            ).scalar_one()
        )
    audit_old = int(
        db.execute(
            select(func.count()).select_from(ActivityLog).where(ActivityLog.created_at < audit_cutoff)
        ).scalar_one()
    )
    orphan_indicators = int(
        db.execute(
            select(func.count())
            .select_from(Indicator)
            .where(
                ~select(InvestigationIndicator.id).where(InvestigationIndicator.indicator_id == Indicator.id).exists()
            )
        ).scalar_one()
    )
    stale_jobs = int(
        db.execute(
            select(func.count())
            .select_from(AnalysisJob)
            .where(AnalysisJob.created_at < inv_cutoff, AnalysisJob.status.in_(["completed", "failed"]))
        ).scalar_one()
    )
    return {
        "generated_at": isoformat_utc(now),
        "retention_days": retention_days,
        "audit_log_retention_days": audit_days,
        "investigation_cutoff": isoformat_utc(inv_cutoff),
        "audit_cutoff": isoformat_utc(audit_cutoff),
        "investigations_to_delete": len(eligible_inv_ids),
        "investigations_skipped_active_analysis": skipped_active,
        "reports_to_delete": reports_count,
        "artifacts_to_delete": artifacts_count,
        "audit_entries_to_delete": audit_old,
        "orphan_indicators_to_prune": orphan_indicators,
        "stale_jobs_to_delete": stale_jobs,
        "note": (
            "Investigation retention is based on the upload timestamp. Investigations with queued or processing "
            "analysis are skipped. Deleting an investigation also removes its reports, stored email copy, findings, "
            "attachments metadata and campaign membership."
        ),
    }


def _cleanup_empty_campaigns(db: Session, campaign_ids: set[uuid.UUID]) -> int:
    removed = 0
    for campaign_id in campaign_ids:
        remaining = int(
            db.execute(
                select(func.count())
                .select_from(CampaignInvestigation)
                .where(CampaignInvestigation.campaign_id == campaign_id)
            ).scalar_one()
        )
        if remaining == 0:
            campaign = db.get(Campaign, campaign_id)
            if campaign is not None:
                db.delete(campaign)
                db.flush()
                removed += 1
    return removed


def _update_indicator_occurrences(db: Session, indicator_ids: set[uuid.UUID]) -> None:
    for indicator_id in indicator_ids:
        indicator = db.get(Indicator, indicator_id)
        if indicator is None:
            continue
        count = int(
            db.execute(
                select(func.count(func.distinct(InvestigationIndicator.investigation_id))).where(
                    InvestigationIndicator.indicator_id == indicator_id
                )
            ).scalar_one()
        )
        indicator.occurrences = max(0, count)


def delete_investigation_cascade(db: Session, investigation: Investigation) -> dict[str, int]:
    """Delete one investigation and its dependents, keeping global audit history.

    Files are removed after the database transaction commits only when the
    caller commits; deletion of files is best-effort and logged.
    """
    storage = get_storage()
    investigation_id = investigation.id
    reports = db.execute(select(Report).where(Report.investigation_id == investigation_id)).scalars().all()
    for report in reports:
        if report.storage_reference:
            storage.delete_report(report.storage_reference)
        db.delete(report)
    db.flush()

    db.execute(
        ActivityLog.__table__.update()
        .where(ActivityLog.investigation_id == investigation_id)
        .values(investigation_id=None)
    )

    link = investigation.campaign_link
    campaign_ids: set[uuid.UUID] = set()
    if link is not None:
        campaign_ids.add(link.campaign_id)
        db.delete(link)
        db.flush()

    indicator_ids = {
        row[0]
        for row in db.execute(
            select(InvestigationIndicator.indicator_id).where(
                InvestigationIndicator.investigation_id == investigation_id
            )
        ).all()
    }
    artifact = db.execute(
        select(EmailArtifact).where(EmailArtifact.investigation_id == investigation_id)
    ).scalar_one_or_none()
    storage_reference = artifact.storage_reference if artifact is not None else None
    artifact_id = artifact.id if artifact is not None else None

    db.delete(investigation)
    db.flush()

    # Delete stored email bytes only when no other artifact row references the same file.
    if storage_reference:
        other_refs = int(
            db.execute(
                select(func.count())
                .select_from(EmailArtifact)
                .where(EmailArtifact.storage_reference == storage_reference, EmailArtifact.id != artifact_id)
            ).scalar_one()
        )
        if other_refs == 0:
            storage.delete_email(storage_reference)

    _update_indicator_occurrences(db, indicator_ids)
    campaigns_removed = _cleanup_empty_campaigns(db, campaign_ids)
    return {
        "reports": len(reports),
        "campaigns_removed": campaigns_removed,
        "indicators_touched": len(indicator_ids),
    }


def run_retention_cleanup(db: Session, *, user_id: uuid.UUID | None = None) -> dict[str, Any]:
    runtime = get_runtime_settings(db)
    now = utcnow()
    retention_days = int(runtime.get("retention_days", 90))
    audit_days = int(runtime.get("audit_log_retention_days", 365))
    inv_cutoff = now - timedelta(days=retention_days)
    audit_cutoff = now - timedelta(days=audit_days)

    investigations = (
        db.execute(
            select(Investigation).where(
                Investigation.created_at < inv_cutoff,
                Investigation.analysis_status.notin_(list(ACTIVE_ANALYSIS_STATES)),
            )
        )
        .scalars()
        .all()
    )

    investigations_deleted = 0
    reports_deleted = 0
    campaigns_removed = 0
    for investigation in list(investigations):
        try:
            info = delete_investigation_cascade(db, investigation)
            investigations_deleted += 1
            reports_deleted += info["reports"]
            campaigns_removed += info["campaigns_removed"]
            log_activity(
                db,
                action="retention_investigation_deleted",
                description=f"Retention policy deleted investigation {investigation.investigation_number}.",
                user_id=user_id,
                details={"retention_days": retention_days},
            )
            db.commit()
        except Exception:  # noqa: BLE001 - continue with remaining records
            db.rollback()
            logger.exception("Retention cleanup failed for investigation %s", investigation.id)

    audit_deleted = 0
    audit_rows = db.execute(select(ActivityLog).where(ActivityLog.created_at < audit_cutoff)).scalars().all()
    for entry in audit_rows:
        db.delete(entry)
        audit_deleted += 1
    db.flush()

    jobs_deleted = 0
    stale_jobs = (
        db.execute(
            select(AnalysisJob).where(
                AnalysisJob.created_at < inv_cutoff, AnalysisJob.status.in_(["completed", "failed"])
            )
        )
        .scalars()
        .all()
    )
    for job in stale_jobs:
        db.delete(job)
        jobs_deleted += 1

    # Prune indicators that no longer have any linked investigation.
    orphan_rows = (
        db.execute(
            select(Indicator).where(
                ~select(InvestigationIndicator.id).where(InvestigationIndicator.indicator_id == Indicator.id).exists()
            )
        )
        .scalars()
        .all()
    )
    indicators_pruned = 0
    for indicator in orphan_rows:
        db.delete(indicator)
        indicators_pruned += 1

    log_activity(
        db,
        action="retention_cleanup_completed",
        description="Retention cleanup completed.",
        user_id=user_id,
        details={
            "investigations_deleted": investigations_deleted,
            "reports_deleted": reports_deleted,
            "campaigns_removed": campaigns_removed,
            "audit_entries_deleted": audit_deleted,
            "stale_jobs_deleted": jobs_deleted,
            "indicators_pruned": indicators_pruned,
        },
    )
    db.commit()

    return {
        "ran_at": isoformat_utc(now),
        "investigations_deleted": investigations_deleted,
        "reports_deleted": reports_deleted,
        "campaigns_removed": campaigns_removed,
        "audit_entries_deleted": audit_deleted,
        "stale_jobs_deleted": jobs_deleted,
        "indicators_pruned": indicators_pruned,
        "retention_days": retention_days,
        "audit_log_retention_days": audit_days,
        "message": "Retention cleanup completed.",
    }
