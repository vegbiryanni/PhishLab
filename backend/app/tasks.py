"""Celery tasks. Tasks own their database session and never log raw email content."""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import select

from app.celery_app import celery_app
from app.core.database import SessionLocal
from app.models.investigation import Investigation
from app.services.analysis.orchestrator import process_investigation_analysis
from app.services.campaigns import rebuild_campaigns

logger = logging.getLogger("phishlab.tasks")


@celery_app.task(name="app.tasks.analyze_investigation", bind=True, max_retries=0)
def analyze_investigation_task(self, investigation_id: str) -> dict:  # noqa: ARG001 - celery bind
    db = SessionLocal()
    try:
        return process_investigation_analysis(db, uuid.UUID(str(investigation_id)))
    finally:
        db.close()


@celery_app.task(name="app.tasks.rebuild_campaigns")
def rebuild_campaigns_task(threshold: float = 0.55) -> dict:
    db = SessionLocal()
    try:
        result = rebuild_campaigns(db, threshold)
        db.commit()
        return result
    finally:
        db.close()


@celery_app.task(name="app.tasks.reanalyze_pending")
def reanalyze_pending_task() -> dict:
    """Recover investigations left in ``queued`` or ``processing`` state (for
    example after a worker crash or broker restart)."""
    db = SessionLocal()
    try:
        pending = (
            db.execute(select(Investigation.id).where(Investigation.analysis_status.in_(["queued", "processing"])))
            .scalars()
            .all()
        )
        for investigation_id in pending:
            process_investigation_analysis(db, investigation_id)
        return {"reprocessed": len(pending)}
    finally:
        db.close()
