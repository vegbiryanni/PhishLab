from __future__ import annotations

from collections import defaultdict
from datetime import UTC, timedelta
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_any_role
from app.core.database import get_db
from app.core.time import ensure_utc, isoformat_utc, utcnow
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator
from app.models.investigation import AnalysisJob, Attachment, Finding, Investigation
from app.models.user import User
from app.services.analysis.risk_rules import DASHBOARD_CATEGORY_GROUPS
from app.services.serializers import campaign_public, indicator_public, investigation_summary

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

CLOSED_STATUSES = ("resolved", "false_positive", "closed")
SEVERITIES = ("critical", "high", "medium", "low", "informational")


def _count(db: Session, stmt: Any) -> int:
    return int(db.execute(stmt).scalar_one() or 0)


def build_dashboard(db: Session, days: int = 14) -> dict[str, Any]:
    total_investigations = _count(db, select(func.count()).select_from(Investigation))
    total_emails_analyzed = _count(
        db,
        select(func.count())
        .select_from(Investigation)
        .where(Investigation.analysis_status.in_(("completed", "completed_with_warnings"))),
    )
    critical_threats = _count(
        db, select(func.count()).select_from(Investigation).where(Investigation.severity == "critical")
    )
    high_risk_emails = _count(db, select(func.count()).select_from(Investigation).where(Investigation.risk_score >= 60))
    suspicious_urls = _count(
        db,
        select(func.count())
        .select_from(Indicator)
        .where(Indicator.indicator_type == "url", Indicator.risk_level.in_(("medium", "high", "critical"))),
    )
    suspicious_domains = _count(
        db,
        select(func.count())
        .select_from(Indicator)
        .where(Indicator.indicator_type == "domain", Indicator.risk_level.in_(("medium", "high", "critical"))),
    )
    flagged_attachments = _count(
        db,
        select(func.count()).select_from(Attachment).where(Attachment.risk_level.in_(("medium", "high", "critical"))),
    )
    open_investigations = _count(
        db, select(func.count()).select_from(Investigation).where(Investigation.status.notin_(CLOSED_STATUSES))
    )
    resolved_investigations = _count(
        db, select(func.count()).select_from(Investigation).where(Investigation.status.in_(CLOSED_STATUSES))
    )
    potential_campaigns = _count(db, select(func.count()).select_from(Campaign).where(Campaign.status != "closed"))
    confirmed_campaigns = _count(db, select(func.count()).select_from(Campaign).where(Campaign.status == "confirmed"))
    total_indicators = _count(db, select(func.count()).select_from(Indicator))
    pending_jobs = _count(
        db, select(func.count()).select_from(AnalysisJob).where(AnalysisJob.status.in_(("queued", "processing")))
    )
    failed_jobs = _count(db, select(func.count()).select_from(AnalysisJob).where(AnalysisJob.status == "failed"))

    stats = {
        "total_emails_analyzed": total_emails_analyzed,
        "total_investigations": total_investigations,
        "critical_threats": critical_threats,
        "high_risk_emails": high_risk_emails,
        "suspicious_urls": suspicious_urls,
        "suspicious_domains": suspicious_domains,
        "flagged_attachments": flagged_attachments,
        "open_investigations": open_investigations,
        "resolved_investigations": resolved_investigations,
        "potential_campaigns": potential_campaigns,
        "confirmed_campaigns": confirmed_campaigns,
        "total_indicators": total_indicators,
        "pending_jobs": pending_jobs,
        "failed_jobs": failed_jobs,
    }

    # ---- Severity distribution ----
    sev_rows = db.execute(select(Investigation.severity, func.count()).group_by(Investigation.severity)).all()
    sev_map = {str(name): int(count) for name, count in sev_rows}
    severity_distribution = [{"severity": name, "count": sev_map.get(name, 0)} for name in SEVERITIES] + [
        {"severity": name, "count": count} for name, count in sev_map.items() if name not in SEVERITIES
    ]

    # ---- Status distribution ----
    status_rows = db.execute(select(Investigation.status, func.count()).group_by(Investigation.status)).all()
    status_distribution = sorted(
        [{"status": str(name), "count": int(count)} for name, count in status_rows], key=lambda x: -x["count"]
    )

    # ---- Threat categories (distinct investigations per mapped category) ----
    cat_rows = db.execute(
        select(Finding.category, Finding.investigation_id)
        .where(Finding.category.in_(list(DASHBOARD_CATEGORY_GROUPS)))
        .distinct()
    ).all()
    grouped: dict[str, set[Any]] = defaultdict(set)
    for category, investigation_id in cat_rows:
        grouped[DASHBOARD_CATEGORY_GROUPS[category]].add(investigation_id)
    threat_categories = sorted(
        [{"category": name, "count": len(ids)} for name, ids in grouped.items()],
        key=lambda x: (-x["count"], x["category"]),
    )

    # ---- Daily trend for recent days ----
    today = utcnow().date()
    start_date = today - timedelta(days=max(1, days) - 1)
    daily: dict[str, dict[str, int]] = {}
    for offset in range((today - start_date).days + 1):
        day = start_date + timedelta(days=offset)
        daily[day.isoformat()] = {"date": day.isoformat(), "total": 0, "high_risk": 0, "critical": 0}
    inv_rows = db.execute(
        select(Investigation.created_at, Investigation.risk_score, Investigation.severity).where(
            Investigation.created_at >= _start_datetime(start_date)
        )
    ).all()
    for created_at, risk_score, severity in inv_rows:
        if created_at is None:
            continue
        day_key = ensure_utc(created_at).date().isoformat()
        bucket = daily.get(day_key)
        if bucket is None:
            continue
        bucket["total"] += 1
        if (risk_score or 0) >= 60:
            bucket["high_risk"] += 1
        if severity == "critical":
            bucket["critical"] += 1
    trends = list(daily.values())

    # ---- Risk score distribution (histogram 0-19, 20-39, 40-59, 60-79, 80-100) ----
    bands = [
        {"band": "Informational (0-19)", "min": 0, "max": 19, "count": 0},
        {"band": "Low (20-39)", "min": 20, "max": 39, "count": 0},
        {"band": "Medium (40-59)", "min": 40, "max": 59, "count": 0},
        {"band": "High (60-79)", "min": 60, "max": 79, "count": 0},
        {"band": "Critical (80-100)", "min": 80, "max": 100, "count": 0},
    ]
    score_rows = (
        db.execute(
            select(Investigation.risk_score).where(
                Investigation.analysis_status.in_(("completed", "completed_with_warnings"))
            )
        )
        .scalars()
        .all()
    )
    for score in score_rows:
        value = int(score or 0)
        for band in bands:
            if band["min"] <= value <= band["max"]:
                band["count"] += 1
                break

    # ---- Recent investigations ----
    recent = db.execute(select(Investigation).order_by(Investigation.created_at.desc()).limit(8)).scalars().all()

    # ---- Recent campaigns ----
    campaigns = db.execute(select(Campaign).order_by(Campaign.last_seen.desc()).limit(5)).scalars().all()
    campaign_items = []
    for campaign in campaigns:
        count = _count(
            db,
            select(func.count())
            .select_from(CampaignInvestigation)
            .where(CampaignInvestigation.campaign_id == campaign.id),
        )
        campaign_items.append(campaign_public(campaign, count))

    # ---- Top risky indicators ----
    top_indicators = (
        db.execute(
            select(Indicator)
            .where(Indicator.risk_level.in_(("critical", "high", "medium")), Indicator.indicator_type != "filename")
            .order_by(Indicator.occurrences.desc(), Indicator.risk_level.desc(), Indicator.last_seen.desc())
            .limit(8)
        )
        .scalars()
        .all()
    )

    # ---- Top sender domains ----
    domain_rows = db.execute(
        select(Investigation.sender_domain, func.count(), func.avg(Investigation.risk_score))
        .where(Investigation.sender_domain != "")
        .group_by(Investigation.sender_domain)
        .order_by(func.count().desc())
        .limit(6)
    ).all()

    return {
        "generated_at": isoformat_utc(utcnow()),
        "stats": stats,
        "severity_distribution": severity_distribution,
        "status_distribution": status_distribution,
        "threat_categories": threat_categories,
        "risk_bands": bands,
        "trends": trends,
        "trend_days": len(trends),
        "recent_investigations": [investigation_summary(inv) for inv in recent],
        "recent_campaigns": campaign_items,
        "top_indicators": [indicator_public(ind) for ind in top_indicators],
        "top_sender_domains": [
            {"domain": str(domain), "count": int(count), "avg_risk_score": round(float(avg or 0), 1)}
            for domain, count, avg in domain_rows
        ],
        "definitions": {
            "total_emails_analyzed": "Investigations whose analysis status is completed or completed with warnings.",
            "high_risk_emails": "Investigations with risk score >= 60 (high or critical band).",
            "critical_threats": "Investigations in the critical severity band (score >= 80).",
            "suspicious_urls": "Distinct URL indicators assessed medium risk or higher by static URL analysis.",
            "suspicious_domains": "Distinct domain indicators assessed medium risk or higher.",
            "flagged_attachments": "Attachment instances assessed medium risk or higher.",
            "potential_campaigns": "Campaign groupings not marked closed (confirmed campaigns remain included).",
        },
    }


def _start_datetime(start_date: Any) -> Any:
    from datetime import datetime, time

    return datetime.combine(start_date, time.min, tzinfo=UTC)


@router.get("/overview")
def dashboard_overview(
    days: int = Query(default=14, ge=7, le=90),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return build_dashboard(db, days)


@router.get("")
def dashboard_root(
    days: int = Query(default=14, ge=7, le=90),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return build_dashboard(db, days)
