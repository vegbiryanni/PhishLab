from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any_role
from app.core.database import get_db
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.time import isoformat_utc, utcnow
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas import CampaignMemberAdd, CampaignRebuildRequest, CampaignUpdate, MessageResponse
from app.services.audit import log_activity
from app.services.campaigns import MIN_RISK_SCORE, campaign_graph, correlate_investigation, rebuild_campaigns
from app.services.serializers import (
    campaign_member_public,
    campaign_public,
    indicator_public,
)
from app.services.settings_service import get_runtime_settings

router = APIRouter(prefix="/campaigns", tags=["campaigns"])

CAMPAIGN_STATUSES = ("potential", "confirmed", "monitoring", "closed")


def _member_count_expr() -> Any:
    return (
        select(func.count())
        .select_from(CampaignInvestigation)
        .where(CampaignInvestigation.campaign_id == Campaign.id)
        .correlate(Campaign)
        .scalar_subquery()
    )


def _get_campaign(db: Session, campaign_id: uuid.UUID) -> Campaign:
    campaign = db.get(Campaign, campaign_id)
    if campaign is None:
        raise NotFoundError("Campaign not found.")
    return campaign


def _members(db: Session, campaign_id: uuid.UUID) -> list[CampaignInvestigation]:
    return list(
        db.execute(
            select(CampaignInvestigation)
            .where(CampaignInvestigation.campaign_id == campaign_id)
            .order_by(CampaignInvestigation.confidence.desc(), CampaignInvestigation.created_at.asc())
        )
        .scalars()
        .all()
    )


def _parse_uuid(value: str, label: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ValidationAppError(f"{label} must be a valid UUID.") from exc


def _shared_indicators(db: Session, member_ids: list[uuid.UUID]) -> list[dict[str, Any]]:
    if not member_ids:
        return []
    rows = db.execute(
        select(InvestigationIndicator.indicator_id, InvestigationIndicator.investigation_id)
        .where(InvestigationIndicator.investigation_id.in_(member_ids))
        .distinct()
    ).all()
    inv_sets: dict[uuid.UUID, set[uuid.UUID]] = {}
    for indicator_id, investigation_id in rows:
        inv_sets.setdefault(indicator_id, set()).add(investigation_id)
    shared = {iid: invs for iid, invs in inv_sets.items() if len(invs) >= 2}
    if not shared:
        return []
    items: list[dict[str, Any]] = []
    for indicator in db.execute(select(Indicator).where(Indicator.id.in_(list(shared)))).scalars().all():
        payload = indicator_public(indicator, investigation_ids=[str(i) for i in sorted(shared[indicator.id], key=str)])
        payload["member_count"] = len(shared[indicator.id])
        items.append(payload)
    items.sort(key=lambda i: (-i["member_count"], i["indicator_type"], i["indicator_value"]))
    return items


@router.get("")
def list_campaigns(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    q: str | None = Query(default=None, max_length=200),
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    sort: str = Query(default="last_seen"),
    order: str = Query(default="desc"),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if q and q.strip():
        pattern = f"%{q.strip().lower()}%"
        conditions.append(
            or_(
                func.lower(Campaign.campaign_name).like(pattern),
                func.lower(Campaign.campaign_number).like(pattern),
                func.lower(Campaign.description).like(pattern),
            )
        )
    if status:
        if status not in CAMPAIGN_STATUSES:
            raise ValidationAppError("Invalid status filter.")
        conditions.append(Campaign.status == status)
    if severity:
        if severity not in {"critical", "high", "medium", "low", "informational"}:
            raise ValidationAppError("Invalid severity filter.")
        conditions.append(Campaign.severity == severity)

    sort_map = {
        "last_seen": Campaign.last_seen,
        "first_seen": Campaign.first_seen,
        "confidence": Campaign.confidence,
        "created_at": Campaign.created_at,
        "campaign_name": Campaign.campaign_name,
    }
    sort_column = sort_map.get(sort)
    if sort_column is None:
        raise ValidationAppError("sort must be one of last_seen, first_seen, confidence, created_at, campaign_name.")
    if order not in {"asc", "desc"}:
        raise ValidationAppError("order must be 'asc' or 'desc'.")
    ordering = sort_column.asc() if order == "asc" else sort_column.desc()

    count_stmt = select(func.count()).select_from(Campaign)
    stmt = select(Campaign, _member_count_expr().label("member_count"))
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        stmt = stmt.where(*conditions)
    total = int(db.execute(count_stmt).scalar_one())
    rows = db.execute(stmt.order_by(ordering, Campaign.id.asc()).offset((page - 1) * page_size).limit(page_size)).all()
    items = []
    for campaign, member_count in rows:
        payload = campaign_public(campaign, int(member_count or 0))
        items.append(payload)

    status_rows = db.execute(select(Campaign.status, func.count()).group_by(Campaign.status)).all()
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
        "status_counts": {str(name): int(count) for name, count in status_rows},
        "note": (
            "Campaign groupings are potential clusters assembled from shared technical indicators. A grouping is "
            "a correlation hypothesis and not attribution; confirm only after analyst review."
        ),
        "threshold": float(get_runtime_settings(db).get("correlation_threshold", 0.55)),
    }


@router.post("/rebuild")
def rebuild(
    payload: CampaignRebuildRequest | None = None,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    runtime = get_runtime_settings(db)
    threshold = (
        float(payload.threshold)
        if payload is not None and payload.threshold is not None
        else float(runtime.get("correlation_threshold", 0.55))
    )
    result = rebuild_campaigns(db, threshold)
    log_activity(
        db,
        action="campaigns_rebuilt",
        description="Administrator rebuilt all campaign groupings from scratch.",
        user_id=admin.id,
        details={
            "threshold": threshold,
            "campaigns": result.get("campaigns"),
            "single_member_campaigns": result.get("single_member_campaigns"),
            "investigations_considered": result.get("investigations_considered"),
        },
    )
    db.commit()
    return {
        **result,
        "message": (
            "All campaign groupings were rebuilt. Existing campaign titles, descriptions and statuses were reset "
            "because campaigns are recreated from analysis output."
        ),
    }


@router.get("/{campaign_id}")
def get_campaign(
    campaign_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    members = _members(db, campaign.id)
    member_ids = [link.investigation_id for link in members]
    payload = campaign_public(campaign, len(members))
    return {
        "campaign": payload,
        "members": [campaign_member_public(link) for link in members],
        "shared_indicators": _shared_indicators(db, member_ids),
        "risk_summary": {
            "max_risk_score": max(
                (link.investigation.risk_score for link in members if link.investigation is not None), default=0
            ),
            "avg_risk_score": round(
                sum(link.investigation.risk_score for link in members if link.investigation is not None)
                / max(1, sum(1 for link in members if link.investigation is not None)),
                1,
            ),
        },
        "grouping_notice": (
            "Grouping is a conservative correlation of shared technical artifacts (URLs, attachment hashes, IPs, "
            "domains, sender, subject wording, content patterns) and does not prove a common actor."
        ),
    }


@router.get("/{campaign_id}/graph")
def get_campaign_graph(
    campaign_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    members = _members(db, campaign.id)
    investigations = [link.investigation for link in members if link.investigation is not None]
    graph = campaign_graph(db, campaign, members, investigations)
    return {
        "campaign_id": str(campaign.id),
        "campaign_number": campaign.campaign_number,
        "campaign_name": campaign.campaign_name,
        **graph,
        "legend": {
            "campaign": "Correlated campaign cluster",
            "investigation": "Grouped email investigation",
            "ioc": "Indicator shared by two or more grouped investigations",
        },
        "note": "Edges to indicator nodes show which investigations contain the shared indicator; this is shared infrastructure, not attribution.",
    }


@router.patch("/{campaign_id}")
def update_campaign(
    campaign_id: uuid.UUID,
    payload: CampaignUpdate,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    fields = payload.model_fields_set
    changes: dict[str, Any] = {}
    if "campaign_name" in fields and payload.campaign_name is not None:
        name = " ".join(payload.campaign_name.split())
        if len(name) < 2:
            raise ValidationAppError("Campaign name must be at least 2 characters.")
        if name != campaign.campaign_name:
            changes["campaign_name"] = {"from": campaign.campaign_name, "to": name}
            campaign.campaign_name = name
    if "description" in fields and payload.description is not None:
        description = payload.description.strip()
        if description != campaign.description:
            changes["description"] = True
            campaign.description = description
    if "status" in fields and payload.status is not None and payload.status != campaign.status:
        changes["status"] = {"from": campaign.status, "to": payload.status}
        campaign.status = payload.status
        if payload.status == "closed":
            log_activity(
                db,
                action="campaign_closed",
                description=f"Campaign {campaign.campaign_number} marked closed by {user.username}.",
                user_id=user.id,
                details={"campaign_id": str(campaign.id)},
            )
    if changes:
        campaign.updated_at = utcnow()
        log_activity(
            db,
            action="campaign_updated",
            description=f"Campaign {campaign.campaign_number} updated.",
            user_id=user.id,
            details={"campaign_id": str(campaign.id), "changes": changes},
        )
        db.commit()
        db.refresh(campaign)
    return campaign_public(campaign, len(_members(db, campaign.id)))


@router.post("/{campaign_id}/members", status_code=201)
def add_member(
    campaign_id: uuid.UUID,
    payload: CampaignMemberAdd,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    investigation_id = _parse_uuid(payload.investigation_id, "investigation_id")
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        raise NotFoundError("Investigation not found.")
    if investigation.analysis_status not in {"completed", "completed_with_warnings"}:
        raise ConflictError(
            "Only investigations with completed analysis can be grouped into a campaign.",
            code="analysis_not_complete",
        )
    existing = db.execute(
        select(CampaignInvestigation).where(CampaignInvestigation.investigation_id == investigation.id)
    ).scalar_one_or_none()
    if existing is not None:
        if existing.campaign_id == campaign.id:
            raise ConflictError("Investigation is already a member of this campaign.", code="already_member")
        other = db.get(Campaign, existing.campaign_id)
        raise ConflictError(
            "Investigation is already grouped in another campaign. Remove it from that campaign first.",
            code="already_grouped",
            details={
                "campaign_id": str(existing.campaign_id),
                "campaign_number": other.campaign_number if other is not None else None,
            },
        )
    reason = (payload.reason or "").strip() or "Manually grouped by an analyst after review."
    link = CampaignInvestigation(
        campaign_id=campaign.id,
        investigation_id=investigation.id,
        correlation_reason=reason[:2000],
        confidence=0.5,
        signals_json={"manual": True, "added_by_user_id": str(user.id), "added_at": isoformat_utc(utcnow())},
    )
    db.add(link)
    campaign.last_seen = utcnow()
    db.flush()
    log_activity(
        db,
        action="campaign_member_added",
        description=f"Investigation {investigation.investigation_number} manually added to campaign {campaign.campaign_number}.",
        investigation_id=investigation.id,
        user_id=user.id,
        details={"campaign_id": str(campaign.id), "campaign_number": campaign.campaign_number},
    )
    db.commit()
    db.refresh(link)
    return {
        "member": campaign_member_public(link),
        "campaign": campaign_public(campaign, len(_members(db, campaign.id))),
        "message": "Investigation added to the campaign.",
    }


@router.delete("/{campaign_id}/members/{investigation_id}", response_model=MessageResponse)
def remove_member(
    campaign_id: uuid.UUID,
    investigation_id: uuid.UUID,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    link = db.execute(
        select(CampaignInvestigation).where(
            CampaignInvestigation.campaign_id == campaign.id,
            CampaignInvestigation.investigation_id == investigation_id,
        )
    ).scalar_one_or_none()
    if link is None:
        raise NotFoundError("Investigation is not a member of this campaign.")
    number = campaign.campaign_number
    campaign_row_id = campaign.id
    db.delete(link)
    db.flush()
    remaining = int(
        db.execute(
            select(func.count())
            .select_from(CampaignInvestigation)
            .where(CampaignInvestigation.campaign_id == campaign.id)
        ).scalar_one()
    )
    if remaining == 0:
        db.delete(campaign)
        log_activity(
            db,
            action="campaign_deleted",
            description=f"Campaign {number} removed automatically after its last member was removed.",
            investigation_id=investigation_id,
            user_id=user.id,
            details={"campaign_id": str(campaign_row_id)},
        )
        db.commit()
        return {"message": f"Investigation removed from campaign {number}. The empty campaign was deleted."}
    log_activity(
        db,
        action="campaign_member_removed",
        description=f"Investigation removed from campaign {number} by an analyst.",
        investigation_id=investigation_id,
        user_id=user.id,
        details={"campaign_id": str(campaign.id), "campaign_number": number},
    )
    db.commit()
    return {"message": f"Investigation removed from campaign {number}."}


@router.delete("/{campaign_id}", response_model=MessageResponse)
def delete_campaign(
    campaign_id: uuid.UUID, user: User = Depends(require_analyst), db: Session = Depends(get_db)
) -> dict[str, Any]:
    campaign = _get_campaign(db, campaign_id)
    number = campaign.campaign_number
    member_ids = [str(link.investigation_id) for link in _members(db, campaign.id)]
    db.delete(campaign)
    log_activity(
        db,
        action="campaign_deleted",
        description=f"Campaign {number} deleted. Member investigations were kept.",
        user_id=user.id,
        details={"campaign_id": str(campaign_id), "campaign_number": number, "member_count": len(member_ids)},
    )
    db.commit()
    return {"message": f"Campaign {number} deleted. {len(member_ids)} investigation(s) were kept."}


__all__ = ["correlate_investigation", "MIN_RISK_SCORE", "router"]
