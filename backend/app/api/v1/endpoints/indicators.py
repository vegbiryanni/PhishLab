from __future__ import annotations

import hashlib
import ipaddress
import re
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_analyst, require_any_role
from app.core.database import get_db
from app.core.errors import ConflictError, NotFoundError, ValidationAppError
from app.core.time import isoformat_utc, utcnow
from app.models.indicator import Indicator, InvestigationIndicator, ThreatIntelligenceResult
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas import EnrichRequest, IndicatorLookupRequest, MessageResponse
from app.services.analysis.helpers import (
    is_ip,
    normalize_domain,
    normalize_email,
    normalize_handle,
    redact_url,
)
from app.services.audit import log_activity
from app.services.intelligence_service import all_providers, enrich_indicator
from app.services.serializers import (
    indicator_public,
    investigation_summary,
    ti_result_public,
)

router = APIRouter(prefix="/indicators", tags=["indicators"])

INDICATOR_TYPES = ("url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "filename")
RISK_LEVELS = ("critical", "high", "medium", "low", "unknown")
ENRICHMENT_STATUSES = ("not_enriched", "enriched", "error")
HASH_PATTERNS = {
    "sha256": re.compile(r"^[a-f0-9]{64}$"),
    "sha1": re.compile(r"^[a-f0-9]{40}$"),
    "md5": re.compile(r"^[a-f0-9]{32}$"),
}


def value_hash_for(indicator_type: str, normalized_value: str) -> str:
    return hashlib.sha256(f"{indicator_type}:{normalized_value}".encode("utf-8", errors="replace")).hexdigest()


def normalize_indicator_input(indicator_type: str, raw_value: str) -> tuple[str, str]:
    """Validate and normalize a user-supplied indicator for lookup.

    Returns ``(normalized_value, display_value)``. URL display values are
    redacted while the normalized value keeps the full URL for provider lookups
    and identity hashing.
    """
    value = (raw_value or "").strip()
    if not value:
        raise ValidationAppError("Indicator value cannot be empty.")
    if indicator_type == "url":
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(value)
            host = parts.hostname
        except ValueError as exc:
            raise ValidationAppError("URL could not be parsed.") from exc
        if parts.scheme.lower() not in {"http", "https"} or not host:
            raise ValidationAppError("URL indicators must start with http:// or https:// and include a hostname.")
        return value, redact_url(value)
    if indicator_type == "domain":
        normalized = normalize_domain(value)
        if not normalized:
            raise ValidationAppError("Enter a valid domain name (for example, example.com).")
        return normalized, normalized
    if indicator_type in {"ipv4", "ipv6"}:
        if not is_ip(value) or not is_ip(value.strip("[]")):
            raise ValidationAppError("Enter a valid IP address.")
        try:
            address = ipaddress.ip_address(value.strip("[]"))
        except ValueError as exc:
            raise ValidationAppError("Enter a valid IP address.") from exc
        if (indicator_type == "ipv4") != (address.version == 4):
            raise ValidationAppError(f"Value is not an {indicator_type.upper()} address.")
        normalized = str(address)
        return normalized, normalized
    if indicator_type in HASH_PATTERNS:
        normalized = value.lower()
        if not HASH_PATTERNS[indicator_type].fullmatch(normalized):
            raise ValidationAppError(f"Enter a valid {indicator_type.upper()} hash.")
        return normalized, normalized
    if indicator_type == "email":
        normalized = normalize_email(value)
        if not normalized:
            raise ValidationAppError("Enter a valid email address.")
        return normalized, normalized
    if indicator_type == "filename":
        normalized = normalize_handle(value)
        if not normalized:
            raise ValidationAppError("Filename cannot be empty.")
        return normalized, normalized[:2048]
    raise ValidationAppError("Unsupported indicator type.")


def _parse_uuid(value: str, label: str = "investigation_id") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ValidationAppError(f"{label} must be a valid UUID.") from exc


def _linked_investigation_ids(db: Session, indicator_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    if not indicator_ids:
        return {}
    rows = db.execute(
        select(InvestigationIndicator.indicator_id, InvestigationIndicator.investigation_id)
        .where(InvestigationIndicator.indicator_id.in_(indicator_ids))
        .distinct()
    ).all()
    grouped: dict[uuid.UUID, list[str]] = {}
    for indicator_id, investigation_id in rows:
        grouped.setdefault(indicator_id, []).append(str(investigation_id))
    return grouped


@router.get("")
def list_indicators(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    indicator_type: str | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    enrichment_status: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=200),
    investigation_id: str | None = Query(default=None),
    sort: str = Query(default="last_seen"),
    order: str = Query(default="desc"),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conditions = []
    if indicator_type:
        if indicator_type not in INDICATOR_TYPES:
            raise ValidationAppError("Invalid indicator_type filter.")
        conditions.append(Indicator.indicator_type == indicator_type)
    if risk_level:
        if risk_level not in RISK_LEVELS:
            raise ValidationAppError("Invalid risk_level filter.")
        conditions.append(Indicator.risk_level == risk_level)
    if enrichment_status:
        if enrichment_status not in ENRICHMENT_STATUSES:
            raise ValidationAppError("Invalid enrichment_status filter.")
        conditions.append(Indicator.enrichment_status == enrichment_status)
    if q and q.strip():
        # indicator_value is the display value; for URLs it is redacted, so
        # search never reveals or matches secret query-string content.
        pattern = f"%{q.strip().lower()}%"
        conditions.append(func.lower(Indicator.indicator_value).like(pattern))

    join_indicator_ids: list[uuid.UUID] | None = None
    if investigation_id:
        inv_uuid = _parse_uuid(investigation_id)
        if db.get(Investigation, inv_uuid) is None:
            raise NotFoundError("Investigation not found.")
        join_indicator_ids = list(
            db.execute(
                select(InvestigationIndicator.indicator_id).where(InvestigationIndicator.investigation_id == inv_uuid)
            )
            .scalars()
            .all()
        )
        if not join_indicator_ids:
            join_indicator_ids = None
            conditions.append(Indicator.id.is_(None))  # empty page

    sort_map = {
        "last_seen": Indicator.last_seen,
        "first_seen": Indicator.first_seen,
        "occurrences": Indicator.occurrences,
        "risk_level": case_risk_level(),
        "created_at": Indicator.created_at,
    }
    sort_column = sort_map.get(sort)
    if sort_column is None:
        raise ValidationAppError("sort must be one of last_seen, first_seen, occurrences, risk_level, created_at.")
    if order not in {"asc", "desc"}:
        raise ValidationAppError("order must be 'asc' or 'desc'.")
    ordering = sort_column.asc() if order == "asc" else sort_column.desc()

    base = select(Indicator)
    if conditions:
        base = base.where(*conditions)
    count_stmt = select(func.count()).select_from(base.subquery())
    total = int(db.execute(count_stmt).scalar_one())

    stmt = base.order_by(ordering, Indicator.id.asc()).offset((page - 1) * page_size).limit(page_size)
    rows = db.execute(stmt).scalars().all()
    links = _linked_investigation_ids(db, [row.id for row in rows])
    items = [indicator_public(row, investigation_ids=links.get(row.id, [])) for row in rows]

    type_counts = {
        str(name): int(count)
        for name, count in db.execute(
            select(Indicator.indicator_type, func.count()).group_by(Indicator.indicator_type)
        ).all()
    }
    risk_counts = {
        str(name): int(count)
        for name, count in db.execute(select(Indicator.risk_level, func.count()).group_by(Indicator.risk_level)).all()
    }
    enrichment_counts = {
        str(name): int(count)
        for name, count in db.execute(
            select(Indicator.enrichment_status, func.count()).group_by(Indicator.enrichment_status)
        ).all()
    }
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": max(1, (total + page_size - 1) // page_size),
        "facets": {
            "types": [{"value": t, "count": type_counts.get(t, 0)} for t in INDICATOR_TYPES],
            "risk_levels": [{"value": r, "count": risk_counts.get(r, 0)} for r in RISK_LEVELS],
            "enrichment_statuses": [{"value": s, "count": enrichment_counts.get(s, 0)} for s in ENRICHMENT_STATUSES],
        },
        "note": (
            "Indicators are extracted statically from analyzed emails. URL query secrets are redacted in "
            "display values. Enrichment status reflects optional third-party lookups only."
        ),
    }


def case_risk_level() -> Any:
    from sqlalchemy import case

    return case(
        (Indicator.risk_level == "critical", 5),
        (Indicator.risk_level == "high", 4),
        (Indicator.risk_level == "medium", 3),
        (Indicator.risk_level == "low", 2),
        else_=1,
    )


@router.get("/types")
def indicator_types(user: User = Depends(require_any_role)) -> dict[str, Any]:
    """Supported indicator types and the providers that can enrich each type."""
    providers = all_providers()
    result = []
    for indicator_type in INDICATOR_TYPES:
        supporting = [p.name for p in providers if indicator_type in p.supported_types]
        configured = [p.name for p in providers if indicator_type in p.supported_types and p.is_configured()]
        result.append(
            {
                "indicator_type": indicator_type,
                "supporting_providers": supporting,
                "configured_providers": configured,
                "can_enrich": bool(configured),
            }
        )
    return {"types": result}


@router.post("/lookup")
def lookup_indicator_value(
    payload: IndicatorLookupRequest,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Manually look up an indicator value with external providers.

    Requires ``consent=true``. The normalized value is stored as an indicator in
    the IOC explorer when not already present.
    """
    normalized, display = normalize_indicator_input(payload.indicator_type, payload.value)
    digest = value_hash_for(payload.indicator_type, normalized)
    now = utcnow()
    indicator = db.execute(
        select(Indicator).where(Indicator.indicator_type == payload.indicator_type, Indicator.value_hash == digest)
    ).scalar_one_or_none()
    if indicator is None:
        indicator = Indicator(
            indicator_type=payload.indicator_type,
            indicator_value=display[:2048],
            normalized_value=normalized[:4096],
            value_hash=digest,
            first_seen=now,
            last_seen=now,
            occurrences=0,
            risk_level="unknown",
            enrichment_status="not_enriched",
        )
        db.add(indicator)
        db.flush()

    investigation: Investigation | None = None
    if payload.investigation_id:
        investigation = db.get(Investigation, _parse_uuid(payload.investigation_id))
        if investigation is None:
            raise NotFoundError("Investigation not found.")
        link = (
            db.execute(
                select(InvestigationIndicator).where(
                    InvestigationIndicator.investigation_id == investigation.id,
                    InvestigationIndicator.indicator_id == indicator.id,
                )
            )
            .scalars()
            .first()
        )
        if link is None:
            raise ValidationAppError(
                "This indicator is not linked to the supplied investigation, so a lookup cannot be recorded on it. "
                "Look it up without an investigation_id instead."
            )

    result = enrich_indicator(
        db,
        indicator,
        consent=payload.consent,
        force=payload.force,
        investigation=investigation,
        provider_names=payload.providers,
        user_id=user.id,
    )
    db.commit()
    db.refresh(indicator)
    result["indicator"] = indicator_public(
        indicator, investigation_ids=_linked_investigation_ids(db, [indicator.id]).get(indicator.id, [])
    )
    return result


@router.get("/{indicator_id}")
def get_indicator(
    indicator_id: uuid.UUID, user: User = Depends(require_any_role), db: Session = Depends(get_db)
) -> dict[str, Any]:
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise NotFoundError("Indicator not found.")
    links = db.execute(
        select(InvestigationIndicator, Investigation)
        .join(Investigation, Investigation.id == InvestigationIndicator.investigation_id)
        .where(InvestigationIndicator.indicator_id == indicator.id)
        .order_by(InvestigationIndicator.created_at.desc())
    ).all()
    linked_investigations = [
        {
            "id": str(link.id),
            "source": link.source,
            "detection_module": link.detection_module,
            "confidence": link.confidence,
            "occurrences": link.occurrences,
            "first_seen": isoformat_utc(link.first_seen),
            "last_seen": isoformat_utc(link.last_seen),
            "investigation": investigation_summary(investigation),
        }
        for link, investigation in links
    ]
    ti_rows = (
        db.execute(
            select(ThreatIntelligenceResult)
            .where(ThreatIntelligenceResult.indicator_id == indicator.id)
            .order_by(ThreatIntelligenceResult.lookup_timestamp.desc())
            .limit(30)
        )
        .scalars()
        .all()
    )
    providers = all_providers()
    supporting = [p.name for p in providers if indicator.indicator_type in p.supported_types]
    configured = [p.name for p in providers if indicator.indicator_type in p.supported_types and p.is_configured()]
    return {
        "indicator": indicator_public(indicator),
        "investigations": linked_investigations,
        "intelligence_results": [ti_result_public(row) for row in ti_rows],
        "providers": {
            "supporting": supporting,
            "configured": configured,
            "can_enrich": bool(configured),
        },
        "lookup_eligible": indicator.indicator_type
        in {
            "url",
            "domain",
            "ipv4",
            "ipv6",
            "sha256",
            "sha1",
            "md5",
        }
        and not (indicator.indicator_type in {"ipv4", "ipv6"} and not _is_public_ip(indicator.normalized_value)),
    }


def _is_public_ip(value: str) -> bool:
    from app.services.analysis.helpers import is_public_ip

    return is_public_ip(value)


@router.post("/{indicator_id}/enrich")
def enrich_existing_indicator(
    indicator_id: uuid.UUID,
    payload: EnrichRequest,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise NotFoundError("Indicator not found.")
    if indicator.indicator_type not in {"url", "domain", "ipv4", "ipv6", "sha256", "sha1", "md5"}:
        raise ValidationAppError("This indicator type is not sent to external providers.")
    if indicator.indicator_type in {"ipv4", "ipv6"} and not _is_public_ip(indicator.normalized_value):
        raise ValidationAppError("Only globally routable public IP addresses can be looked up with external providers.")
    investigation: Investigation | None = None
    if payload.investigation_id:
        investigation = db.get(Investigation, _parse_uuid(payload.investigation_id))
        if investigation is None:
            raise NotFoundError("Investigation not found.")
        link = (
            db.execute(
                select(InvestigationIndicator).where(
                    InvestigationIndicator.investigation_id == investigation.id,
                    InvestigationIndicator.indicator_id == indicator.id,
                )
            )
            .scalars()
            .first()
        )
        if link is None:
            raise ValidationAppError("Indicator is not linked to the supplied investigation.")
    result = enrich_indicator(
        db,
        indicator,
        consent=payload.consent,
        force=payload.force,
        investigation=investigation,
        provider_names=payload.providers,
        user_id=user.id,
    )
    db.commit()
    db.refresh(indicator)
    result["indicator"] = indicator_public(
        indicator, investigation_ids=_linked_investigation_ids(db, [indicator.id]).get(indicator.id, [])
    )
    return result


@router.delete("/{indicator_id}", response_model=MessageResponse)
def delete_indicator(
    indicator_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, str]:
    indicator = db.get(Indicator, indicator_id)
    if indicator is None:
        raise NotFoundError("Indicator not found.")
    links = db.execute(
        select(func.count())
        .select_from(InvestigationIndicator)
        .where(InvestigationIndicator.indicator_id == indicator.id)
    ).scalar_one()
    if links:
        raise ConflictError(
            "This indicator is linked to investigations and cannot be deleted directly. Delete the related "
            "investigations or re-run analysis first.",
            code="indicator_in_use",
        )
    value_type = indicator.indicator_type
    log_activity(
        db,
        action="indicator_deleted",
        description=f"Administrator deleted unlinked {value_type} indicator.",
        user_id=admin.id,
        details={"indicator_id": str(indicator.id), "indicator_type": value_type},
    )
    db.delete(indicator)
    db.commit()
    return {"message": "Indicator deleted."}
