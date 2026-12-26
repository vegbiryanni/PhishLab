from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin, require_any_role
from app.core.database import get_db
from app.core.time import isoformat_utc, utcnow
from app.integrations.base import ProviderRateLimited
from app.models.indicator import Integration
from app.models.user import User
from app.services.intelligence_service import (
    PROVIDER_ENV,
    get_provider,
    provider_statuses,
    serialize_ti_row,
)

logger = logging.getLogger("phishlab.api.intelligence")
router = APIRouter(prefix="/intelligence", tags=["intelligence"])

# Fixed, non-user controlled probes for provider health checks. Health checks
# send no customer indicator values to third parties.
HEALTH_PROBES: dict[str, tuple[str, str]] = {
    "virustotal": ("domain", "example.com"),
    "abuseipdb": ("ipv4", "8.8.8.8"),
    "urlhaus": ("domain", "example.com"),
    "dns": ("domain", "example.com"),
    "rdap": ("domain", "example.com"),
}


@router.get("/providers")
def list_providers(user: User = Depends(require_any_role), db: Session = Depends(get_db)) -> dict[str, Any]:
    statuses = provider_statuses(db)
    db.commit()
    return {
        "providers": statuses,
        "note": (
            "API keys are supplied through server environment variables only and are never shown or stored in "
            "the database. DNS and RDAP lookups send the queried domain/IP to public resolvers/registries; "
            "URLhaus, VirusTotal and AbuseIPDB receive the indicator value when enrichment is requested with consent."
        ),
        "enrichment_policy": {
            "requires_explicit_consent": True,
            "automatic_enrichment_setting": "auto_enrich (disabled by default; administrator-controlled)",
            "url_query_secrets_note": "URL indicators are sent in full (including query values) to URL-focused providers after consent.",
        },
    }


@router.post("/providers/{provider}/health")
def provider_health(
    provider: str, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    selected = get_provider(provider)
    row = db.execute(select(Integration).where(Integration.provider == selected.name)).scalar_one_or_none()
    if row is None:
        row = Integration(
            provider=selected.name,
            enabled=selected.is_configured(),
            configuration_reference=PROVIDER_ENV.get(selected.name) or "",
        )
        db.add(row)
    now = utcnow()
    if not selected.is_configured():
        row.last_health_check = now
        row.last_health_status = "not_configured"
        row.last_health_message = "No API key configured for this provider."
        db.commit()
        return {
            "provider": selected.name,
            "status": "not_configured",
            "message": row.last_health_message,
            "checked_at": isoformat_utc(now),
        }
    probe = HEALTH_PROBES.get(selected.name)
    if probe is None:
        return {
            "provider": selected.name,
            "status": "unsupported",
            "message": "No health probe is defined.",
            "checked_at": isoformat_utc(now),
        }
    try:
        result = selected.lookup(probe[0], probe[1])
    except ProviderRateLimited as exc:
        row.last_health_check = now
        row.last_health_status = "rate_limited"
        row.last_health_message = f"Health probe skipped: retry in {exc.retry_after}s."
        db.commit()
        return {
            "provider": selected.name,
            "status": "rate_limited",
            "message": row.last_health_message,
            "checked_at": isoformat_utc(now),
        }
    except Exception as exc:  # noqa: BLE001 - health checks must report, not raise
        logger.warning("Health probe for %s failed with %s", selected.name, type(exc).__name__)
        result = None
    if result is not None and result.status == "success":
        row.last_health_check = now
        row.last_health_status = "healthy"
        row.last_health_message = result.summary[:300]
    else:
        row.last_health_check = now
        row.last_health_status = "error"
        row.last_health_message = (
            (result.error or result.summary or "Health probe failed")[:300]
            if result is not None
            else "Health probe failed with an unexpected provider error."
        )
    db.commit()
    return {
        "provider": selected.name,
        "status": row.last_health_status,
        "message": row.last_health_message,
        "checked_at": isoformat_utc(now),
    }


@router.get("/results")
def recent_results(
    limit: int = Query(default=50, ge=1, le=200),
    provider: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    user: User = Depends(require_any_role),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from sqlalchemy import select as sa_select

    from app.models.indicator import Indicator, ThreatIntelligenceResult
    from app.services.serializers import indicator_public

    stmt = (
        sa_select(ThreatIntelligenceResult, Indicator)
        .join(Indicator, Indicator.id == ThreatIntelligenceResult.indicator_id)
        .order_by(ThreatIntelligenceResult.lookup_timestamp.desc())
        .limit(limit)
    )
    if provider:
        stmt = stmt.where(ThreatIntelligenceResult.provider == provider)
    if verdict:
        stmt = stmt.where(ThreatIntelligenceResult.verdict == verdict)
    rows = db.execute(stmt).all()
    items = []
    for result_row, indicator in rows:
        item = serialize_ti_row(result_row)
        item["indicator"] = indicator_public(indicator)
        items.append(item)
    return {
        "items": items,
        "total": len(items),
        "note": (
            "Cached provider results are shown newest first. 'clean' or 'unknown' means no adverse listing was "
            "reported at lookup time and is not proof the indicator is safe."
        ),
    }
