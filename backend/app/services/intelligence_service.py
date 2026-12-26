"""Threat-intelligence orchestration, caching and risk integration."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import NotFoundError, ValidationAppError
from app.core.time import isoformat_utc, utcnow
from app.integrations.base import ProviderRateLimited, ProviderResult, ThreatIntelProvider
from app.integrations.providers import (
    AbuseIPDBProvider,
    DNSProvider,
    RDAPProvider,
    URLhausProvider,
    VirusTotalProvider,
)
from app.models.indicator import Indicator, Integration, InvestigationIndicator, ThreatIntelligenceResult
from app.models.investigation import Finding, Investigation
from app.services.analysis.helpers import is_ip, is_public_ip, redact_url, truncate
from app.services.audit import log_activity

logger = logging.getLogger("phishlab.intelligence")

PROVIDER_ENV = {
    "virustotal": "VIRUSTOTAL_API_KEY",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "urlhaus": None,
    "dns": None,
    "rdap": None,
}

VERDICT_RANK = {"unknown": 0, "clean": 1, "suspicious": 2, "malicious": 3}
RISK_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def all_providers() -> list[ThreatIntelProvider]:
    return [VirusTotalProvider(), AbuseIPDBProvider(), URLhausProvider(), DNSProvider(), RDAPProvider()]


def provider_map() -> dict[str, ThreatIntelProvider]:
    return {provider.name: provider for provider in all_providers()}


def get_provider(name: str) -> ThreatIntelProvider:
    provider = provider_map().get(name)
    if provider is None:
        raise NotFoundError(f"Unknown threat-intelligence provider '{name}'")
    return provider


def provider_statuses(db: Session) -> list[dict[str, Any]]:
    providers = all_providers()
    rows = {row.provider: row for row in db.execute(select(Integration)).scalars().all()}
    result = []
    for provider in providers:
        configured = provider.is_configured()
        row = rows.get(provider.name)
        if row is None:
            row = Integration(
                provider=provider.name,
                enabled=configured,
                configuration_reference=PROVIDER_ENV.get(provider.name) or "",
            )
            db.add(row)
            db.flush()
        else:
            row.enabled = configured
            row.configuration_reference = PROVIDER_ENV.get(provider.name) or ""
        result.append(
            {
                "provider": provider.name,
                "configured": configured,
                "enabled": configured,
                "supported_types": sorted(provider.supported_types),
                "cache_ttl_seconds": provider.cache_ttl_seconds,
                "requires_api_key": PROVIDER_ENV.get(provider.name) is not None,
                "env_var": PROVIDER_ENV.get(provider.name),
                "configuration_reference": PROVIDER_ENV.get(provider.name) or "",
                "last_health_check": isoformat_utc(row.last_health_check),
                "last_health_status": row.last_health_status,
                "last_health_message": row.last_health_message,
                "data_leaves_environment": provider.name in {"virustotal", "abuseipdb", "urlhaus", "dns"},
            }
        )
    return result


def _serialize_result(result: ProviderResult) -> dict[str, Any]:
    return {
        "provider": result.provider,
        "status": result.status,
        "verdict": result.verdict,
        "summary": result.summary,
        "data": result.data,
        "error": result.error,
        "cached": result.cached,
    }


def _row_to_result(row: ThreatIntelligenceResult, *, cached: bool) -> ProviderResult:
    payload = row.result_json if isinstance(row.result_json, dict) else {}
    return ProviderResult(
        provider=row.provider,
        status=row.status,
        verdict=row.verdict,
        summary=str(payload.get("summary") or ""),
        data=payload.get("data") if isinstance(payload.get("data"), dict) else {},
        error=row.error,
        cached=cached,
    )


def serialize_ti_row(row: ThreatIntelligenceResult) -> dict[str, Any]:
    payload = row.result_json if isinstance(row.result_json, dict) else {}
    return {
        "id": str(row.id),
        "provider": row.provider,
        "status": row.status,
        "verdict": row.verdict,
        "summary": payload.get("summary", ""),
        "data": payload.get("data", {}),
        "error": row.error,
        "lookup_timestamp": isoformat_utc(row.lookup_timestamp),
        "expiration_timestamp": isoformat_utc(row.expiration_timestamp),
        "created_at": isoformat_utc(row.created_at),
    }


def _public_indicator_value(indicator: Indicator) -> str:
    if indicator.indicator_type == "url":
        return redact_url(indicator.indicator_value)
    return indicator.indicator_value


def _aggregate_verdict(results: list[ProviderResult]) -> str:
    best = "unknown"
    for result in results:
        if result.status == "success" and VERDICT_RANK.get(result.verdict, 0) > VERDICT_RANK.get(best, 0):
            best = result.verdict
    return best


def lookup_indicator(
    db: Session,
    indicator: Indicator,
    *,
    consent: bool,
    force: bool = False,
    provider_names: list[str] | None = None,
    update_health: bool = True,
) -> dict[str, Any]:
    """Enrich one indicator using configured providers, with DB-backed caching.

    ``consent`` must be explicitly true: third-party lookups share the indicator
    value (including URL query strings) with external providers.
    """
    if not consent:
        raise ValidationAppError(
            "Explicit consent is required before sending an indicator to external providers. Pass consent=true to continue."
        )
    if indicator.indicator_type in {"ipv4", "ipv6"}:
        if not is_ip(indicator.normalized_value) or not is_public_ip(indicator.normalized_value):
            raise ValidationAppError(
                "Only globally routable public IP addresses can be looked up with external providers."
            )
    if indicator.indicator_type in {"filename", "email"}:
        raise ValidationAppError("This indicator type is not sent to external providers by default.")
    if indicator.indicator_type == "url" and not indicator.normalized_value.lower().startswith(("http://", "https://")):
        raise ValidationAppError("URL indicators must include an http or https scheme.")

    selected = provider_map()
    if provider_names:
        unknown = [name for name in provider_names if name not in selected]
        if unknown:
            raise ValidationAppError(f"Unknown provider(s): {', '.join(unknown)}")
        providers = [selected[name] for name in provider_names]
    else:
        providers = [p for p in selected.values() if indicator.indicator_type in p.supported_types]
    if not providers:
        raise ValidationAppError(f"No configured provider supports indicator type '{indicator.indicator_type}'.")

    now = utcnow()
    results: list[ProviderResult] = []
    for provider in providers:
        existing_rows = (
            db.execute(
                select(ThreatIntelligenceResult)
                .where(
                    ThreatIntelligenceResult.indicator_id == indicator.id,
                    ThreatIntelligenceResult.provider == provider.name,
                )
                .order_by(ThreatIntelligenceResult.lookup_timestamp.desc())
            )
            .scalars()
            .all()
        )
        fresh_row = next(
            (
                row
                for row in existing_rows
                if row.status == "success"
                and (row.expiration_timestamp is None or _as_utc(row.expiration_timestamp) > now)
            ),
            None,
        )
        if fresh_row is not None and not force:
            results.append(_row_to_result(fresh_row, cached=True))
            continue
        if not provider.is_configured():
            results.append(
                ProviderResult(
                    provider=provider.name,
                    status="not_configured",
                    summary=f"{provider.name} is not configured on this server.",
                )
            )
            continue
        try:
            result = provider.lookup(indicator.indicator_type, indicator.normalized_value)
        except ProviderRateLimited as exc:
            results.append(
                ProviderResult(
                    provider=provider.name,
                    status="rate_limited",
                    summary=f"{provider.name} was not called because its minimum request interval has not elapsed. Retry in {exc.retry_after}s.",
                    error=f"rate_limited:{exc.retry_after}",
                )
            )
            continue
        except Exception as exc:  # noqa: BLE001 - provider misbehaviour must not break requests
            logger.warning("Provider %s raised %s", provider.name, type(exc).__name__)
            result = ProviderResult(
                provider=provider.name,
                status="error",
                error=f"Unexpected provider error ({type(exc).__name__})",
                summary=f"{provider.name} lookup failed.",
            )
        result.cached = False
        results.append(result)
        if result.status in {"success", "error"}:
            expiration = now + timedelta(seconds=provider.cache_ttl_seconds) if result.status == "success" else None
            db.add(
                ThreatIntelligenceResult(
                    indicator_id=indicator.id,
                    provider=provider.name,
                    status=result.status,
                    verdict=result.verdict,
                    result_json={"summary": result.summary, "data": result.data},
                    error=result.error,
                    lookup_timestamp=now,
                    expiration_timestamp=expiration,
                )
            )
        if update_health and result.status in {"success", "error"}:
            integration = db.execute(
                select(Integration).where(Integration.provider == provider.name)
            ).scalar_one_or_none()
            if integration is None:
                integration = Integration(
                    provider=provider.name,
                    enabled=provider.is_configured(),
                    configuration_reference=PROVIDER_ENV.get(provider.name) or "",
                )
                db.add(integration)
            integration.last_health_check = now
            integration.last_health_status = "healthy" if result.status == "success" else "error"
            integration.last_health_message = truncate(
                result.summary if result.status == "success" else (result.error or "Lookup failed"), 300
            )

    aggregate = _aggregate_verdict(results)
    successes = [r for r in results if r.status == "success"]
    errors = [r for r in results if r.status == "error"]
    if successes:
        indicator.enrichment_status = "enriched"
    elif errors:
        indicator.enrichment_status = "error"
    else:
        indicator.enrichment_status = "not_enriched"

    if aggregate == "malicious" and RISK_RANK.get(indicator.risk_level, 0) < RISK_RANK["high"]:
        indicator.risk_level = "high"
    elif aggregate == "suspicious" and RISK_RANK.get(indicator.risk_level, 0) < RISK_RANK["medium"]:
        indicator.risk_level = "medium"

    db.flush()
    return {
        "indicator_id": str(indicator.id),
        "indicator_type": indicator.indicator_type,
        "indicator_value": _public_indicator_value(indicator),
        "verdict": aggregate,
        "enrichment_status": indicator.enrichment_status,
        "risk_level": indicator.risk_level,
        "results": [_serialize_result(r) for r in results],
        "looked_up_at": isoformat_utc(now),
        "note": (
            "Provider verdicts reflect third-party data at lookup time. 'clean' means no listing was found and is not "
            "proof the indicator is safe. URL/dns lookups may contact external services."
        ),
    }


def _as_utc(value: Any) -> Any:
    from app.core.time import ensure_utc

    return ensure_utc(value)


def apply_intelligence_finding(
    db: Session, investigation: Investigation, indicator: Indicator, results: list[dict[str, Any]]
) -> Finding | None:
    """Record a TI_KNOWN_MALICIOUS_IOC finding when any provider reports malicious.

    Findings are added once per (investigation, indicator) and the investigation
    risk score is recalculated through the explainable risk engine.
    """
    malicious = [r for r in results if r.get("status") == "success" and r.get("verdict") == "malicious"]
    if not malicious:
        return None
    existing = (
        db.execute(
            select(Finding).where(
                Finding.investigation_id == investigation.id, Finding.rule_id == "TI_KNOWN_MALICIOUS_IOC"
            )
        )
        .scalars()
        .all()
    )
    for finding in existing:
        if str((finding.evidence_json or {}).get("indicator_id")) == str(indicator.id):
            return finding

    display_value = _public_indicator_value(indicator)
    provider_labels = ", ".join(f"{r['provider']}: {r.get('summary') or 'malicious'}" for r in malicious)
    evidence = (
        f"Indicator ({indicator.indicator_type}) '{truncate(display_value, 300)}' was assessed as malicious by "
        f"{len(malicious)} provider(s): {provider_labels}"
    )
    finding = Finding(
        investigation_id=investigation.id,
        rule_id="TI_KNOWN_MALICIOUS_IOC",
        category="threat_intelligence",
        title="Known Malicious Indicator Reported by Threat Intelligence",
        description=(
            "One or more configured threat-intelligence providers reported this indicator as malicious. This is "
            "external reputation evidence that raises risk, but it reflects provider data at lookup time and should be "
            "corroborated before blocking or escalation decisions."
        ),
        evidence=truncate(evidence, 1200),
        evidence_json={
            "indicator_id": str(indicator.id),
            "indicator_type": indicator.indicator_type,
            "indicator_value": display_value,
            "providers": [
                {"provider": r["provider"], "verdict": r.get("verdict"), "summary": r.get("summary")} for r in malicious
            ],
            "verification_status": "provider_report",
            "reason_code": "ti_malicious_ioc",
        },
        severity="critical",
        confidence=0.85,
        base_weight=30,
        risk_contribution=0,
        dedupe_key=f"ti:{indicator.id}",
        feature_key=f"ti-ioc:{indicator.indicator_type}:{indicator.value_hash}",
        source_module="threat_intelligence",
        recommended_action=(
            "Corroborate the provider verdict, block the indicator at the appropriate control point if confirmed, and "
            "search for other recipients of the same message."
        ),
    )
    db.add(finding)
    db.flush()
    from app.services.analysis.orchestrator import recalculate_investigation_risk

    recalculate_investigation_risk(db, investigation)
    return finding


def enrich_indicator(
    db: Session,
    indicator: Indicator,
    *,
    consent: bool,
    force: bool = False,
    investigation: Investigation | None = None,
    provider_names: list[str] | None = None,
    user_id: Any = None,
) -> dict[str, Any]:
    payload = lookup_indicator(
        db, indicator, consent=consent, force=force, provider_names=provider_names, update_health=True
    )
    finding_added = None
    if investigation is not None:
        if investigation.id not in {
            link.investigation_id
            for link in db.execute(
                select(InvestigationIndicator).where(InvestigationIndicator.indicator_id == indicator.id)
            )
            .scalars()
            .all()
        }:
            raise NotFoundError("Indicator is not linked to the supplied investigation")
        finding = apply_intelligence_finding(db, investigation, indicator, payload["results"])
        if finding is not None:
            finding_added = {
                "rule_id": finding.rule_id,
                "risk_contribution": finding.risk_contribution,
                "risk_score": investigation.risk_score,
                "severity": investigation.severity,
            }
    log_activity(
        db,
        action="intelligence_lookup",
        description=(
            f"Threat-intelligence lookup for {indicator.indicator_type} indicator returned verdict "
            f"'{payload['verdict']}'."
        ),
        investigation_id=investigation.id if investigation is not None else None,
        user_id=user_id,
        details={
            "indicator_id": str(indicator.id),
            "indicator_type": indicator.indicator_type,
            "providers": [r["provider"] for r in payload["results"] if r.get("status") == "success"],
            "verdict": payload["verdict"],
        },
    )
    payload["finding_added"] = finding_added
    payload["investigation_risk"] = (
        {
            "risk_score": investigation.risk_score,
            "severity": investigation.severity,
            "risk_confidence": investigation.risk_confidence,
        }
        if investigation is not None
        else None
    )
    return payload


def auto_enrich_investigation(db: Session, investigation: Investigation, runtime: dict[str, Any]) -> dict[str, Any]:
    """Optional automatic enrichment after analysis (only when enabled in runtime
    settings and at least one provider is configured)."""
    providers = all_providers()
    if not any(p.is_configured() for p in providers):
        return {"attempted": 0, "reason": "no_configured_providers"}
    supported_types = set()
    for provider in providers:
        if provider.is_configured():
            supported_types |= provider.supported_types
    indicators = (
        db.execute(
            select(Indicator)
            .join(InvestigationIndicator, InvestigationIndicator.indicator_id == Indicator.id)
            .where(
                InvestigationIndicator.investigation_id == investigation.id,
                Indicator.enrichment_status != "enriched",
            )
            .order_by(Indicator.risk_level.desc(), Indicator.last_seen.desc())
        )
        .scalars()
        .all()
    )
    # Deduplicate by indicator identity while keeping deterministic order.
    seen: set[Any] = set()
    queue: list[Indicator] = []
    for indicator in indicators:
        if indicator.id in seen:
            continue
        seen.add(indicator.id)
        if indicator.indicator_type not in supported_types:
            continue
        if indicator.indicator_type in {"ipv4", "ipv6"} and not is_public_ip(indicator.normalized_value):
            continue
        queue.append(indicator)
        if len(queue) >= 6:
            break
    if not queue:
        return {"attempted": 0, "reason": "no_eligible_indicators"}
    attempted = 0
    any_finding = False
    for indicator in queue:
        try:
            payload = lookup_indicator(
                db, indicator, consent=True, force=False, provider_names=None, update_health=False
            )
            attempted += 1
            finding = apply_intelligence_finding(db, investigation, indicator, payload["results"])
            if finding is not None:
                any_finding = True
            db.commit()
        except Exception as exc:  # noqa: BLE001 - enrichment failures must not break analysis
            db.rollback()
            logger.warning("Automatic enrichment failed for indicator %s: %s", indicator.id, type(exc).__name__)
    if any_finding:
        log_activity(
            db,
            action="intelligence_enrichment_completed",
            description="Automatic threat-intelligence enrichment added malicious-indicator findings.",
            investigation_id=investigation.id,
            details={"indicators_checked": attempted},
        )
        db.commit()
    return {"attempted": attempted, "finding_added": any_finding}
