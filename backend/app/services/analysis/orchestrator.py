"""Analysis orchestrator: runs every analyzer, applies the global risk engine and
persists explainable results, findings, attachments and IOCs.

The orchestrator is deterministic and never executes code, fetches URLs or opens
attachments. It works on plain Python objects first (``analyze_email_raw``) so
it can be unit tested without a database, then a thin persistence layer writes
results for an investigation.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.time import utcnow
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import (
    AnalysisJob,
    AnalysisResult,
    Attachment,
    Finding,
    Investigation,
)
from app.services.analysis.attachment_analyzer import analyze_attachments
from app.services.analysis.authentication_analyzer import analyze_authentication
from app.services.analysis.content_analyzer import analyze_content
from app.services.analysis.domain_analyzer import analyze_domains
from app.services.analysis.email_parser import ParsedEmail, parse_email
from app.services.analysis.header_analyzer import analyze_headers
from app.services.analysis.ioc_extractor import extract_iocs
from app.services.analysis.risk_engine import RiskConfig, apply_breakdown_to_findings, calculate_risk
from app.services.analysis.url_analyzer import analyze_urls
from app.services.artifacts import get_storage
from app.services.audit import log_activity
from app.services.settings_service import build_risk_config, get_runtime_settings

logger = logging.getLogger("phishlab.analysis")

ANALYSIS_TYPES = (
    "email",
    "headers",
    "authentication",
    "urls",
    "domains",
    "attachments",
    "content",
    "iocs",
    "risk",
)
_RISK_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "unknown": 0}
MODULE_FINDING_KEYS = ("findings",)


def _risk_rank(value: str | None) -> int:
    return _RISK_RANK.get((value or "").lower(), 0)


def _strip_finding_lists(result: dict[str, Any]) -> dict[str, Any]:
    """Module results stored in AnalysisResult keep summaries but not a second
    copy of every finding; the findings table is the canonical list."""

    def strip(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items() if k not in MODULE_FINDING_KEYS}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    return strip(result)


def build_email_overview(parsed: ParsedEmail, raw_size: int) -> dict[str, Any]:
    meta = dict(parsed.metadata)
    return {
        "metadata": meta,
        "headers": parsed.headers,
        "mime_structure": parsed.mime_structure,
        "parser_warnings": parsed.parser_warnings,
        "raw_size": raw_size,
        "body": {
            "plain_text_chars": len(parsed.plain_text),
            "html_text_chars": len(parsed.html_text),
            "html_present": bool(parsed.html_raw),
            "link_count": len(parsed.html_links),
        },
        "attachments_present": [
            {
                "filename": a["filename"],
                "mime_type": a["mime_type"],
                "size": a["size"],
                "sha256": a["sha256"],
            }
            for a in parsed.attachments
        ],
    }


def analyze_email_raw(raw: bytes, risk_config: RiskConfig | None = None) -> dict[str, Any]:
    """Run the complete static analysis pipeline on raw RFC 822 bytes."""
    parsed = parse_email(raw)
    header_result = analyze_headers(parsed)
    auth_result = analyze_authentication(parsed)
    url_result = analyze_urls(parsed)
    domain_result = analyze_domains(parsed, header_result, url_result)
    attachment_result = analyze_attachments(parsed, len(raw))
    content_result = analyze_content(parsed)
    ioc_result = extract_iocs(parsed, header_result, url_result, domain_result, attachment_result)

    collected: list[dict[str, Any]] = []
    for module_result in (header_result, auth_result, url_result, domain_result, attachment_result, content_result):
        for finding in module_result.get("findings", []):
            finding["_ref"] = str(len(collected))
            collected.append(finding)

    risk_result = calculate_risk(collected, risk_config)
    apply_breakdown_to_findings(collected, risk_result)
    for finding in collected:
        finding.pop("_ref", None)

    email_result = build_email_overview(parsed, len(raw))
    ioc_public = {
        "indicators": ioc_result["indicators"],
        "summary": ioc_result["summary"],
    }
    # Internal full-URL used for IOC hashing is not part of the public URL view.
    for url in url_result.get("urls", []):
        url.pop("_normalized_full", None)

    from_meta = parsed.metadata.get("from") or {}
    to_meta = parsed.metadata.get("to") or []
    sender = from_meta.get("address", "") if isinstance(from_meta, dict) else ""
    sender_name = from_meta.get("name", "") if isinstance(from_meta, dict) else ""
    recipient = ", ".join(entry.get("address", "") for entry in to_meta[:5] if entry.get("address"))

    summary = {
        "subject": parsed.metadata.get("subject") or "(no subject)",
        "sender": sender,
        "sender_display_name": sender_name,
        "sender_domain": header_result["summary"].get("from_domain", ""),
        "recipient": recipient,
        "reply_to": header_result["summary"].get("reply_to", ""),
        "return_path": parsed.metadata.get("return_path", ""),
        "message_id": parsed.metadata.get("message_id", ""),
        "date": parsed.metadata.get("date_iso"),
        "raw_size": len(raw),
        "risk_score": risk_result["score"],
        "severity": risk_result["severity"],
        "risk_confidence": risk_result["confidence"],
        "finding_count": len(collected),
        "urls": url_result["summary"]["total_urls"],
        "suspicious_urls": url_result["summary"]["suspicious_urls"],
        "domains": domain_result["summary"]["total_domains"],
        "suspicious_domains": domain_result["summary"]["suspicious_domains"],
        "attachments": attachment_result["summary"]["total_attachments"],
        "flagged_attachments": attachment_result["summary"]["flagged_attachments"],
        "indicators": ioc_result["summary"]["unique_indicators"],
        "parser_warning_count": len(parsed.parser_warnings),
    }

    return {
        "summary": summary,
        "email": email_result,
        "headers": header_result,
        "authentication": auth_result,
        "urls": url_result,
        "domains": domain_result,
        "attachments": attachment_result,
        "content": content_result,
        "iocs": ioc_public,
        "findings": collected,
        "risk": risk_result,
    }


def module_results_from_analysis(analysis: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        "email": analysis["email"],
        "headers": analysis["headers"],
        "authentication": analysis["authentication"],
        "urls": analysis["urls"],
        "domains": analysis["domains"],
        "attachments": analysis["attachments"],
        "content": analysis["content"],
        "iocs": analysis["iocs"],
        "risk": analysis["risk"],
    }


def _persist_results(db: Session, investigation: Investigation, analysis: dict[str, Any]) -> list[Finding]:
    now = utcnow()
    # Replace previous analysis output but keep notes, reports and activity history.
    db.query(Finding).filter(Finding.investigation_id == investigation.id).delete(synchronize_session=False)
    db.query(Attachment).filter(Attachment.investigation_id == investigation.id).delete(synchronize_session=False)
    db.query(InvestigationIndicator).filter(InvestigationIndicator.investigation_id == investigation.id).delete(
        synchronize_session=False
    )
    db.query(AnalysisResult).filter(AnalysisResult.investigation_id == investigation.id).delete(
        synchronize_session=False
    )
    db.flush()

    modules = module_results_from_analysis(analysis)
    for analysis_type in ANALYSIS_TYPES:
        data = modules[analysis_type]
        db.add(
            AnalysisResult(
                investigation_id=investigation.id,
                analysis_type=analysis_type,
                status="completed",
                results_json=data,
                started_at=now,
                completed_at=now,
            )
        )

    finding_rows: list[Finding] = []
    for item in analysis["findings"]:
        row = Finding(
            investigation_id=investigation.id,
            rule_id=item["rule_id"],
            category=item["category"],
            title=item["title"],
            description=item["description"],
            evidence=item["evidence"],
            evidence_json=item.get("evidence_json") or {},
            severity=item["severity"],
            confidence=float(item.get("confidence", 0.5)),
            base_weight=int(item.get("base_weight", 0)),
            risk_contribution=int(item.get("risk_contribution", 0)),
            dedupe_key=item.get("dedupe_key"),
            feature_key=item.get("feature_key"),
            source_module=item["source_module"],
            recommended_action=item.get("recommended_action") or "Review and validate this indicator.",
            risk_note=item.get("risk_note"),
        )
        db.add(row)
        finding_rows.append(row)

    for record in analysis["attachments"].get("attachments", []):
        db.add(
            Attachment(
                investigation_id=investigation.id,
                filename=record["filename"],
                extension=record["extension"],
                mime_type=record["mime_type"],
                detected_file_type=record["detected_file_type"],
                file_size=int(record["file_size"]),
                sha256=record["sha256"],
                sha1=record["sha1"],
                md5=record["md5"],
                risk_level=record["risk_level"],
                analysis_json=record,
            )
        )
    db.flush()

    _persist_indicators(db, investigation, analysis["iocs"].get("indicators", []), now)
    return finding_rows


def _max_risk_level(existing: str, incoming: str) -> str:
    return existing if _risk_rank(existing) >= _risk_rank(incoming) else incoming


def _persist_indicators(db: Session, investigation: Investigation, indicators: list[dict[str, Any]], now: Any) -> None:
    touched: dict[uuid.UUID, Indicator] = {}
    for item in indicators:
        indicator_type = item["indicator_type"]
        normalized = item["normalized_value"]
        digest = hashlib.sha256(f"{indicator_type}:{normalized}".encode("utf-8", errors="replace")).hexdigest()
        value_hash = digest
        indicator = db.execute(
            select(Indicator).where(Indicator.indicator_type == indicator_type, Indicator.value_hash == value_hash)
        ).scalar_one_or_none()
        if indicator is None:
            indicator = Indicator(
                indicator_type=indicator_type,
                indicator_value=item["indicator_value"][:2048],
                normalized_value=normalized[:2048],
                value_hash=value_hash,
                first_seen=now,
                last_seen=now,
                occurrences=1,
                risk_level=item.get("risk_level", "unknown"),
                enrichment_status="not_enriched",
            )
            db.add(indicator)
            db.flush()
        else:
            indicator.last_seen = now
            indicator.risk_level = _max_risk_level(indicator.risk_level, item.get("risk_level", "unknown"))
            if not indicator.indicator_value:
                indicator.indicator_value = item["indicator_value"][:2048]
        touched[indicator.id] = indicator

        link = db.execute(
            select(InvestigationIndicator).where(
                InvestigationIndicator.investigation_id == investigation.id,
                InvestigationIndicator.indicator_id == indicator.id,
                InvestigationIndicator.source == item["source"],
            )
        ).scalar_one_or_none()
        occurrences = max(1, int(item.get("occurrences", 1)))
        if link is None:
            db.add(
                InvestigationIndicator(
                    investigation_id=investigation.id,
                    indicator_id=indicator.id,
                    source=item["source"],
                    detection_module=item.get("detection_module", "ioc_extractor"),
                    confidence=float(item.get("confidence", 0.7)),
                    occurrences=occurrences,
                    first_seen=now,
                    last_seen=now,
                )
            )
        else:
            link.occurrences = max(link.occurrences, occurrences)
            link.confidence = max(link.confidence, float(item.get("confidence", 0.7)))
            link.last_seen = now
        db.flush()

    for indicator in touched.values():
        distinct_count = db.execute(
            select(func.count(func.distinct(InvestigationIndicator.investigation_id))).where(
                InvestigationIndicator.indicator_id == indicator.id
            )
        ).scalar_one()
        indicator.occurrences = max(1, int(distinct_count or 1))


def _apply_identity_fields(investigation: Investigation, analysis: dict[str, Any]) -> None:
    summary = analysis["summary"]
    investigation.email_subject = summary["subject"][:2000] if summary["subject"] else "(no subject)"
    investigation.sender = (summary["sender"] or summary["sender_display_name"] or "")[:512]
    investigation.recipient = (summary["recipient"] or "")[:2000]
    investigation.sender_domain = (summary["sender_domain"] or "")[:255]
    investigation.reply_to = summary["reply_to"] or None
    investigation.return_path = summary["return_path"] or None
    investigation.risk_score = int(analysis["risk"]["score"])
    investigation.risk_confidence = float(analysis["risk"]["confidence"])
    investigation.severity = analysis["risk"]["severity"]
    if investigation.risk_score >= 60:
        default_priority = "high"
    elif investigation.risk_score >= 20:
        default_priority = "medium"
    else:
        default_priority = "low"
    if not investigation.priority or investigation.priority == "medium":
        investigation.priority = default_priority


def process_investigation_analysis(db: Session, investigation_id: uuid.UUID) -> dict[str, Any]:
    """Background entry point: loads the stored artifact, analyses it and saves
    all outputs for an investigation. Never raises for analysis errors; failures
    are recorded on the investigation and job so the UI can surface them."""
    investigation = db.get(Investigation, investigation_id)
    if investigation is None:
        return {"status": "not_found", "investigation_id": str(investigation_id)}

    job = (
        db.execute(
            select(AnalysisJob)
            .where(AnalysisJob.investigation_id == investigation_id)
            .order_by(AnalysisJob.created_at.desc())
        )
        .scalars()
        .first()
    )
    if job is None:
        job = AnalysisJob(investigation_id=investigation_id, status="queued", stage="queued", progress=0)
        db.add(job)
        db.flush()

    started = utcnow()
    job.status = "processing"
    job.stage = "loading_artifact"
    job.progress = 10
    job.started_at = started
    job.error = None
    investigation.analysis_status = "processing"
    investigation.analysis_error = None
    db.commit()

    try:
        artifact = investigation.artifact
        if artifact is None:
            raise FileNotFoundError("Investigation has no stored email artifact")
        raw = get_storage().read_email(artifact.storage_reference)

        runtime = get_runtime_settings(db)
        risk_config = build_risk_config(runtime)

        job.stage = "running_analyzers"
        job.progress = 35
        db.commit()

        analysis = analyze_email_raw(raw, risk_config)

        job.stage = "persisting_results"
        job.progress = 75
        _persist_results(db, investigation, analysis)
        _apply_identity_fields(investigation, analysis)
        investigation.analysis_status = (
            "completed_with_warnings" if analysis["summary"]["parser_warning_count"] else "completed"
        )
        investigation.analysis_error = None

        # Campaign correlation works on flushed analysis results.
        db.flush()
        campaign_info: dict[str, Any] | None = None
        try:
            from app.services.campaigns import correlate_investigation

            campaign_info = correlate_investigation(
                db, investigation, float(runtime.get("correlation_threshold", 0.55))
            )
        except Exception:  # noqa: BLE001 - correlation must never fail an analysis
            logger.exception("Campaign correlation failed for investigation %s", investigation_id)
            campaign_info = None

        job.status = "completed"
        job.stage = "completed"
        job.progress = 100
        job.completed_at = utcnow()
        log_activity(
            db,
            action="analysis_completed",
            description=(f"Analysis completed with risk score {investigation.risk_score} ({investigation.severity})."),
            investigation_id=investigation.id,
            details={
                "risk_score": investigation.risk_score,
                "severity": investigation.severity,
                "finding_count": analysis["summary"]["finding_count"],
                "urls": analysis["summary"]["urls"],
                "attachments": analysis["summary"]["attachments"],
                "indicators": analysis["summary"]["indicators"],
                "campaign_id": str(campaign_info["campaign_id"]) if campaign_info else None,
            },
        )
        db.commit()

        # Optional automatic enrichment (disabled by default; requires explicit
        # operator configuration and provider API keys).
        if runtime.get("auto_enrich"):
            try:
                from app.services.intelligence_service import auto_enrich_investigation

                auto_enrich_investigation(db, investigation, runtime)
            except Exception:  # noqa: BLE001
                logger.exception("Automatic enrichment failed for investigation %s", investigation_id)

        return {
            "status": "completed",
            "investigation_id": str(investigation_id),
            "risk_score": investigation.risk_score,
            "severity": investigation.severity,
            "campaign_id": str(campaign_info["campaign_id"]) if campaign_info else None,
        }
    except Exception as exc:  # noqa: BLE001 - persisted for the analyst
        db.rollback()
        failed_at = utcnow()
        investigation = db.get(Investigation, investigation_id)
        job = (
            db.execute(
                select(AnalysisJob)
                .where(AnalysisJob.investigation_id == investigation_id)
                .order_by(AnalysisJob.created_at.desc())
            )
            .scalars()
            .first()
        )
        message = f"{type(exc).__name__}: {str(exc)[:300]}"
        logger.exception("Analysis failed for investigation %s", investigation_id)
        if investigation is not None:
            investigation.analysis_status = "failed"
            investigation.analysis_error = f"Analysis failed ({message}). Check server logs and retry."
        if job is not None:
            job.status = "failed"
            job.stage = "failed"
            job.error = message
            job.completed_at = failed_at
        log_activity(
            db,
            action="analysis_failed",
            description="Analysis failed. The error was recorded for administrative review.",
            investigation_id=investigation_id,
            details={"error_type": type(exc).__name__},
        )
        db.commit()
        return {"status": "failed", "investigation_id": str(investigation_id), "error": message}


def recalculate_investigation_risk(db: Session, investigation: Investigation) -> dict[str, Any]:
    """Re-run the explainable risk engine over persisted findings (used after
    threat-intelligence lookups add or update findings)."""
    runtime = get_runtime_settings(db)
    config = build_risk_config(runtime)
    rows = (
        db.execute(
            select(Finding).where(Finding.investigation_id == investigation.id).order_by(Finding.created_at, Finding.id)
        )
        .scalars()
        .all()
    )
    findings: list[dict[str, Any]] = []
    for row in rows:
        findings.append(
            {
                "id": str(row.id),
                "rule_id": row.rule_id,
                "category": row.category,
                "title": row.title,
                "severity": row.severity,
                "confidence": row.confidence,
                "base_weight": row.base_weight,
                "feature_key": row.feature_key,
                "evidence_json": row.evidence_json or {},
            }
        )
    result = calculate_risk(findings, config)
    by_id = {f["id"]: f for f in findings}
    for row in rows:
        updated = by_id.get(str(row.id), {})
        row.risk_contribution = int(updated.get("risk_contribution", 0))
        row.risk_note = updated.get("risk_note")
    investigation.risk_score = int(result["score"])
    investigation.severity = result["severity"]
    investigation.risk_confidence = float(result["confidence"])

    risk_row = db.execute(
        select(AnalysisResult).where(
            AnalysisResult.investigation_id == investigation.id, AnalysisResult.analysis_type == "risk"
        )
    ).scalar_one_or_none()
    now = utcnow()
    if risk_row is None:
        risk_row = AnalysisResult(
            investigation_id=investigation.id,
            analysis_type="risk",
            status="completed",
            results_json=result,
            started_at=now,
            completed_at=now,
        )
        db.add(risk_row)
    else:
        risk_row.results_json = result
        risk_row.status = "completed"
        risk_row.completed_at = now
    db.flush()
    return result
