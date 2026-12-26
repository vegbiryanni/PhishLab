"""Response serializers that keep secrets and private fields out of API output."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.time import isoformat_utc
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator, ThreatIntelligenceResult
from app.models.investigation import (
    AnalysisJob,
    AnalystNote,
    Attachment,
    EmailArtifact,
    Finding,
    Investigation,
)
from app.models.report import Report
from app.models.user import ActivityLog, User
from app.services.analysis.helpers import redact_url, truncate


def user_public(user: User | None) -> dict[str, Any] | None:
    if user is None:
        return None
    return {
        "id": str(user.id),
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "last_login_at": isoformat_utc(user.last_login_at),
        "created_at": isoformat_utc(user.created_at),
        "updated_at": isoformat_utc(user.updated_at),
    }


def brief_user(user: User | None) -> dict[str, Any] | None:
    if user is None:
        return None
    return {"id": str(user.id), "username": user.username, "role": user.role}


def finding_public(finding: Finding) -> dict[str, Any]:
    return {
        "id": str(finding.id),
        "investigation_id": str(finding.investigation_id),
        "rule_id": finding.rule_id,
        "category": finding.category,
        "title": finding.title,
        "description": finding.description,
        "evidence": finding.evidence,
        "evidence_json": finding.evidence_json or {},
        "severity": finding.severity,
        "confidence": finding.confidence,
        "base_weight": finding.base_weight,
        "risk_contribution": finding.risk_contribution,
        "dedupe_key": finding.dedupe_key,
        "feature_key": finding.feature_key,
        "source_module": finding.source_module,
        "recommended_action": finding.recommended_action,
        "risk_note": finding.risk_note,
        "created_at": isoformat_utc(finding.created_at),
    }


def attachment_public(attachment: Attachment) -> dict[str, Any]:
    return {
        "id": str(attachment.id),
        "investigation_id": str(attachment.investigation_id),
        "filename": attachment.filename,
        "extension": attachment.extension,
        "mime_type": attachment.mime_type,
        "detected_file_type": attachment.detected_file_type,
        "file_size": attachment.file_size,
        "sha256": attachment.sha256,
        "sha1": attachment.sha1,
        "md5": attachment.md5,
        "risk_level": attachment.risk_level,
        "analysis": attachment.analysis_json or {},
        "created_at": isoformat_utc(attachment.created_at),
    }


def artifact_public(artifact: EmailArtifact | None) -> dict[str, Any] | None:
    if artifact is None:
        return None
    # Storage reference is deliberately never exposed by the API.
    return {
        "id": str(artifact.id),
        "artifact_hash": artifact.artifact_hash,
        "original_filename": artifact.original_filename,
        "file_size": artifact.file_size,
        "parser_warnings": (artifact.parsed_metadata or {}).get("parser_warnings", []),
        "created_at": isoformat_utc(artifact.created_at),
    }


def job_public(job: AnalysisJob) -> dict[str, Any]:
    return {
        "id": str(job.id),
        "investigation_id": str(job.investigation_id),
        "status": job.status,
        "stage": job.stage,
        "progress": job.progress,
        "error": job.error,
        "started_at": isoformat_utc(job.started_at),
        "completed_at": isoformat_utc(job.completed_at),
        "created_at": isoformat_utc(job.created_at),
    }


def note_public(note: AnalystNote) -> dict[str, Any]:
    return {
        "id": str(note.id),
        "investigation_id": str(note.investigation_id),
        "user_id": str(note.user_id),
        "author": brief_user(note.user),
        "content": note.content,
        "created_at": isoformat_utc(note.created_at),
        "updated_at": isoformat_utc(note.updated_at),
    }


def campaign_brief(campaign: Campaign | None, member_count: int | None = None) -> dict[str, Any] | None:
    if campaign is None:
        return None
    return {
        "id": str(campaign.id),
        "campaign_number": campaign.campaign_number,
        "campaign_name": campaign.campaign_name,
        "status": campaign.status,
        "severity": campaign.severity,
        "confidence": campaign.confidence,
        "member_count": member_count,
    }


def investigation_summary(investigation: Investigation) -> dict[str, Any]:
    link = investigation.campaign_link
    campaign = None
    if link is not None and link.campaign is not None:
        campaign = campaign_brief(link.campaign)
    return {
        "id": str(investigation.id),
        "investigation_number": investigation.investigation_number,
        "email_subject": investigation.email_subject,
        "sender": investigation.sender,
        "recipient": investigation.recipient,
        "sender_domain": investigation.sender_domain,
        "reply_to": investigation.reply_to,
        "risk_score": investigation.risk_score,
        "risk_confidence": investigation.risk_confidence,
        "severity": investigation.severity,
        "status": investigation.status,
        "priority": investigation.priority,
        "assigned_user": brief_user(investigation.assigned_user),
        "submitted_by": brief_user(investigation.submitted_by),
        "analysis_status": investigation.analysis_status,
        "analysis_error": investigation.analysis_error,
        "tags": investigation.tags or [],
        "campaign": campaign,
        "closure_reason": investigation.closure_reason,
        "created_at": isoformat_utc(investigation.created_at),
        "updated_at": isoformat_utc(investigation.updated_at),
        "resolved_at": isoformat_utc(investigation.resolved_at),
    }


def campaign_public(campaign: Campaign, member_count: int | None = None) -> dict[str, Any]:
    return {
        "id": str(campaign.id),
        "campaign_number": campaign.campaign_number,
        "campaign_name": campaign.campaign_name,
        "description": campaign.description,
        "severity": campaign.severity,
        "confidence": campaign.confidence,
        "status": campaign.status,
        "first_seen": isoformat_utc(campaign.first_seen),
        "last_seen": isoformat_utc(campaign.last_seen),
        "correlation_summary": campaign.correlation_summary or {},
        "member_count": member_count if member_count is not None else len(campaign.members),
        "created_at": isoformat_utc(campaign.created_at),
        "updated_at": isoformat_utc(campaign.updated_at),
    }


def campaign_member_public(link: CampaignInvestigation) -> dict[str, Any]:
    investigation = link.investigation
    return {
        "investigation_id": str(link.investigation_id),
        "correlation_reason": link.correlation_reason,
        "confidence": link.confidence,
        "signals": link.signals_json or {},
        "investigation": investigation_summary(investigation) if investigation is not None else None,
    }


def report_public(report: Report) -> dict[str, Any]:
    return {
        "id": str(report.id),
        "investigation_id": str(report.investigation_id),
        "investigation_number": report.investigation.investigation_number if report.investigation is not None else None,
        "investigation_subject": report.investigation.email_subject if report.investigation is not None else None,
        "report_type": report.report_type,
        "generated_by": brief_user(report.generator),
        "metadata": report.metadata_json or {},
        "created_at": isoformat_utc(report.created_at),
        "download_url": f"/api/v1/reports/{report.id}/download",
    }


def indicator_public(indicator: Indicator, *, investigation_ids: list[str] | None = None) -> dict[str, Any]:
    if indicator.indicator_type == "url":
        value = redact_url(indicator.indicator_value)
        normalized = redact_url(indicator.normalized_value)
    else:
        value = indicator.indicator_value
        normalized = indicator.normalized_value
    payload = {
        "id": str(indicator.id),
        "indicator_type": indicator.indicator_type,
        "indicator_value": truncate(value, 2048),
        "normalized_value": truncate(normalized, 2048),
        "first_seen": isoformat_utc(indicator.first_seen),
        "last_seen": isoformat_utc(indicator.last_seen),
        "occurrences": indicator.occurrences,
        "risk_level": indicator.risk_level,
        "enrichment_status": indicator.enrichment_status,
        "created_at": isoformat_utc(indicator.created_at),
        "updated_at": isoformat_utc(indicator.updated_at),
    }
    if investigation_ids is not None:
        payload["investigation_ids"] = investigation_ids
    return payload


def ti_result_public(row: ThreatIntelligenceResult) -> dict[str, Any]:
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
    }


def audit_public(entry: ActivityLog) -> dict[str, Any]:
    return {
        "id": str(entry.id),
        "investigation_id": str(entry.investigation_id) if entry.investigation_id else None,
        "user_id": str(entry.user_id) if entry.user_id else None,
        "user": brief_user(entry.user),
        "action": entry.action,
        "description": entry.description,
        "details": entry.details or {},
        "timestamp": isoformat_utc(entry.created_at),
    }


def campaign_member_count(db: Session, campaign_id: Any) -> int:
    return int(
        db.execute(
            select(func.count())
            .select_from(CampaignInvestigation)
            .where(CampaignInvestigation.campaign_id == campaign_id)
        ).scalar_one()
    )
