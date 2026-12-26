from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, CreatedAtMixin, TimestampMixin, uuid_pk

if TYPE_CHECKING:
    from app.models.campaign import CampaignInvestigation
    from app.models.indicator import InvestigationIndicator
    from app.models.report import Report
    from app.models.user import ActivityLog, User


class Investigation(TimestampMixin, Base):
    __tablename__ = "investigations"
    __table_args__ = (
        Index("ix_investigations_created_severity", "created_at", "severity"),
        Index("ix_investigations_status_severity", "status", "severity"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    email_subject: Mapped[str] = mapped_column(Text, nullable=False, default="(no subject)")
    sender: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    recipient: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sender_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="", index=True)
    reply_to: Mapped[str | None] = mapped_column(String(512), nullable=True)
    return_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="informational", index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="new", index=True)
    priority: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    assigned_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    submitted_by_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    email_artifact_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    analysis_status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    analysis_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    closure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    assigned_user: Mapped[User | None] = relationship("User", foreign_keys=[assigned_user_id], lazy="joined")
    submitted_by: Mapped[User | None] = relationship("User", foreign_keys=[submitted_by_id], lazy="joined")
    artifact: Mapped[EmailArtifact | None] = relationship(
        "EmailArtifact", back_populates="investigation", cascade="all, delete-orphan", uselist=False, lazy="joined"
    )
    jobs: Mapped[list[AnalysisJob]] = relationship(
        "AnalysisJob", back_populates="investigation", cascade="all, delete-orphan", order_by="AnalysisJob.created_at"
    )
    analysis_results: Mapped[list[AnalysisResult]] = relationship(
        "AnalysisResult", back_populates="investigation", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        "Finding", back_populates="investigation", cascade="all, delete-orphan"
    )
    attachments: Mapped[list[Attachment]] = relationship(
        "Attachment", back_populates="investigation", cascade="all, delete-orphan"
    )
    notes: Mapped[list[AnalystNote]] = relationship(
        "AnalystNote", back_populates="investigation", cascade="all, delete-orphan", order_by="AnalystNote.created_at"
    )
    indicator_links: Mapped[list[InvestigationIndicator]] = relationship(
        "InvestigationIndicator", back_populates="investigation", cascade="all, delete-orphan"
    )
    reports: Mapped[list[Report]] = relationship("Report", back_populates="investigation", cascade="all, delete-orphan")
    activity_logs: Mapped[list[ActivityLog]] = relationship(
        "ActivityLog", primaryjoin="Investigation.id == foreign(ActivityLog.investigation_id)", viewonly=True
    )
    campaign_link: Mapped[CampaignInvestigation | None] = relationship(
        "CampaignInvestigation", back_populates="investigation", cascade="all, delete-orphan", uselist=False
    )


class EmailArtifact(CreatedAtMixin, Base):
    __tablename__ = "email_artifacts"
    __table_args__ = (UniqueConstraint("investigation_id", "artifact_hash", name="uq_artifact_investigation_hash"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    artifact_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    storage_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    parsed_metadata: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="artifact")


class AnalysisJob(CreatedAtMixin, Base):
    __tablename__ = "analysis_jobs"

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued", index=True)
    stage: Mapped[str] = mapped_column(String(64), nullable=False, default="queued")
    progress: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="jobs")


class AnalysisResult(CreatedAtMixin, Base):
    __tablename__ = "analysis_results"
    __table_args__ = (UniqueConstraint("investigation_id", "analysis_type", name="uq_analysis_result_type"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_type: Mapped[str] = mapped_column(String(50), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed")
    results_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="analysis_results")


class Finding(CreatedAtMixin, Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_investigation_severity", "investigation_id", "severity"),
        Index("ix_findings_rule_category", "rule_id", "category"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(60), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_json: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    base_weight: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_contribution: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    dedupe_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    feature_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source_module: Mapped[str] = mapped_column(String(50), nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False, default="Review and validate this indicator.")
    risk_note: Mapped[str | None] = mapped_column(String(255), nullable=True)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="findings")


class Attachment(CreatedAtMixin, Base):
    __tablename__ = "attachments"
    __table_args__ = (Index("ix_attachments_investigation_sha", "investigation_id", "sha256"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    extension: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    mime_type: Mapped[str] = mapped_column(String(255), nullable=False, default="application/octet-stream")
    detected_file_type: Mapped[str] = mapped_column(String(80), nullable=False, default="unknown")
    file_size: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sha1: Mapped[str] = mapped_column(String(40), nullable=False)
    md5: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown", index=True)
    analysis_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="attachments")


class AnalystNote(TimestampMixin, Base):
    __tablename__ = "analyst_notes"

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="notes")
    user: Mapped[User] = relationship("User", lazy="joined")


class Counter(Base):
    """Atomic human-readable sequence generator (PHL-YYYY-NNNNNN, CMP-YYYY-NNNN)."""

    __tablename__ = "counters"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
