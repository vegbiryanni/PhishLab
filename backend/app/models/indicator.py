from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.models.base import Base, CreatedAtMixin, TimestampMixin, uuid_pk

if TYPE_CHECKING:
    from app.models.investigation import Investigation


class Indicator(TimestampMixin, Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("indicator_type", "value_hash", name="uq_indicator_type_hash"),
        Index("ix_indicators_type_risk", "indicator_type", "risk_level"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    indicator_type: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_value: Mapped[str] = mapped_column(Text, nullable=False)
    value_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    occurrences: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown", index=True)
    enrichment_status: Mapped[str] = mapped_column(String(20), nullable=False, default="not_enriched", index=True)

    investigation_links: Mapped[list[InvestigationIndicator]] = relationship(
        "InvestigationIndicator", back_populates="indicator", cascade="all, delete-orphan"
    )
    intelligence_results: Mapped[list[ThreatIntelligenceResult]] = relationship(
        "ThreatIntelligenceResult",
        back_populates="indicator",
        cascade="all, delete-orphan",
        order_by="ThreatIntelligenceResult.lookup_timestamp.desc()",
    )


class InvestigationIndicator(CreatedAtMixin, Base):
    __tablename__ = "investigation_indicators"
    __table_args__ = (
        UniqueConstraint("investigation_id", "indicator_id", "source", name="uq_investigation_indicator_source"),
        Index("ix_inv_indicator_indicator", "indicator_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(String(60), nullable=False)
    detection_module: Mapped[str] = mapped_column(String(60), nullable=False, default="ioc_extractor")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.7)
    occurrences: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)

    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="indicator_links")
    indicator: Mapped[Indicator] = relationship("Indicator", back_populates="investigation_links", lazy="joined")


class ThreatIntelligenceResult(CreatedAtMixin, Base):
    __tablename__ = "threat_intelligence_results"
    __table_args__ = (Index("ix_ti_indicator_provider_time", "indicator_id", "provider", "lookup_timestamp"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("indicators.id", ondelete="CASCADE"), nullable=False, index=True
    )
    provider: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="success")
    verdict: Mapped[str] = mapped_column(String(20), nullable=False, default="unknown")
    result_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    lookup_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    expiration_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    indicator: Mapped[Indicator] = relationship("Indicator", back_populates="intelligence_results")


class Integration(TimestampMixin, Base):
    __tablename__ = "integrations"

    id: Mapped[uuid.UUID] = uuid_pk()
    provider: Mapped[str] = mapped_column(String(40), unique=True, nullable=False, index=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    configuration_reference: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    last_health_check: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_health_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    last_health_message: Mapped[str | None] = mapped_column(Text, nullable=True)
