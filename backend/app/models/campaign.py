from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, DateTime, Float, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.time import utcnow
from app.models.base import Base, TimestampMixin, uuid_pk

if TYPE_CHECKING:
    from app.models.investigation import Investigation


class Campaign(TimestampMixin, Base):
    __tablename__ = "campaigns"

    id: Mapped[uuid.UUID] = uuid_pk()
    campaign_number: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    campaign_name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="low", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="potential")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    correlation_summary: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    members: Mapped[list[CampaignInvestigation]] = relationship(
        "CampaignInvestigation", back_populates="campaign", cascade="all, delete-orphan"
    )


class CampaignInvestigation(TimestampMixin, Base):
    __tablename__ = "campaign_investigations"
    __table_args__ = (UniqueConstraint("investigation_id", name="uq_campaign_investigation"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    campaign_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("campaigns.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False, index=True
    )
    correlation_reason: Mapped[str] = mapped_column(Text, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    signals_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    campaign: Mapped[Campaign] = relationship("Campaign", back_populates="members")
    investigation: Mapped[Investigation] = relationship("Investigation", back_populates="campaign_link", lazy="joined")
