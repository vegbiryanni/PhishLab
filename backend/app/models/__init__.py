"""SQLAlchemy ORM models for PhishLab. Importing this package registers all tables."""

from app.models.base import Base
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import (
    Indicator,
    Integration,
    InvestigationIndicator,
    ThreatIntelligenceResult,
)
from app.models.investigation import (
    AnalysisJob,
    AnalysisResult,
    AnalystNote,
    Attachment,
    Counter,
    EmailArtifact,
    Finding,
    Investigation,
)
from app.models.report import Report, SystemSetting
from app.models.user import ActivityLog, User

__all__ = [
    "ActivityLog",
    "AnalysisJob",
    "AnalysisResult",
    "AnalystNote",
    "Attachment",
    "Base",
    "Campaign",
    "CampaignInvestigation",
    "Counter",
    "EmailArtifact",
    "Finding",
    "Indicator",
    "Integration",
    "Investigation",
    "InvestigationIndicator",
    "Report",
    "SystemSetting",
    "ThreatIntelligenceResult",
    "User",
]
