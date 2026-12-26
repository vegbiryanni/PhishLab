from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=200)


class LoginResponse(BaseModel):
    user: dict[str, Any]
    csrf_token: str
    expires_at: datetime


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=12, max_length=200)


class UpdateProfileRequest(BaseModel):
    email: EmailStr | None = None


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    email: EmailStr
    password: str = Field(min_length=12, max_length=200)
    role: Literal["admin", "analyst", "viewer"] = "viewer"


class UserUpdate(BaseModel):
    email: EmailStr | None = None
    role: Literal["admin", "analyst", "viewer"] | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=200)


class UserOut(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str
    username: str
    email: str
    role: str
    is_active: bool
    last_login_at: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


class MessageResponse(BaseModel):
    message: str
    detail: dict[str, Any] | None = None


class InvestigationUpdate(BaseModel):
    status: Literal["new", "triage", "investigating", "resolved", "false_positive", "closed"] | None = None
    priority: Literal["low", "medium", "high", "urgent"] | None = None
    assigned_user_id: str | None = None
    tags: list[str] | None = None
    closure_reason: str | None = Field(default=None, max_length=2000)

    @field_validator("tags")
    @classmethod
    def clean_tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for tag in value:
            normalized = " ".join(tag.strip().split())[:32]
            if normalized and normalized.lower() not in {t.lower() for t in cleaned}:
                cleaned.append(normalized)
        if len(cleaned) > 20:
            raise ValueError("At most 20 tags are allowed")
        return cleaned


class NoteCreate(BaseModel):
    content: str = Field(min_length=1, max_length=20000)


class NoteUpdate(BaseModel):
    content: str = Field(min_length=1, max_length=20000)


class IndicatorLookupRequest(BaseModel):
    indicator_type: Literal["url", "domain", "ipv4", "ipv6", "sha256", "sha1", "md5", "email", "filename"]
    value: str = Field(min_length=1, max_length=4096)
    consent: bool = False
    force: bool = False
    investigation_id: str | None = None
    providers: list[str] | None = None


class EnrichRequest(BaseModel):
    consent: bool = False
    force: bool = False
    investigation_id: str | None = None
    providers: list[str] | None = None


class CampaignUpdate(BaseModel):
    campaign_name: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=4000)
    status: Literal["potential", "confirmed", "monitoring", "closed"] | None = None


class CampaignRebuildRequest(BaseModel):
    threshold: float | None = Field(default=None, ge=0.3, le=1.0)


class CampaignMemberAdd(BaseModel):
    investigation_id: str
    reason: str | None = Field(default=None, max_length=1000)


class ReportGenerateRequest(BaseModel):
    investigation_id: str
    formats: list[Literal["pdf", "json", "csv", "stix"]] = Field(
        default_factory=lambda: ["pdf"], min_length=1, max_length=4
    )


class SettingsUpdate(BaseModel):
    max_upload_mb: int | None = Field(default=None, ge=1, le=100)
    score_cap: int | None = Field(default=None, ge=1, le=100)
    unverified_auth_factor: float | None = Field(default=None, ge=0.0, le=1.0)
    correlation_threshold: float | None = Field(default=None, ge=0.3, le=1.0)
    auto_enrich: bool | None = None
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    audit_log_retention_days: int | None = Field(default=None, ge=1, le=3650)
    risk_weights: dict[str, int] | None = None


class BulkDeleteRequest(BaseModel):
    ids: list[str] = Field(min_length=1, max_length=100)


class BulkDeleteResponse(BaseModel):
    deleted: int
