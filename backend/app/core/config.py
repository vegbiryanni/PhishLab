from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("phishlab.config")

BACKEND_ROOT = Path(__file__).resolve().parents[2]
_EPHEMERAL_SECRET: str | None = None


class Settings(BaseSettings):
    """Runtime configuration. Secrets are read from the environment only."""

    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore", case_sensitive=False)

    app_name: str = "PhishLab"
    app_version: str = "1.0.0"
    app_env: str = "development"
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Local development falls back to a credential-free SQLite file. Production
    # deployments (including Docker Compose) must set DATABASE_URL explicitly.
    database_url: str = "sqlite:///./phishlab.db"
    redis_url: str = "redis://localhost:6379/0"

    secret_key: str = ""
    access_token_expire_minutes: int = 480
    cookie_secure: bool = False
    cookie_samesite: str = "lax"
    cookie_domain: str | None = None
    session_cookie_name: str = "phishlab_session"
    csrf_cookie_name: str = "phishlab_csrf"

    cors_origins: str = "http://localhost:5173,http://localhost:8080"
    allowed_hosts: str = "*"

    artifact_dir: Path = Field(default_factory=lambda: BACKEND_ROOT / "var" / "artifacts")
    report_dir: Path = Field(default_factory=lambda: BACKEND_ROOT / "var" / "reports")
    secret_file: Path = Field(default_factory=lambda: BACKEND_ROOT / "var" / "secret_key")

    max_upload_mb: int = 10
    task_always_eager: bool = False
    rate_limit_enabled: bool = True
    password_hash_time_cost: int = 3

    bootstrap_admin_username: str = "admin"
    bootstrap_admin_email: str = "admin@phishlab.local"
    bootstrap_admin_password: str = ""
    bootstrap_admin_enabled: bool = True
    docs_enabled: bool | None = None

    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    virustotal_min_interval: float = 15.0
    abuseipdb_min_interval: float = 1.1
    urlhaus_min_interval: float = 2.0
    rdap_min_interval: float = 1.0

    @field_validator("cookie_samesite")
    @classmethod
    def validate_samesite(cls, value: str) -> str:
        value = value.lower()
        if value not in {"lax", "strict", "none"}:
            raise ValueError("cookie_samesite must be lax, strict or none")
        return value

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() == "production"

    @property
    def docs_available(self) -> bool:
        return (not self.is_production) if self.docs_enabled is None else bool(self.docs_enabled)

    def resolved_secret_key(self) -> str:
        if self.secret_key:
            return self.secret_key
        try:
            if self.secret_file.exists():
                stored = self.secret_file.read_text(encoding="utf-8").strip()
                if stored:
                    return stored
        except OSError:  # pragma: no cover - defensive
            logger.warning("Could not read secret file %s", self.secret_file)
        # Ephemeral fallback for development. Sessions are invalidated on restart.
        global _EPHEMERAL_SECRET
        if _EPHEMERAL_SECRET is None:
            import secrets

            logger.warning("SECRET_KEY is not set; using an ephemeral development key")
            _EPHEMERAL_SECRET = secrets.token_urlsafe(48)
        return _EPHEMERAL_SECRET

    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    def allowed_host_list(self) -> list[str]:
        return [host.strip() for host in self.allowed_hosts.split(",") if host.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
