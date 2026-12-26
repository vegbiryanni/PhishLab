"""Runtime settings stored in the database (never API secrets)."""

from __future__ import annotations

import copy
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings as app_settings
from app.models.report import SystemSetting
from app.services.analysis.risk_engine import RiskConfig
from app.services.analysis.risk_rules import (
    DEFAULT_CONFIDENCE_FLOOR,
    DEFAULT_SCORE_CAP,
    DEFAULT_UNVERIFIED_AUTH_FACTOR,
    default_weights,
)

RUNTIME_SETTING_KEY = "runtime"


def default_runtime_settings() -> dict[str, Any]:
    return {
        "max_upload_mb": int(app_settings.max_upload_mb),
        "score_cap": DEFAULT_SCORE_CAP,
        "unverified_auth_factor": DEFAULT_UNVERIFIED_AUTH_FACTOR,
        "correlation_threshold": 0.55,
        "auto_enrich": False,
        "retention_days": 90,
        "audit_log_retention_days": 365,
        "risk_weights": default_weights(),
    }


def get_runtime_settings(db: Session) -> dict[str, Any]:
    merged = default_runtime_settings()
    row = db.get(SystemSetting, RUNTIME_SETTING_KEY)
    if row and isinstance(row.value, dict):
        for key, value in row.value.items():
            if key == "risk_weights" and isinstance(value, dict):
                merged["risk_weights"].update({k: int(v) for k, v in value.items() if k in merged["risk_weights"]})
            elif key in merged and value is not None:
                merged[key] = value
    return merged


def update_runtime_settings(db: Session, updates: dict[str, Any], user_id: Any = None) -> dict[str, Any]:
    current = get_runtime_settings(db)
    for key, value in updates.items():
        if key == "risk_weights" and isinstance(value, dict):
            for rule_id, weight in value.items():
                if rule_id in current["risk_weights"]:
                    current["risk_weights"][rule_id] = int(weight)
        elif key in current and value is not None:
            current[key] = value
    row = db.get(SystemSetting, RUNTIME_SETTING_KEY)
    if row is None:
        row = SystemSetting(key=RUNTIME_SETTING_KEY, value=copy.deepcopy(current), updated_by=user_id)
        db.add(row)
    else:
        row.value = copy.deepcopy(current)
        row.updated_by = user_id
    db.flush()
    return current


def build_risk_config(runtime: dict[str, Any]) -> RiskConfig:
    weights = default_weights()
    weights.update({k: int(v) for k, v in (runtime.get("risk_weights") or {}).items() if k in weights})
    return RiskConfig(
        weights=weights,
        score_cap=int(runtime.get("score_cap", DEFAULT_SCORE_CAP)),
        unverified_auth_factor=float(runtime.get("unverified_auth_factor", DEFAULT_UNVERIFIED_AUTH_FACTOR)),
        confidence_floor=DEFAULT_CONFIDENCE_FLOOR,
    )


def current_upload_limit_bytes() -> int:
    # The API route uses the DB runtime setting; this helper is for docs and background jobs.
    return int(app_settings.max_upload_mb) * 1024 * 1024
