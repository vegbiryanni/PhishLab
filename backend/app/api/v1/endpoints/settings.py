from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_admin
from app.core.database import get_db
from app.core.errors import ValidationAppError
from app.models.investigation import Investigation
from app.models.user import User
from app.schemas import SettingsUpdate
from app.services.analysis.risk_rules import (
    CATEGORY_LABELS,
    DEFAULT_CATEGORY_CAPS,
    DEFAULT_CONFIDENCE_FLOOR,
    RULE_CATALOG,
)
from app.services.audit import log_activity
from app.services.settings_service import (
    build_risk_config,
    default_runtime_settings,
    get_runtime_settings,
    update_runtime_settings,
)

router = APIRouter(prefix="/settings", tags=["settings"])

SCORE_BANDS = [
    {"label": "Informational", "min": 0, "max": 19, "severity": "informational"},
    {"label": "Low", "min": 20, "max": 39, "severity": "low"},
    {"label": "Medium", "min": 40, "max": 59, "severity": "medium"},
    {"label": "High", "min": 60, "max": 79, "severity": "high"},
    {"label": "Critical", "min": 80, "max": 100, "severity": "critical"},
]

LIMITS = {
    "max_upload_mb": {"min": 1, "max": 100},
    "score_cap": {"min": 1, "max": 100},
    "unverified_auth_factor": {"min": 0.0, "max": 1.0},
    "correlation_threshold": {"min": 0.3, "max": 1.0},
    "retention_days": {"min": 1, "max": 3650},
    "audit_log_retention_days": {"min": 1, "max": 3650},
}


def _catalog(runtime: dict[str, Any]) -> dict[str, Any]:
    weights = runtime.get("risk_weights") or {}
    rules = []
    categories: dict[str, dict[str, Any]] = {}
    for rule_id, meta in RULE_CATALOG.items():
        category = meta["category"]
        entry = {
            "rule_id": rule_id,
            "label": meta["label"],
            "category": category,
            "category_label": CATEGORY_LABELS.get(category, category),
            "severity": meta["severity"],
            "module": meta["module"],
            "default_weight": int(meta["weight"]),
            "current_weight": int(weights.get(rule_id, meta["weight"])),
        }
        rules.append(entry)
        bucket = categories.setdefault(
            category,
            {
                "category": category,
                "label": CATEGORY_LABELS.get(category, category),
                "cap": DEFAULT_CATEGORY_CAPS.get(category, 0),
                "rules": [],
            },
        )
        bucket["rules"].append(rule_id)
    return {
        "rules": rules,
        "categories": sorted(categories.values(), key=lambda c: (-c["cap"], c["label"])),
        "severity_bands": SCORE_BANDS,
        "fixed_parameters": {
            "confidence_floor": DEFAULT_CONFIDENCE_FLOOR,
            "category_caps_note": "Category caps are fixed in the risk model to limit related-rule inflation.",
            "dedupe_note": "At most one contribution per rule and per shared feature is counted.",
        },
    }


def _settings_payload(db: Session) -> dict[str, Any]:
    runtime = get_runtime_settings(db)
    defaults = default_runtime_settings()
    return {
        "settings": runtime,
        "defaults": defaults,
        "limits": LIMITS,
        "catalog": _catalog(runtime),
        "upload_limit_bytes": int(runtime.get("max_upload_mb", 10)) * 1024 * 1024,
        "secrets_note": (
            "Integration API keys and the application secret key are read from environment variables only. They "
            "cannot be viewed or changed through this API."
        ),
        "propagation_note": (
            "Risk scoring changes apply to newly analyzed emails and whenever risk is recalculated. Use "
            "'Recalculate existing risk scores' to apply the current scoring configuration to stored findings."
        ),
    }


@router.get("")
def get_settings(user: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    return _settings_payload(db)


@router.put("")
def put_settings(
    payload: SettingsUpdate, admin: User = Depends(require_admin), db: Session = Depends(get_db)
) -> dict[str, Any]:
    updates: dict[str, Any] = {}
    fields = payload.model_fields_set
    for field_name in (
        "max_upload_mb",
        "score_cap",
        "unverified_auth_factor",
        "correlation_threshold",
        "auto_enrich",
        "retention_days",
        "audit_log_retention_days",
    ):
        if field_name in fields:
            value = getattr(payload, field_name)
            if value is not None:
                updates[field_name] = value
    if "risk_weights" in fields and payload.risk_weights is not None:
        unknown = sorted(set(payload.risk_weights) - set(RULE_CATALOG))
        if unknown:
            raise ValidationAppError(f"Unknown risk weight rule(s): {', '.join(unknown[:10])}.")
        bad_values = {
            key: value
            for key, value in payload.risk_weights.items()
            if not isinstance(value, int) or value < 0 or value > 100
        }
        if bad_values:
            raise ValidationAppError("Risk weights must be integers between 0 and 100.")
        updates["risk_weights"] = dict(payload.risk_weights)
    if not updates:
        return {**_settings_payload(db), "message": "No changes were supplied."}

    before = get_runtime_settings(db)
    after = update_runtime_settings(db, updates, user_id=admin.id)
    changed = {
        key: {"from": before.get(key), "to": after.get(key)} for key in updates if before.get(key) != after.get(key)
    }
    if changed:
        log_activity(
            db,
            action="settings_updated",
            description="Administrator updated runtime settings.",
            user_id=admin.id,
            details={
                "changed_keys": sorted(changed.keys()),
                "changed": changed if "risk_weights" not in changed else {**changed, "risk_weights": "updated"},
            },
        )
        db.commit()
    return {
        **_settings_payload(db),
        "message": "Settings updated." if changed else "No changes were applied.",
    }


@router.post("/reset", response_model=None)
def reset_settings(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    defaults = default_runtime_settings()
    runtime = update_runtime_settings(db, defaults, user_id=admin.id)
    log_activity(
        db,
        action="settings_reset",
        description="Administrator reset runtime settings to defaults.",
        user_id=admin.id,
        details={"keys": sorted(defaults.keys())},
    )
    db.commit()
    del runtime
    return {**_settings_payload(db), "message": "Runtime settings reset to defaults."}


@router.post("/recalculate-risk")
def recalculate_all_scores(admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Re-run the explainable risk engine over persisted findings for all
    investigations that have completed analysis."""
    from app.services.analysis.orchestrator import recalculate_investigation_risk

    runtime = get_runtime_settings(db)
    build_risk_config(runtime)  # validates configuration before any writes
    ids = (
        db.execute(
            select(Investigation.id).where(Investigation.analysis_status.in_(["completed", "completed_with_warnings"]))
        )
        .scalars()
        .all()
    )
    updated = 0
    changed_scores = 0
    for investigation_id in ids:
        investigation = db.get(Investigation, investigation_id)
        if investigation is None:
            continue
        previous = (investigation.risk_score, investigation.severity)
        try:
            recalculate_investigation_risk(db, investigation)
            updated += 1
            if (investigation.risk_score, investigation.severity) != previous:
                changed_scores += 1
            db.commit()
        except Exception:  # noqa: BLE001 - one bad record must not abort the batch
            db.rollback()
    log_activity(
        db,
        action="scores_recalculated",
        description="Administrator recalculated risk scores for stored investigations.",
        user_id=admin.id,
        details={"investigations_updated": updated, "scores_changed": changed_scores},
    )
    db.commit()
    return {
        "investigations_updated": updated,
        "scores_changed": changed_scores,
        "message": (
            "Risk scores were recalculated from stored findings. Campaign groupings are not rebuilt automatically; "
            "rebuild campaigns if score changes affect correlation membership."
        ),
    }
