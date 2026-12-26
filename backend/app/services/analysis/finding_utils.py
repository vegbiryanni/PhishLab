"""Small constructors shared by analysis modules."""

from __future__ import annotations

from typing import Any

from app.services.analysis.helpers import truncate


def make_finding(
    *,
    rule_id: str,
    category: str,
    title: str,
    description: str,
    evidence: str,
    severity: str,
    confidence: float,
    base_weight: int,
    source_module: str,
    recommended_action: str,
    dedupe_key: str | None = None,
    feature_key: str | None = None,
    evidence_json: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "category": category,
        "title": title,
        "description": description,
        "evidence": truncate(evidence, 1200),
        "evidence_json": evidence_json or {},
        "severity": severity,
        "confidence": round(max(0.0, min(1.0, confidence)), 2),
        "base_weight": int(base_weight),
        "risk_contribution": 0,
        "dedupe_key": dedupe_key,
        "feature_key": feature_key,
        "source_module": source_module,
        "recommended_action": recommended_action,
        "risk_note": None,
    }
