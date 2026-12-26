"""Side-by-side comparison of two investigations."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.investigation import Finding, Investigation
from app.services.campaigns import SIGNAL_LABELS, investigation_features, score_pair
from app.services.serializers import investigation_summary


def compare_investigations(
    db: Session, left: Investigation, right: Investigation, threshold: float = 0.55
) -> dict[str, Any]:
    left_features = investigation_features(db, left)
    right_features = investigation_features(db, right)
    comparison = score_pair(left.id, right.id, left_features, right_features, threshold)

    def shared(kind: str) -> list[str]:
        return sorted((left_features.get(kind) or set()) & (right_features.get(kind) or set()))

    def only(kind: str, side: dict[str, set[str]], other: dict[str, set[str]]) -> list[str]:
        return sorted((side.get(kind) or set()) - (other.get(kind) or set()))

    shared_iocs = {
        "urls": shared("url"),
        "domains": shared("domain"),
        "file_hashes": shared("file_hash"),
        "ip_addresses": shared("ip"),
        "senders": shared("sender"),
        "filenames": shared("filename"),
        "content_rules": shared("content"),
        "subject_tokens": shared("subject"),
    }
    unique_left = {
        "urls": only("url", left_features, right_features),
        "domains": only("domain", left_features, right_features),
        "file_hashes": only("file_hash", left_features, right_features),
        "ip_addresses": only("ip", left_features, right_features),
    }
    unique_right = {
        "urls": only("url", right_features, left_features),
        "domains": only("domain", right_features, left_features),
        "file_hashes": only("file_hash", right_features, left_features),
        "ip_addresses": only("ip", right_features, left_features),
    }

    left_rules = set(db.execute(select(Finding.rule_id).where(Finding.investigation_id == left.id)).scalars().all())
    right_rules = set(db.execute(select(Finding.rule_id).where(Finding.investigation_id == right.id)).scalars().all())
    signal_labels = [SIGNAL_LABELS.get(item["type"], item["type"]) for item in comparison["signals"]]

    return {
        "left": investigation_summary(left),
        "right": investigation_summary(right),
        "similarity": {
            "score": comparison["score"],
            "threshold": threshold,
            "qualifies_for_campaign": comparison["qualifies"],
            "shared_categories": comparison["shared_categories"],
            "signals": comparison["signals"],
            "reason": comparison["reason"],
            "signal_labels": signal_labels,
        },
        "shared": shared_iocs,
        "only_left": unique_left,
        "only_right": unique_right,
        "findings": {
            "shared_rules": sorted(left_rules & right_rules),
            "only_left_rules": sorted(left_rules - right_rules),
            "only_right_rules": sorted(right_rules - left_rules),
        },
        "risk_delta": (left.risk_score or 0) - (right.risk_score or 0),
        "grouped_together": bool(
            left.campaign_link
            and right.campaign_link
            and left.campaign_link.campaign_id == right.campaign_link.campaign_id
        ),
        "methodology": (
            "Comparison uses normalized indicators and content rule IDs from both analyses. Shared infrastructure is "
            "an indicator for correlation, not proof that the same actor sent both messages."
        ),
    }
