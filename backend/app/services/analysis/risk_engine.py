"""Explainable risk scoring with rule, feature and category de-duplication.

Every point in the final score can be traced to a specific finding. The engine
is deterministic and works on plain dictionaries so it is easy to unit test.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.services.analysis.risk_rules import (
    DEFAULT_CATEGORY_CAPS,
    DEFAULT_CONFIDENCE_FLOOR,
    DEFAULT_SCORE_CAP,
    DEFAULT_UNVERIFIED_AUTH_FACTOR,
    RULE_CATALOG,
    severity_from_score,
)

MODEL_VERSION = "1.0"


@dataclass
class RiskConfig:
    weights: dict[str, int] = field(default_factory=lambda: {k: int(v["weight"]) for k, v in RULE_CATALOG.items()})
    category_caps: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_CATEGORY_CAPS))
    score_cap: int = DEFAULT_SCORE_CAP
    unverified_auth_factor: float = DEFAULT_UNVERIFIED_AUTH_FACTOR
    confidence_floor: float = DEFAULT_CONFIDENCE_FLOOR


@dataclass
class Candidate:
    index: int
    ref: str
    finding: dict[str, Any]
    rule_id: str
    category: str
    effective_weight: int
    factor: float
    confidence: float
    contribution: int
    feature_key: str | None
    note: str | None = None


def _is_unverified_auth(finding: dict[str, Any]) -> bool:
    rule_id = str(finding.get("rule_id", ""))
    if not rule_id.startswith("AUTH_"):
        return False
    evidence = finding.get("evidence_json") or {}
    # Absence of an explicit verification flag on an AUTH_ finding is treated as unverified.
    return evidence.get("verification_status", "unverified_header_claim") == "unverified_header_claim"


def calculate_risk(findings: list[dict[str, Any]], config: RiskConfig | None = None) -> dict[str, Any]:
    cfg = config or RiskConfig()
    cap = max(0, min(int(cfg.score_cap), 100))
    auth_factor = max(0.0, min(float(cfg.unverified_auth_factor), 1.0))
    confidence_floor = max(0.0, min(float(cfg.confidence_floor), 1.0))

    excluded: list[dict[str, Any]] = []
    candidates: list[Candidate] = []

    for index, finding in enumerate(findings):
        rule_id = str(finding.get("rule_id", "UNKNOWN"))
        ref = str(finding.get("id") or finding.get("_ref") or index)
        category = str(finding.get("category", "uncategorized"))
        confidence = float(finding.get("confidence", 0.0) or 0.0)
        base_weight = int(finding.get("base_weight", 0) or 0)
        effective_weight = int(cfg.weights.get(rule_id, base_weight))
        if effective_weight <= 0:
            excluded.append({"ref": ref, "rule_id": rule_id, "reason": "Weight is zero (informational finding)"})
            continue
        if confidence < confidence_floor:
            excluded.append(
                {"ref": ref, "rule_id": rule_id, "reason": f"Confidence below {confidence_floor:.2f} threshold"}
            )
            continue
        factor = 1.0
        note_bits = []
        if rule_id.startswith("AUTH_") and _is_unverified_auth(finding):
            factor = auth_factor
            if factor < 1.0:
                note_bits.append(f"Unverified header claim factor x{factor:.2f}")
        contribution = int(effective_weight * factor + 0.5)
        if contribution <= 0:
            excluded.append({"ref": ref, "rule_id": rule_id, "reason": "Contribution rounded to zero"})
            continue
        candidates.append(
            Candidate(
                index=index,
                ref=ref,
                finding=finding,
                rule_id=rule_id,
                category=category,
                effective_weight=effective_weight,
                factor=factor,
                confidence=confidence,
                contribution=contribution,
                feature_key=(str(finding["feature_key"]) if finding.get("feature_key") else None),
                note="; ".join(note_bits) or None,
            )
        )

    # 1. One contribution per rule: keep the strongest occurrence.
    by_rule: dict[str, list[Candidate]] = {}
    for cand in candidates:
        by_rule.setdefault(cand.rule_id, []).append(cand)
    rule_survivors: list[Candidate] = []
    for group in by_rule.values():
        group_sorted = sorted(group, key=lambda c: (-c.contribution, c.index))
        winner = group_sorted[0]
        rule_survivors.append(winner)
        for loser in group_sorted[1:]:
            loser.note = "Suppressed: another occurrence of this rule contributes more"
            loser.contribution = 0
    rule_survivors.sort(key=lambda c: c.index)

    # 2. Feature de-duplication across different rules (e.g. punycode in URL + domain).
    by_feature: dict[str, list[Candidate]] = {}
    no_feature: list[Candidate] = []
    for cand in rule_survivors:
        if cand.feature_key:
            by_feature.setdefault(cand.feature_key, []).append(cand)
        else:
            no_feature.append(cand)
    feature_survivors: list[Candidate] = list(no_feature)
    for group in by_feature.values():
        group_sorted = sorted(group, key=lambda c: (-c.contribution, c.index))
        winner = group_sorted[0]
        feature_survivors.append(winner)
        for loser in group_sorted[1:]:
            loser.note = f"Suppressed: feature '{winner.feature_key}' is already scored by {winner.rule_id}"
            loser.contribution = 0

    # 3. Category caps. Highest contributions are considered first.
    caps = dict(DEFAULT_CATEGORY_CAPS)
    caps.update(cfg.category_caps or {})
    category_totals: dict[str, int] = {}
    survivors: list[Candidate] = []
    for cand in sorted(feature_survivors, key=lambda c: (-c.contribution, c.index)):
        cat_cap = caps.get(cand.category)
        used = category_totals.get(cand.category, 0)
        if cat_cap is not None and used + cand.contribution > cat_cap:
            cand.note = f"Suppressed: category '{cand.category}' cap of {cat_cap} reached"
            cand.contribution = 0
            continue
        category_totals[cand.category] = used + cand.contribution
        survivors.append(cand)

    # 4. Global cap: proportional scaling so the breakdown always sums to the score.
    raw_total = sum(c.contribution for c in survivors)
    cap_applied = raw_total > cap
    if cap_applied and raw_total > 0:
        scaled = []
        for cand in survivors:
            exact = cand.contribution * cap / raw_total
            base = int(exact)
            scaled.append([cand, base, exact - base])
        remainder = cap - sum(item[1] for item in scaled)
        for item in sorted(scaled, key=lambda it: (-it[2], it[0].index))[:remainder]:
            item[1] += 1
        for cand, new_value, _ in scaled:
            if new_value != cand.contribution:
                cand.note = (cand.note + "; " if cand.note else "") + "Adjusted proportionally by global score cap"
            cand.contribution = new_value

    survivors.sort(key=lambda c: (-c.contribution, c.index))
    score = sum(c.contribution for c in survivors)
    severity = severity_from_score(score)

    weighted_conf = sum(c.confidence * c.contribution for c in survivors)
    confidence = round(weighted_conf / score, 2) if score > 0 else 0.0

    breakdown = []
    for cand in survivors:
        breakdown.append(
            {
                "ref": cand.ref,
                "rule_id": cand.rule_id,
                "title": cand.finding.get("title", cand.rule_id),
                "category": cand.category,
                "severity": cand.finding.get("severity", "informational"),
                "confidence": round(cand.confidence, 2),
                "base_weight": cand.finding.get("base_weight", 0),
                "configured_weight": cand.effective_weight,
                "factor": round(cand.factor, 2),
                "contribution": cand.contribution,
                "note": cand.note,
            }
        )

    # Findings that had weight but were fully suppressed get a reason for the UI.
    survivor_refs = {c.ref for c in survivors}
    for cand in candidates:
        if cand.ref not in survivor_refs:
            excluded.append(
                {"ref": cand.ref, "rule_id": cand.rule_id, "reason": cand.note or "Suppressed by de-duplication"}
            )

    category_breakdown = [
        {"category": category, "contribution": total}
        for category, total in sorted(category_totals.items(), key=lambda kv: (-kv[1], kv[0]))
        if total > 0
    ]

    notes: list[str] = []
    if cap_applied:
        notes.append(
            f"Raw contributions ({raw_total}) exceeded the score cap ({cap}); contributions were scaled proportionally."
        )
    if auth_factor < 1.0:
        notes.append(
            f"Authentication failures were parsed from message headers and are not independently verified; a x{auth_factor:.2f} factor was applied."
        )
    notes.append(
        "At most one contribution per rule and per shared feature is counted; category caps limit related-rule inflation."
    )

    return {
        "score": score,
        "severity": severity,
        "confidence": confidence,
        "raw_total": raw_total,
        "score_cap": cap,
        "cap_applied": cap_applied,
        "unverified_auth_factor": auth_factor,
        "confidence_floor": confidence_floor,
        "model_version": MODEL_VERSION,
        "breakdown": breakdown,
        "category_breakdown": category_breakdown,
        "excluded": excluded,
        "notes": notes,
    }


def apply_breakdown_to_findings(findings: list[dict[str, Any]], result: dict[str, Any]) -> None:
    """Write ``risk_contribution`` and ``risk_note`` back onto finding dicts in place."""
    contributions = {item["ref"]: item["contribution"] for item in result["breakdown"]}
    excluded = {item["ref"]: item["reason"] for item in result["excluded"]}
    for index, finding in enumerate(findings):
        ref = str(finding.get("id") or finding.get("_ref") or index)
        if ref in contributions:
            finding["risk_contribution"] = contributions[ref]
            note = next((b["note"] for b in result["breakdown"] if b["ref"] == ref), None)
            finding["risk_note"] = note
        else:
            finding["risk_contribution"] = 0
            finding["risk_note"] = excluded.get(ref, "Not scored")
