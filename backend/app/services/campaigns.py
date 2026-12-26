"""Conservative campaign correlation.

Only investigations with at least a low risk score (>= 20) participate. Pairs of
investigations are linked when they share at least two distinct kinds of
technical artifact (URL, file hash, IP, domain, sender, subject wording,
content rule, attachment name) and the weighted similarity reaches the
configured threshold. Everything produced here is a *potential* campaign
grouping for the analyst to confirm; matching infrastructure never proves a
single actor is responsible.
"""

from __future__ import annotations

import re
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.time import isoformat_utc, utcnow
from app.models.campaign import Campaign, CampaignInvestigation
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import Attachment, Finding, Investigation
from app.services.analysis.helpers import root_domain
from app.services.sequence import next_sequence

MIN_RISK_SCORE = 20

SIGNAL_WEIGHTS: dict[str, float] = {
    "url": 0.22,
    "file_hash": 0.22,
    "ip": 0.12,
    "domain": 0.10,
    "sender": 0.08,
    "subject": 0.12,
    "content": 0.08,
    "filename": 0.06,
}

SIGNAL_LABELS: dict[str, str] = {
    "url": "Shared URL",
    "file_hash": "Shared attachment hash",
    "ip": "Shared IP address",
    "domain": "Shared domain",
    "sender": "Same sender",
    "subject": "Similar subject",
    "content": "Same social-engineering pattern",
    "filename": "Same attachment filename",
}

SUBJECT_STOPWORDS = {
    "that",
    "this",
    "with",
    "from",
    "your",
    "have",
    "will",
    "please",
    "about",
    "which",
    "their",
    "there",
    "would",
    "could",
    "should",
    "email",
    "message",
    "regarding",
    "following",
    "update",
    "important",
    "notice",
    "notification",
    "action",
    "required",
    "today",
}


def _subject_tokens(subject: str) -> set[str]:
    tokens = re.findall(r"[a-z0-9]{4,}", (subject or "").lower())
    meaningful = {t for t in tokens if t not in SUBJECT_STOPWORDS}
    return meaningful or set(tokens)


def _jaccard(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def investigation_features(db: Session, investigation: Investigation) -> dict[str, set[str]]:
    indicators = (
        db.execute(
            select(Indicator)
            .join(InvestigationIndicator, InvestigationIndicator.indicator_id == Indicator.id)
            .where(InvestigationIndicator.investigation_id == investigation.id)
        )
        .scalars()
        .all()
    )

    features: dict[str, set[str]] = {key: set() for key in SIGNAL_WEIGHTS}
    for indicator in indicators:
        if indicator.indicator_type == "url":
            # indicator_value is the redacted display URL for URL indicators.
            features["url"].add(indicator.indicator_value)
        elif indicator.indicator_type in {"ipv4", "ipv6"}:
            features["ip"].add(indicator.normalized_value)
        elif indicator.indicator_type == "domain":
            root = root_domain(indicator.normalized_value)
            if root:
                features["domain"].add(root)
        elif indicator.indicator_type == "sha256":
            features["file_hash"].add(indicator.normalized_value.lower())

    if investigation.sender:
        features["sender"].add(investigation.sender.lower())

    for name in db.execute(
        select(Attachment.filename).where(Attachment.investigation_id == investigation.id)
    ).scalars():
        if name:
            features["filename"].add(name.lower())

    for rule_id in db.execute(
        select(Finding.rule_id).where(
            Finding.investigation_id == investigation.id, Finding.source_module == "content_analyzer"
        )
    ).scalars():
        if rule_id:
            features["content"].add(rule_id)

    features["subject"] = _subject_tokens(investigation.email_subject)
    return features


def compare_features(left: dict[str, set[str]], right: dict[str, set[str]]) -> dict[str, Any]:
    signal_details: list[dict[str, Any]] = []
    shared_categories = 0
    score = 0.0
    for signal, weight in SIGNAL_WEIGHTS.items():
        a = left.get(signal) or set()
        b = right.get(signal) or set()
        if signal == "subject":
            similarity = _jaccard(a, b)
            if similarity >= 0.45:
                shared_categories += 1
                contribution = round(weight * similarity, 4)
                score += contribution
                signal_details.append(
                    {
                        "type": signal,
                        "label": SIGNAL_LABELS[signal],
                        "weight": weight,
                        "similarity": round(similarity, 2),
                        "contribution": contribution,
                        "shared_count": len(a & b),
                        "examples": sorted(a & b)[:5],
                    }
                )
            continue
        shared = sorted(a & b)
        if shared:
            shared_categories += 1
            score += weight
            signal_details.append(
                {
                    "type": signal,
                    "label": SIGNAL_LABELS[signal],
                    "weight": weight,
                    "similarity": 1.0,
                    "contribution": weight,
                    "shared_count": len(shared),
                    "examples": shared[:5],
                }
            )
    score = round(min(score, 1.0), 4)
    return {
        "score": score,
        "shared_categories": shared_categories,
        "signals": signal_details,
        "shared": {item["type"]: item["examples"] for item in signal_details},
    }


def score_pair(
    left_id: uuid.UUID,
    right_id: uuid.UUID,
    left: dict[str, set[str]],
    right: dict[str, set[str]],
    threshold: float,
) -> dict[str, Any]:
    comparison = compare_features(left, right)
    qualifies = comparison["score"] >= threshold and comparison["shared_categories"] >= 2
    comparison["left_id"] = str(left_id)
    comparison["right_id"] = str(right_id)
    comparison["threshold"] = threshold
    comparison["qualifies"] = qualifies
    comparison["reason"] = _reason(comparison)
    return comparison


def _reason(comparison: dict[str, Any]) -> str:
    parts = []
    for item in comparison["signals"]:
        examples = ", ".join(item["examples"][:2])
        suffix = f" ({examples})" if examples else ""
        parts.append(f"{item['label'].lower()}{suffix}")
    if not parts:
        return "No shared correlation signals were found."
    base = f"Shares {', '.join(parts)}; weighted similarity {comparison['score']:.2f} (threshold {comparison['threshold']:.2f})."
    if not comparison["qualifies"]:
        base += " Below threshold or fewer than two shared signal types, so investigations were not grouped."
    return base


def _campaign_name(comparison: dict[str, Any], sender_domain: str = "") -> str:
    shared = comparison.get("shared", {})
    if shared.get("url"):
        return "Shared-link phishing cluster"
    if shared.get("file_hash"):
        return "Shared-attachment phishing cluster"
    if shared.get("domain") or sender_domain:
        domain = (shared.get("domain") or [sender_domain])[0]
        return f"Cluster tied to {domain}"
    if shared.get("sender"):
        return "Cluster with a common sender"
    if shared.get("subject"):
        return "Similar-subject phishing cluster"
    return "Correlated phishing cluster"


def _campaign_summary_payload(
    comparison: dict[str, Any], threshold: float, member_count: int | None = None
) -> dict[str, Any]:
    payload = {
        "signals": comparison.get("signals", []),
        "shared": comparison.get("shared", {}),
        "threshold": threshold,
        "score": comparison.get("score", 0.0),
        "reason": comparison.get("reason", ""),
    }
    if member_count is not None:
        payload["member_count"] = member_count
    return payload


def correlate_investigation(
    db: Session, investigation: Investigation, threshold: float = 0.55
) -> dict[str, Any] | None:
    """Assign an investigation to the best matching campaign, or create one."""
    if investigation.risk_score < MIN_RISK_SCORE:
        return None
    my_features = investigation_features(db, investigation)
    candidates = (
        db.execute(
            select(Investigation).where(
                Investigation.id != investigation.id,
                Investigation.risk_score >= MIN_RISK_SCORE,
            )
        )
        .scalars()
        .all()
    )

    best_by_campaign: dict[uuid.UUID, dict[str, Any]] = {}
    for other in candidates:
        other_features = investigation_features(db, other)
        comparison = score_pair(investigation.id, other.id, my_features, other_features, threshold)
        if not comparison["qualifies"]:
            continue
        link = db.execute(
            select(CampaignInvestigation).where(CampaignInvestigation.investigation_id == other.id)
        ).scalar_one_or_none()
        if link is None:
            continue
        current = best_by_campaign.get(link.campaign_id)
        if current is None or comparison["score"] > current["comparison"]["score"]:
            best_by_campaign[link.campaign_id] = {"comparison": comparison, "other": other}

    existing_link = db.execute(
        select(CampaignInvestigation).where(CampaignInvestigation.investigation_id == investigation.id)
    ).scalar_one_or_none()

    if existing_link is not None:
        campaign = db.get(Campaign, existing_link.campaign_id)
        if campaign is None:
            db.delete(existing_link)
            db.flush()
        else:
            chosen = best_by_campaign.get(campaign.id)
            if chosen is None:
                # Re-analysis changed the evidence; keep the membership but mark confidence low.
                existing_link.confidence = 0.4
                existing_link.correlation_reason = (
                    "Previously grouped with this campaign; current re-analysis no longer reaches the correlation "
                    "threshold. Re-verify the grouping."
                )
                existing_link.signals_json = {"threshold": threshold, "stale": True}
                db.flush()
                return {
                    "campaign_id": campaign.id,
                    "campaign_number": campaign.campaign_number,
                    "joined": True,
                    "stale": True,
                }
            comparison = chosen["comparison"]
            member_count = (
                db.execute(select(CampaignInvestigation).where(CampaignInvestigation.campaign_id == campaign.id))
                .scalars()
                .all()
            )
            existing_link.confidence = min(0.95, max(0.5, comparison["score"]))
            existing_link.correlation_reason = comparison["reason"]
            existing_link.signals_json = {**comparison, "other_investigation_id": str(chosen["other"].id)}
            campaign.correlation_summary = _campaign_summary_payload(comparison, threshold, len(member_count))
            campaign.last_seen = utcnow()
            db.flush()
            return {
                "campaign_id": campaign.id,
                "campaign_number": campaign.campaign_number,
                "joined": True,
                "stale": False,
            }

    if best_by_campaign:
        campaign_id = max(best_by_campaign, key=lambda cid: best_by_campaign[cid]["comparison"]["score"])
        campaign = db.get(Campaign, campaign_id)
        chosen = best_by_campaign[campaign_id]
        if campaign is not None:
            comparison = chosen["comparison"]
            db.add(
                CampaignInvestigation(
                    campaign_id=campaign.id,
                    investigation_id=investigation.id,
                    correlation_reason=comparison["reason"],
                    confidence=min(0.95, max(0.5, comparison["score"])),
                    signals_json={**comparison, "other_investigation_id": str(chosen["other"].id)},
                )
            )
            campaign.last_seen = utcnow()
            db.flush()
            campaign.confidence = min(0.95, max(campaign.confidence, comparison["score"]))
            member_count = (
                db.execute(select(CampaignInvestigation).where(CampaignInvestigation.campaign_id == campaign.id))
                .scalars()
                .all()
            )
            campaign.correlation_summary = _campaign_summary_payload(comparison, threshold, len(member_count))
            db.flush()
            return {
                "campaign_id": campaign.id,
                "campaign_number": campaign.campaign_number,
                "joined": True,
                "stale": False,
            }

    # No existing campaign matches: start a new potential campaign with this investigation as the seed.
    provisional = compare_features(my_features, my_features)
    provisional["qualifies"] = False
    provisional["score"] = 0.0
    provisional["reason"] = (
        "Campaign seeded by the first high-risk investigation; awaiting a correlated second message."
    )
    year = utcnow().year
    campaign_number = next_sequence(db, f"campaign:{year}", f"CMP-{year}", width=4)
    campaign = Campaign(
        campaign_number=campaign_number,
        campaign_name=_campaign_name({}, investigation.sender_domain),
        description=(
            "Potential campaign cluster assembled from shared technical indicators. Grouping is a correlation "
            "hypothesis, not attribution."
        ),
        severity=investigation.severity,
        confidence=0.5,
        status="potential",
        first_seen=investigation.created_at or utcnow(),
        last_seen=utcnow(),
        correlation_summary=_campaign_summary_payload(provisional, threshold, 1),
    )
    db.add(campaign)
    db.flush()
    db.add(
        CampaignInvestigation(
            campaign_id=campaign.id,
            investigation_id=investigation.id,
            correlation_reason="Seed investigation for this potential campaign. No second correlated message has been grouped yet.",
            confidence=0.5,
            signals_json={"threshold": threshold, "seed": True, "signals": [], "shared": {}},
        )
    )
    db.flush()
    return {"campaign_id": campaign.id, "campaign_number": campaign.campaign_number, "joined": False, "stale": False}


def rebuild_campaigns(db: Session, threshold: float = 0.55) -> dict[str, Any]:
    """Recompute all campaign clusters from scratch (explicit administrative action).

    Previous campaign rows are replaced, so manual campaign titles/statuses are
    reset. Members are clustered greedily against existing cluster seeds using
    the same conservative similarity rules as incremental correlation.
    """
    db.query(CampaignInvestigation).delete(synchronize_session=False)
    db.query(Campaign).delete(synchronize_session=False)
    db.flush()

    investigations = (
        db.execute(
            select(Investigation)
            .where(
                Investigation.risk_score >= MIN_RISK_SCORE,
                Investigation.analysis_status.in_(["completed", "completed_with_warnings"]),
            )
            .order_by(Investigation.created_at.asc(), Investigation.id.asc())
        )
        .scalars()
        .all()
    )
    features = {inv.id: investigation_features(db, inv) for inv in investigations}

    clusters: list[dict[str, Any]] = []
    for inv in investigations:
        best_index = -1
        best_comparison: dict[str, Any] | None = None
        for index, cluster in enumerate(clusters):
            for member_id in cluster["member_ids"]:
                comparison = score_pair(inv.id, member_id, features[inv.id], features[member_id], threshold)
                if comparison["qualifies"] and (
                    best_comparison is None or comparison["score"] > best_comparison["score"]
                ):
                    best_index = index
                    best_comparison = comparison
        if best_index >= 0 and best_comparison is not None:
            cluster = clusters[best_index]
            cluster["member_ids"].append(inv.id)
            cluster["links"].append((inv, best_comparison))
        else:
            clusters.append({"seed": inv, "member_ids": [inv.id], "links": []})

    year = utcnow().year
    for cluster in clusters:
        seed: Investigation = cluster["seed"]
        member_ids: list[uuid.UUID] = cluster["member_ids"]
        if len(member_ids) == 1:
            provisional = compare_features(features[seed.id], features[seed.id])
            provisional.update(
                {
                    "qualifies": False,
                    "score": 0.0,
                    "reason": "Single high-risk investigation; no correlated second message yet.",
                }
            )
            summary = _campaign_summary_payload(provisional, threshold, 1)
            campaign = Campaign(
                campaign_number=next_sequence(db, f"campaign:{year}", f"CMP-{year}", width=4),
                campaign_name=_campaign_name({}, seed.sender_domain),
                description="Single high-risk investigation awaiting correlated messages.",
                severity=seed.severity,
                confidence=0.5,
                status="potential",
                first_seen=seed.created_at or utcnow(),
                last_seen=utcnow(),
                correlation_summary=summary,
            )
            db.add(campaign)
            db.flush()
            db.add(
                CampaignInvestigation(
                    campaign_id=campaign.id,
                    investigation_id=seed.id,
                    correlation_reason="Seed investigation for this potential campaign. No second correlated message has been grouped yet.",
                    confidence=0.5,
                    signals_json={"threshold": threshold, "seed": True, "signals": [], "shared": {}},
                )
            )
            continue

        # Multi-member cluster: compare each later member to the closest earlier member.
        links_by_inv = {inv.id: (inv, comparison) for inv, comparison in cluster["links"]}
        member_rows = [inv for inv in investigations if inv.id in set(member_ids)]
        seed_member = member_rows[0]
        # Compute campaign-level summary from all qualifying pair links.
        all_signals = [c for _, c in cluster["links"]]
        top = max(all_signals, key=lambda c: c["score"])
        mean_score = round(sum(c["score"] for c in all_signals) / len(all_signals), 3)
        severity = max(member_rows, key=lambda inv: inv.risk_score).severity
        first_seen = min((inv.created_at or utcnow()) for inv in member_rows)
        campaign = Campaign(
            campaign_number=next_sequence(db, f"campaign:{year}", f"CMP-{year}", width=4),
            campaign_name=_campaign_name(top, seed_member.sender_domain),
            description=(
                f"Potential campaign grouping {len(member_rows)} investigations linked by shared technical "
                "indicators. Grouping is a correlation hypothesis, not attribution."
            ),
            severity=severity,
            confidence=min(0.95, round(mean_score, 2)),
            status="potential",
            first_seen=first_seen,
            last_seen=utcnow(),
            correlation_summary={
                **_campaign_summary_payload(top, threshold, len(member_rows)),
                "mean_score": mean_score,
            },
        )
        db.add(campaign)
        db.flush()
        for member in member_rows:
            if member.id == seed_member.id:
                db.add(
                    CampaignInvestigation(
                        campaign_id=campaign.id,
                        investigation_id=member.id,
                        correlation_reason="Seed investigation for this potential campaign cluster.",
                        confidence=0.5,
                        signals_json={"threshold": threshold, "seed": True},
                    )
                )
                continue
            _, comparison = links_by_inv[member.id]
            db.add(
                CampaignInvestigation(
                    campaign_id=campaign.id,
                    investigation_id=member.id,
                    correlation_reason=comparison["reason"],
                    confidence=min(0.95, max(0.5, comparison["score"])),
                    signals_json=comparison,
                )
            )
        db.flush()

    return {
        "campaigns": sum(1 for c in clusters if len(c["member_ids"]) > 1),
        "single_member_campaigns": sum(1 for c in clusters if len(c["member_ids"]) == 1),
        "investigations_considered": len(investigations),
        "threshold": threshold,
    }


def campaign_graph(
    db: Session,
    campaign: Campaign,
    members: list[CampaignInvestigation],
    investigations: list[Investigation],
) -> dict[str, Any]:
    """Build a node/edge graph for React Flow: campaign, investigations and shared IOCs."""
    nodes: list[dict[str, Any]] = [
        {
            "id": f"campaign:{campaign.id}",
            "type": "campaign",
            "label": campaign.campaign_name,
            "data": {
                "kind": "campaign",
                "campaign_number": campaign.campaign_number,
                "status": campaign.status,
                "severity": campaign.severity,
                "confidence": campaign.confidence,
                "member_count": len(members),
            },
        }
    ]
    edges: list[dict[str, Any]] = []
    inv_by_id = {inv.id: inv for inv in investigations}
    for link in members:
        inv = inv_by_id.get(link.investigation_id)
        if inv is None:
            continue
        node_id = f"investigation:{inv.id}"
        nodes.append(
            {
                "id": node_id,
                "type": "investigation",
                "label": inv.investigation_number,
                "data": {
                    "kind": "investigation",
                    "investigation_id": str(inv.id),
                    "investigation_number": inv.investigation_number,
                    "subject": inv.email_subject[:120],
                    "sender": inv.sender,
                    "sender_domain": inv.sender_domain,
                    "risk_score": inv.risk_score,
                    "severity": inv.severity,
                    "status": inv.status,
                    "created_at": isoformat_utc(inv.created_at),
                },
            }
        )
        edges.append(
            {
                "id": f"member:{link.id}",
                "source": f"campaign:{campaign.id}",
                "target": node_id,
                "label": f"grouped · {link.confidence:.2f}",
                "data": {
                    "kind": "membership",
                    "confidence": link.confidence,
                    "reason": link.correlation_reason,
                    "signals": (link.signals_json or {}).get("signals", []),
                    "seed": bool((link.signals_json or {}).get("seed")),
                },
            }
        )

    # Shared indicators appearing in two or more member investigations of this campaign.
    member_ids = [link.investigation_id for link in members]
    indicator_counts: dict[uuid.UUID, dict[str, Any]] = {}
    if member_ids:
        rows = db.execute(
            select(InvestigationIndicator.indicator_id, InvestigationIndicator.investigation_id)
            .where(InvestigationIndicator.investigation_id.in_(member_ids))
            .distinct()
        ).all()
        inv_sets: dict[uuid.UUID, set[str]] = {}
        for indicator_id, investigation_id in rows:
            inv_sets.setdefault(indicator_id, set()).add(str(investigation_id))
        shared = {iid: invs for iid, invs in inv_sets.items() if len(invs) >= 2}
        if shared:
            for ind in db.execute(select(Indicator).where(Indicator.id.in_(list(shared)))).scalars().all():
                indicator_counts[ind.id] = {
                    "id": ind.id,
                    "type": ind.indicator_type,
                    "value": ind.indicator_value,
                    "count": len(shared[ind.id]),
                    "investigation_ids": sorted(shared[ind.id]),
                }
    ranked = sorted(indicator_counts.values(), key=lambda i: (-i["count"], i["type"], i["value"]))[:24]
    for item in ranked:
        ioc_node_id = f"ioc:{item['id']}"
        nodes.append(
            {
                "id": ioc_node_id,
                "type": "ioc",
                "label": item["value"][:48],
                "data": {
                    "kind": "ioc",
                    "indicator_id": str(item["id"]),
                    "indicator_type": item["type"],
                    "value": item["value"][:200],
                    "investigation_count": item["count"],
                },
            }
        )
        for inv_id in item["investigation_ids"]:
            edges.append(
                {
                    "id": f"ioc:{item['id']}:{inv_id}",
                    "source": f"investigation:{inv_id}",
                    "target": ioc_node_id,
                    "label": item["type"],
                    "data": {"kind": "shared_ioc", "indicator_type": item["type"]},
                }
            )
    return {"nodes": nodes, "edges": edges}
