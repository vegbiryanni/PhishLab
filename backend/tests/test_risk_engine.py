from __future__ import annotations

from app.services.analysis.finding_utils import make_finding
from app.services.analysis.risk_engine import RiskConfig, calculate_risk
from app.services.analysis.risk_rules import RULE_CATALOG, severity_from_score


def finding(rule_id: str, *, confidence: float = 0.8, evidence_json: dict | None = None, feature_key: str | None = None, dedupe_key: str | None = None) -> dict:
    meta = RULE_CATALOG[rule_id]
    return make_finding(
        rule_id=rule_id,
        category=meta["category"],
        title=meta["label"],
        description="test finding",
        evidence="synthetic evidence",
        severity=meta["severity"],
        confidence=confidence,
        base_weight=int(meta["weight"]),
        source_module="test",
        recommended_action="review",
        dedupe_key=dedupe_key,
        feature_key=feature_key,
        evidence_json=evidence_json or {},
    )


def test_catalog_weights_match_documented_model() -> None:
    expected = {
        "AUTH_SPF_FAIL": 8,
        "AUTH_DKIM_FAIL": 8,
        "AUTH_DMARC_FAIL": 10,
        "HDR_FROM_REPLY_TO_MISMATCH": 12,
        "URL_IP_BASED": 12,
        "DOM_PUNYCODE": 15,
        "DOM_BRAND_IMPERSONATION": 20,
        "CONTENT_CREDENTIAL_HARVESTING": 15,
        "ATT_EXECUTABLE": 25,
        "ATT_DOUBLE_EXTENSION": 15,
        "URL_SHORTENER": 8,
        "CONTENT_URGENCY": 5,
        "ATT_MIME_MISMATCH": 15,
        "TI_KNOWN_MALICIOUS_IOC": 30,
    }
    assert {rule_id: int(RULE_CATALOG[rule_id]["weight"]) for rule_id in expected} == expected
    assert severity_from_score(0) == "informational"
    assert severity_from_score(19) == "informational"
    assert severity_from_score(20) == "low"
    assert severity_from_score(40) == "medium"
    assert severity_from_score(60) == "high"
    assert severity_from_score(80) == "critical"
    assert severity_from_score(100) == "critical"


def test_rule_dedupe_keeps_strongest_single_occurrence() -> None:
    findings = [
        finding("DOM_BRAND_IMPERSONATION", confidence=0.6),
        finding("DOM_BRAND_IMPERSONATION", confidence=0.9),
        finding("URL_SHORTENER"),
    ]
    result = calculate_risk(findings)
    assert result["score"] == 20 + 8
    assert result["breakdown"][0]["rule_id"] == "DOM_BRAND_IMPERSONATION"
    assert result["breakdown"][0]["contribution"] == 20
    assert {entry["rule_id"] for entry in result["excluded"]} == {"DOM_BRAND_IMPERSONATION"}


def test_feature_dedupe_and_category_cap() -> None:
    findings = [
        finding("URL_PUNYCODE", feature_key="punycode:example"),
        finding("URL_HOMOGRAPH", feature_key="punycode:example"),
    ]
    result = calculate_risk(findings)
    assert result["score"] == 15  # url_obfuscation category cap and shared feature
    assert len(result["breakdown"]) == 1
    assert "Suppressed" in result["excluded"][0]["reason"]

    attachment_findings = [finding(rule_id) for rule_id in ("ATT_EXECUTABLE", "ATT_DOUBLE_EXTENSION", "ATT_MIME_MISMATCH")]
    attachment_result = calculate_risk(attachment_findings)
    assert attachment_result["score"] == 40 + 15  # executable + double extension under the 45 cap, plus MIME mismatch


def test_unverified_auth_header_claims_are_halved_and_optional() -> None:
    findings = [
        finding("AUTH_SPF_FAIL"),
        finding("AUTH_DKIM_FAIL"),
        finding("AUTH_DMARC_FAIL"),
        finding("URL_SHORTENER"),
    ]
    default = calculate_risk(findings)
    # Each unverified auth claim is halved before the category cap (DMARC 5 + SPF 4 + DKIM 4 = 13 <= 14).
    assert default["score"] == 13 + 8
    assert all(b["factor"] == 0.5 for b in default["breakdown"] if b["rule_id"].startswith("AUTH_"))

    verified = calculate_risk(
        [finding("AUTH_DMARC_FAIL", evidence_json={"verification_status": "verified_by_recipient_mx"})]
    )
    assert verified["score"] == 10
    assert verified["breakdown"][0]["factor"] == 1.0

    # At full weight the category cap of 14 rejects the second 8-point claim after DMARC (10), leaving 10 + 8.
    custom = calculate_risk(findings, RiskConfig(unverified_auth_factor=1.0))
    assert custom["score"] == 10 + 8


def test_global_cap_scales_contributions_proportionally() -> None:
    findings = [
        finding("TI_KNOWN_MALICIOUS_IOC"),
        finding("ATT_EXECUTABLE"),
        finding("DOM_BRAND_IMPERSONATION"),
        finding("DOM_PUNYCODE"),
        finding("CONTENT_CREDENTIAL_HARVESTING"),
        finding("URL_IP_BASED"),
        finding("HDR_FROM_REPLY_TO_MISMATCH"),
    ]
    result = calculate_risk(findings)
    assert result["raw_total"] > 100
    assert result["cap_applied"] is True
    assert result["score"] == 100
    assert result["severity"] == "critical"
    assert sum(b["contribution"] for b in result["breakdown"]) == result["score"]


def test_confidence_floor_and_zero_weight_are_excluded() -> None:
    low_conf = finding("URL_SHORTENER", confidence=0.1)
    result = calculate_risk([low_conf])
    assert result["score"] == 0
    assert result["excluded"][0]["reason"].startswith("Confidence below")

    weights = {rule_id: int(meta["weight"]) for rule_id, meta in RULE_CATALOG.items()}
    weights["URL_SHORTENER"] = 0
    zero_weight = calculate_risk([finding("URL_SHORTENER")], RiskConfig(weights=weights))
    assert zero_weight["score"] == 0
    assert "Weight is zero" in zero_weight["excluded"][0]["reason"]


def test_custom_weights_override_base_weight() -> None:
    weights = {rule_id: int(meta["weight"]) for rule_id, meta in RULE_CATALOG.items()}
    weights["URL_IP_BASED"] = 30
    weights["DOM_BRAND_IMPERSONATION"] = 80
    result = calculate_risk(
        [finding("URL_IP_BASED"), finding("DOM_BRAND_IMPERSONATION")],
        RiskConfig(weights=weights, score_cap=60, category_caps={"suspicious_url": 100, "brand_impersonation": 100}),
    )
    assert result["score"] == 60
    assert result["raw_total"] == 110
