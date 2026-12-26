"""Domain extraction, normalization and brand impersonation analysis."""

from __future__ import annotations

import re
from typing import Any

from app.services.analysis.brand_detector import BrandMatch, detect_brand_impersonation
from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.helpers import (
    ascii_host,
    is_suspicious_tld,
    normalize_domain,
    normalize_email,
    split_host,
    unicode_host,
)
from app.services.analysis.risk_engine import calculate_risk

BODY_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")


def _add_domain(
    store: dict[str, dict[str, Any]], host: str, source: str, *, url: str | None = None, email: str | None = None
) -> None:
    fqdn = normalize_domain(host)
    if not fqdn or len(store) >= 400 and fqdn not in store:
        return
    record = store.setdefault(fqdn, {"sources": set(), "urls": set(), "emails": set()})
    record["sources"].add(source)
    if url:
        record["urls"].add(url)
    if email:
        record["emails"].add(email)


def _domain_risk(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "unknown"
    score = calculate_risk(findings)["score"]
    if score >= 20:
        return "high"
    if score >= 6:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def analyze_domains(
    parsed: ParsedEmail, header_analysis: dict[str, Any], url_analysis: dict[str, Any]
) -> dict[str, Any]:
    store: dict[str, dict[str, Any]] = {}
    meta = parsed.metadata

    from_addr = (meta.get("from") or {}).get("address", "") if isinstance(meta.get("from"), dict) else ""
    if "@" in from_addr:
        _add_domain(store, from_addr.rsplit("@", 1)[-1], "from_header", email=from_addr)
    for entry in meta.get("reply_to") or []:
        if "@" in entry.get("address", ""):
            _add_domain(store, entry["address"].rsplit("@", 1)[-1], "reply_to_header", email=entry["address"])
    return_path = (meta.get("return_path") or "").strip("<>")
    if "@" in return_path:
        _add_domain(store, return_path.rsplit("@", 1)[-1], "return_path_header", email=normalize_email(return_path))
    for header_key, source in (
        ("to", "recipient_header"),
        ("cc", "recipient_header"),
        ("bcc", "recipient_header"),
        ("sender", "sender_header"),
    ):
        for entry in meta.get(header_key) or []:
            address = entry.get("address", "")
            if "@" in address:
                _add_domain(store, address.rsplit("@", 1)[-1], source, email=address)

    message_id = meta.get("message_id", "") or ""
    mid_match = re.search(r"@([^<>\s]+)>", message_id)
    if mid_match:
        _add_domain(store, mid_match.group(1).strip(">"), "message_id_header")

    for hop in header_analysis.get("received_chain", []):
        for host in hop.get("observed", {}).get("hostnames", []):
            _add_domain(store, host, "received_header")

    for url in url_analysis.get("urls", []):
        if url.get("is_ip_based"):
            continue
        host = url.get("hostname", "")
        _add_domain(store, host, "url_analysis", url=url.get("display_url") or url.get("normalized_url"))
        # Also include the registrable domain as a separately trackable domain.
        root = url.get("root_domain") or ""
        if root and root != host:
            _add_domain(store, root, "url_analysis", url=url.get("display_url") or url.get("normalized_url"))

    content = parsed.content_text
    for match in BODY_EMAIL_RE.findall(content):
        address = normalize_email(match)
        if not address:
            continue
        local, domain = address.rsplit("@", 1)
        if domain.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
            continue
        if local in {"example", "user", "name", "email", "test"} and domain in {
            "example.com",
            "example.org",
            "example.net",
        }:
            # Still record reserved documentation addresses; they are synthetic dataset artifacts.
            pass
        _add_domain(store, domain, "email_body", email=address)

    # Brand findings are aggregated per (root, brand) using the strongest hostname match.
    brand_best: dict[tuple[str, str], tuple[BrandMatch, str]] = {}
    raw_records: dict[str, dict[str, Any]] = {}
    for fqdn, source_info in store.items():
        ext = split_host(fqdn)
        root = ext.registered_domain.lower() if ext.registered_domain else fqdn
        display_unicode = unicode_host(fqdn)
        matches = detect_brand_impersonation(fqdn)
        raw_records[fqdn] = {
            "fqdn": fqdn,
            "root_domain": root,
            "sld": ext.domain.lower(),
            "tld": ext.suffix.lower(),
            "subdomain": ext.subdomain.lower(),
            "subdomains": [label for label in ext.subdomain.lower().split(".") if label],
            "punycode": ascii_host(fqdn),
            "unicode": display_unicode,
            "is_idn": display_unicode != ascii_host(fqdn),
            "is_punycode": any(label.startswith("xn--") for label in fqdn.split(".")),
            "sources": sorted(source_info["sources"]),
            "related_urls": sorted(source_info["urls"])[:30],
            "related_email_addresses": sorted(source_info["emails"])[:30],
            "brand_matches": [m.to_dict() for m in matches[:3]],
            "investigation_count": 0,
        }
        for match in matches:
            key = (root, match.matched_brand)
            existing = brand_best.get(key)
            if existing is None or (match.confidence, match.similarity) > (
                existing[0].confidence,
                existing[0].similarity,
            ):
                brand_best[key] = (match, fqdn)

    findings: list[dict[str, Any]] = []
    findings_by_fqdn: dict[str, list[str]] = {fqdn: [] for fqdn in store}

    for (root, brand_name), (match, fqdn) in sorted(brand_best.items()):
        finding = make_finding(
            rule_id="DOM_BRAND_IMPERSONATION",
            category="brand_impersonation",
            title=f"Potential {brand_name} Brand Impersonation in Domain",
            description=(
                f"The domain '{fqdn}' (registrable domain '{root}') resembles {brand_name} infrastructure, but its registrable "
                f"domain is not in PhishLab's configured reference domains for {brand_name}. The match is based on string "
                "similarity and lookalike-character analysis. It is an indicator that requires verification and does not on its "
                "own prove the domain is malicious; third-party resellers can also contain brand words."
            ),
            evidence=(
                f"Candidate domain: {fqdn} | Matched brand: {brand_name} | Similarity: {match.similarity:.2f} | "
                f"Confidence: {match.confidence:.2f} | Reason: {match.reason} | Reference: {match.reference_domain}"
            ),
            severity="high",
            confidence=match.confidence,
            base_weight=20,
            source_module="domain_analyzer",
            recommended_action=(
                f"Verify who registered '{root}' through RDAP/WHOIS and DNS records. Check whether {brand_name} authorizes this "
                "domain to send email, and consider blocking it at the mail gateway if ownership cannot be confirmed."
            ),
            dedupe_key=f"brand:{root}:{brand_name}",
            feature_key=f"brand:{brand_name}",
            evidence_json={
                "matched_brand": brand_name,
                "candidate_domain": fqdn,
                "root_domain": root,
                "similarity": match.similarity,
                "detection_reason": match.reason,
                "reference_domain": match.reference_domain,
                "matched_token": match.matched_token,
                "reason_code": "brand_similarity",
                "advisory": True,
            },
        )
        findings.append(finding)
        for candidate_fqdn, record in raw_records.items():
            if record["root_domain"] == root:
                findings_by_fqdn[candidate_fqdn].append(finding["rule_id"])

    roots = sorted({record["root_domain"] for record in raw_records.values()})
    for root in roots:
        ext = split_host(root)
        if ext.suffix.lower() in {
            "zip",
            "mov",
            "top",
            "xyz",
            "click",
            "link",
            "rest",
            "icu",
            "cam",
            "buzz",
            "monster",
            "quest",
            "cf",
            "gq",
            "tk",
            "ml",
            "ga",
            "work",
            "loan",
            "download",
            "stream",
            "review",
            "country",
            "science",
            "party",
            "date",
            "racing",
        } or is_suspicious_tld(root):
            finding = make_finding(
                rule_id="DOM_SUSPICIOUS_TLD",
                category="domain_anomaly",
                title="Registrable Domain Uses a High-Risk TLD",
                description=(
                    f"The registrable domain '{root}' uses the '.{ext.suffix}' top-level domain. This TLD is frequently "
                    "associated with low-cost or abusive registrations, but many legitimate sites also use it. Treat it as "
                    "a weak contextual indicator only."
                ),
                evidence=f"Registrable domain '{root}' has TLD '.{ext.suffix}', which is on PhishLab's elevated-abuse TLD list.",
                severity="low",
                confidence=0.5,
                base_weight=4,
                source_module="domain_analyzer",
                recommended_action="Combine the TLD signal with registration age, hosting reputation and message context before acting.",
                dedupe_key=f"tld:{root}",
                evidence_json={
                    "root_domain": root,
                    "tld": f".{ext.suffix}",
                    "reason": "TLD is on elevated-abuse list",
                    "reason_code": "suspicious_tld",
                },
            )
            findings.append(finding)
            for fqdn, record in raw_records.items():
                if record["root_domain"] == root:
                    findings_by_fqdn[fqdn].append(finding["rule_id"])

        sld = ext.domain.lower()
        hyphen_count = sld.count("-")
        if hyphen_count >= 3:
            finding = make_finding(
                rule_id="DOM_EXCESSIVE_HYPHENS",
                category="domain_anomaly",
                title="Registrable Domain Contains Many Hyphens",
                description=(
                    f"The registrable label '{sld}' contains {hyphen_count} hyphens. Long hyphenated domains are commonly used "
                    "to concatenate brand names with lure words such as 'secure-login-verify'. This is a low-confidence pattern and "
                    "occurs in legitimate descriptive domains too."
                ),
                evidence=f"Registrable label '{sld}' in '{root}' contains {hyphen_count} hyphens.",
                severity="low",
                confidence=0.45,
                base_weight=3,
                source_module="domain_analyzer",
                recommended_action="Break the label into words and check whether it combines a brand or urgency term with account-related wording.",
                dedupe_key=f"hyphens:{root}",
                evidence_json={
                    "root_domain": root,
                    "sld": sld,
                    "hyphen_count": hyphen_count,
                    "reason": "Three or more hyphens in registrable label",
                    "reason_code": "excessive_hyphens",
                },
            )
            findings.append(finding)
            for fqdn, record in raw_records.items():
                if record["root_domain"] == root:
                    findings_by_fqdn[fqdn].append(finding["rule_id"])

    # Punycode domains anywhere in headers or artifacts (URL punycode shares the same feature key).
    puny_roots: dict[str, tuple[str, str]] = {}
    for fqdn, record in raw_records.items():
        if record["is_punycode"]:
            puny_roots.setdefault(record["root_domain"], (fqdn, record["unicode"]))
    for root, (fqdn, decoded) in sorted(puny_roots.items()):
        finding = make_finding(
            rule_id="DOM_PUNYCODE",
            category="url_obfuscation",
            title="Punycode (Internationalized) Domain Present",
            description=(
                f"The domain '{fqdn}' uses Punycode-encoded labels and decodes to '{decoded}'. Internationalized domains are "
                "legitimate for many languages, but lookalike characters can make a domain appear to be a trusted brand. "
                "Compare the decoded form carefully before trusting it."
            ),
            evidence=f"Punycode domain: {fqdn} | Decoded Unicode form: {decoded}",
            severity="high",
            confidence=0.82,
            base_weight=15,
            source_module="domain_analyzer",
            recommended_action="Compare the decoded domain with the brand or organization it resembles and review its registration and DNS records.",
            dedupe_key=f"puny:{root}",
            feature_key=f"punycode:{root}",
            evidence_json={
                "candidate_domain": fqdn,
                "root_domain": root,
                "decoded_unicode": decoded,
                "reason": "Punycode label present in domain",
                "reason_code": "punycode_domain",
            },
        )
        findings.append(finding)
        for candidate_fqdn, record in raw_records.items():
            if record["root_domain"] == root:
                findings_by_fqdn[candidate_fqdn].append(finding["rule_id"])

    all_finding_map: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        all_finding_map.setdefault(
            finding["rule_id"]
            if finding["rule_id"] != "DOM_BRAND_IMPERSONATION"
            else f"brand:{finding['evidence_json'].get('root_domain')}:{finding['evidence_json'].get('matched_brand')}",
            [],
        ).append(finding)

    domain_records: list[dict[str, Any]] = []
    for _fqdn, record in sorted(raw_records.items(), key=lambda item: (item[1]["root_domain"], item[0])):
        applicable: list[dict[str, Any]] = []
        for finding in findings:
            ev = finding["evidence_json"]
            if finding["rule_id"] in {"DOM_SUSPICIOUS_TLD", "DOM_EXCESSIVE_HYPHENS", "DOM_PUNYCODE"}:
                if ev.get("root_domain") == record["root_domain"]:
                    applicable.append(finding)
            elif finding["rule_id"] == "DOM_BRAND_IMPERSONATION":
                if ev.get("root_domain") == record["root_domain"]:
                    applicable.append(finding)
        record["findings"] = [f["rule_id"] for f in applicable]
        record["risk_level"] = _domain_risk(applicable)
        domain_records.append(record)

    suspicious_roots = []
    root_rollup: dict[str, dict[str, Any]] = {}
    for record in domain_records:
        roll = root_rollup.setdefault(
            record["root_domain"],
            {
                "root_domain": record["root_domain"],
                "risk_level": "unknown",
                "fqdns": [],
                "brands": set(),
                "total_investigation_sources": 0,
            },
        )
        roll["fqdns"].append(record["fqdn"])
        for m in record["brand_matches"]:
            roll["brands"].add(m["matched_brand"])
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
        if rank.get(record["risk_level"], 0) > rank.get(roll["risk_level"], 0):
            roll["risk_level"] = record["risk_level"]
    for roll in root_rollup.values():
        roll["brands"] = sorted(roll["brands"])
        roll["fqdns"] = sorted(roll["fqdns"])[:30]
        suspicious_roots.append(roll)
    suspicious_roots.sort(
        key=lambda r: (
            -{"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}.get(r["risk_level"], 0),
            r["root_domain"],
        )
    )

    return {
        "domains": domain_records,
        "suspicious_roots": suspicious_roots,
        "findings": findings,
        "summary": {
            "total_domains": len(domain_records),
            "suspicious_domains": sum(1 for r in domain_records if r["risk_level"] in {"medium", "high", "critical"}),
            "brand_matches": len(brand_best),
            "idn_domains": sum(1 for r in domain_records if r["is_idn"]),
        },
    }
