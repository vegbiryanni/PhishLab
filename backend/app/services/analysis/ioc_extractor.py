"""IOC extraction and normalization across all analysis artifacts."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict
from typing import Any

from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.helpers import (
    is_public_ip,
    normalize_domain,
    normalize_email,
    normalize_handle,
    root_domain,
    truncate,
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])")
SHA256_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])")
SHA1_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])")
MD5_RE = re.compile(r"(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])")

RISK_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1, "benign": 0}
TYPE_ORDER = ["url", "domain", "ipv4", "ipv6", "email", "sha256", "sha1", "md5", "filename"]


def _max_risk(*levels: str) -> str:
    return max(levels, key=lambda level: RISK_RANK.get(level, 1)) if levels else "unknown"


def _valid_ipv4(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(ip) if ip.version == 4 else None


def _valid_ipv6(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.version == 6 else None


def extract_iocs(
    parsed: ParsedEmail,
    header_analysis: dict[str, Any],
    url_analysis: dict[str, Any],
    domain_analysis: dict[str, Any],
    attachment_analysis: dict[str, Any],
) -> dict[str, Any]:
    # key: (type, normalized, source, module) -> record
    bucket: dict[tuple[str, str, str, str], dict[str, Any]] = {}

    def add(
        indicator_type: str,
        value: str,
        normalized: str,
        *,
        source: str,
        module: str,
        confidence: float,
        risk_level: str = "unknown",
        occurrences: int = 1,
    ) -> None:
        if not normalized:
            return
        key = (indicator_type, normalized, source, module)
        existing = bucket.get(key)
        occurrences = max(1, int(occurrences))
        if existing:
            existing["occurrences"] += occurrences
            existing["confidence"] = max(existing["confidence"], confidence)
            existing["risk_level"] = _max_risk(existing["risk_level"], risk_level)
            existing["indicator_value"] = existing["indicator_value"] or value
        else:
            bucket[key] = {
                "indicator_type": indicator_type,
                "indicator_value": truncate(value or normalized, 4096),
                "normalized_value": normalized,
                "source": source,
                "detection_module": module,
                "confidence": round(confidence, 2),
                "risk_level": risk_level,
                "occurrences": occurrences,
            }

    # ---- Risk lookup helpers from domain analysis ----
    domain_risk: dict[str, str] = {}
    for record in domain_analysis.get("domains", []):
        domain_risk[record["fqdn"]] = record.get("risk_level", "unknown")
        domain_risk.setdefault(record["root_domain"], record.get("risk_level", "unknown"))

    def risk_for_domain(host: str) -> str:
        fqdn = normalize_domain(host)
        if not fqdn:
            return "unknown"
        if fqdn in domain_risk:
            return domain_risk[fqdn]
        root = root_domain(fqdn)
        return domain_risk.get(root, "unknown")

    finding_rule_ids = set()
    for collection in (header_analysis, url_analysis, domain_analysis, attachment_analysis):
        for finding in collection.get("findings", []):
            finding_rule_ids.add(finding.get("rule_id", ""))

    # ---- Email addresses from headers ----
    meta = parsed.metadata
    from_entry = meta.get("from") or {}
    if isinstance(from_entry, dict) and from_entry.get("address"):
        address = normalize_email(from_entry["address"])
        if address:
            add(
                "email",
                from_entry["address"],
                address,
                source="from_header",
                module="header_analyzer",
                confidence=0.95,
                risk_level=risk_for_domain(address.rsplit("@", 1)[-1]),
            )
    for entry in meta.get("reply_to") or []:
        address = normalize_email(entry.get("address", ""))
        if address:
            level = _max_risk(
                risk_for_domain(address.rsplit("@", 1)[-1]),
                "medium" if "HDR_FROM_REPLY_TO_MISMATCH" in finding_rule_ids else "unknown",
            )
            add(
                "email",
                address,
                address,
                source="reply_to_header",
                module="header_analyzer",
                confidence=0.9,
                risk_level=level,
            )
    return_path = normalize_email((meta.get("return_path") or "").strip("<>"))
    if return_path:
        level = _max_risk(
            risk_for_domain(return_path.rsplit("@", 1)[-1]),
            "medium" if "HDR_RETURN_PATH_MISMATCH" in finding_rule_ids else "unknown",
        )
        add(
            "email",
            return_path,
            return_path,
            source="return_path_header",
            module="header_analyzer",
            confidence=0.9,
            risk_level=level,
        )
    for entry in meta.get("sender") or []:
        address = normalize_email(entry.get("address", ""))
        if address:
            add(
                "email",
                address,
                address,
                source="sender_header",
                module="header_analyzer",
                confidence=0.85,
                risk_level=risk_for_domain(address.rsplit("@", 1)[-1]),
            )

    # ---- Domains from domain analysis ----
    for record in domain_analysis.get("domains", []):
        fqdn = record["fqdn"]
        sources = record.get("sources") or ["domain_analysis"]
        risk_level = record.get("risk_level", "unknown")
        # Attach the domain to each provenance source so analysts can trace where it appeared.
        for source in sources[:6]:
            module = "domain_analyzer"
            if source in {"from_header", "reply_to_header", "return_path_header", "message_id_header", "sender_header"}:
                module = "header_analyzer"
            elif source == "email_body":
                module = "content_analyzer"
            elif source == "url_analysis":
                module = "url_analyzer"
            elif source in {"recipient_header", "received_header"}:
                module = "header_analyzer"
            confidence = 0.9 if source != "email_body" else 0.65
            add("domain", fqdn, fqdn, source=source, module=module, confidence=confidence, risk_level=risk_level)

    # ---- URLs ----
    for record in url_analysis.get("urls", []):
        normalized_full = record.get("_normalized_full") or record.get("normalized_url", "")
        if not normalized_full:
            continue
        add(
            "url",
            record.get("normalized_url") or normalized_full,
            normalized_full,
            source="url_analysis",
            module="url_analyzer",
            confidence=0.9,
            risk_level=record.get("risk_level", "unknown"),
            occurrences=max(1, len(record.get("sources") or [])),
        )

    # ---- IP addresses ----
    received_ip_counts: Counter[str] = Counter()
    for hop in header_analysis.get("received_chain", []):
        for ip_value in hop.get("observed", {}).get("ip_addresses", []):
            version = _valid_ipv4(ip_value) or _valid_ipv6(ip_value)
            if version:
                received_ip_counts[version] += 1
    for ip_value, count in received_ip_counts.items():
        typ = "ipv4" if _valid_ipv4(ip_value) else "ipv6"
        add(
            typ,
            ip_value,
            ip_value,
            source="received_header",
            module="header_analyzer",
            confidence=0.7,
            risk_level="unknown",
            occurrences=count,
        )

    for record in url_analysis.get("urls", []):
        if record.get("is_ip_based"):
            host = record.get("hostname", "")
            version = _valid_ipv4(host) or _valid_ipv6(host)
            if version:
                typ = "ipv4" if _valid_ipv4(version) else "ipv6"
                add(
                    typ,
                    version,
                    version,
                    source="url_analysis",
                    module="url_analyzer",
                    confidence=0.9,
                    risk_level=record.get("risk_level", "unknown"),
                )

    # ---- Content-derived IOCs ----
    content = parsed.content_text or ""
    email_counts = Counter(normalize_email(match) for match in EMAIL_RE.findall(content))
    for address, count in email_counts.items():
        if not address:
            continue
        local, host = address.rsplit("@", 1)
        if host.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
            continue
        add(
            "email",
            address,
            address,
            source="email_body",
            module="content_analyzer",
            confidence=0.6,
            risk_level=risk_for_domain(host),
            occurrences=count,
        )

    ipv4_counts = Counter()
    for candidate in IPV4_RE.findall(content):
        valid = _valid_ipv4(candidate)
        if valid:
            ipv4_counts[valid] += 1
    for valid, count in ipv4_counts.items():
        add(
            "ipv4",
            valid,
            valid,
            source="email_body",
            module="content_analyzer",
            confidence=0.55,
            risk_level="unknown",
            occurrences=count,
        )

    ipv6_counts = Counter()
    for candidate in IPV6_RE.findall(content):
        valid = _valid_ipv6(candidate)
        if valid:
            ipv6_counts[valid] += 1
    for valid, count in ipv6_counts.items():
        add(
            "ipv6",
            valid,
            valid,
            source="email_body",
            module="content_analyzer",
            confidence=0.5,
            risk_level="unknown",
            occurrences=count,
        )

    for indicator_type, pattern in (("sha256", SHA256_RE), ("sha1", SHA1_RE), ("md5", MD5_RE)):
        counts = Counter(match.lower() for match in pattern.findall(content))
        for digest, count in counts.items():
            add(
                indicator_type,
                digest,
                digest,
                source="email_body",
                module="content_analyzer",
                confidence=0.6,
                risk_level="unknown",
                occurrences=count,
            )

    # ---- Attachment hashes and filenames ----
    for record in attachment_analysis.get("attachments", []):
        risk_level = record.get("risk_level", "unknown")
        for typ, key in (("sha256", "sha256"), ("sha1", "sha1"), ("md5", "md5")):
            digest = (record.get(key) or "").lower()
            if digest:
                add(
                    typ,
                    digest,
                    digest,
                    source="attachment",
                    module="attachment_analyzer",
                    confidence=1.0,
                    risk_level=risk_level,
                )
        filename = record.get("filename") or ""
        normalized_name = normalize_handle(filename)
        if normalized_name:
            add(
                "filename",
                filename,
                normalized_name,
                source="attachment",
                module="attachment_analyzer",
                confidence=0.9,
                risk_level=risk_level,
            )

    indicators = sorted(
        bucket.values(),
        key=lambda r: (
            TYPE_ORDER.index(r["indicator_type"]) if r["indicator_type"] in TYPE_ORDER else 99,
            r["normalized_value"],
            r["source"],
        ),
    )
    by_type: dict[str, int] = defaultdict(int)
    for item in indicators:
        by_type[item["indicator_type"]] += 1
    unique_keys = {(item["indicator_type"], item["normalized_value"]) for item in indicators}
    return {
        "indicators": indicators,
        "summary": {
            "association_count": len(indicators),
            "unique_indicators": len(unique_keys),
            "by_type": dict(sorted(by_type.items())),
        },
    }


def indicator_public_value(indicator_type: str, normalized_value: str) -> str:
    """Value safe for logs/UI; URLs may contain query data, so callers can redact if needed."""
    return truncate(normalized_value, 4096)


def public_ip_only(indicator_type: str, normalized_value: str) -> bool:
    return indicator_type in {"ipv4", "ipv6"} and is_public_ip(normalized_value)
