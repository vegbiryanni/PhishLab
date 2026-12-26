"""Sender identity and routing header inspection.

Every finding is framed as an indicator to investigate. Header discrepancies
do not prove spoofing: mailing lists, forwarders and marketing platforms can
legitimately produce mismatches.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

from app.services.analysis.brand_detector import load_brand_reference
from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.helpers import is_public_ip, root_domain, truncate

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"(?i)(?:ipv6:)?\[?((?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4})\]?")
EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _valid_ipv4(candidates: list[str]) -> list[str]:
    values: list[str] = []
    for candidate in candidates:
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if str(ip) not in values:
            values.append(str(ip))
    return values


def _extract_ips(text: str) -> list[str]:
    found = _valid_ipv4(IPV4_RE.findall(text))
    for match in IPV6_RE.findall(text):
        candidate = match.strip("[]")
        if candidate.lower().startswith("ipv6:"):
            candidate = candidate[5:]
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip.version == 6 and str(ip) not in found:
            found.append(str(ip))
    return found


def _parse_received_date(raw: str) -> tuple[str | None, datetime | None]:
    if ";" not in raw:
        return None, None
    date_raw = raw.rsplit(";", 1)[1].strip()
    try:
        parsed = parsedate_to_datetime(date_raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return date_raw, parsed.astimezone(UTC)
    except (TypeError, ValueError, IndexError, OverflowError):
        return date_raw, None


def parse_received_chain(headers: list[str]) -> list[dict[str, Any]]:
    """Parse Received headers into a chronological (oldest-first) chain.

    The order is inferred by reversing header order. Every parsed value comes
    from an untrusted header and is labelled accordingly.
    """
    entries: list[dict[str, Any]] = []
    for position, raw in enumerate(headers):
        chrono_index = len(headers) - 1 - position
        date_raw, parsed_date = _parse_received_date(raw)
        main = raw.rsplit(";", 1)[0] if ";" in raw else raw
        from_match = re.search(r"(?i)\bfrom\s+([^\s()]+)(?:\s*\(([^)]*)\))?", main)
        by_match = re.search(r"(?i)\bby\s+([^\s;()]+)", main)
        with_match = re.search(r"(?i)\bwith\s+([^\s;()]+)", main)
        id_match = re.search(r"(?i)\bid\s+([^\s;()]+)", main)
        for_match = re.search(r"(?i)\bfor\s+<?([^<>\s;]+)>?", main)
        ips = _extract_ips(raw)
        from_host = from_match.group(1).strip("[]") if from_match else None
        by_host = by_match.group(1).rstrip(";") if by_match else None
        hostnames = []
        for value in (from_host, by_host):
            if value and value.lower() not in {"unknown", "localhost"} and not re.fullmatch(r"[0-9a-fA-F:.]+", value):
                hostnames.append(value.lower())
        entries.append(
            {
                "position_from_top": position,
                "chronological_index": chrono_index,
                "raw_header": truncate(raw, 1200),
                "observed": {
                    "from_host": from_host,
                    "by_host": by_host,
                    "with_protocol": with_match.group(1) if with_match else None,
                    "id": id_match.group(1).rstrip(";") if id_match else None,
                    "for_address": for_match.group(1).rstrip(";") if for_match else None,
                    "date_raw": date_raw,
                    "ip_addresses": ips,
                    "hostnames": hostnames,
                },
                "inferred": {
                    "timestamp_utc": parsed_date.isoformat().replace("+00:00", "Z") if parsed_date else None,
                    "includes_public_ip": any(is_public_ip(ip) for ip in ips),
                    "includes_private_ip": any(_is_non_public(ip) for ip in ips),
                    "note": "Chronological order is inferred by reversing the top-down header order. Header content is untrusted.",
                },
            }
        )
    # Return oldest-first (inferred chronological) while retaining the raw header position.
    return sorted(entries, key=lambda item: item["chronological_index"])


def _is_non_public(ip_value: str) -> bool:
    try:
        return not ipaddress.ip_address(ip_value).is_global
    except ValueError:
        return False


def _brands_in_display_name(display_name: str) -> list[dict[str, Any]]:
    matches: list[dict[str, Any]] = []
    if not display_name:
        return matches
    for brand in load_brand_reference():
        name = brand.get("name", "")
        tokens = {name, *brand.get("tokens", [])}
        for token in tokens:
            if len(token) < 3:
                continue
            if re.search(rf"(?i)(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", display_name):
                matches.append(
                    {
                        "brand": name,
                        "token": token,
                        "official_domains": brand.get("official_domains", []),
                    }
                )
                break
    return matches


def analyze_headers(parsed: ParsedEmail) -> dict[str, Any]:
    meta = parsed.metadata
    findings: list[dict[str, Any]] = []
    from_meta = meta.get("from") or {}
    from_address = from_meta.get("address", "") if isinstance(from_meta, dict) else ""
    from_name = from_meta.get("name", "") if isinstance(from_meta, dict) else ""
    from_domain_raw = from_address.rsplit("@", 1)[-1] if "@" in from_address else ""
    from_root = root_domain(from_domain_raw)
    reply_list = meta.get("reply_to") or []
    reply_address = reply_list[0]["address"] if reply_list else ""
    return_path = meta.get("return_path", "") or ""

    if not from_address:
        findings.append(
            make_finding(
                rule_id="HDR_MISSING_FROM",
                category="header_anomaly",
                title="Missing or Unparseable From Header",
                description=(
                    "No valid RFC-style mailbox could be parsed from the From header. The message may be malformed or "
                    "crafted to obscure its origin. This is an informational structural observation."
                ),
                evidence=f"From header observed value: {truncate(meta.get('from_raw', '') or '(not present)', 400)}",
                severity="informational",
                confidence=0.85,
                base_weight=0,
                source_module="header_analyzer",
                recommended_action="Review the raw header block and transport trace to identify the actual sender.",
                dedupe_key="from:missing",
                evidence_json={
                    "header": "From",
                    "observed": meta.get("from_raw", ""),
                    "expected": "A parseable mailbox such as sender@example.com",
                },
            )
        )

    if from_root and reply_address:
        reply_root = root_domain(reply_address.rsplit("@", 1)[-1])
        if reply_root and reply_root != from_root:
            findings.append(
                make_finding(
                    rule_id="HDR_FROM_REPLY_TO_MISMATCH",
                    category="header_anomaly",
                    title="From and Reply-To Domains Do Not Align",
                    description=(
                        "The Reply-To mailbox is in a different registrable domain than the From mailbox. Replies would be "
                        "directed somewhere other than the claimed sender's domain. This is an indicator that requires "
                        "investigation and does not by itself prove spoofing; some legitimate senders use external reply handling."
                    ),
                    evidence=f"From: {from_address} (root domain {from_root}) | Reply-To: {reply_address} (root domain {reply_root})",
                    severity="high",
                    confidence=0.8,
                    base_weight=12,
                    source_module="header_analyzer",
                    recommended_action=(
                        "Do not reply to the message. Verify the sender through an independent channel and inspect why replies "
                        "are directed to a different domain."
                    ),
                    dedupe_key="from-reply-to",
                    evidence_json={
                        "header": "Reply-To",
                        "observed": reply_address,
                        "observed_domain": reply_root,
                        "expected": f"A mailbox in {from_root} (matching From)",
                        "reason": "Registrable domain of Reply-To differs from From",
                        "observed_from": from_address,
                        "reference": from_root,
                        "reason_code": "domain_mismatch",
                    },
                )
            )

    if from_root and return_path:
        return_address = return_path.strip("<>")
        if "@" in return_address:
            return_root = root_domain(return_address.rsplit("@", 1)[-1])
            if return_root and return_root != from_root:
                findings.append(
                    make_finding(
                        rule_id="HDR_RETURN_PATH_MISMATCH",
                        category="header_anomaly",
                        title="Return-Path Domain Differs From From Domain",
                        description=(
                            "The envelope return address (Return-Path) belongs to a different registrable domain than the From "
                            "header. This can occur with legitimate mailing lists and bulk senders, but is also consistent with "
                            "spoofing or misconfigured sender infrastructure. It is not proof of malicious intent."
                        ),
                        evidence=f"From: {from_address} (root domain {from_root}) | Return-Path: {return_address} (root domain {return_root})",
                        severity="medium",
                        confidence=0.72,
                        base_weight=8,
                        source_module="header_analyzer",
                        recommended_action="Compare the envelope sender with gateway logs and the organization's authorized sending domains.",
                        dedupe_key="return-path",
                        evidence_json={
                            "header": "Return-Path",
                            "observed": return_address,
                            "observed_domain": return_root,
                            "expected": f"Envelope sender in {from_root} if the message is directly from the claimed domain",
                            "reason": "Registrable domain of Return-Path differs from From",
                            "observed_from": from_address,
                            "reference": from_root,
                            "reason_code": "domain_mismatch",
                        },
                    )
                )

    # Display-name brand impersonation.
    if from_name and from_root:
        display_matches = _brands_in_display_name(from_name)
        for match in display_matches:
            official_roots = {root_domain(d) for d in match["official_domains"] if root_domain(d)}
            if from_root in official_roots:
                continue
            findings.append(
                make_finding(
                    rule_id="HDR_DISPLAY_NAME_IMPERSONATION",
                    category="brand_impersonation",
                    title=f"Display Name References {match['brand']} From a Non-Official Domain",
                    description=(
                        f"The From display name contains '{match['token']}' associated with {match['brand']}, but the sending "
                        f"domain '{from_root}' is not in the configured {match['brand']} reference domains. Display names are "
                        "trivial to set arbitrarily; treat this as an impersonation indicator requiring verification, not proof."
                    ),
                    evidence=f'From display name: "{from_name}" | Sender address: {from_address} | Sender root domain: {from_root}',
                    severity="high",
                    confidence=0.82,
                    base_weight=12,
                    source_module="header_analyzer",
                    recommended_action=(
                        f"Verify the message through an independent channel. Check whether a {match['brand']} lookalike domain "
                        "was registered and whether other recipients received the same message."
                    ),
                    dedupe_key=f"display-brand:{match['brand']}",
                    feature_key=f"brand:{match['brand']}",
                    evidence_json={
                        "header": "From",
                        "observed": from_name,
                        "observed_domain": from_root,
                        "matched_brand": match["brand"],
                        "matched_token": match["token"],
                        "candidate_domain": from_root,
                        "reference_domains": match["official_domains"][:4],
                        "expected": f"Official {match['brand']} domain",
                        "reason": "Brand token in display name does not match sender domain",
                        "reason_code": "display_name_brand_mismatch",
                    },
                )
            )
            break

    # Display name that embeds an email address at another domain.
    if from_name and from_address:
        for embedded in EMAIL_IN_TEXT_RE.findall(from_name):
            embedded_domain = root_domain(embedded.rsplit("@", 1)[-1])
            if embedded_domain and embedded_domain != from_root:
                findings.append(
                    make_finding(
                        rule_id="HDR_DISPLAY_NAME_EMAIL_MISMATCH",
                        category="header_anomaly",
                        title="Display Name Embeds a Different Email Address",
                        description=(
                            "The From display name contains an email address whose domain differs from the actual sending "
                            "mailbox. Mail clients may show the display name instead of the real address, misleading recipients."
                        ),
                        evidence=f'From display name: "{from_name}" | Actual From address: {from_address} | Embedded address: {embedded}',
                        severity="high",
                        confidence=0.82,
                        base_weight=10,
                        source_module="header_analyzer",
                        recommended_action="Inspect the raw From header and treat any embedded address as an impersonation indicator.",
                        dedupe_key="display-email",
                        evidence_json={
                            "header": "From",
                            "observed": from_name,
                            "observed_domain": from_root,
                            "embedded_address": embedded,
                            "expected": f"Display name consistent with {from_address}",
                            "reason": "Embedded email address domain differs from actual mailbox domain",
                            "reason_code": "embedded_email_mismatch",
                        },
                    )
                )
                break

    # Message-ID consistency.
    message_id = meta.get("message_id", "") or ""
    if message_id:
        match = re.search(r"<([^<>@\s]+)@([^<>\s]+)>", message_id)
        if not match:
            findings.append(
                make_finding(
                    rule_id="HDR_MESSAGE_ID_SUSPICIOUS",
                    category="header_anomaly",
                    title="Malformed Message-ID",
                    description=(
                        "The Message-ID header is present but does not follow the common <local@domain> format. This is a "
                        "low-confidence structural inconsistency sometimes produced by custom or automated sending tools."
                    ),
                    evidence=f"Message-ID: {truncate(message_id, 300)}",
                    severity="low",
                    confidence=0.5,
                    base_weight=4,
                    source_module="header_analyzer",
                    recommended_action="Check whether the Message-ID format is normal for the claimed sending infrastructure.",
                    dedupe_key="message-id",
                    evidence_json={
                        "header": "Message-ID",
                        "observed": message_id,
                        "expected": "<unique-id@sending-domain>",
                        "reason": "Message-ID does not contain a parseable <local@domain> identifier",
                        "reason_code": "malformed_message_id",
                    },
                )
            )
        else:
            mid_domain = match.group(2).strip(">").lower()
            mid_root = root_domain(mid_domain)
            if from_root and mid_root and mid_root != from_root:
                findings.append(
                    make_finding(
                        rule_id="HDR_MESSAGE_ID_SUSPICIOUS",
                        category="header_anomaly",
                        title="Message-ID Domain Differs From From Domain",
                        description=(
                            "The Message-ID was generated in a different registrable domain than the From mailbox. Bulk senders "
                            "and outsourced mail platforms can legitimately do this, so it is a low-weight indicator only."
                        ),
                        evidence=f"Message-ID domain: {mid_domain} (root {mid_root}) | From root domain: {from_root}",
                        severity="low",
                        confidence=0.5,
                        base_weight=4,
                        source_module="header_analyzer",
                        recommended_action="Confirm whether a third-party sending platform is authorized to send on behalf of the claimed domain.",
                        dedupe_key="message-id",
                        evidence_json={
                            "header": "Message-ID",
                            "observed": mid_domain,
                            "observed_domain": mid_root,
                            "expected": f"Message-ID domain aligned with {from_root}",
                            "reason": "Registrable domain of Message-ID differs from From",
                            "reference": from_root,
                            "reason_code": "domain_mismatch",
                        },
                    )
                )

    chain = parse_received_chain(parsed.received_headers)
    if not parsed.received_headers:
        findings.append(
            make_finding(
                rule_id="HDR_MISSING_RECEIVED",
                category="header_anomaly",
                title="No Received Headers Present",
                description=(
                    "The message contains no Received headers, so no transport path can be reconstructed from the artifact. "
                    "This is common for exported or synthetic files and is recorded as an informational observation, not a risk."
                ),
                evidence="No Received header was present in the uploaded message.",
                severity="informational",
                confidence=0.9,
                base_weight=0,
                source_module="header_analyzer",
                recommended_action="Obtain the message with original transport headers from the receiving mail system if routing analysis is required.",
                dedupe_key="received:missing",
                evidence_json={
                    "header": "Received",
                    "observed": "(none)",
                    "expected": "One or more Received headers from the transport path",
                    "reason_code": "missing_transport_trace",
                },
            )
        )
    else:
        parsed_times = [
            (
                item["observed"]["date_raw"],
                datetime.fromisoformat(item["inferred"]["timestamp_utc"].replace("Z", "+00:00")),
            )
            for item in chain
            if item["inferred"]["timestamp_utc"]
        ]
        for (older_raw, older_dt), (newer_raw, newer_dt) in zip(parsed_times, parsed_times[1:], strict=False):
            if older_dt > newer_dt + timedelta(hours=24):
                findings.append(
                    make_finding(
                        rule_id="HDR_RECEIVED_CHAIN_ANOMALY",
                        category="header_anomaly",
                        title="Received Chain Timestamps Are Out of Order",
                        description=(
                            "When Received headers are read in inferred chronological order (bottom-up), an older hop carries a "
                            "timestamp more than 24 hours later than the next hop. This may indicate reordered or altered headers, "
                            "or simply clock skew. It is a low-confidence routing anomaly."
                        ),
                        evidence=f"Older hop timestamp: {truncate(older_raw or '', 120)} | Next hop timestamp: {truncate(newer_raw or '', 120)}",
                        severity="low",
                        confidence=0.4,
                        base_weight=5,
                        source_module="header_analyzer",
                        recommended_action="Compare the Received chain with mail server logs; validate server clock synchronization before drawing conclusions.",
                        dedupe_key="received-chain-time",
                        evidence_json={
                            "header": "Received",
                            "observed": {"older_hop": older_raw, "next_hop": newer_raw},
                            "expected": "Non-decreasing timestamps from oldest to newest hop",
                            "reason": "Timestamp order is inconsistent by more than 24 hours",
                            "reason_code": "timestamp_order",
                        },
                    )
                )
                break

    public_ips = sorted({ip for item in chain for ip in item["observed"]["ip_addresses"] if is_public_ip(ip)})
    private_ips = sorted({ip for item in chain for ip in item["observed"]["ip_addresses"] if _is_non_public(ip)})

    return {
        "summary": {
            "from": from_address,
            "from_display_name": from_name,
            "from_domain": from_root,
            "reply_to": reply_address,
            "reply_to_domain": root_domain(reply_address.rsplit("@", 1)[-1]) if "@" in reply_address else "",
            "return_path": return_path,
            "return_path_domain": root_domain(return_path.strip("<>").rsplit("@", 1)[-1]) if "@" in return_path else "",
            "message_id_domain": (
                re.search(r"@([^<>\s]+)>", message_id).group(1).lower()
                if re.search(r"@([^<>\s]+)>", message_id)
                else ""
            ),
            "hop_count": len(parsed.received_headers),
            "public_ips_observed": public_ips,
            "non_public_ips_observed": private_ips,
        },
        "received_chain": chain,
        "findings": findings,
    }
