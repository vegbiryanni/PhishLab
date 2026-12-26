"""SPF / DKIM / DMARC analysis from message headers.

IMPORTANT: results in this module are claims found in headers included in the
uploaded message. They are not independent authentication verification. Every
result is labelled ``unverified_header_claim`` and the risk engine discounts
these findings accordingly.
"""

from __future__ import annotations

import re
from typing import Any

from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.helpers import root_domain, truncate

VERIFICATION_STATUS = "unverified_header_claim"
TRUST_NOTICE = (
    "SPF, DKIM and DMARC results below were parsed from headers inside the uploaded message. "
    "Headers supplied with an uploaded .eml file can be forged or incomplete. PhishLab has not "
    "independently verified these results against DNS or the receiving mail gateway."
)
METHOD_PATTERN = re.compile(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z]+)")
PROP_PATTERN = re.compile(r"(?i)([a-z][a-z0-9_.-]*)\s*=\s*([^\s;()]+)")
POLICY_PATTERN = re.compile(r"(?i)\bp\s*=\s*(none|quarantine|reject)\b")
KNOWN_RESULTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}

RESULT_EXPLANATIONS = {
    "pass": "The reported check passed: the claimed identity was authorized or the signature validated according to that check.",
    "fail": "The reported check failed: the message did not pass the claimed authorization or signature validation.",
    "softfail": "SPF reported a soft failure: the sending host is probably not authorized, but the result is not a definitive failure.",
    "neutral": "The check produced a neutral result; the domain owner made no assertion about this sender.",
    "none": "No result is available for this check in the message headers (or no authentication data was published for the domain).",
    "temperror": "A transient error prevented the check from completing; retrying later may produce a result.",
    "permerror": "A permanent error (for example, a malformed DNS record) prevented the check from completing.",
    "unknown": "The result value was missing or not recognized by PhishLab.",
}

RESULT_PRECEDENCE = ["pass", "fail", "temperror", "permerror", "softfail", "neutral", "none", "unknown"]


def normalize_result(value: str | None) -> str:
    if not value:
        return "unknown"
    result = value.strip().lower()
    if result == "hardfail":
        return "fail"
    return result if result in KNOWN_RESULTS else "unknown"


def _parse_auth_results_header(header: str) -> list[dict[str, Any]]:
    """Extract method=result plus method properties from one Authentication-Results header."""
    events: list[dict[str, Any]] = []
    matches = list(METHOD_PATTERN.finditer(header))
    for index, match in enumerate(matches):
        method = match.group(1).lower()
        result = normalize_result(match.group(2))
        segment_end = matches[index + 1].start() if index + 1 < len(matches) else len(header)
        segment = header[match.end() : segment_end]
        props: dict[str, str] = {}
        for prop in PROP_PATTERN.finditer(segment):
            key = prop.group(1).lower().strip("(")
            if key in {"p", "sp"}:
                continue
            props[key] = prop.group(2).strip('"')
        policy_match = POLICY_PATTERN.search(segment)
        reason_match = re.search(r"(?i)\breason\s*=\s*([^\s;()]+)", segment)
        events.append(
            {
                "method": method,
                "result": result,
                "props": props,
                "policy": policy_match.group(1).lower() if policy_match else None,
                "reason": reason_match.group(1) if reason_match else None,
                "raw": truncate(header, 600),
                "source": "Authentication-Results header",
            }
        )
    return events


def _parse_received_spf(header: str) -> dict[str, Any]:
    normalized = re.sub(r"\s+", " ", header).strip()
    first = re.match(r"(?i)^([a-z]+)", normalized)
    result = normalize_result(first.group(1) if first else "")
    identity_match = re.search(r"(?i)domain of\s+([^\s)]+)", normalized)
    identity = identity_match.group(1).strip(";") if identity_match else ""
    client_ip_match = re.search(r"(?i)client-ip\s*=\s*([0-9a-f:.]+)", normalized)
    return {
        "method": "spf",
        "result": result,
        "props": {"smtp.mailfrom": identity} if identity else {},
        "client_ip": client_ip_match.group(1) if client_ip_match else None,
        "raw": truncate(normalized, 600),
        "source": "Received-SPF header",
    }


def _pick_best(results: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not results:
        return None
    return sorted(
        results, key=lambda r: RESULT_PRECEDENCE.index(r["result"]) if r["result"] in RESULT_PRECEDENCE else 99
    )[0]


def _identity_domain(identity: str) -> str:
    if not identity:
        return ""
    candidate = identity.rsplit("@", 1)[-1] if "@" in identity else identity
    return root_domain(candidate)


def analyze_authentication(parsed: ParsedEmail) -> dict[str, Any]:
    from_meta = parsed.metadata.get("from", {})
    from_address = from_meta.get("address", "") if isinstance(from_meta, dict) else ""
    from_domain = root_domain(from_address.rsplit("@", 1)[-1]) if "@" in from_address else ""

    spf_events: list[dict[str, Any]] = []
    dkim_events: list[dict[str, Any]] = []
    dmarc_events: list[dict[str, Any]] = []
    for header in parsed.auth_results_headers:
        for event in _parse_auth_results_header(header):
            if event["method"] == "spf":
                spf_events.append(event)
            elif event["method"] == "dkim":
                dkim_events.append(event)
            elif event["method"] == "dmarc":
                dmarc_events.append(event)
    received_spf_events = [_parse_received_spf(h) for h in parsed.received_spf_headers]

    # SPF: prefer Authentication-Results, fall back to Received-SPF.
    spf_candidates = spf_events or received_spf_events
    spf_best = _pick_best(spf_candidates)
    spf_identity = ""
    spf_client_ip = None
    if spf_best:
        spf_identity = (
            spf_best["props"].get("smtp.mailfrom")
            or spf_best["props"].get("smtp.mail")
            or spf_best["props"].get("smtp.helo")
            or ""
        )
        spf_client_ip = spf_best.get("client_ip")
    spf_result = spf_best["result"] if spf_best else "none"
    spf_source = spf_best["source"] if spf_best else "No SPF result found"

    # DKIM: multiple signatures may be reported; a single pass is sufficient for "pass".
    dkim_best = _pick_best(dkim_events)
    dkim_by_header = parsed.dkim_signatures[0] if parsed.dkim_signatures else {}
    dkim_result = dkim_best["result"] if dkim_best else "none"
    dkim_domain = (dkim_best["props"].get("header.d") if dkim_best else "") or dkim_by_header.get("domain", "")
    dkim_selector = (dkim_best["props"].get("header.s") if dkim_best else "") or dkim_by_header.get("selector", "")
    dkim_identity = dkim_best["props"].get("header.i", "") if dkim_best else dkim_by_header.get("identity", "")
    dkim_source = (
        dkim_best["source"]
        if dkim_best
        else (
            "DKIM-Signature header present; no verification result reported"
            if dkim_by_header
            else "No DKIM result found"
        )
    )

    # DMARC.
    dmarc_best = _pick_best(dmarc_events)
    dmarc_result = dmarc_best["result"] if dmarc_best else "none"
    dmarc_from = dmarc_best["props"].get("header.from", "") if dmarc_best else ""
    dmarc_policy = (dmarc_best or {}).get("policy")
    dmarc_source = dmarc_best["source"] if dmarc_best else "No DMARC result found"

    spf_aligned = (_identity_domain(spf_identity) == from_domain) if (spf_identity and from_domain) else None
    dkim_aligned_values = [
        _identity_domain(event["props"].get("header.d", "")) == from_domain
        for event in dkim_events
        if event["props"].get("header.d") and from_domain
    ]
    if not dkim_aligned_values and dkim_domain and from_domain:
        dkim_aligned_values = [_identity_domain(dkim_domain) == from_domain]
    dkim_aligned = any(dkim_aligned_values) if dkim_aligned_values else None
    dmarc_aligned = (_identity_domain(dmarc_from) == from_domain) if (dmarc_from and from_domain) else None

    def view(
        protocol: str,
        result: str,
        source: str,
        evidence: str,
        identities: dict[str, Any],
        aligned: bool | None,
    ) -> dict[str, Any]:
        return {
            "protocol": protocol,
            "result": result,
            "source": source,
            "identity": identities,
            "aligned_with_from": aligned,
            "verification_status": VERIFICATION_STATUS,
            "explanation": RESULT_EXPLANATIONS.get(result, RESULT_EXPLANATIONS["unknown"]),
            "evidence": truncate(evidence, 700),
        }

    spf_view = view(
        "spf",
        spf_result,
        spf_source,
        spf_best["raw"] if spf_best else "No Authentication-Results (spf=...) or Received-SPF header was present.",
        {"mailfrom": spf_identity, "client_ip": spf_client_ip},
        spf_aligned,
    )
    dkim_view = view(
        "dkim",
        dkim_result,
        dkim_source,
        dkim_best["raw"]
        if dkim_best
        else (
            "DKIM-Signature header present, but no dkim= result was reported."
            if dkim_by_header
            else "No Authentication-Results (dkim=...) or DKIM-Signature header was present."
        ),
        {
            "domain": dkim_domain,
            "selector": dkim_selector,
            "identity": dkim_identity,
            "signature_present": bool(dkim_by_header),
        },
        dkim_aligned,
    )
    dmarc_view = view(
        "dmarc",
        dmarc_result,
        dmarc_source,
        dmarc_best["raw"] if dmarc_best else "No Authentication-Results (dmarc=...) header was present.",
        {"header_from": dmarc_from, "policy": dmarc_policy},
        dmarc_aligned,
    )

    findings: list[dict[str, Any]] = []
    findings.extend(_findings_for("spf", spf_view))
    findings.extend(_findings_for("dkim", dkim_view))
    findings.extend(_findings_for("dmarc", dmarc_view))
    if not findings:
        findings.append(
            make_finding(
                rule_id="AUTH_NO_DATA",
                category="authentication",
                title="No Authentication Results Available",
                description=(
                    "The message contains no usable SPF, DKIM or DMARC result claims. Missing authentication evidence is "
                    "common for saved or forwarded email and is informational rather than proof of spoofing."
                ),
                evidence="No Authentication-Results, Received-SPF or DKIM-Signature header with a reported result was present.",
                severity="informational",
                confidence=0.6,
                base_weight=0,
                source_module="authentication_analyzer",
                recommended_action="Inspect the original transport headers at the receiving mail gateway before drawing conclusions about authentication.",
                dedupe_key="auth:none",
                evidence_json={"verification_status": VERIFICATION_STATUS},
            )
        )

    return {
        "summary": {"spf": spf_view, "dkim": dkim_view, "dmarc": dmarc_view},
        "spf": spf_view,
        "dkim": dkim_view,
        "dmarc": dmarc_view,
        "dkim_signatures": parsed.dkim_signatures,
        "raw_claims": {
            "spf": [truncate(e["raw"], 500) for e in spf_candidates],
            "dkim": [truncate(e["raw"], 500) for e in dkim_events],
            "dmarc": [truncate(e["raw"], 500) for e in dmarc_events],
        },
        "trust_notice": TRUST_NOTICE,
        "verification_limitations": [
            "Results were read from headers included in the uploaded message.",
            "PhishLab did not query the sending IP, HELO identity or DKIM public key for this baseline analysis.",
            "Treat pass/fail values as claims to corroborate with gateway logs; they may be forged.",
        ],
        "findings": findings,
    }


def _findings_for(protocol: str, view: dict[str, Any]) -> list[dict[str, Any]]:
    result = view["result"]
    if protocol == "spf" and result == "fail":
        rule_id, weight, severity = "AUTH_SPF_FAIL", 8, "medium"
        title = "SPF Failure Claimed in Message Headers"
    elif protocol == "spf" and result == "softfail":
        rule_id, weight, severity = "AUTH_SPF_SOFTFAIL", 4, "low"
        title = "SPF Softfail Claimed in Message Headers"
    elif protocol == "dkim" and result == "fail":
        rule_id, weight, severity = "AUTH_DKIM_FAIL", 8, "medium"
        title = "DKIM Failure Claimed in Message Headers"
    elif protocol == "dmarc" and result == "fail":
        rule_id, weight, severity = "AUTH_DMARC_FAIL", 10, "high"
        title = "DMARC Failure Claimed in Message Headers"
    else:
        return []
    label = protocol.upper()
    return [
        make_finding(
            rule_id=rule_id,
            category="authentication",
            title=title,
            description=(
                f"A header in the uploaded message claims {label}={result}. This is an unverified header claim: an attacker "
                f"can add or alter {label} results in a saved message, and a missing result may reflect how the email was "
                "exported. PhishLab discounts this finding and does not treat it as proof of spoofing."
            ),
            evidence=f"Unverified header claim ({view['source']}): {view['evidence']}",
            severity=severity,
            confidence=0.45,
            base_weight=weight,
            source_module="authentication_analyzer",
            recommended_action=(
                f"Corroborate the {label} claim with receiving mail gateway logs. Independently validate {label} using the "
                "original transport headers, connecting IP and DNS records before escalating."
            ),
            dedupe_key=f"auth:{protocol}",
            evidence_json={
                "protocol": protocol,
                "result": result,
                "source": view["source"],
                "header": "Authentication-Results"
                if view["source"] == "Authentication-Results header"
                else "Received-SPF",
                "observed_result": result,
                "identity": view["identity"],
                "aligned_with_from": view["aligned_with_from"],
                "verification_status": VERIFICATION_STATUS,
                "raw_excerpt": view["evidence"],
            },
        )
    ]
