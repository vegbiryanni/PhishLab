"""Static URL intelligence. No URL is ever visited, resolved or fetched here."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.services.analysis.brand_detector import detect_brand_impersonation, load_brand_reference
from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.helpers import (
    ascii_host,
    is_public_ip,
    is_suspicious_tld,
    root_domain,
    split_host,
    truncate,
    unicode_host,
)
from app.services.analysis.risk_engine import calculate_risk

URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+")
SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "t.ly",
    "s.id",
    "v.gd",
    "bl.ink",
    "snip.ly",
    "tiny.cc",
    "urlz.fr",
    "clck.ru",
    "bit.do",
}
REDIRECT_PARAM_RE = re.compile(
    r"(?i)^(redirect|redirect_uri|redirect_url|url|next|continue|return|returnurl|return_url|goto|dest|destination|target|callback|callbackurl|forward|forwardurl|link|r|u)$"
)
SENSITIVE_PARAM_RE = re.compile(
    r"(?i)(pass|pwd|token|secret|key|auth|session|sig|signature|code|otp|pin|credential|email|login|user|account|ssn|card|cvv)"
)
CREDENTIAL_PATH_RE = re.compile(
    r"(?i)(login|log-in|signin|sign-in|verify|verification|account|secure|update|password|credential|unlock|confirm|billing|payment|wallet|recover|session|auth)"
)
PLAIN_DOMAIN_RE = re.compile(
    r"(?i)\b(?:https?://)?(?:www\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?:/[^\s]*)?"
)


def _trim_url(raw: str) -> str:
    value = raw.strip().strip("<>\"'").rstrip(".,;:!?")
    pairs = [("(", ")"), ("[", "]"), ("{", "}")]
    changed = True
    while changed and value:
        changed = False
        for opener, closer in pairs:
            while value.endswith(closer) and value.count(closer) > value.count(opener):
                value = value[:-1]
                changed = True
        if value.endswith(("'", '"')):
            value = value[:-1]
            changed = True
    return value


def _scripts_in_text(text: str) -> set[str]:
    scripts: set[str] = set()
    for ch in text:
        code = ord(ch)
        if 0x0400 <= code <= 0x052F:
            scripts.add("cyrillic")
        elif 0x0370 <= code <= 0x03FF:
            scripts.add("greek")
        elif 0x0041 <= code <= 0x024F or ch.isalpha():
            scripts.add("latin")
        elif ch.isdigit() or ch in "-.":
            continue
        elif ch.isalpha():
            scripts.add("other")
    return scripts


def _normalize_url(raw: str) -> dict[str, Any] | None:
    cleaned = _trim_url(raw)
    if not cleaned or len(cleaned) > 4096:
        return None
    scheme_inferred = False
    prepared = cleaned
    if prepared.lower().startswith("www."):
        prepared = "http://" + prepared
        scheme_inferred = True
    try:
        parts = urlsplit(prepared)
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    ambiguous = "\\" in prepared
    prepared_for_split = prepared.replace("\\", "/") if ambiguous else prepared
    try:
        parts = urlsplit(prepared_for_split)
    except ValueError:
        return None
    raw_host = (parts.hostname or "").strip().lower()
    if not raw_host:
        return None
    try:
        port = parts.port
    except ValueError:
        port = None
        ambiguous = True
    host = ascii_host(raw_host)
    if not host or any(ch.isspace() for ch in host):
        return None
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        ip_version = f"ipv{ip_obj.version}"
        is_ip_host = True
        canonical_host = str(ip_obj)
    except ValueError:
        ip_obj = None
        ip_version = ""
        is_ip_host = False
        canonical_host = host
    if is_ip_host and ":" in canonical_host:
        host_netloc = f"[{canonical_host}]"
    else:
        host_netloc = canonical_host
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        ambiguous = True
    if port is not None and not (scheme == "http" and port == 80) and not (scheme == "https" and port == 443):
        netloc_full = f"{host_netloc}:{port}"
    else:
        netloc_full = host_netloc
    path = parts.path or ""
    if "\\" in parts.path:
        ambiguous = True
    query_full = parts.query or ""
    fragment = parts.fragment or ""
    normalized_full = (
        urlunsplit((scheme, netloc_full, path, query_full, ""))
        if not (not path and not query_full and not fragment)
        else f"{scheme}://{netloc_full}"
    )
    display_host = unicode_host(canonical_host)
    netloc_display = f"[{display_host}]" if ":" in display_host else display_host
    if parts.username is not None or parts.password is not None:
        netloc_display = f"***@{netloc_display}"
    if port is not None and not (scheme == "http" and port == 80) and not (scheme == "https" and port == 443):
        netloc_display = f"{netloc_display}:{port}"
    params_display: list[dict[str, Any]] = []
    redacted_pairs: list[tuple[str, str]] = []
    for key, value in parse_qsl(query_full, keep_blank_values=True, max_num_fields=100):
        sensitive = bool(SENSITIVE_PARAM_RE.search(key))
        params_display.append(
            {
                "name": truncate(key, 120),
                "value": ("[REDACTED]" if sensitive and value else truncate(value, 240))
                if not sensitive
                else ("[REDACTED]" if value else ""),
                "redacted": sensitive and bool(value),
            }
        )
        redacted_pairs.append((key, "[REDACTED]" if sensitive and value else value))
    redacted_query = urlencode(redacted_pairs, safe="[][]", doseq=True)
    normalized_display = urlunsplit((scheme, netloc_display, path, redacted_query, ""))
    if not path and not redacted_query:
        normalized_display = f"{scheme}://{netloc_display}"
    if scheme_inferred:
        original_display = (
            re.sub(r"^http://", "", normalized_display, count=1) if cleaned.lower().startswith("www.") else cleaned
        )
    else:
        original_display = normalized_display
    return {
        "original_url": original_display,
        "normalized_url": normalized_display,
        "display_url": normalized_display,
        "normalized_full": normalized_full,
        "hostname": canonical_host,
        "display_hostname": display_host,
        "root_domain": root_domain(canonical_host) if not is_ip_host else "",
        "path": path or "/",
        "query_params": params_display[:50],
        "protocol": scheme,
        "scheme_inferred": scheme_inferred,
        "port": port if port is not None else (443 if scheme == "https" else 80),
        "port_explicit": port is not None
        and not (scheme == "http" and port == 80)
        and not (scheme == "https" and port == 443),
        "is_ip_based": is_ip_host,
        "ip_version": ip_version,
        "ambiguous_format": ambiguous,
        "fragment_present": bool(fragment),
        "parts": {"username_present": parts.username is not None or parts.password is not None},
    }


def extract_url_records(parsed: ParsedEmail) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    for link in parsed.html_links:
        href = (link.get("href") or "").strip()
        if href:
            candidates.append(
                {
                    "raw": href,
                    "anchor_text": link.get("text", ""),
                    "source": "html_link",
                    "tag": link.get("tag", "a"),
                    "attribute": link.get("attribute", "href"),
                }
            )
    for source_name, text in (
        ("plain_text", parsed.plain_text),
        ("html_text", parsed.html_text),
        ("html_raw", parsed.html_raw),
    ):
        if not text:
            continue
        for match in URL_RE.finditer(text):
            candidates.append(
                {"raw": match.group(0), "anchor_text": "", "source": source_name, "tag": "", "attribute": ""}
            )

    by_normalized: dict[str, dict[str, Any]] = {}
    for candidate in candidates:
        raw = candidate["raw"]
        info = _normalize_url(raw)
        if not info:
            continue
        key = info["normalized_full"]
        record = by_normalized.get(key)
        if record is None:
            record = {**info, "sources": [], "anchors": [], "raw_examples": []}
            by_normalized[key] = record
        if candidate["source"] not in record["sources"]:
            record["sources"].append(candidate["source"])
        if candidate["anchor_text"] and candidate["anchor_text"] not in [a["text"] for a in record["anchors"]]:
            record["anchors"].append(
                {
                    "text": truncate(candidate["anchor_text"], 300),
                    "tag": candidate["tag"],
                    "attribute": candidate["attribute"],
                }
            )
        if len(record["raw_examples"]) < 3 and raw not in record["raw_examples"]:
            record["raw_examples"].append(truncate(raw, 300))
        if len(by_normalized) >= 200:
            break
    return list(by_normalized.values())


def _record_findings(record: dict[str, Any], full_original: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    host = record["hostname"]
    root = record["root_domain"]
    scheme = record["protocol"]
    path = record["path"]
    normalized_display = record["normalized_url"]
    host_is_ip = record["is_ip_based"]

    def add(
        rule_id: str,
        category: str,
        title: str,
        description: str,
        evidence: str,
        severity: str,
        confidence: float,
        weight: int,
        action: str,
        dedupe_key: str,
        evidence_json: dict[str, Any],
        feature_key: str | None = None,
    ) -> None:
        findings.append(
            make_finding(
                rule_id=rule_id,
                category=category,
                title=title,
                description=description,
                evidence=evidence,
                severity=severity,
                confidence=confidence,
                base_weight=weight,
                source_module="url_analyzer",
                recommended_action=action,
                dedupe_key=dedupe_key,
                feature_key=feature_key,
                evidence_json={
                    "indicator_type": "url",
                    "candidate": normalized_display,
                    "hostname": host,
                    **evidence_json,
                },
            )
        )

    if host_is_ip:
        scope = "public" if is_public_ip(host) else "non-public/reserved"
        add(
            "URL_IP_BASED",
            "suspicious_url",
            "IP-Based URL",
            "The URL uses an IP address literal instead of a domain name. Legitimate services sometimes do this for diagnostics, but it is commonly used to bypass domain reputation and is an indicator requiring verification.",
            f"URL host '{host}' is an {record['ip_version']} address ({scope} address); URL: {normalized_display}",
            "high",
            0.88,
            12,
            "Inspect the destination host's reputation through approved channels. Do not browse the URL directly from an analyst workstation.",
            f"ip:{host}",
            {
                "host": host,
                "ip_version": record["ip_version"],
                "is_public": is_public_ip(host),
                "reason": "Host is an IP literal",
                "reason_code": "ip_literal",
            },
            feature_key=f"ip-host:{host}",
        )

    ext = split_host(host) if not host_is_ip else None
    labels = host.split(".") if not host_is_ip else []
    if any(label.lower().startswith("xn--") for label in labels):
        add(
            "URL_PUNYCODE",
            "url_obfuscation",
            "Punycode Hostname in URL",
            "At least one hostname label is Punycode (xn--). Internationalized domains are legitimate, but Punycode can visually imitate a brand or trusted domain. The decoded form is shown for comparison.",
            f"URL host '{host}' is Punycode; decoded Unicode form: '{unicode_host(host)}'.",
            "high",
            0.85,
            15,
            "Compare the decoded hostname with the brand it resembles and verify the domain through independent registration and DNS data.",
            f"host:{host}",
            {
                "host": host,
                "unicode_host": unicode_host(host),
                "reason": "Hostname contains Punycode label",
                "reason_code": "punycode",
            },
            feature_key=f"punycode:{root or host}",
        )
    scripts = _scripts_in_text(unicode_host(host)) if not host_is_ip else set()
    non_latin = scripts & {"cyrillic", "greek"}
    if len(non_latin) >= 1 and "latin" in scripts:
        add(
            "URL_HOMOGRAPH",
            "url_obfuscation",
            "Mixed-Script Hostname (Possible Homograph)",
            "The hostname mixes Latin characters with Cyrillic or Greek characters, which can make the URL visually resemble a different domain. Internationalized domains also use multiple scripts, so this is an indicator rather than proof.",
            f"Decoded hostname '{unicode_host(host)}' contains multiple scripts: {', '.join(sorted(scripts))}.",
            "high",
            0.8,
            12,
            "Compare the decoded hostname character-by-character with any brand it resembles and review the Punycode and registration records.",
            f"host:{host}",
            {
                "host": host,
                "unicode_host": unicode_host(host),
                "scripts": sorted(scripts),
                "reason": "Mixed-script hostname",
                "reason_code": "mixed_scripts",
            },
            feature_key=f"punycode:{root or host}",
        )

    shortener_key = root if root in SHORTENER_HOSTS else host
    if not host_is_ip and (host in SHORTENER_HOSTS or (root and root in SHORTENER_HOSTS)):
        add(
            "URL_SHORTENER",
            "suspicious_url",
            "URL Shortener Detected",
            "The URL uses a known link-shortening service, which hides the final destination. Shorteners are also used by legitimate marketing teams, so the actual landing page must be determined before judging intent.",
            f"URL host '{host}' is a known URL shortener; visible URL: {normalized_display}",
            "medium",
            0.9,
            8,
            "Resolve the short link only in an isolated, approved sandbox with egress filtering, or contact the sender through a verified channel.",
            f"shortener:{shortener_key}",
            {"host": host, "root_domain": root, "reason": "Known shortener hostname", "reason_code": "shortener"},
        )

    if scheme == "http":
        inferred_note = (
            " The scheme was inferred because the URL was written without one." if record["scheme_inferred"] else ""
        )
        add(
            "URL_INSECURE_HTTP",
            "suspicious_url",
            "HTTP URL Without Transport Encryption",
            "The URL uses unencrypted HTTP rather than HTTPS. This is a weak signal: many non-sensitive sites still use HTTP, but credentials or payment details submitted over HTTP could be intercepted.",
            f"URL scheme is 'http' for host '{host}'.{inferred_note}",
            "low",
            0.6 if record["scheme_inferred"] else 0.85,
            3,
            "If the link requests credentials or payment, treat the lack of HTTPS as a serious warning and verify the destination through another channel.",
            f"http:{root or host}",
            {
                "scheme": scheme,
                "scheme_inferred": record["scheme_inferred"],
                "reason": "Non-TLS scheme",
                "reason_code": "insecure_http",
            },
        )

    if record["parts"]["username_present"]:
        add(
            "URL_CREDENTIALS_IN_AUTHORITY",
            "suspicious_url",
            "Embedded Credentials in URL Authority",
            "The URL authority contains user information before the host (for example user:pass@host). Attackers use this to obscure the real destination host. Credentials are redacted from displayed evidence.",
            f"URL authority for host '{host}' contains embedded user information (redacted); visible URL: {normalized_display}",
            "high",
            0.9,
            10,
            "Treat the visible text before '@' as untrusted; the actual destination is the host after '@'. Block or sandbox the URL and verify the sender.",
            f"authority:{host}",
            {
                "host": host,
                "userinfo_present": True,
                "redacted": True,
                "reason": "Userinfo present in URL authority",
                "reason_code": "embedded_credentials",
            },
        )

    if record["port_explicit"] and record["port"] not in {80, 443}:
        add(
            "URL_UNUSUAL_PORT",
            "suspicious_url",
            "Unusual Network Port in URL",
            "The URL specifies a non-standard TCP port. This can indicate a service that is not using normal web infrastructure, though custom ports are also used in development and internal tools.",
            f"URL '{normalized_display}' explicitly uses port {record['port']} with scheme {scheme}.",
            "medium",
            0.78,
            7,
            "Check whether the destination is an expected service for this sender. Do not connect to the port directly; use approved sandbox infrastructure if needed.",
            f"port:{host}:{record['port']}",
            {"host": host, "port": record["port"], "reason": "Port is not 80 or 443", "reason_code": "unusual_port"},
        )

    if record["ambiguous_format"]:
        add(
            "URL_AMBIGUOUS_FORMAT",
            "suspicious_url",
            "Ambiguous URL Formatting",
            "The URL contains characters such as backslashes, multiple '@' signs or an invalid port that can cause different parsers to identify different destination hosts. This is a strong obfuscation indicator.",
            f"URL for canonical host '{host}' contains ambiguous authority formatting: {normalized_display}",
            "medium",
            0.75,
            6,
            "Do not open the URL. Compare how the mail client, browser and security gateway parse the host, and block the canonical host if no legitimate use is confirmed.",
            f"ambiguous:{host}",
            {
                "host": host,
                "reason": "Backslash, multiple @ or invalid port in URL authority",
                "reason_code": "ambiguous_format",
            },
        )

    full_len = len(record["normalized_full"])
    if full_len > 100:
        add(
            "URL_LONG",
            "suspicious_url",
            "Excessively Long URL",
            "The URL is longer than 100 characters. Long URLs are sometimes used to hide redirects or push the real destination out of view in a mail client; the length alone is a weak signal.",
            f"Normalized URL length is {full_len} characters (threshold 100); host: {host}",
            "low",
            0.8,
            3,
            "Inspect the host and path components rather than the full string, and verify the link destination without clicking it.",
            "url:long",
            {
                "host": host,
                "length": full_len,
                "threshold": 100,
                "reason": "URL length exceeds threshold",
                "reason_code": "long_url",
            },
        )

    if ext is not None and ext.subdomain:
        sub_labels = [label for label in ext.subdomain.split(".") if label]
        if len(sub_labels) > 3:
            add(
                "URL_EXCESSIVE_SUBDOMAINS",
                "suspicious_url",
                "Excessive Subdomain Depth",
                "The hostname has more than three subdomain labels beneath its registrable domain. Deep subdomain chains can be used to bury a brand or trusted word, though content delivery and SaaS platforms also use them.",
                f"Host '{host}' has {len(sub_labels)} subdomain labels beneath root '{root}': {ext.subdomain}",
                "low",
                0.65,
                4,
                "Identify the registrable domain and evaluate the subdomains as attacker-controlled labels.",
                f"subdomains:{root}",
                {
                    "host": host,
                    "root_domain": root,
                    "subdomain_labels": len(sub_labels),
                    "subdomain": ext.subdomain,
                    "reason": "More than three subdomain labels",
                    "reason_code": "excessive_subdomains",
                },
            )

    encoded_sequences = re.findall(r"%[0-9a-fA-F]{2}", record["normalized_full"])
    if len(encoded_sequences) >= 3 or "%25" in record["normalized_full"].lower():
        add(
            "URL_ENCODED_CHARACTERS",
            "suspicious_url",
            "Heavy or Double URL Encoding",
            "The URL contains several percent-encoded sequences or double-encoded data, which can hide characters from users and simple filters. Encoding is also normal in redirect and tracking URLs, so context matters.",
            f"URL for host '{host}' contains {len(encoded_sequences)} percent-encoded sequence(s){' including double encoding' if '%25' in record['normalized_full'].lower() else ''}.",
            "low",
            0.6,
            4,
            "Decode the URL layer by layer and check whether the decoded destination differs from the displayed destination.",
            "url:encoded",
            {
                "host": host,
                "encoded_sequence_count": len(encoded_sequences),
                "double_encoded": "%25" in record["normalized_full"].lower(),
                "reason": "Multiple or double-encoded characters",
                "reason_code": "encoded_characters",
            },
        )

    param_names = [param["name"] for param in record["query_params"]]
    redirect_params = [name for name in param_names if REDIRECT_PARAM_RE.match(name)]
    sensitive_params = [name for name in param_names if SENSITIVE_PARAM_RE.search(name)]
    if redirect_params or sensitive_params:
        embedded_destination = False
        for param in record["query_params"]:
            if (
                param["name"] in redirect_params
                and not param["redacted"]
                and re.match(r"(?i)^(https?:)?//", param["value"] or "")
            ):
                embedded_destination = True
        detail = []
        if redirect_params:
            detail.append(f"redirect-style parameter(s): {', '.join(redirect_params[:6])}")
        if sensitive_params:
            detail.append(f"sensitive/credential-oriented parameter name(s): {', '.join(sensitive_params[:6])}")
        if embedded_destination:
            detail.append("a parameter value contains an embedded destination URL")
        add(
            "URL_SUSPICIOUS_PARAMS",
            "suspicious_url",
            "Redirect or Credential-Oriented URL Parameters",
            "The URL query string contains parameters commonly used for open redirects, nested destinations or credential/session data. Values of sensitive parameters are redacted in PhishLab. Parameter names alone are only a moderate indicator.",
            f"URL '{normalized_display}' has {'; '.join(detail)}.",
            "medium",
            0.55,
            5,
            "Inspect parameter names and safely decode any nested destination. Confirm whether the parameter is expected for this sender or service.",
            f"params:{host}",
            {
                "host": host,
                "redirect_parameters": redirect_params[:10],
                "sensitive_parameter_names": sensitive_params[:10],
                "embedded_destination": embedded_destination,
                "values_redacted": True,
                "reason": "Redirect or sensitive query parameter names",
                "reason_code": "suspicious_params",
            },
        )

    path_keywords = sorted({match.group(1).lower() for match in CREDENTIAL_PATH_RE.finditer(path)})
    brand_matches = [] if host_is_ip else detect_brand_impersonation(host)
    host_suspicious = (
        host_is_ip
        or bool(brand_matches)
        or bool(non_latin)
        or any(label.startswith("xn--") for label in labels)
        or (not host_is_ip and is_suspicious_tld(host))
    )
    if path_keywords and (len(path_keywords) >= 2 or (len(path_keywords) >= 1 and host_suspicious)):
        add(
            "URL_CREDENTIAL_PATH",
            "suspicious_url",
            "Credential-Themed URL Path on a Suspicious Host",
            "The URL path contains account, login, payment or verification wording, and the host already has suspicious characteristics or the path combines several such terms. Legitimate login pages also use these words, so this is a low-confidence contextual indicator.",
            f"URL path '{truncate(path, 160)}' on host '{host}' contains credential/account keywords: {', '.join(path_keywords[:8])}.",
            "low",
            0.5,
            4,
            "Compare the full URL against the organization's known legitimate services and confirm the host's ownership before allowing access.",
            f"path:{host}",
            {
                "host": host,
                "path": truncate(path, 300),
                "path_keywords": path_keywords[:10],
                "reason": "Credential-themed path on suspicious host",
                "reason_code": "credential_path",
            },
        )

    anchor_finding_added = False
    for anchor in record["anchors"]:
        text = (anchor.get("text") or "").strip()
        if not text:
            continue
        shown_url_match = re.search(r"(?i)(?:https?://|www\.)[^\s<>\"']+", text)
        shown_domain_match = PLAIN_DOMAIN_RE.search(text)
        shown_host = ""
        shown_display = ""
        if shown_url_match:
            shown_display = _trim_url(shown_url_match.group(0))
            try:
                parts = urlsplit(
                    ("http://" + shown_display) if shown_display.lower().startswith("www.") else shown_display
                )
                shown_host = ascii_host(parts.hostname or "")
            except ValueError:
                shown_host = ""
        elif shown_domain_match and not host_is_ip:
            # Bare domain-like anchor text, e.g. "paypal.com" or "paypal.com/login".
            shown_display = shown_domain_match.group(0)
            shown_host = ascii_host(shown_domain_match.group(1))
        if shown_host and shown_host != host:
            actual_root = root or host
            shown_root = root_domain(shown_host) or shown_host
            if shown_root != actual_root:
                add(
                    "URL_MISLEADING_ANCHOR",
                    "suspicious_url",
                    "Anchor Text Displays a Different Destination",
                    "The visible link text shows one web destination while the underlying href targets another host. This mismatch is a classic credential-phishing technique, although URL rewriting gateways can legitimately produce similar differences.",
                    f"Anchor text displays '{truncate(shown_display, 200)}' (host {shown_host}) but the link targets host '{host}' ({normalized_display}).",
                    "high",
                    0.88,
                    10,
                    "Do not click the link. Compare the visible text with the real href host and verify the message through an independent channel.",
                    f"anchor-host:{host}",
                    {
                        "anchor_text": truncate(text, 300),
                        "shown_destination": shown_display,
                        "shown_host": shown_host,
                        "actual_host": host,
                        "reason": "Displayed destination differs from href host",
                        "reason_code": "anchor_host_mismatch",
                    },
                    feature_key=f"anchor:{host}",
                )
                anchor_finding_added = True
                break
        if brand_matches or not shown_host:
            for brand in load_brand_reference():
                name = brand.get("name", "")
                tokens = sorted({name, *brand.get("tokens", [])})
                hit = next(
                    (
                        token
                        for token in tokens
                        if len(token) >= 3 and re.search(rf"(?i)(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text)
                    ),
                    None,
                )
                if not hit:
                    continue
                official_roots = {root_domain(d) for d in brand.get("official_domains", []) if root_domain(d)}
                actual_root = root or host
                if hit.lower() in {
                    "login",
                    "verify",
                    "secure",
                    "account",
                    "update",
                    "support",
                    "billing",
                    "security",
                    "service",
                    "official",
                    "online",
                }:
                    # Generic words only matter when the href host itself looks like a brand.
                    continue
                if actual_root in official_roots:
                    continue
                add(
                    "URL_MISLEADING_ANCHOR",
                    "suspicious_url",
                    f"Anchor Text References {name} But Targets Another Host",
                    f"The link text mentions '{hit}' (associated with {name}), but the href targets host '{host}', whose registrable domain '{root or host}' is not an official {name} reference domain. Brand names in link text are a common impersonation lure but do not prove malice.",
                    f"Anchor text: '{truncate(text, 220)}' | Displayed destination: '{truncate(shown_display or text, 160)}' | Actual href host: '{host}' (root domain {root or host})",
                    "high",
                    0.82 if brand_matches else 0.72,
                    10,
                    f"Do not follow the link. Verify whether {name} actually sent the message and inspect the real href host '{host}'.",
                    f"anchor-brand:{host}:{name}",
                    {
                        "matched_brand": name,
                        "anchor_text": truncate(text, 300),
                        "shown_host": shown_host or None,
                        "actual_host": host,
                        "reference_domains": brand.get("official_domains", [])[:4],
                        "reason": "Brand name in anchor text does not match href domain",
                        "reason_code": "anchor_brand_mismatch",
                    },
                    feature_key=f"brand:{name}",
                )
                anchor_finding_added = True
                break
            if anchor_finding_added:
                break
    return findings


def _local_risk_level(score: int) -> str:
    if score >= 12:
        return "high"
    if score >= 6:
        return "medium"
    if score >= 1:
        return "low"
    return "unknown"


def analyze_urls(parsed: ParsedEmail) -> dict[str, Any]:
    records = extract_url_records(parsed)
    all_findings: list[dict[str, Any]] = []
    public_records: list[dict[str, Any]] = []
    for record in records:
        findings = _record_findings(record, record["normalized_full"])
        result = calculate_risk(findings)
        risk_score = result["score"]
        contributions = {b["ref"]: b["contribution"] for b in result["breakdown"]}
        for index, finding in enumerate(findings):
            finding["risk_contribution"] = contributions.get(str(index), 0)
        public = {
            "original_url": record["original_url"],
            "normalized_url": record["normalized_url"],
            "display_url": record["display_url"],
            "hostname": record["hostname"],
            "display_hostname": record["display_hostname"],
            "root_domain": record["root_domain"],
            "path": record["path"],
            "query_params": record["query_params"],
            "protocol": record["protocol"],
            "scheme_inferred": record["scheme_inferred"],
            "port": record["port"],
            "port_explicit": record["port_explicit"],
            "is_ip_based": record["is_ip_based"],
            "ip_version": record["ip_version"],
            "risk_score": risk_score,
            "risk_level": _local_risk_level(risk_score),
            "enrichment_status": "not_enriched",
            "brand_matches": [
                m.to_dict() for m in ([] if record["is_ip_based"] else detect_brand_impersonation(record["hostname"]))
            ],
            "anchors": record["anchors"][:5],
            "sources": record["sources"],
            "findings": findings,
            "_normalized_full": record["normalized_full"],
        }
        public_records.append(public)
        all_findings.extend(findings)
    by_rule: dict[str, int] = {}
    for finding in all_findings:
        by_rule[finding["rule_id"]] = by_rule.get(finding["rule_id"], 0) + 1
    return {
        "urls": public_records,
        "findings": all_findings,
        "summary": {
            "total_urls": len(public_records),
            "suspicious_urls": sum(1 for r in public_records if r["risk_level"] in {"medium", "high", "critical"}),
            "ip_based_urls": sum(1 for r in public_records if r["is_ip_based"]),
            "shortener_urls": sum(
                1 for r in public_records if any(f["rule_id"] == "URL_SHORTENER" for f in r["findings"])
            ),
            "by_rule": by_rule,
        },
    }
