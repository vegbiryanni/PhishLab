from __future__ import annotations

import ipaddress
import re
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit

import tldextract

# Use the bundled public suffix snapshot: analysis never needs network access.
_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


def ascii_host(host: str) -> str:
    host = (host or "").strip().strip("[]").rstrip(".").lower()
    if not host:
        return ""
    try:
        if any(ord(ch) > 127 for ch in host):
            return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return host
    return host


def unicode_host(host: str) -> str:
    labels = []
    for label in (host or "").strip(".").split("."):
        if label.lower().startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
            except (UnicodeError, ValueError):
                labels.append(label)
        else:
            labels.append(label)
    return ".".join(labels)


def split_host(host: str) -> tldextract.ExtractResult:
    value = ascii_host(host)
    ext = _TLD(value)
    if not ext.suffix and not is_ip(value):
        # Reserved / unknown single-label TLDs (for example .invalid, .test or
        # .example in a lab corpus) are not in the Public Suffix List, which
        # makes tldextract treat the last label as the domain. Fall back to a
        # plain last-two-labels split so subdomain and brand checks still work.
        labels = [label for label in value.split(".") if label]
        if len(labels) >= 2:
            return tldextract.ExtractResult(
                subdomain=".".join(labels[:-2]),
                domain=labels[-2],
                suffix=labels[-1],
                is_private=False,
            )
    return ext


def root_domain(host: str) -> str:
    ascii_value = ascii_host(host)
    if not ascii_value or is_ip(ascii_value):
        return ""
    ext = _TLD(ascii_value)
    if ext.registered_domain:
        return ext.registered_domain.lower()
    # Unknown suffix: keep hostname as root only when it has a dot.
    return ascii_value if "." in ascii_value else ""


def sld_label(host: str) -> str:
    ext = _TLD(ascii_host(host))
    if ext.domain:
        return ext.domain.lower()
    return ascii_value_label(host)


def ascii_value_label(host: str) -> str:
    ext = _TLD(ascii_host(host))
    return (ext.domain or ascii_host(host).split(".")[0]).lower()


def is_ip(value: str) -> bool:
    candidate = (value or "").strip().strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return False
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def ip_version(value: str) -> str:
    try:
        return "ipv4" if ipaddress.ip_address(value.strip().strip("[]")).version == 4 else "ipv6"
    except ValueError:
        return ""


def normalize_domain(value: str) -> str:
    """Return a lowercase ASCII/punycode FQDN, or an empty string when invalid."""
    value = (value or "").strip().strip(".").lower()
    if not value or len(value) > 253 or is_ip(value):
        return ""
    if any(ch.isspace() for ch in value):
        return ""
    ascii_value = ascii_host(value)
    if not ascii_value or "." not in ascii_value:
        return ""
    if not re.fullmatch(r"[a-z0-9.-]+", ascii_value) or ".." in ascii_value or ascii_value.startswith("-"):
        return ""
    labels = ascii_value.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return ""
    if re.fullmatch(r"[0-9.]+", ascii_value):
        return ""
    return ascii_value


def valid_email(value: str) -> bool:
    return bool(value and len(value) <= 320 and _EMAIL_RE.match(value))


def normalize_email(value: str) -> str:
    cleaned = _CONTROL_RE.sub("", value or "").strip().strip("<>").strip()
    if "@" not in cleaned:
        return ""
    local, domain = cleaned.rsplit("@", 1)
    domain = normalize_domain(domain)
    if not local or not domain:
        return ""
    return f"{local.lower()}@{domain}"


def normalize_handle(value: str) -> str:
    value = unicodedata.normalize("NFKC", value or "").lower()
    return _CONTROL_RE.sub("", value).strip()


def hostname_from_url(url: str) -> str:
    candidate = url.strip()
    if candidate.startswith("www."):
        candidate = "http://" + candidate
    try:
        host = urlsplit(candidate).hostname or ""
    except ValueError:
        return ""
    return ascii_host(host)


def sanitize_filename(name: str | None, fallback: str = "attachment.bin") -> str:
    candidate = unicodedata.normalize("NFKC", name or "")
    candidate = candidate.replace("\\", "/").split("/")[-1]
    candidate = _CONTROL_RE.sub("", candidate).strip().strip(".")
    candidate = re.sub(r"\s+", " ", candidate)
    if not candidate:
        return fallback
    return candidate[:255]


def redact_url(url: str) -> str:
    """Redact userinfo and common secret-bearing query values for display.

    Idempotent: already-redacted display URLs pass through unchanged.
    """
    from urllib.parse import parse_qsl, urlencode, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]
    if not parts.query:
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    sensitive = re.compile(r"(pass|pwd|token|secret|key|auth|session|sig|signature|code|otp|pin)", re.I)
    redacted = [
        (key, "[REDACTED]" if sensitive.search(key) else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit((parts.scheme, netloc, parts.path, urlencode(redacted, safe="[]"), parts.fragment))


def truncate(value: str, limit: int = 300) -> str:
    value = value or ""
    return value if len(value) <= limit else value[: limit - 1] + "…"


# TLDs frequently abused for low-cost phishing infrastructure. A match is only a weak signal.
SUSPICIOUS_TLDS = {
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
}


def is_suspicious_tld(host: str) -> bool:
    ext = split_host(host)
    return (ext.suffix or "").lower() in SUSPICIOUS_TLDS


def safe_file_component(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(value).name)
    return cleaned[:120] or "file"
