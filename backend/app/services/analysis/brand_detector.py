"""Brand impersonation detection based on a configurable reference list.

All matches are advisory indicators. Similarity, reason and the official
reference domain are always returned so an analyst can judge the evidence.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.services.analysis.helpers import ascii_host, root_domain, split_host, unicode_host

BRANDS_PATH = Path(__file__).resolve().parents[2] / "data" / "brands.json"

_HOMOGLYPHS = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "9": "g",
        "@": "a",
        "$": "s",
        "!": "i",
        "|": "l",
    }
)

_PHISHING_SUFFIXES = (
    "secure",
    "security",
    "login",
    "signin",
    "verify",
    "verification",
    "support",
    "account",
    "accounts",
    "update",
    "service",
    "services",
    "online",
    "help",
    "helpdesk",
    "team",
    "billing",
    "official",
    "auth",
    "portal",
    "alert",
    "alerts",
    "protect",
    "recovery",
    "recover",
    "center",
    "care",
    "payment",
    "payments",
    "invoice",
    "cloud",
    "mail",
    "sso",
)


@dataclass
class BrandMatch:
    matched_brand: str
    candidate_domain: str
    root_domain: str
    similarity: float
    confidence: float
    reason: str
    reference_domain: str
    matched_token: str
    official_domain: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@lru_cache
def load_brand_reference() -> list[dict[str, Any]]:
    try:
        data = json.loads(BRANDS_PATH.read_text(encoding="utf-8"))
        return list(data.get("brands", []))
    except (OSError, ValueError):
        return []


def _normalize_confusable(value: str) -> str:
    value = unicodedata.normalize("NFKC", value).casefold()
    value = value.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    # Collapse lookalike sequences after translation.
    value = re.sub(r"[^a-z0-9]+", "", value)
    return value


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _official_roots(brand: dict[str, Any]) -> set[str]:
    return {root_domain(d) for d in brand.get("official_domains", []) if root_domain(d)}


def _candidate_tokens(host: str) -> tuple[list[tuple[str, str]], list[str], str, Any]:
    """Return (root tokens with location, subdomain tokens, sld, ext)."""
    ascii_value = ascii_host(host)
    ext = split_host(ascii_value)
    sld = (ext.domain or "").lower()
    root_tokens = [(token, "registrable domain") for token in re.split(r"[^a-z0-9]+", sld) if token]
    sub_tokens: list[str] = []
    if ext.subdomain:
        for label in ext.subdomain.split("."):
            sub_tokens.extend([token for token in re.split(r"[^a-z0-9]+", label) if token])
    return root_tokens, sub_tokens, sld, ext


def _match_token(
    original: str, normalized: str, brand_token: str, location: str, whole_label: str
) -> tuple[float, float, str] | None:
    """Try to match one token against a brand token. Returns (similarity, confidence, reason)."""
    if len(brand_token) < 3:
        return None
    if normalized == brand_token:
        if original == brand_token:
            conf = 0.95 if location == "registrable domain" else 0.82
            return (
                1.0,
                conf,
                f"Brand token '{brand_token}' appears in the {location} of a domain that is not an official {brand_token} domain.",
            )
        conf = 0.9 if location == "registrable domain" else 0.85
        return (
            1.0,
            conf,
            f"Character substitution in '{original}' normalizes to brand token '{brand_token}' inside the {location} (homoglyph/digit lookalike).",
        )

    # Embedded brand with common phishing suffix (e.g. 'microsoftsupport').
    if len(brand_token) >= 4 and location == "registrable domain":
        if normalized.startswith(brand_token) and normalized[len(brand_token) :] in _PHISHING_SUFFIXES:
            return (
                round(len(brand_token) / len(normalized), 2),
                0.82,
                f"Brand token '{brand_token}' is concatenated with a phishing lure word in '{original}'.",
            )

    # Typosquatting: small edit distance from the brand token. Only checked on
    # registrable-domain labels so ordinary words in subdomains (e.g. "mail")
    # are not mistaken for brand typos.
    if (
        location == "registrable domain"
        and len(brand_token) >= 5
        and len(normalized) >= 5
        and abs(len(normalized) - len(brand_token)) <= 2
    ):
        distance = levenshtein(normalized, brand_token)
        ratio = SequenceMatcher(None, normalized, brand_token).ratio()
        if 1 <= distance <= 2 and ratio >= 0.82:
            return (
                round(ratio, 2),
                0.9 if distance == 1 else 0.78,
                f"'{original}' is {distance} edit(s) from brand token '{brand_token}' (similarity {ratio:.2f}); possible typosquatting.",
            )
    return None


def detect_brand_impersonation(host: str) -> list[BrandMatch]:
    """Return plausible brand impersonation matches for a hostname.

    Legitimate domains listed in ``brands.json`` are never flagged. One best
    match per brand is returned.
    """
    host_ascii = ascii_host(host)
    if not host_ascii or "." not in host_ascii:
        return []
    root = root_domain(host_ascii)
    if not root:
        return []
    brands = load_brand_reference()
    root_tokens_raw, sub_tokens_raw, sld, ext = _candidate_tokens(host_ascii)
    # For IDN roots, also compare the decoded Unicode registrable-domain label.
    unicode_sld = unicode_host(sld)
    if "--" in unicode_sld:
        # Strip IDNA ACE prefix if it still remains after decoding.
        unicode_sld = unicode_sld.replace("xn--", "")
    unicode_norm = _normalize_confusable(unicode_sld)
    idna_decoded_tokens = (
        [(unicode_norm, "registrable domain")] if unicode_norm and unicode_norm != _normalize_confusable(sld) else []
    )

    root_norm_tokens = [(raw, _normalize_confusable(raw)) for raw, _ in root_tokens_raw]
    sub_norm_tokens = [(raw, _normalize_confusable(raw)) for raw in sub_tokens_raw]
    sub_label_strings = ext.subdomain.split(".") if ext.subdomain else []

    matches: dict[str, BrandMatch] = {}
    for brand in brands:
        name = brand.get("name", "")
        official = _official_roots(brand)
        if not name or not official:
            continue
        if root in official:
            continue
        # Domain equals an official domain string used as a subdomain, e.g. paypal.com.evil.net
        official_as_subdomain = None
        joined_sub = ".".join(sub_label_strings).lower()
        for off in official:
            if joined_sub == off or joined_sub.endswith("." + off) or f".{off}." in f".{joined_sub}.":
                official_as_subdomain = off
                break

        reference_domain = brand.get("official_domains", [""])[0]
        best: BrandMatch | None = None

        if official_as_subdomain:
            best = BrandMatch(
                matched_brand=name,
                candidate_domain=host_ascii,
                root_domain=root,
                similarity=0.95,
                confidence=0.88,
                reason=f"Official-looking domain '{official_as_subdomain}' appears inside the subdomain of unrelated registrable domain '{root}'.",
                reference_domain=f"https://{official_as_subdomain}",
                matched_token=official_as_subdomain,
            )

        brand_tokens = {_normalize_confusable(t) for t in brand.get("tokens", []) if len(_normalize_confusable(t)) >= 3}
        # Always include the normalized brand name itself as a token.
        brand_tokens.add(_normalize_confusable(name))
        brand_tokens.discard("")

        token_candidates: list[tuple[str, str, str]] = []
        for raw, norm in root_norm_tokens:
            token_candidates.append((raw, norm, "registrable domain"))
        for norm, location in idna_decoded_tokens:
            token_candidates.append((unicode_sld, norm, location))
        for raw, norm in sub_norm_tokens:
            token_candidates.append((raw, norm, "subdomain"))

        for raw, norm, location in token_candidates:
            for btoken in brand_tokens:
                result = _match_token(raw, norm, btoken, location, sld)
                if not result:
                    continue
                similarity, confidence, reason = result
                candidate = BrandMatch(
                    matched_brand=name,
                    candidate_domain=host_ascii,
                    root_domain=root,
                    similarity=round(float(similarity), 2),
                    confidence=round(float(confidence), 2),
                    reason=reason,
                    reference_domain=f"https://{official and sorted(official)[0] or ''}",
                    matched_token=btoken,
                )
                if best is None or (candidate.confidence, candidate.similarity) > (best.confidence, best.similarity):
                    best = candidate

        if best:
            # Prefer a human friendly official URL from the reference list.
            best.reference_domain = f"https://{reference_domain}" if reference_domain else ""
            matches[name] = best

    return sorted(matches.values(), key=lambda m: (-m.confidence, -m.similarity, m.matched_brand))
