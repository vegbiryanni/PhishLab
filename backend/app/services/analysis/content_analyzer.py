"""Phishing content and social-engineering analyzer (deterministic baseline)."""

from __future__ import annotations

import re
from typing import Any

from app.services.analysis.content_patterns import CONTENT_RULES
from app.services.analysis.email_parser import ParsedEmail
from app.services.analysis.finding_utils import make_finding
from app.services.analysis.helpers import truncate

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])")
MAX_UNITS = 3000


def normalize_content(text: str) -> str:
    text = ZERO_WIDTH_RE.sub("", text or "")
    text = text.replace("\u00a0", " ").replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t\f\v]+", " ", line).strip() for line in text.split("\n")]
    return "\n".join(line for line in lines if line)


def split_units(text: str) -> list[str]:
    """Split text into sentence-like evidence units while keeping exact wording."""
    units: list[str] = []
    for line in text.split("\n"):
        for piece in SENTENCE_SPLIT_RE.split(line):
            cleaned = piece.strip()
            if cleaned:
                units.append(truncate(cleaned, 600))
            if len(units) >= MAX_UNITS:
                return units
    return units


def analyze_content(parsed: ParsedEmail) -> dict[str, Any]:
    normalized = normalize_content(parsed.content_text)
    units = split_units(normalized)
    findings: list[dict[str, Any]] = []
    matched_rules: list[dict[str, Any]] = []

    for rule in CONTENT_RULES:
        for unit in units:
            matched_phrase = ""
            for pattern in rule["patterns"]:
                match = pattern.search(unit)
                if match:
                    matched_phrase = truncate(re.sub(r"\s+", " ", match.group(0)).strip(), 360)
                    break
            if not matched_phrase:
                continue
            evidence = truncate(unit, 600)
            finding = make_finding(
                rule_id=rule["rule_id"],
                category=rule["category"],
                title=rule["title"],
                description=rule["description"],
                evidence=evidence,
                severity=rule["severity"],
                confidence=rule["confidence"],
                base_weight=rule["weight"],
                source_module="content_analyzer",
                recommended_action=rule["action"],
                dedupe_key=rule["rule_id"].lower(),
                evidence_json={
                    "detection_category": rule["category"],
                    "matched_phrase": matched_phrase,
                    "evidence_sentence": evidence,
                    "rule_id": rule["rule_id"],
                    "explanation": rule["explanation"],
                    "rule_description": rule["description"],
                    "analysis_method": "deterministic_regex_rule",
                    "zero_width_removed_for_matching": bool(ZERO_WIDTH_RE.search(parsed.content_text or "")),
                },
            )
            findings.append(finding)
            matched_rules.append(
                {
                    "rule_id": rule["rule_id"],
                    "title": rule["title"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "confidence": rule["confidence"],
                    "evidence": evidence,
                    "matched_phrase": matched_phrase,
                    "explanation": rule["explanation"],
                    "recommended_action": rule["action"],
                }
            )
            break

    excerpt = normalized[:12000]
    return {
        "findings": findings,
        "matched_rules": matched_rules,
        "summary": {
            "rules_triggered": len(matched_rules),
            "categories": sorted({m["category"] for m in matched_rules}),
            "analyseable_characters": len(normalized),
            "evidence_units": len(units),
            "plain_text_present": bool(parsed.plain_text.strip()),
            "html_text_present": bool(parsed.html_text.strip()),
        },
        "normalized_text_excerpt": excerpt,
        "analysis_note": (
            "Content detection uses deterministic, explainable rules. A rule match is a language indicator that must be "
            "read together with the quoted evidence and message context; it is not proof of phishing."
        ),
    }
