"""Investigation report generation: PDF, JSON, CSV (IOC) and STIX 2.1 bundle.

All exports derive from persisted analysis results and findings. Raw email
bodies are not embedded in reports beyond short evidence excerpts already stored
as findings; URL query secrets are redacted in exported indicators.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import NotFoundError
from app.core.time import isoformat_utc, utcnow
from app.models.indicator import Indicator, InvestigationIndicator
from app.models.investigation import AnalysisResult, AnalystNote, Attachment, Finding, Investigation
from app.models.report import Report
from app.models.user import ActivityLog
from app.services.analysis.helpers import redact_url, truncate
from app.services.serializers import (
    attachment_public,
    audit_public,
    campaign_brief,
    finding_public,
    investigation_summary,
    note_public,
)

REPORT_TYPES = {
    "pdf": {"extension": "pdf", "media_type": "application/pdf", "label": "PDF report"},
    "json": {"extension": "json", "media_type": "application/json", "label": "JSON report"},
    "csv": {"extension": "csv", "media_type": "text/csv", "label": "IOC CSV export"},
    "stix": {"extension": "json", "media_type": "application/stix+json", "label": "STIX 2.1 bundle"},
}

STIX_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://phishlab.local/stix")
HASH_STIX_NAMES = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}
STIX_PATTERN_BUILDERS = {
    "url": lambda v: f"[url:value = '{_stix_quote(v)}']",
    "domain": lambda v: f"[domain-name:value = '{_stix_quote(v)}']",
    "ipv4": lambda v: f"[ipv4-addr:value = '{_stix_quote(v)}']",
    "ipv6": lambda v: f"[ipv6-addr:value = '{_stix_quote(v)}']",
    "email": lambda v: f"[email-addr:value = '{_stix_quote(v)}']",
    "filename": lambda v: f"[file:name = '{_stix_quote(v)}']",
}


def _stix_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _result(db: Session, investigation_id: uuid.UUID, analysis_type: str) -> dict[str, Any]:
    row = db.execute(
        select(AnalysisResult).where(
            AnalysisResult.investigation_id == investigation_id, AnalysisResult.analysis_type == analysis_type
        )
    ).scalar_one_or_none()
    return row.results_json if row is not None and isinstance(row.results_json, dict) else {}


def build_evidence_package(db: Session, investigation: Investigation) -> dict[str, Any]:
    findings = (
        db.execute(
            select(Finding)
            .where(Finding.investigation_id == investigation.id)
            .order_by(Finding.risk_contribution.desc(), Finding.created_at.asc())
        )
        .scalars()
        .all()
    )
    attachments = (
        db.execute(
            select(Attachment)
            .where(Attachment.investigation_id == investigation.id)
            .order_by(Attachment.created_at.asc())
        )
        .scalars()
        .all()
    )
    notes = (
        db.execute(
            select(AnalystNote)
            .where(AnalystNote.investigation_id == investigation.id)
            .order_by(AnalystNote.created_at.asc())
        )
        .scalars()
        .all()
    )
    timeline = (
        db.execute(
            select(ActivityLog)
            .where(ActivityLog.investigation_id == investigation.id)
            .order_by(ActivityLog.created_at.desc())
            .limit(60)
        )
        .scalars()
        .all()
    )
    links = db.execute(
        select(InvestigationIndicator, Indicator)
        .join(Indicator, Indicator.id == InvestigationIndicator.indicator_id)
        .where(InvestigationIndicator.investigation_id == investigation.id)
        .order_by(Indicator.indicator_type.asc(), Indicator.occurrences.desc())
    ).all()
    indicators: list[dict[str, Any]] = []
    seen: set[uuid.UUID] = set()
    for _link, indicator in links:
        if indicator.id in seen:
            continue
        seen.add(indicator.id)
        value = (
            redact_url(indicator.indicator_value) if indicator.indicator_type == "url" else indicator.indicator_value
        )
        normalized = (
            redact_url(indicator.normalized_value) if indicator.indicator_type == "url" else indicator.normalized_value
        )
        indicators.append(
            {
                "id": str(indicator.id),
                "indicator_type": indicator.indicator_type,
                "value": truncate(value, 300),
                "normalized_value": normalized,
                "risk_level": indicator.risk_level,
                "enrichment_status": indicator.enrichment_status,
                "occurrences": indicator.occurrences,
                "first_seen": isoformat_utc(indicator.first_seen),
                "last_seen": isoformat_utc(indicator.last_seen),
                "sources": sorted({lk.source for lk, ind in links if ind.id == indicator.id}),
            }
        )

    campaign = None
    link = investigation.campaign_link
    if link is not None and link.campaign is not None:
        campaign = campaign_brief(link.campaign)
        if campaign:
            campaign["correlation_reason"] = link.correlation_reason
            campaign["link_confidence"] = link.confidence

    return {
        "investigation": investigation_summary(investigation),
        "risk": _result(db, investigation.id, "risk"),
        "findings": [finding_public(f) for f in findings],
        "authentication": _result(db, investigation.id, "authentication"),
        "urls": _result(db, investigation.id, "urls"),
        "domains": _result(db, investigation.id, "domains"),
        "attachments": {
            "summary": _result(db, investigation.id, "attachments").get("summary", {}),
            "items": [attachment_public(a) for a in attachments],
        },
        "content": {
            "summary": _result(db, investigation.id, "content").get("summary", {}),
            "matched_rules": _result(db, investigation.id, "content").get("matched_rules", []),
        },
        "indicators": indicators,
        "notes": [note_public(n) for n in notes],
        "timeline": [audit_public(entry) for entry in timeline],
        "campaign": campaign,
        "iocs_summary": _result(db, investigation.id, "iocs").get("summary", {}),
    }


# --------------------------------------------------------------------------- #
# JSON / CSV
# --------------------------------------------------------------------------- #
def render_json(package: dict[str, Any], generated_at: datetime) -> bytes:
    payload = {
        "report": {
            "title": f"PhishLab investigation report {package['investigation']['investigation_number']}",
            "generated_at": generated_at.isoformat().replace("+00:00", "Z"),
            "generator": f"{settings.app_name} {settings.app_version}",
            "schema": "phishlab.report.v1",
            "disclaimer": (
                "Findings are explainable indicators produced by PhishLab analyzers. Authentication results were "
                "parsed from untrusted message headers; no attachments were executed and no links were visited."
            ),
        },
        **package,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode("utf-8")


def render_csv(package: dict[str, Any]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "investigation_number",
            "indicator_type",
            "value",
            "risk_level",
            "enrichment_status",
            "occurrences",
            "first_seen",
            "last_seen",
            "sources",
        ]
    )
    number = package["investigation"]["investigation_number"]
    for item in package["indicators"]:
        writer.writerow(
            [
                number,
                item["indicator_type"],
                redact_url(item["value"]) if item["indicator_type"] == "url" else item["value"],
                item["risk_level"],
                item["enrichment_status"],
                item["occurrences"],
                item["first_seen"] or "",
                item["last_seen"] or "",
                ";".join(item.get("sources", [])),
            ]
        )
    return ("\ufeff" + buffer.getvalue()).encode("utf-8")


# --------------------------------------------------------------------------- #
# STIX 2.1
# --------------------------------------------------------------------------- #
def _stix_time(generated_at: datetime) -> str:
    return generated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def render_stix(package: dict[str, Any], generated_at: datetime) -> bytes:
    investigation = package["investigation"]
    now = _stix_time(generated_at)
    identity_id = f"identity--{uuid.uuid5(STIX_NAMESPACE, 'phishlab-identity')}"
    report_id = f"report--{uuid.uuid5(STIX_NAMESPACE, f'report:{investigation["id"]}:{now}')}"
    objects: list[dict[str, Any]] = []

    creator = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": settings.app_name,
        "identity_class": "system",
        "description": "Automated phishing analysis platform; indicator provenance is recorded as report based-on relationships.",
    }
    objects.append(creator)

    object_refs: list[str] = [identity_id]
    indicators_created: list[str] = []
    for item in package["indicators"]:
        indicator_type = item["indicator_type"]
        if indicator_type in HASH_STIX_NAMES:
            pattern = f"[file:hashes.'{HASH_STIX_NAMES[indicator_type]}' = '{_stix_quote(item['normalized_value'])}']"
        elif indicator_type in STIX_PATTERN_BUILDERS:
            pattern = STIX_PATTERN_BUILDERS[indicator_type](item["normalized_value"])
        else:
            continue
        stix_id = f"indicator--{uuid.uuid5(STIX_NAMESPACE, f'indicator:{investigation["id"]}:{indicator_type}:{item["normalized_value"]}')}"
        valid_from = item.get("first_seen") or now
        if valid_from.endswith("Z"):
            valid_from = valid_from[:-1] + "Z"
        indicator_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": f"{indicator_type}: {truncate(item['value'], 120)}",
            "description": (
                f"Observable extracted from email investigation {investigation['investigation_number']}. "
                f"PhishLab risk level: {item.get('risk_level', 'unknown')}."
            ),
            "indicator_types": ["malicious-activity"]
            if item.get("risk_level") in {"high", "critical"}
            else ["anomalous-activity"],
            "pattern": pattern,
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "valid_from": valid_from,
            "x_phishlab_risk_level": item.get("risk_level", "unknown"),
            "x_phishlab_enrichment_status": item.get("enrichment_status", "not_enriched"),
        }
        objects.append(indicator_obj)
        indicators_created.append(stix_id)
        object_refs.append(stix_id)

    risk = package.get("risk") or {}
    description_bits = [
        f"PhishLab analysis of email '{investigation.get('email_subject') or ''}' from "
        f"'{investigation.get('sender') or 'unknown sender'}'.",
        f"Risk score {investigation.get('risk_score', 0)} ({investigation.get('severity', 'informational')}).",
    ]
    if risk.get("notes"):
        description_bits.append("Scoring notes: " + " ".join(str(n) for n in risk["notes"][:3]))
    description_bits.append("Indicators are as extracted from the message and are not independently proven malicious.")
    report_obj = {
        "type": "report",
        "spec_version": "2.1",
        "id": report_id,
        "created": now,
        "modified": now,
        "created_by_ref": identity_id,
        "name": f"PhishLab investigation {investigation['investigation_number']}",
        "description": " ".join(description_bits)[:1200],
        "report_types": ["threat-report"],
        "published": now,
        "object_refs": object_refs,
        "external_references": [
            {
                "source_name": "phishlab-investigation",
                "external_id": investigation["investigation_number"],
                "description": "PhishLab investigation number",
            }
        ],
        "x_phishlab_risk_score": investigation.get("risk_score", 0),
        "x_phishlab_severity": investigation.get("severity", "informational"),
    }
    objects.append(report_obj)
    for stix_id in indicators_created:
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid5(STIX_NAMESPACE, f'rel:{report_id}:{stix_id}')}",
                "created": now,
                "modified": now,
                "created_by_ref": identity_id,
                "relationship_type": "based-on",
                "description": "The report's conclusions are based on this indicator extracted from the investigated message.",
                "source_ref": report_id,
                "target_ref": stix_id,
            }
        )

    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "spec_version": "2.1",
        "objects": objects,
    }
    return json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
_ASCII_MAP = {
    "\u2018": "'",
    "\u2019": "'",
    "\u201c": '"',
    "\u201d": '"',
    "\u2013": "-",
    "\u2014": "-",
    "\u2026": "...",
    "\u2022": "*",
    "\u2192": "->",
    "\u00a0": " ",
}


def _pdf_safe(value: Any) -> str:
    text = "" if value is None else str(value)
    for source_char, replacement in _ASCII_MAP.items():
        text = text.replace(source_char, replacement)
    text = "".join(ch if (32 <= ord(ch) < 127 or ch in "\n\t") else "?" for ch in text)
    return text


def render_pdf(package: dict[str, Any], generated_at: datetime) -> bytes:
    from app.services import pdf_render as pdf

    investigation = package["investigation"]
    risk = package.get("risk") or {}
    mm = pdf.MM
    styles = {
        "PLTitle": pdf.TITLE,
        "PLSub": pdf.SUBTITLE,
        "PLH1": pdf.HEADING,
        "PLH2": pdf.SUBHEADING,
        "PLBody": pdf.BODY,
        "PLSmall": pdf.SMALL,
        "PLCell": pdf.TABLE_CELL,
        "PLCellHead": pdf.TABLE_HEAD,
    }
    layout = pdf.PdfLayout(
        title=f"PhishLab Investigation {investigation['investigation_number']}",
        author="PhishLab",
        subject="Phishing investigation report",
        footer_left=f"PhishLab {settings.app_version} - Confidential - Internal use only",
        created_at=generated_at,
    )
    story: list[Any] = []

    def p(text: Any, style: str = "PLBody", limit: int | None = None) -> tuple[str, str, pdf.TextStyle]:
        value = _pdf_safe(text)
        if limit is not None and len(value) > limit:
            value = value[: limit - 3] + "..."
        return ("paragraph", value, styles[style])

    def table(
        rows: list[list[Any]], widths: list[float], *, head: bool = True
    ) -> tuple[str, list[list[str]], list[float], bool]:
        return ("table", [[_pdf_safe(cell) for cell in row] for row in rows], widths, head)

    def page_break() -> tuple[str]:
        return ("page_break",)

    def spacer(height: float) -> tuple[str, float]:
        return ("spacer", height)

    story.append(p("PhishLab Investigation Report", "PLTitle"))
    story.append(
        p(
            f"Investigation {investigation['investigation_number']} | Generated {generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
            "PLSub",
        )
    )

    overview = [
        ["Field", "Value"],
        ["Subject", truncate(investigation.get("email_subject") or "", 220)],
        ["From", f"{investigation.get('sender') or 'unknown'} ({investigation.get('sender_domain') or 'n/a'})"],
        ["Recipient", truncate(investigation.get("recipient") or "n/a", 200)],
        ["Reply-To", investigation.get("reply_to") or "not set"],
        ["Return-Path", investigation.get("return_path") or "not set"],
        [
            "Risk score",
            f"{investigation.get('risk_score', 0)} / 100 ({investigation.get('severity', 'informational')})",
        ],
        ["Risk confidence", f"{float(investigation.get('risk_confidence') or 0):.2f}"],
        ["Status / priority", f"{investigation.get('status', 'new')} / {investigation.get('priority', 'medium')}"],
        ["Campaign", (package.get("campaign") or {}).get("campaign_name") or "not grouped"],
        ["Received", investigation.get("created_at") or ""],
    ]
    story.append(p("1. Case overview", "PLH1"))
    story.append(table(overview, [36 * mm, 142 * mm]))

    story.append(p("2. Executive summary", "PLH1"))
    summary_bits = [
        f"PhishLab analysed the submitted email with deterministic static analyzers and produced a risk score of "
        f"{investigation.get('risk_score', 0)} ({investigation.get('severity', 'informational')}) across "
        f"{len(package.get('findings', []))} finding(s).",
    ]
    if risk.get("score_cap") and risk.get("cap_applied"):
        summary_bits.append(
            "The weighted raw total exceeded the configured score cap and contributions were scaled proportionally."
        )
    summary_bits.append(
        f"Extracted artifacts: {len(package.get('indicators') or [])} indicator(s), "
        f"{(package.get('urls') or {}).get('summary', {}).get('total_urls', 0)} URL(s), "
        f"{(package.get('attachments') or {}).get('summary', {}).get('total_attachments', 0)} attachment(s)."
    )
    if package.get("campaign"):
        summary_bits.append(
            f"The investigation is grouped in potential campaign {package['campaign'].get('campaign_number')} "
            f"({package['campaign'].get('campaign_name')}); this grouping is a correlation hypothesis, not attribution."
        )
    for note in risk.get("notes", [])[:3]:
        summary_bits.append(str(note))
    story.append(p(" ".join(summary_bits), "PLBody"))

    story.append(p("3. Risk assessment breakdown", "PLH1"))
    breakdown = risk.get("breakdown") or []
    if breakdown:
        rows = [["Rule", "Category", "Severity", "Conf.", "Contribution", "Note"]]
        for item in breakdown:
            rows.append(
                [
                    f"{item.get('rule_id', '')}: {item.get('title', '')}",
                    item.get("category", ""),
                    item.get("severity", ""),
                    f"{float(item.get('confidence', 0)):.2f}",
                    f"{item.get('contribution', 0)} pts",
                    item.get("note") or "",
                ]
            )
        story.append(table(rows, [52 * mm, 27 * mm, 16 * mm, 11 * mm, 18 * mm, 54 * mm]))
    else:
        story.append(p("No weighted findings contributed to the risk score.", "PLBody"))
    excluded = risk.get("excluded") or []
    if excluded:
        story.append(spacer(3))
        story.append(
            p(
                f"{len(excluded)} finding(s) carried no score (informational, below confidence floor, or de-duplicated). See the findings table for details.",
                "PLSmall",
            )
        )

    auth = package.get("authentication") or {}
    story.append(p("4. Authentication header claims (unverified)", "PLH1"))
    story.append(
        p(
            str(
                auth.get("trust_notice") or "Authentication results are unverified claims parsed from message headers."
            ),
            "PLSmall",
        )
    )
    auth_rows = [["Protocol", "Reported result", "Aligned with From", "Source", "Explanation"]]
    for protocol in ("spf", "dkim", "dmarc"):
        view = (auth.get("summary") or {}).get(protocol) or auth.get(protocol) or {}
        aligned = view.get("aligned_with_from")
        auth_rows.append(
            [
                protocol.upper(),
                str(view.get("result", "none")).upper(),
                "yes" if aligned is True else ("no" if aligned is False else "unknown"),
                view.get("source", "n/a"),
                truncate(view.get("explanation", ""), 200),
            ]
        )
    story.append(table(auth_rows, [16 * mm, 22 * mm, 22 * mm, 34 * mm, 84 * mm]))

    story.append(page_break())
    story.append(p("5. Findings", "PLH1"))
    findings = package.get("findings") or []
    if findings:
        rows = [["Rule / title", "Severity", "Score", "Evidence", "Recommended action"]]
        for finding in findings:
            rows.append(
                [
                    f"{finding.get('rule_id', '')}: {finding.get('title', '')}",
                    finding.get("severity", ""),
                    f"{finding.get('risk_contribution', 0)} pts"
                    + (f" ({finding.get('risk_note')})" if finding.get("risk_note") else ""),
                    truncate(finding.get("evidence", ""), 320),
                    truncate(finding.get("recommended_action", ""), 260),
                ]
            )
        story.append(table(rows, [42 * mm, 15 * mm, 22 * mm, 55 * mm, 44 * mm]))
    else:
        story.append(p("No findings were recorded.", "PLBody"))

    story.append(p("6. Social-engineering content analysis", "PLH1"))
    matched = (package.get("content") or {}).get("matched_rules") or []
    if matched:
        for item in matched[:12]:
            story.append(
                p(
                    f"{item.get('rule_id', '')} - {item.get('title', '')} (confidence {float(item.get('confidence', 0)):.2f}): "
                    f'"{truncate(item.get("evidence", ""), 400)}"',
                    "PLSmall",
                )
            )
    else:
        story.append(p("No social-engineering content rules matched.", "PLBody"))

    urls = (package.get("urls") or {}).get("urls") or []
    story.append(p("7. URL intelligence (static only; no links were visited)", "PLH1"))
    if urls:
        rows = [["Display URL", "Host", "Risk", "Score", "Notable indicators"]]
        for item in urls[:25]:
            rules = ", ".join(sorted({f.get("rule_id", "") for f in (item.get("findings") or [])})) or "none"
            rows.append(
                [
                    truncate(item.get("display_url") or item.get("normalized_url") or "", 280),
                    item.get("display_hostname") or item.get("hostname") or "",
                    item.get("risk_level", "unknown"),
                    str(item.get("risk_score", 0)),
                    rules,
                ]
            )
        story.append(table(rows, [72 * mm, 32 * mm, 15 * mm, 12 * mm, 47 * mm]))
    else:
        story.append(p("No URLs were extracted.", "PLBody"))

    domains = (package.get("domains") or {}).get("domains") or []
    story.append(p("8. Domain intelligence", "PLH1"))
    if domains:
        rows = [["Domain", "Root domain", "Risk", "Brand matches", "Sources"]]
        for item in domains[:25]:
            brands = ", ".join(m.get("matched_brand", "") for m in (item.get("brand_matches") or [])) or "none"
            rows.append(
                [
                    item.get("fqdn", ""),
                    item.get("root_domain", ""),
                    item.get("risk_level", "unknown"),
                    brands,
                    ", ".join(item.get("sources") or []),
                ]
            )
        story.append(table(rows, [55 * mm, 40 * mm, 17 * mm, 30 * mm, 36 * mm]))
    else:
        story.append(p("No domains were extracted.", "PLBody"))

    attachments = (package.get("attachments") or {}).get("items") or []
    story.append(p("9. Attachments (static metadata only; never executed)", "PLH1"))
    if attachments:
        rows = [["Filename", "Declared type", "Detected type", "Size", "Risk", "SHA-256"]]
        for item in attachments:
            rows.append(
                [
                    item.get("filename", ""),
                    item.get("mime_type", ""),
                    item.get("detected_file_type", ""),
                    str(item.get("file_size", 0)),
                    item.get("risk_level", "unknown"),
                    item.get("sha256", ""),
                ]
            )
        story.append(table(rows, [42 * mm, 28 * mm, 28 * mm, 15 * mm, 15 * mm, 50 * mm]))
    else:
        story.append(p("No attachments were present.", "PLBody"))

    indicators = package.get("indicators") or []
    story.append(p("10. Indicators of compromise", "PLH1"))
    if indicators:
        rows = [["Type", "Value (URL secrets redacted)", "Risk", "Enrichment", "Occurrences"]]
        for item in indicators[:60]:
            rows.append(
                [
                    item.get("indicator_type", ""),
                    truncate(item.get("value", ""), 340),
                    item.get("risk_level", "unknown"),
                    item.get("enrichment_status", "not_enriched"),
                    str(item.get("occurrences", 1)),
                ]
            )
        story.append(table(rows, [22 * mm, 112 * mm, 17 * mm, 20 * mm, 17 * mm]))
    else:
        story.append(p("No indicators were extracted.", "PLBody"))

    notes = package.get("notes") or []
    story.append(p("11. Analyst notes", "PLH1"))
    if notes:
        for note in notes[:30]:
            author = (note.get("author") or {}).get("username") or "analyst"
            story.append(
                p(f"[{note.get('created_at', '')}] {author}: {truncate(note.get('content', ''), 700)}", "PLSmall")
            )
    else:
        story.append(p("No analyst notes were recorded.", "PLBody"))

    story.append(p("12. Investigation timeline (most recent first)", "PLH1"))
    timeline = package.get("timeline") or []
    if timeline:
        for entry in timeline[:20]:
            actor = (entry.get("user") or {}).get("username") or "system"
            story.append(
                p(
                    f"[{entry.get('timestamp', '')}] {entry.get('action', '')} ({actor}): {truncate(entry.get('description', ''), 240)}",
                    "PLSmall",
                )
            )
    else:
        story.append(p("No timeline entries were recorded.", "PLBody"))

    story.append(p("13. Methodology and limitations", "PLH1"))
    for line in (
        "PhishLab performs static analysis of the uploaded message only. It never executes attachments, renders HTML, visits URLs, or opens archive contents.",
        "SPF, DKIM and DMARC values are claims parsed from message headers. They were not verified against DNS or gateway logs and are discounted in scoring.",
        "Brand impersonation, content language and URL heuristics are indicators that require analyst verification; they do not prove malicious intent.",
        "Threat-intelligence verdicts, when present, reflect third-party data at lookup time. Absence of a listing is not proof of safety.",
        "Campaign grouping is a conservative correlation hypothesis based on shared technical artifacts and is not attribution.",
    ):
        story.append(p(f"- {line}", "PLSmall"))

    for item in story:
        kind = item[0]
        if kind == "paragraph":
            layout.paragraph(item[1], item[2])
        elif kind == "table":
            layout.table(item[1], item[2], header=item[3])
        elif kind == "page_break":
            layout.page_break()
        elif kind == "spacer":
            layout.spacer(item[1])
    return layout.build()


def generate_reports_for_investigation(
    db: Session, investigation: Investigation, formats: list[str], *, user_id: uuid.UUID | None = None
) -> list[Report]:
    generated_at = utcnow()
    package = build_evidence_package(db, investigation)
    created: list[Report] = []
    from app.services.artifacts import get_storage

    storage = get_storage()
    for report_type in formats:
        if report_type not in REPORT_TYPES:
            continue
        meta = REPORT_TYPES[report_type]
        if report_type == "pdf":
            content = render_pdf(package, generated_at)
        elif report_type == "json":
            content = render_json(package, generated_at)
        elif report_type == "csv":
            content = render_csv(package)
        else:
            content = render_stix(package, generated_at)
        report_id = uuid.uuid4()
        reference = storage.save_report(report_id, content, meta["extension"])
        report = Report(
            id=report_id,
            investigation_id=investigation.id,
            report_type=report_type,
            storage_reference=reference,
            generated_by=user_id,
            metadata_json={
                "label": meta["label"],
                "format": report_type,
                "extension": meta["extension"],
                "media_type": meta["media_type"],
                "file_size": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "generated_at": isoformat_utc(generated_at),
                "investigation_number": investigation.investigation_number,
                "risk_score": investigation.risk_score,
                "severity": investigation.severity,
                "finding_count": len(package["findings"]),
                "indicator_count": len(package["indicators"]),
            },
        )
        db.add(report)
        db.flush()
        created.append(report)
    return created


def get_report_or_404(db: Session, report_id: uuid.UUID) -> Report:
    report = db.get(Report, report_id)
    if report is None:
        raise NotFoundError("Report not found.")
    return report
