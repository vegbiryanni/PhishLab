from __future__ import annotations

import json
from pathlib import Path

from app.services.analysis.attachment_analyzer import analyze_attachments, detect_file_type
from app.services.analysis.authentication_analyzer import analyze_authentication
from app.services.analysis.brand_detector import detect_brand_impersonation
from app.services.analysis.content_analyzer import analyze_content
from app.services.analysis.domain_analyzer import analyze_domains
from app.services.analysis.email_parser import parse_email
from app.services.analysis.header_analyzer import analyze_headers
from app.services.analysis.helpers import redact_url
from app.services.analysis.ioc_extractor import extract_iocs, indicator_public_value
from app.services.analysis.orchestrator import analyze_email_raw
from app.services.analysis.risk_engine import calculate_risk
from app.services.analysis.url_analyzer import analyze_urls

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "eml"


def _raw(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def _rules(findings: list[dict]) -> set[str]:
    return {finding["rule_id"] for finding in findings}


def test_brand_detector_official_domains_and_typosquats() -> None:
    assert detect_brand_impersonation("www.microsoft.com") == []
    assert detect_brand_impersonation("login.microsoftonline.com") == []
    assert detect_brand_impersonation("paypal.com") == []
    # Generic subdomain words must not be fuzzily matched against brand tokens.
    assert detect_brand_impersonation("mail.phishlab.example") == []

    matches = detect_brand_impersonation("microsofft-verify.example")
    assert [m.matched_brand for m in matches] == ["Microsoft"]
    assert "typosquatting" in matches[0].reason

    paypal = detect_brand_impersonation("xn--pypal-4ve.com")
    assert paypal and paypal[0].matched_brand == "PayPal"
    assert paypal[0].official_domain is False

    subdomain = detect_brand_impersonation("paypal.com.login-secure.com")
    assert subdomain and subdomain[0].matched_brand == "PayPal"
    assert "subdomain" in subdomain[0].reason


def test_header_and_authentication_claims_are_marked_unverified() -> None:
    parsed = parse_email(_raw("04-microsoft-credential-phish.eml"))
    auth = analyze_authentication(parsed)
    auth_findings = auth["findings"]
    assert {"AUTH_SPF_FAIL", "AUTH_DMARC_FAIL"} <= _rules(auth_findings)
    for finding in auth_findings:
        assert finding["evidence_json"]["verification_status"] == "unverified_header_claim"

    # Unverified header findings are weighted at half by the risk engine.
    assert calculate_risk(auth_findings)["breakdown"][0]["factor"] == 0.5

    headers = analyze_headers(parsed)
    assert "HDR_DISPLAY_NAME_IMPERSONATION" in _rules(headers["findings"])

    spoof = parse_email(_raw("03-payroll-bec.eml"))
    assert "HDR_FROM_REPLY_TO_MISMATCH" in _rules(analyze_headers(spoof)["findings"])


def test_url_analyzer_static_signals_and_redaction() -> None:
    raw = (
        b"From: Sender <sender@mail.example>\r\n"
        b"To: victim@phishlab.example\r\n"
        b"Subject: Static URL test\r\n"
        b"Message-ID: <url-test@mail.example>\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b'<html><body>'
        b'<a href="http://203.0.113.44/login/verify?redirect=https://evil.example/next&token=SUPERSECRET">'
        b"https://www.paypal.com/signin</a> "
        b'<a href="https://bit.ly/3xSynth">tracking</a>'
        b"</body></html>"
    )
    parsed = parse_email(raw)
    result = analyze_urls(parsed)
    rules = _rules(result["findings"])
    assert {"URL_IP_BASED", "URL_INSECURE_HTTP", "URL_MISLEADING_ANCHOR", "URL_SHORTENER", "URL_SUSPICIOUS_PARAMS"} <= rules
    assert any(f["rule_id"] == "URL_IP_BASED" and f["evidence_json"]["is_public"] is False for f in result["findings"])

    # The full normalized URL is kept internally for hashing only; public records redact it.
    public_records = [{k: v for k, v in record.items() if k != "_normalized_full"} for record in result["urls"]]
    public_serialized = json.dumps({"urls": public_records, "findings": result["findings"]})
    assert "SUPERSECRET" not in public_serialized
    assert any(record["_normalized_full"].endswith("token=SUPERSECRET") for record in result["urls"])


def test_analysis_pipeline_redacts_sensitive_url_parts() -> None:
    raw = (
        b"From: Sender <sender@mail.example>\r\n"
        b"To: victim@phishlab.example\r\n"
        b"Subject: Credentials in URL\r\n"
        b"Message-ID: <cred-test@mail.example>\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Please sign in at https://alice:Hunter2Secret@login-portal.example/verify?token=TopSecretValue123 now.\r\n"
    )
    analysis = analyze_email_raw(raw)
    rules = _rules(analysis["findings"])
    assert "URL_CREDENTIALS_IN_AUTHORITY" in rules
    serialized = json.dumps({"urls": analysis["urls"], "findings": analysis["urls"]["findings"]}, default=str)
    assert "Hunter2Secret" not in serialized
    assert "TopSecretValue123" not in serialized
    secret_url_iocs = [item for item in analysis["iocs"]["indicators"] if item["indicator_type"] == "url"]
    assert secret_url_iocs
    assert all("Hunter2Secret" not in item["indicator_value"] for item in secret_url_iocs)
    redacted = redact_url("https://alice:Hunter2Secret@login-portal.example/verify?token=TopSecretValue123")
    assert "Hunter2Secret" not in redacted and "TopSecretValue123" not in redacted
    assert redacted == "https://***@login-portal.example/verify?token=[REDACTED]"
    assert redact_url(redacted) == redacted  # idempotent


def test_attachment_analyzer_flags_executable_and_double_extension() -> None:
    parsed = parse_email(_raw("10-double-extension.eml"))
    assert len(parsed.attachments) == 1
    attachment = parsed.attachments[0]
    assert attachment["filename"] == "invoice_copy.pdf.exe"
    result = analyze_attachments(parsed, len(_raw("10-double-extension.eml")))
    rules = _rules(result["findings"])
    assert {"ATT_EXECUTABLE", "ATT_DOUBLE_EXTENSION", "ATT_MIME_MISMATCH"} <= rules
    record = result["attachments"][0]
    assert record["risk_level"] in {"high", "critical"}
    assert record["analysis_note"].startswith("Static metadata inspection only")

    assert detect_file_type(b"%PDF-1.7\n...", "x.pdf")["detected_file_type"] == "pdf"
    assert detect_file_type(b"MZ\x90\x00", "x.exe")["detected_file_type"] == "pe_executable"


def test_html_attachment_is_flagged_not_rendered() -> None:
    paranoid = parse_email(_raw("13-html-credential-form.eml"))
    assert [a["filename"] for a in paranoid.attachments] == ["Mailbox_Validation.html"]
    result = analyze_attachments(paranoid, len(_raw("13-html-credential-form.eml")))
    rules = _rules(result["findings"])
    assert "ATT_HTML_ATTACHMENT" in rules
    stored = json.dumps(result)
    assert "<form" not in stored  # raw attachment HTML is summarised, not embedded


def test_content_analyzer_matches_social_engineering_rules() -> None:
    parsed = parse_email(_raw("15-it-support-impersonation.eml"))
    result = analyze_content(parsed)
    rules = _rules(result["findings"])
    assert {"CONTENT_CREDENTIAL_HARVESTING", "CONTENT_IT_SUPPORT_IMPERSONATION", "CONTENT_ACCOUNT_THREAT"} <= rules
    for finding in result["findings"]:
        assert finding["evidence_json"]["matched_phrase"]
        assert finding["evidence_json"]["analysis_method"] == "deterministic_regex_rule"


def test_domain_analyzer_and_ioc_extraction() -> None:
    parsed = parse_email(_raw("05-paypal-punycode-phish.eml"))
    analysis = analyze_email_raw(_raw("05-paypal-punycode-phish.eml"))
    assert "DOM_PUNYCODE" in _rules(analysis["domains"]["findings"])
    assert "DOM_BRAND_IMPERSONATION" in _rules(analysis["domains"]["findings"])
    direct = analyze_domains(parsed, analyze_headers(parsed), analyze_urls(parsed))
    assert "DOM_PUNYCODE" in _rules(direct["findings"])

    header = analyze_headers(parsed)
    urls = analyze_urls(parsed)
    attachments = analyze_attachments(parsed, len(_raw("05-paypal-punycode-phish.eml")))
    iocs = extract_iocs(parsed, header, urls, direct, attachments)
    types = {item["indicator_type"] for item in iocs["indicators"]}
    assert {"url", "domain", "ipv4"} <= types
    attachment_sample = analyze_email_raw(_raw("18-campaign-cluster-b.eml"))
    attachment_types = {item["indicator_type"] for item in attachment_sample["iocs"]["indicators"]}
    assert "sha256" in attachment_types
    sha_items = [i for i in attachment_sample["iocs"]["indicators"] if i["indicator_type"] == "sha256"]
    assert all(len(i["normalized_value"]) == 64 for i in sha_items)
    url_iocs = [item for item in iocs["indicators"] if item["indicator_type"] == "url"]
    assert url_iocs
    for item in url_iocs:
        # ``normalized_value`` is the canonical key hashed at persistence time;
        # ``indicator_value`` is the redacted display form.
        assert item["normalized_value"].startswith("https://")
        assert item["indicator_value"] == indicator_public_value("url", item["normalized_value"]) or item["indicator_value"].startswith("https://")
        assert "token=" not in item["indicator_value"]
        # Public display value must not expose query strings.
        assert "token=" not in item["indicator_value"]


def test_analyze_email_raw_returns_all_modules() -> None:
    output = analyze_email_raw(_raw("17-campaign-cluster-a.eml"))
    assert set(output) >= {
        "summary",
        "email",
        "headers",
        "authentication",
        "urls",
        "domains",
        "attachments",
        "content",
        "iocs",
        "findings",
        "risk",
    }
    assert output["risk"]["score"] > 0
    assert output["risk"]["severity"] in {"informational", "low", "medium", "high", "critical"}
    assert output["summary"]["subject"].startswith("Action required")
    # Internal full-URL fields are stripped from the module output returned to callers.
    assert all("_normalized_full" not in record for record in output["urls"]["urls"])
