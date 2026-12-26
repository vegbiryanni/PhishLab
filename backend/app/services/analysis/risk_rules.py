"""Rule metadata and configurable weighting for the explainable risk engine."""

from __future__ import annotations

from typing import Any

SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"]
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}  # lower index == more severe

DEFAULT_SCORE_CAP = 100
DEFAULT_UNVERIFIED_AUTH_FACTOR = 0.5
DEFAULT_CONFIDENCE_FLOOR = 0.30

# rule_id: (default weight, default severity, category, human label, source module)
RULE_CATALOG: dict[str, dict[str, Any]] = {
    # Header / sender identity
    "HDR_FROM_REPLY_TO_MISMATCH": {
        "weight": 12,
        "severity": "high",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "From/Reply-To domain mismatch",
    },
    "HDR_RETURN_PATH_MISMATCH": {
        "weight": 8,
        "severity": "medium",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "Return-Path/From domain mismatch",
    },
    "HDR_DISPLAY_NAME_IMPERSONATION": {
        "weight": 12,
        "severity": "high",
        "category": "brand_impersonation",
        "module": "header_analyzer",
        "label": "Display name impersonates a brand",
    },
    "HDR_DISPLAY_NAME_EMAIL_MISMATCH": {
        "weight": 10,
        "severity": "high",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "Display name embeds a different email address",
    },
    "HDR_MESSAGE_ID_SUSPICIOUS": {
        "weight": 4,
        "severity": "low",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "Message-ID domain inconsistency or malformed Message-ID",
    },
    "HDR_RECEIVED_CHAIN_ANOMALY": {
        "weight": 5,
        "severity": "low",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "Received chain timestamp anomaly",
    },
    "HDR_MISSING_FROM": {
        "weight": 0,
        "severity": "informational",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "Missing or unparseable From header",
    },
    "HDR_MISSING_RECEIVED": {
        "weight": 0,
        "severity": "informational",
        "category": "header_anomaly",
        "module": "header_analyzer",
        "label": "No Received headers present",
    },
    # Authentication header claims
    "AUTH_SPF_FAIL": {
        "weight": 8,
        "severity": "medium",
        "category": "authentication",
        "module": "authentication_analyzer",
        "label": "SPF failure reported in message headers",
    },
    "AUTH_SPF_SOFTFAIL": {
        "weight": 4,
        "severity": "low",
        "category": "authentication",
        "module": "authentication_analyzer",
        "label": "SPF softfail reported in message headers",
    },
    "AUTH_DKIM_FAIL": {
        "weight": 8,
        "severity": "medium",
        "category": "authentication",
        "module": "authentication_analyzer",
        "label": "DKIM failure reported in message headers",
    },
    "AUTH_DMARC_FAIL": {
        "weight": 10,
        "severity": "high",
        "category": "authentication",
        "module": "authentication_analyzer",
        "label": "DMARC failure reported in message headers",
    },
    "AUTH_NO_DATA": {
        "weight": 0,
        "severity": "informational",
        "category": "authentication",
        "module": "authentication_analyzer",
        "label": "No authentication results available",
    },
    # URL intelligence
    "URL_IP_BASED": {
        "weight": 12,
        "severity": "high",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "IP-based URL",
    },
    "URL_PUNYCODE": {
        "weight": 15,
        "severity": "high",
        "category": "url_obfuscation",
        "module": "url_analyzer",
        "label": "Punycode domain in URL",
    },
    "URL_HOMOGRAPH": {
        "weight": 12,
        "severity": "high",
        "category": "url_obfuscation",
        "module": "url_analyzer",
        "label": "Mixed-script homograph hostname",
    },
    "URL_SHORTENER": {
        "weight": 8,
        "severity": "medium",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "URL shortener",
    },
    "URL_MISLEADING_ANCHOR": {
        "weight": 10,
        "severity": "high",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Misleading or brand-impersonating anchor text",
    },
    "URL_CREDENTIALS_IN_AUTHORITY": {
        "weight": 10,
        "severity": "high",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Embedded credentials in URL authority",
    },
    "URL_UNUSUAL_PORT": {
        "weight": 7,
        "severity": "medium",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Unusual port in URL",
    },
    "URL_AMBIGUOUS_FORMAT": {
        "weight": 6,
        "severity": "medium",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Ambiguous URL authority formatting",
    },
    "URL_SUSPICIOUS_PARAMS": {
        "weight": 5,
        "severity": "medium",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Redirect or credential-oriented URL parameters",
    },
    "URL_ENCODED_CHARACTERS": {
        "weight": 4,
        "severity": "low",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Heavy or double URL encoding",
    },
    "URL_CREDENTIAL_PATH": {
        "weight": 4,
        "severity": "low",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Credential-themed path on a suspicious host",
    },
    "URL_EXCESSIVE_SUBDOMAINS": {
        "weight": 4,
        "severity": "low",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Excessive subdomain depth",
    },
    "URL_LONG": {
        "weight": 3,
        "severity": "low",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Excessively long URL",
    },
    "URL_INSECURE_HTTP": {
        "weight": 3,
        "severity": "low",
        "category": "suspicious_url",
        "module": "url_analyzer",
        "label": "Unencrypted HTTP URL",
    },
    # Domain intelligence
    "DOM_BRAND_IMPERSONATION": {
        "weight": 20,
        "severity": "high",
        "category": "brand_impersonation",
        "module": "domain_analyzer",
        "label": "Brand impersonation in domain",
    },
    "DOM_PUNYCODE": {
        "weight": 15,
        "severity": "high",
        "category": "url_obfuscation",
        "module": "domain_analyzer",
        "label": "Punycode domain (IDN)",
    },
    "DOM_SUSPICIOUS_TLD": {
        "weight": 4,
        "severity": "low",
        "category": "domain_anomaly",
        "module": "domain_analyzer",
        "label": "High-risk top-level domain",
    },
    "DOM_EXCESSIVE_HYPHENS": {
        "weight": 3,
        "severity": "low",
        "category": "domain_anomaly",
        "module": "domain_analyzer",
        "label": "Excessive hyphens in domain",
    },
    # Attachment analysis
    "ATT_EXECUTABLE": {
        "weight": 25,
        "severity": "critical",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Executable attachment",
    },
    "ATT_SCRIPT": {
        "weight": 15,
        "severity": "high",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Script attachment",
    },
    "ATT_MACRO_ENABLED": {
        "weight": 18,
        "severity": "high",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Macro-enabled document",
    },
    "ATT_DOUBLE_EXTENSION": {
        "weight": 15,
        "severity": "high",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Double-extension attachment",
    },
    "ATT_ARCHIVE": {
        "weight": 6,
        "severity": "medium",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Archive attachment (not extracted)",
    },
    "ATT_PASSWORD_PROTECTED_ARCHIVE": {
        "weight": 12,
        "severity": "medium",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "Password-protected archive",
    },
    "ATT_HTML_ATTACHMENT": {
        "weight": 10,
        "severity": "medium",
        "category": "malicious_attachment",
        "module": "attachment_analyzer",
        "label": "HTML attachment",
    },
    "ATT_MIME_MISMATCH": {
        "weight": 15,
        "severity": "high",
        "category": "attachment_anomaly",
        "module": "attachment_analyzer",
        "label": "Declared MIME type does not match content",
    },
    "ATT_SIGNATURE_MISMATCH": {
        "weight": 12,
        "severity": "medium",
        "category": "attachment_anomaly",
        "module": "attachment_analyzer",
        "label": "File signature does not match extension",
    },
    "ATT_UNUSUAL_SIZE": {
        "weight": 3,
        "severity": "low",
        "category": "attachment_anomaly",
        "module": "attachment_analyzer",
        "label": "Unusually large attachment",
    },
    # Phishing content and social engineering
    "CONTENT_CREDENTIAL_HARVESTING": {
        "weight": 15,
        "severity": "high",
        "category": "credential_harvesting",
        "module": "content_analyzer",
        "label": "Credential harvesting language",
    },
    "CONTENT_URGENCY": {
        "weight": 5,
        "severity": "low",
        "category": "urgency",
        "module": "content_analyzer",
        "label": "Urgency pressure",
    },
    "CONTENT_ACCOUNT_THREAT": {
        "weight": 8,
        "severity": "medium",
        "category": "threats",
        "module": "content_analyzer",
        "label": "Account suspension threat",
    },
    "CONTENT_FAKE_SECURITY_ALERT": {
        "weight": 8,
        "severity": "medium",
        "category": "fake_security_alerts",
        "module": "content_analyzer",
        "label": "Fake security alert",
    },
    "CONTENT_IT_SUPPORT_IMPERSONATION": {
        "weight": 8,
        "severity": "medium",
        "category": "impersonation",
        "module": "content_analyzer",
        "label": "IT support impersonation",
    },
    "CONTENT_SENSITIVE_INFO_REQUEST": {
        "weight": 10,
        "severity": "high",
        "category": "sensitive_information",
        "module": "content_analyzer",
        "label": "Request for sensitive information",
    },
    "CONTENT_FINANCIAL_FRAUD": {
        "weight": 10,
        "severity": "high",
        "category": "financial_fraud",
        "module": "content_analyzer",
        "label": "Financial fraud language",
    },
    "CONTENT_PAYMENT_REDIRECTION": {
        "weight": 12,
        "severity": "high",
        "category": "payment_redirection",
        "module": "content_analyzer",
        "label": "Payment redirection attempt",
    },
    "CONTENT_BEC": {
        "weight": 15,
        "severity": "high",
        "category": "business_email_compromise",
        "module": "content_analyzer",
        "label": "Business Email Compromise indicators",
    },
    "CONTENT_SECRECY_REQUEST": {
        "weight": 10,
        "severity": "high",
        "category": "secrecy",
        "module": "content_analyzer",
        "label": "Unusual secrecy or confidentiality request",
    },
    "CONTENT_DELIVERY_SCAM": {
        "weight": 6,
        "severity": "medium",
        "category": "delivery_scam",
        "module": "content_analyzer",
        "label": "Fake delivery notification",
    },
    "CONTENT_PRIZE_SCAM": {
        "weight": 8,
        "severity": "medium",
        "category": "prize_scam",
        "module": "content_analyzer",
        "label": "Prize or reward scam",
    },
    "CONTENT_INVOICE_LURE": {
        "weight": 6,
        "severity": "medium",
        "category": "financial_fraud",
        "module": "content_analyzer",
        "label": "Invoice or receipt lure",
    },
    "CONTENT_ENABLE_MACROS": {
        "weight": 10,
        "severity": "high",
        "category": "social_engineering",
        "module": "content_analyzer",
        "label": "Instruction to enable macros or editing",
    },
    # Threat intelligence
    "TI_KNOWN_MALICIOUS_IOC": {
        "weight": 30,
        "severity": "critical",
        "category": "threat_intelligence",
        "module": "threat_intelligence",
        "label": "IOC assessed as malicious by configured intelligence",
    },
}

DEFAULT_CATEGORY_CAPS: dict[str, int] = {
    "header_anomaly": 20,
    "authentication": 14,
    "suspicious_url": 40,
    "url_obfuscation": 15,
    "brand_impersonation": 24,
    "domain_anomaly": 8,
    "malicious_attachment": 45,
    "attachment_anomaly": 25,
    "credential_harvesting": 15,
    "urgency": 5,
    "threats": 8,
    "fake_security_alerts": 8,
    "impersonation": 8,
    "sensitive_information": 10,
    "financial_fraud": 16,
    "payment_redirection": 12,
    "business_email_compromise": 15,
    "secrecy": 10,
    "delivery_scam": 6,
    "prize_scam": 8,
    "social_engineering": 10,
    "threat_intelligence": 30,
}

CATEGORY_LABELS: dict[str, str] = {
    "header_anomaly": "Header anomaly",
    "authentication": "Authentication",
    "suspicious_url": "Suspicious links",
    "url_obfuscation": "URL obfuscation",
    "brand_impersonation": "Brand impersonation",
    "domain_anomaly": "Suspicious domain",
    "malicious_attachment": "Malicious attachment",
    "attachment_anomaly": "Attachment anomaly",
    "credential_harvesting": "Credential harvesting",
    "urgency": "Urgency / social engineering",
    "threats": "Threats / social engineering",
    "fake_security_alerts": "Fake security alert",
    "impersonation": "Impersonation / social engineering",
    "sensitive_information": "Sensitive information request",
    "financial_fraud": "Financial fraud",
    "payment_redirection": "Payment redirection",
    "business_email_compromise": "Business Email Compromise",
    "secrecy": "Secrecy request / social engineering",
    "delivery_scam": "Delivery scam",
    "prize_scam": "Prize / reward scam",
    "social_engineering": "Social engineering",
    "threat_intelligence": "Threat intelligence",
}

# Categories surfaced as dashboard "threat categories".
DASHBOARD_CATEGORY_GROUPS = {
    "credential_harvesting": "Credential harvesting",
    "business_email_compromise": "Business Email Compromise",
    "brand_impersonation": "Brand impersonation",
    "malicious_attachment": "Malware delivery",
    "suspicious_url": "Suspicious links",
    "financial_fraud": "Financial fraud",
    "payment_redirection": "Financial fraud",
    "social_engineering": "Social engineering",
    "urgency": "Social engineering",
    "threats": "Social engineering",
    "impersonation": "Social engineering",
    "secrecy": "Social engineering",
    "delivery_scam": "Social engineering",
    "prize_scam": "Social engineering",
    "fake_security_alerts": "Social engineering",
    "sensitive_information": "Credential harvesting",
    "url_obfuscation": "Suspicious links",
    "attachment_anomaly": "Malware delivery",
    "domain_anomaly": "Suspicious links",
    "header_anomaly": "Spoofing indicators",
    "authentication": "Spoofing indicators",
    "threat_intelligence": "Threat intelligence",
}


def severity_from_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "informational"


def default_weights() -> dict[str, int]:
    return {rule_id: int(meta["weight"]) for rule_id, meta in RULE_CATALOG.items()}
