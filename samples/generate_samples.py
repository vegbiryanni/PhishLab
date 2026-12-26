"""Generate the synthetic PhishLab email corpus.

Every message here is synthetic and uses reserved domains / documentation
addresses where possible. Nothing is copied from real mail, no attachment is
executable, and all payloads are inert text.

Usage:
    python samples/generate_samples.py
"""

from __future__ import annotations

import json
import zipfile
from email.message import EmailMessage
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
EML_DIR = OUT_DIR / "eml"

FIXED_DATE = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)


def _base_message(sender: str, recipient: str, subject: str, *, date_index: int = 0, message_id: str | None = None) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = format_datetime(FIXED_DATE.replace(hour=9 + (date_index % 8), minute=(date_index * 7) % 60))
    msg["Message-ID"] = message_id or f"<synthetic-{date_index:02d}@phishlab.invalid>"
    msg["MIME-Version"] = "1.0"
    return msg


def _auth_headers(msg: EmailMessage, *, spf: str | None, dkim: str | None, dmarc: str | None, spf_from: str | None = None) -> None:
    if spf:
        msg["Received-SPF"] = f"{spf} client-ip=203.0.113.{10 + len(spf)}; envelope-from={spf_from or 'bounce@mail.invalid'}; helo=smtp.invalid"
    parts = []
    if dkim:
        parts.append(f"dkim={dkim}")
    if spf:
        parts.append(f"spf={spf}")
    if dmarc:
        parts.append(f"dmarc={dmarc}")
    if parts:
        msg["Authentication-Results"] = f"mx.phishlab.invalid; {'; '.join(parts)}"


def _received(msg: EmailMessage, *, from_host: str, by_host: str = "mx.phishlab.invalid", ip: str = "203.0.113.20") -> None:
    msg["Received"] = f"from {from_host} ({from_host} [{ip}]) by {by_host} with ESMTPS id synth-{ip.replace('.', '-')}; Tue, 01 Dec 2026 09:00:00 +0000"


def _exe_bytes() -> bytes:
    # Inert placeholder: starts with MZ and contains no runnable code.
    return b"MZ" + b"\x90" * 62 + b"This is an inert synthetic placeholder; nothing is executed.\r\n" + b"\x00" * 64


def build_messages() -> list[dict]:
    samples: list[dict] = []

    # 1. Legitimate-looking internal newsletter, fully authenticated
    msg = _base_message("PhishLab Team <newsletter@phishlab.example>", "analyst@phishlab.example", "Quarterly security awareness newsletter", date_index=0)
    _received(msg, from_host="mail.phishlab.example", ip="203.0.113.11")
    _auth_headers(msg, spf="pass", dkim="pass", dmarc="pass", spf_from="newsletter@phishlab.example")
    msg.set_content(
        "Hello team,\n\nThis quarter's awareness newsletter covers password hygiene and how to report suspicious "
        "messages using the PhishLab report button. No action is required.\n\nThank you,\nSecurity Awareness Team\n"
    )
    samples.append({"file": "01-legitimate-newsletter.eml", "title": "Legitimate newsletter", "message": msg, "expected": {"min_band": "informational", "max_band": "low", "must_include": []}})

    # 2. Legitimate invoice PDF
    msg = _base_message("Billing <billing@vendor.example>", "finance@phishlab.example", "Invoice INV-2041 for November services", date_index=1)
    _received(msg, from_host="mail.vendor.example", ip="203.0.113.12")
    _auth_headers(msg, spf="pass", dkim="pass", dmarc="pass", spf_from="billing@vendor.example")
    msg.set_content("Hello,\n\nPlease find attached invoice INV-2041 for November services, payable within 30 days as per contract.\n\nRegards,\nBilling\n")
    msg.add_attachment(b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n% synthetic inert invoice\n", maintype="application", subtype="pdf", filename="INV-2041.pdf")
    samples.append({"file": "02-invoice-pdf.eml", "title": "Normal invoice with PDF", "message": msg, "expected": {"min_band": "informational", "max_band": "low", "must_include": []}})

    # 3. Payroll update BEC
    msg = _base_message("CEO Office <ceo.office@corp-finance.example>", "hr@phishlab.example", "Urgent: update payroll direct deposit details", date_index=2)
    _received(msg, from_host="smtp.corp-finance.example", ip="203.0.113.30")
    _auth_headers(msg, spf="pass", dkim="none", dmarc="fail", spf_from="bounce@corp-finance.example")
    msg["Reply-To"] = "payroll.ops@secure-mailbox.example"
    msg.set_content(
        "Hi,\n\nI am in a meeting and need this handled urgently. Please update the direct deposit and payroll "
        "details for the account below before the end of day. Keep this confidential and do not discuss it with "
        "anyone else until it is completed. Wire transfer instructions will follow.\n\nSent from my phone\n"
    )
    samples.append({"file": "03-payroll-bec.eml", "title": "Payroll BEC with Reply-To mismatch", "message": msg, "expected": {"min_band": "high", "max_band": "critical", "must_include": ["HDR_FROM_REPLY_TO_MISMATCH", "CONTENT_BEC"]}})

    # 4. Microsoft credential phishing with IP URL
    msg = _base_message("Microsoft Account Team <security@microsofft-verify.example>", "user@phishlab.example", "Your Microsoft account password expires today", date_index=3)
    _received(msg, from_host="unknown-host.example", ip="198.51.100.44")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="security@microsofft-verify.example")
    msg.set_content("Your password expires today. Confirm your password and verify your account now: http://203.0.113.44/microsoft/login\n")
    msg.add_alternative(
        '<html><body><p>Your Microsoft account password expires today.</p>'
        '<p><a href="http://203.0.113.44/microsoft/login">Confirm your password to verify your account now</a></p></body></html>',
        subtype="html",
    )
    samples.append({"file": "04-microsoft-credential-phish.eml", "title": "Microsoft credential phishing", "message": msg, "expected": {"min_band": "high", "max_band": "critical", "must_include": ["AUTH_SPF_FAIL", "AUTH_DMARC_FAIL", "DOM_BRAND_IMPERSONATION", "URL_IP_BASED", "CONTENT_CREDENTIAL_HARVESTING"]}})

    # 5. PayPal suspension with punycode lookalike
    msg = _base_message("PayPal Service <service@paypal-secure.example>", "customer@phishlab.example", "Your PayPal account has been limited", date_index=4)
    _received(msg, from_host="mx.paypal-secure.example", ip="198.51.100.52")
    _auth_headers(msg, spf="softfail", dkim="fail", dmarc="fail", spf_from="service@paypal-secure.example")
    msg.set_content("We noticed unusual activity. Your PayPal account has been limited. Confirm your identity and billing information at https://xn--pypal-4ve.com/verify-account\n")
    msg.add_alternative(
        '<html><body><p>Your PayPal account has been limited.</p>'
        '<p><a href="https://xn--pypal-4ve.com/verify-account">Restore your account</a></p></body></html>',
        subtype="html",
    )
    samples.append({"file": "05-paypal-punycode-phish.eml", "title": "PayPal lookalike with punycode domain", "message": msg, "expected": {"min_band": "high", "max_band": "critical", "must_include": ["URL_PUNYCODE", "DOM_BRAND_IMPERSONATION", "AUTH_DMARC_FAIL"]}})

    # 6. Amazon gift card scam
    msg = _base_message("Amazon Rewards <rewards@amazon-promo.example>", "staff@phishlab.example", "Claim your $500 Amazon gift card today", date_index=5)
    _received(msg, from_host="mail.amazon-promo.example", ip="198.51.100.60")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="none", spf_from="rewards@amazon-promo.example")
    msg.set_content("Congratulations! You have been selected to receive a $500 Amazon gift card. Claim your prize now at https://amazon-promo.example/claim?token=abc123 before it expires today.\n")
    samples.append({"file": "06-amazon-gift-card.eml", "title": "Gift card / prize lure", "message": msg, "expected": {"min_band": "medium", "max_band": "high", "must_include": ["DOM_BRAND_IMPERSONATION", "AUTH_SPF_FAIL", "CONTENT_PRIZE_SCAM"]}})

    # 7. DHL delivery with shortener
    msg = _base_message("DHL Express <tracking@dhl-delivery-notice.example>", "shopper@phishlab.example", "DHL: your parcel delivery is on hold - action required", date_index=6)
    _received(msg, from_host="smtp.dhl-delivery-notice.example", ip="198.51.100.70")
    _auth_headers(msg, spf="softfail", dkim="none", dmarc="fail", spf_from="tracking@dhl-delivery-notice.example")
    msg.set_content("Your DHL parcel could not be delivered. A small redelivery fee is required within 24 hours. Reschedule here: https://bit.ly/3xSynthDHL\n")
    samples.append({"file": "07-dhl-shortener.eml", "title": "DHL delivery lure using URL shortener", "message": msg, "expected": {"min_band": "medium", "max_band": "high", "must_include": ["URL_SHORTENER", "DOM_BRAND_IMPERSONATION", "CONTENT_URGENCY"]}})

    # 8. DocuSign HTML attachment with deceptive link
    msg = _base_message("DocuSign <dse@docusign-secure.example>", "legal@phishlab.example", "Please review and sign: contract update", date_index=7)
    _received(msg, from_host="mta.docusign-secure.example", ip="198.51.100.80")
    _auth_headers(msg, spf="pass", dkim="fail", dmarc="fail", spf_from="dse@docusign-secure.example")
    msg.set_content("A document is waiting for your signature. Open the attached HTML file to review it.\n")
    msg.add_attachment(
        b'<html><body><h2>DocuSign</h2><p>Please sign in to view your document.</p>'
        b'<a href="https://docusign-secure.example/sign?session=1">https://www.docusign.com/documents</a></body></html>',
        maintype="text",
        subtype="html",
        filename="Secure_Document.html",
    )
    samples.append({"file": "08-docusign-html-attachment.eml", "title": "HTML attachment with branded lure", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["ATT_HTML_ATTACHMENT", "AUTH_DMARC_FAIL", "DOM_BRAND_IMPERSONATION"]}})

    # 9. Executable attachment
    msg = _base_message("Shipping Dept <shipping@parcel-tracking.example>", "ops@phishlab.example", "Shipping label required - download now", date_index=8)
    _received(msg, from_host="smtp.parcel-tracking.example", ip="198.51.100.90")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="shipping@parcel-tracking.example")
    msg.set_content("Your shipment is on hold. Download and run the attached tracking application immediately to confirm your delivery address or the parcel will be returned.\n")
    msg.add_attachment(_exe_bytes(), maintype="application", subtype="octet-stream", filename="shipping_label.exe")
    samples.append({"file": "09-executable-attachment.eml", "title": "Executable attachment", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["ATT_EXECUTABLE", "CONTENT_DELIVERY_SCAM", "CONTENT_URGENCY"]}})

    # 10. Double extension executable
    msg = _base_message("Accounts <accounts@invoice-portal.example>", "accounts@phishlab.example", "Overdue invoice copy attached", date_index=9)
    _received(msg, from_host="smtp.invoice-portal.example", ip="198.51.100.95")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="accounts@invoice-portal.example")
    msg["Reply-To"] = "accounts@invoice-portal.example"
    msg.set_content("Please see the attached invoice copy. Open it to view the outstanding balance.\n")
    msg.add_attachment(_exe_bytes(), maintype="application", subtype="pdf", filename="invoice_copy.pdf.exe")
    samples.append({"file": "10-double-extension.eml", "title": "Double-extension executable with MIME mismatch", "message": msg, "expected": {"min_band": "high", "max_band": "critical", "must_include": ["ATT_EXECUTABLE", "ATT_DOUBLE_EXTENSION", "ATT_MIME_MISMATCH"]}})

    # 11. Macro-enabled document
    msg = _base_message("HR Benefits <benefits@hr-portal.example>", "employee@phishlab.example", "Open enrollment bonus schedule (macro document)", date_index=10)
    _received(msg, from_host="smtp.hr-portal.example", ip="198.51.100.101")
    _auth_headers(msg, spf="pass", dkim="none", dmarc="fail", spf_from="benefits@hr-portal.example")
    msg.set_content("Attached is the bonus schedule. Please enable macros to display the table correctly.\n")
    msg.add_attachment(b"PK\x03\x04" + b"\x00" * 26 + b"[Content_Types].xml synthetic vbaProject.bin placeholder" + b"\x00" * 32, maintype="application", subtype="vnd.ms-word.document.macroEnabled.12", filename="bonus_schedule.docm")
    samples.append({"file": "11-macro-document.eml", "title": "Macro-enabled document request", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["CONTENT_ENABLE_MACROS"]}})

    # 12. Password-protected archive
    archive_path = OUT_DIR / "_tmp_protected.zip"
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("payment_details.txt")
        zf.writestr(info, "synthetic placeholder - password protected archive")
    protected_bytes = archive_path.read_bytes()
    archive_path.unlink(missing_ok=True)
    msg = _base_message("Finance Docs <docs@secure-finance.example>", "finance@phishlab.example", "Remittance advice - password protected", date_index=11)
    _received(msg, from_host="smtp.secure-finance.example", ip="198.51.100.110")
    _auth_headers(msg, spf="softfail", dkim="none", dmarc="fail", spf_from="docs@secure-finance.example")
    msg.set_content("The remittance advice is attached as a password protected archive. The password is in a separate message.\n")
    msg.add_attachment(protected_bytes, maintype="application", subtype="zip", filename="remittance.zip")
    samples.append({"file": "12-password-archive.eml", "title": "Archive attachment from finance lure", "message": msg, "expected": {"min_band": "informational", "max_band": "medium", "must_include": ["ATT_ARCHIVE", "AUTH_DMARC_FAIL"]}})

    # 13. HTML attachment credential form
    msg = _base_message("IT Service Desk <servicedesk@it-support.example>", "user@phishlab.example", "Mailbox storage full - re-validate your account", date_index=12)
    _received(msg, from_host="smtp.it-support.example", ip="198.51.100.120")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="servicedesk@it-support.example")
    msg.set_content("IT Support here: your mailbox has reached its storage quota, so open the attached form and confirm your password to re-validate your account.\n")
    msg.add_attachment(
        b'<html><body><h2>Outlook Web Access</h2><form action="http://203.0.113.77/login" method="post">'
        b'<input name="email" type="text"><input name="password" type="password"><button>Sign in</button></form></body></html>',
        maintype="text",
        subtype="html",
        filename="Mailbox_Validation.html",
    )
    samples.append({"file": "13-html-credential-form.eml", "title": "HTML attachment containing credential form", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["ATT_HTML_ATTACHMENT", "CONTENT_CREDENTIAL_HARVESTING", "CONTENT_IT_SUPPORT_IMPERSONATION"]}})

    # 14. Fake security alert
    msg = _base_message("Windows Defender <alert@security-scan.example>", "user@phishlab.example", "Security alert: 5 viruses detected on your device", date_index=13)
    _received(msg, from_host="smtp.security-scan.example", ip="198.51.100.130")
    _auth_headers(msg, spf="none", dkim="none", dmarc="none", spf_from="alert@security-scan.example")
    msg.set_content("Security alert: 5 viruses were detected on your device during a scan. Call our support line immediately or visit https://security-scan.example/clean?redirect=https://203.0.113.9/payload to remove them now.\n")
    samples.append({"file": "14-fake-security-alert.eml", "title": "Fake antivirus alert with redirect parameter", "message": msg, "expected": {"min_band": "low", "max_band": "high", "must_include": ["CONTENT_FAKE_SECURITY_ALERT", "URL_SUSPICIOUS_PARAMS"]}})

    # 15. IT support impersonation
    msg = _base_message("Helpdesk <helpdesk@it-portal.example>", "user@phishlab.example", "Action required: verify your account credentials", date_index=14)
    _received(msg, from_host="smtp.it-portal.example", ip="198.51.100.140")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="helpdesk@it-portal.example")
    msg["Reply-To"] = "helpdesk@it-portal.example"
    msg.set_content("This is the IT support team and we need you to confirm your username and password at https://it-portal.example/verify-account immediately, or your account will be suspended.\n")
    samples.append({"file": "15-it-support-impersonation.eml", "title": "IT support impersonation requesting credentials", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["CONTENT_IT_SUPPORT_IMPERSONATION", "CONTENT_CREDENTIAL_HARVESTING", "CONTENT_ACCOUNT_THREAT"]}})

    # 16. Wire transfer BEC with secrecy
    msg = _base_message("Managing Director <md@acme-holdings.example>", "controller@phishlab.example", "Confidential wire transfer today", date_index=15)
    _received(msg, from_host="smtp.acme-holdings.example", ip="198.51.100.150")
    _auth_headers(msg, spf="pass", dkim="none", dmarc="fail", spf_from="md@acme-holdings.example")
    msg["Reply-To"] = "md.private@acme-exec.example"
    msg.set_content("I need you to process an urgent wire transfer today for a confidential acquisition. Do not discuss this with anyone else in the office. Send the payment confirmation to me directly and keep this confidential.\n")
    samples.append({"file": "16-wire-transfer-bec.eml", "title": "Wire transfer BEC with secrecy request", "message": msg, "expected": {"min_band": "high", "max_band": "critical", "must_include": ["HDR_FROM_REPLY_TO_MISMATCH", "CONTENT_BEC", "CONTENT_SECRECY_REQUEST"]}})

    # 17. Campaign cluster A — shared URL and attachment, credential lure
    campaign_url = "https://login-verify.secure-portal.example/session/verify?id=7781"
    campaign_payload = b"%PDF-1.4\n% synthetic shared campaign attachment (inert)\n1 0 obj<</Type/Catalog>>endobj\n"
    for idx, (sender, subject) in enumerate(
        [
            ("Billing Notice <billing@secure-portal.example>", "Action required: confirm your billing details"),
            ("Account Services <accounts@secure-portal.example>", "Action required: confirm your account information"),
        ]
    ):
        msg = _base_message(sender, f"victim{idx}@phishlab.example", subject, date_index=16 + idx)
        _received(msg, from_host="smtp.secure-portal.example", ip="198.51.100.160")
        _auth_headers(msg, spf="softfail", dkim="none", dmarc="fail", spf_from="billing@secure-portal.example")
        msg.set_content(
            f"Your account requires immediate verification. Please confirm your password and billing details at {campaign_url} "
            "within 24 hours or your account will be suspended.\n"
        )
        msg.add_attachment(campaign_payload, maintype="application", subtype="pdf", filename="statement.pdf")
        samples.append({"file": f"17-campaign-cluster-{'ab'[idx]}.eml", "title": f"Campaign cluster sample {idx + 1}", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["CONTENT_CREDENTIAL_HARVESTING", "URL_CREDENTIAL_PATH"], "campaign_group": "cluster-a"}})

    # 18. Supporting campaign cluster B — same URL + similar subject
    msg = _base_message("Billing Notice <notice@secure-portal.example>", "victim2@phishlab.example", "Action required: confirm your billing details now", date_index=18)
    _received(msg, from_host="smtp.secure-portal.example", ip="198.51.100.161")
    _auth_headers(msg, spf="softfail", dkim="none", dmarc="fail", spf_from="billing@secure-portal.example")
    msg.set_content(
        f"Your account requires immediate verification. Please confirm your password and billing details at {campaign_url} "
        "within 24 hours or your account will be suspended.\n"
    )
    msg.add_attachment(campaign_payload, maintype="application", subtype="pdf", filename="statement.pdf")
    samples.append({"file": "18-campaign-cluster-b.eml", "title": "Campaign cluster sample 3", "message": msg, "expected": {"min_band": "medium", "max_band": "critical", "must_include": ["CONTENT_CREDENTIAL_HARVESTING", "URL_CREDENTIAL_PATH"], "campaign_group": "cluster-a"}})

    # 19. Lottery scam
    msg = _base_message("International Lottery <claims@lottery-winner.example>", "winner@phishlab.example", "You have won $1,000,000 - claim your prize", date_index=19)
    _received(msg, from_host="smtp.lottery-winner.example", ip="198.51.100.170")
    _auth_headers(msg, spf="none", dkim="none", dmarc="none", spf_from="claims@lottery-winner.example")
    msg.set_content("Congratulations! Your email address was selected in our international lottery. To claim your prize, send your full name, address and bank account details to claims@lottery-winner.example.\n")
    samples.append({"file": "19-lottery-scam.eml", "title": "Lottery advance-fee scam", "message": msg, "expected": {"min_band": "low", "max_band": "medium", "must_include": ["CONTENT_PRIZE_SCAM", "CONTENT_SENSITIVE_INFO_REQUEST"]}})

    # 20. Password-protected archive flagged explicitly (header clues in body + suspicious MIME)
    msg = _base_message("HR Payroll <payroll@payroll-secure.example>", "employee@phishlab.example", "Direct deposit form - password inside", date_index=20)
    _received(msg, from_host="smtp.payroll-secure.example", ip="198.51.100.180")
    _auth_headers(msg, spf="fail", dkim="none", dmarc="fail", spf_from="payroll@payroll-secure.example")
    msg.set_content("Attached is your updated direct deposit form inside a password-protected archive. The password is 'Payroll2026'. Verify your account by entering your online banking credentials.\n")
    msg.add_attachment(b"PK\x03\x04" + b"\x00" * 26 + b"synthetic archive placeholder", maintype="application", subtype="zip", filename="direct_deposit.zip")
    samples.append({"file": "20-payroll-archive.eml", "title": "Payroll archive with credential language", "message": msg, "expected": {"min_band": "low", "max_band": "high", "must_include": ["ATT_ARCHIVE", "CONTENT_CREDENTIAL_HARVESTING"]}})

    return samples


def main() -> None:
    EML_DIR.mkdir(parents=True, exist_ok=True)
    for old in EML_DIR.glob("*.eml"):
        old.unlink()
    samples = build_messages()
    manifest = []
    for sample in samples:
        path = EML_DIR / sample["file"]
        path.write_bytes(sample["message"].as_bytes())
        manifest.append(
            {
                "file": sample["file"],
                "title": sample["title"],
                "synthetic": True,
                "expected": sample["expected"],
            }
        )
    (OUT_DIR / "manifest.json").write_text(json.dumps({"description": "Synthetic phishing-analysis test corpus. All messages are fabricated for testing.", "count": len(manifest), "samples": manifest}, indent=2), encoding="utf-8")
    print(f"Wrote {len(manifest)} synthetic messages to {EML_DIR}")


if __name__ == "__main__":
    main()
