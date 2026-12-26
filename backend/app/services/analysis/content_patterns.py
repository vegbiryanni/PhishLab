"""Deterministic, explainable social-engineering content rules.

Each rule is intentionally readable and returns the exact sentence or phrase
that triggered it. The baseline engine needs no external AI service; an NLP
classifier can later be added as another source module without changing the
risk engine.
"""

from __future__ import annotations

import re
from typing import Any

from app.services.analysis.risk_rules import RULE_CATALOG


def _rule(
    rule_id: str,
    title: str,
    patterns: list[str],
    explanation: str,
    action: str,
    confidence: float,
    *,
    category: str | None = None,
    severity: str | None = None,
    weight: int | None = None,
    description: str | None = None,
) -> dict[str, Any]:
    catalog = RULE_CATALOG[rule_id]
    return {
        "rule_id": rule_id,
        "category": category or catalog["category"],
        "title": title,
        "severity": severity or catalog["severity"],
        "weight": weight if weight is not None else int(catalog["weight"]),
        "confidence": confidence,
        "description": description or explanation,
        "explanation": explanation,
        "action": action,
        "patterns": [re.compile(p, re.IGNORECASE) for p in patterns],
    }


CONTENT_RULES: list[dict[str, Any]] = [
    _rule(
        "CONTENT_CREDENTIAL_HARVESTING",
        "Credential Harvesting Language",
        [
            r"\b(confirm|verify|validate|update|re-?enter|restore|reactivate|unlock|enter|provide|submit)\b[^.\n]{0,70}\b(password|passcode|credentials?|login|log-in|pin|username|sign[- ]?in)\b",
            r"\b(password|credentials?|pin|login)\b[^.\n]{0,45}\b(restore|verify|confirm|reactivate|unlock|keep|maintain|avoid)\b[^.\n]{0,35}\b(access|account|email|mailbox|profile|service|suspension)\b",
            r"\b(log ?in|sign ?in|click here)\b[^.\n]{0,45}\b(to|and)\b[^.\n]{0,40}\b(verify|restore|confirm|update|secure|unlock|reactivate|validate)\b[^.\n]{0,35}\b(account|access|identity|profile|mailbox|password|credentials?)\b",
            r"\b(enter|provide|submit|send)\b[^.\n]{0,30}\b(your\s+)?(current\s+)?(password|login credentials|username and password|pin)\b",
        ],
        "The message asks the recipient to confirm, enter or submit authentication credentials, often under the pretext of restoring account access. Legitimate providers generally do not request passwords by email.",
        "Do not enter credentials from the email. Navigate to the service directly, verify the sender out-of-band, and reset credentials only through the official site if the recipient already responded.",
        confidence=0.8,
        description="Credential harvesting language: the message requests authentication secrets such as a password, PIN or sign-in details, typically framed as an account restoration or verification step.",
    ),
    _rule(
        "CONTENT_URGENCY",
        "Urgency Pressure",
        [
            r"\b(immediately|urgent|urgently|within 24 hours?|within 48 hours?|within 1 hour|right away|as soon as possible|act now|expires? (today|tonight|soon|within)|final (notice|warning)|last chance|time[- ]sensitive|prompt action|without delay|by end of day|today only)\b",
        ],
        "The message pressures the recipient to act within a short deadline. Urgency is a common social-engineering lever used to prevent verification through independent channels; legitimate operational notices can also be urgent.",
        "Slow down. Verify the request through a separate, trusted channel before taking any action, especially if money or credentials are involved.",
        confidence=0.65,
        description="Urgency pressure: time-limited wording ('immediately', 'within 24 hours', 'final notice') is used to rush the recipient into acting without verification.",
    ),
    _rule(
        "CONTENT_ACCOUNT_THREAT",
        "Account Suspension Threat",
        [
            r"\b(account|mailbox|profile|access|subscription|service|membership|store)\b[^.\n]{0,55}\b(will be|may be|has been|have been|is|was|are)\b[^.\n]{0,25}\b(suspended|terminated|disabled|locked|closed|deactivated|restricted|limited|deleted|blocked)\b",
            r"\b(suspend|terminate|disable|lock|close|deactivate|restrict|delete|block)\b[^.\n]{0,30}\b(account|mailbox|profile|access|subscription|service)\b[^.\n]{0,25}\b(unless|if|within|immediately|permanently)\b",
            r"\b(failure to|if you do not|unless you)\b[^.\n]{0,50}\b(verify|confirm|update|respond|act|comply)\b[^.\n]{0,40}\b(account|access|service|mailbox)\b[^.\n]{0,30}\b(suspended|terminated|closed|deleted|locked|disabled)\b",
        ],
        "The message threatens that an account, mailbox or service will be suspended, closed or restricted. This is a classic fear lever; real service notices rarely combine threats with credential or payment requests in an email.",
        "Check the account status by navigating directly to the official service. Do not use links or phone numbers from the message to resolve the claimed issue.",
        confidence=0.72,
        description="Account suspension threat: the sender warns that access will be disabled, suspended or terminated to pressure the recipient into complying.",
    ),
    _rule(
        "CONTENT_FAKE_SECURITY_ALERT",
        "Fake Security Alert",
        [
            r"\b(unusual|suspicious|unauthorized|unrecognized|unexpected)\b[^.\n]{0,35}\b(sign[- ]?in|login|log-in|activity|attempt|access|device|location)\b",
            r"\b(security alert|security notice|security warning|virus detected|malware detected|compromised device|device (is )?infected|data breach)\b",
            r"\b(if this wasn'?t you|if you did not (do this|request this|make this request|sign in)|if you didn'?t (do this|request this|sign in))\b",
        ],
        "The message claims that unusual sign-in activity, a virus, a breach or another security event was detected. Attackers imitate security alerts because they create fear and a plausible reason to click a link or open an attachment.",
        "Do not interact with links or attachments in the alert. Check device and account security from the official console or contact the IT/security team through a known channel.",
        confidence=0.65,
        description="Fake security alert: the message claims unusual sign-in activity, malware, a breach or a similar security incident to alarm the recipient.",
    ),
    _rule(
        "CONTENT_IT_SUPPORT_IMPERSONATION",
        "IT Support Impersonation",
        [
            r"(?=.*\b(it (department|support|helpdesk|help desk|team|service desk)|help ?desk|system administrator|technical support|tech support)\b)(?=.*\b(reset|verify|install|update|click|contact|call|provide|confirm|reply|downgrade|upgrade|patch|security update)\b).{0,400}",
            r"\b(it (department|support|helpdesk|team|service desk)|help ?desk|system administrator|technical support|tech support)\b[^.\n]{0,60}\b(has (detected|identified|noticed)|requires?|needs?|asks?|requests?|recommends?|will (never|not))\b",
        ],
        "The message presents itself as IT support, a helpdesk or a system administrator and asks the recipient to take an action. Attackers impersonate internal support teams to obtain credentials, install remote-access tools or deliver malware.",
        "Verify the request using the organization's published IT contact route, not the contact details in the message. Never install software or share credentials at the request of an unexpected support email.",
        confidence=0.65,
        description="IT support impersonation: the sender claims to be an internal IT team or helpdesk and directs the recipient to reset, install, update, call or confirm something.",
    ),
    _rule(
        "CONTENT_SENSITIVE_INFO_REQUEST",
        "Request for Sensitive Information",
        [
            r"\b(provide|send|share|confirm|reply with|reply to|submit|enter|update)\b[^.\n]{0,55}\b(date of birth|social security|ssn|national insurance|bank account|account number|routing number|credit card|card number|debit card|cvv|pin|passport|driver'?s license|one[- ]time (code|password|passcode)|otp|verification code|security code|mother'?s maiden)\b",
            r"\b(share|send|tell|provide|read( out)?|enter)\b[^.\n]{0,25}\b(one[- ]time (code|password|passcode)|otp|verification code|security code)\b",
        ],
        "The message asks the recipient to provide personal, financial or authentication data such as card details, bank account numbers, identity numbers or one-time codes. One-time codes are especially sensitive because they can bypass multi-factor authentication.",
        "Never send passwords, one-time codes, full card numbers or identity documents by email. Verify the request through an official channel and report suspected fraud to the security team.",
        confidence=0.72,
        description="Sensitive information request: the sender asks for identity data, card or bank details, or one-time codes / verification codes.",
    ),
    _rule(
        "CONTENT_FINANCIAL_FRAUD",
        "Financial Fraud Language",
        [
            r"\b(wire transfer|bank transfer|gift cards?|itunes cards?|steam cards?|bitcoin|cryptocurrency|usdt|western union|moneygram|zelle|cash app)\b",
            r"\b(claim|collect|receive|win|won|lottery|prize|inheritance|compensation|refund)\b[^.\n]{0,45}\b(money|cash|funds|payment|dollars|pounds|euros|usd|eur|gbp|bitcoin|transfer)\b",
        ],
        "The message references high-risk payment methods (wire transfers, gift cards, cryptocurrency, money-transfer services) or promises an unexpected payout. These methods are preferred by fraudsters because transfers are difficult to reverse.",
        "Do not send money, gift-card codes or cryptocurrency. Verify any payment request through an independently obtained phone number and follow the organization's dual-approval process.",
        confidence=0.68,
        description="Financial fraud language: the message invokes wire transfers, gift cards, cryptocurrency, money-transfer services or an unexpected payout/refund.",
    ),
    _rule(
        "CONTENT_PAYMENT_REDIRECTION",
        "Payment Redirection / Changed Bank Details",
        [
            r"\b(updated|new|changed|revised|corrected|alternative)\b[^.\n]{0,25}\b(bank|payment|remittance|wire|payroll|direct deposit)\b[^.\n]{0,45}\b(details|instructions|information|account|number|coordinates)\b",
            r"\b(remit|send|wire|transfer|deposit|route)\b[^.\n]{0,40}\b(funds|payment|money|amount|payroll|salary|invoice)\b[^.\n]{0,60}\b(new|updated|following|below|different|revised)\b[^.\n]{0,25}\b(account|details|instructions|bank)\b",
            r"\b(change|update|switch)\b[^.\n]{0,25}\b(bank|payment|wire|payroll|direct deposit)\b[^.\n]{0,25}\b(details|instructions|account|information)\b",
        ],
        "The message attempts to redirect a payment or payroll deposit to new or updated bank details. Invoice and payment-redirection fraud is a hallmark of Business Email Compromise and can cause direct financial loss.",
        "Do not change bank details based on email alone. Confirm the change by calling a previously known contact at the vendor or employee, and escalate to finance/security immediately.",
        confidence=0.74,
        description="Payment redirection: the sender claims bank, wire, remittance or payroll details have changed and directs payment to new or updated account information.",
    ),
    _rule(
        "CONTENT_BEC",
        "Business Email Compromise Indicators",
        [
            r"\b(are you (available|at your desk|in the office|free)|do you have a moment|quick favor|i need (a|your) favor|are you busy)\b",
            r"\b(process|handle|send|wire|transfer|purchase|buy|pay)\b[^.\n]{0,45}\b(payment|invoice|wire|transfer|gift cards?|vouchers|vendor|supplier|funds)\b[^.\n]{0,55}\b(discreet|confidential|urgent|today|quickly|asap|before (end of day|close of business)|off the books)\b",
            r"\b(send|provide|share)\b[^.\n]{0,35}\b(updated|new|revised)\b[^.\n]{0,25}\b(bank|payment|wire|payroll|account)\b[^.\n]{0,25}\b(details|information|instructions|number)\b",
            r"\b(handle|keep|treat)\b[^.\n]{0,25}\b(this|it|the (request|matter|transaction))\b[^.\n]{0,25}\b(discreet|confidential|private|quiet|between us|to yourself)\b",
        ],
        "The message uses patterns common in Business Email Compromise: a conversational approach from a supposedly senior or trusted person combined with a payment, purchase or bank-detail request, often with secrecy or time pressure. BEC emails usually contain no malware or links, so language and context are the main signals.",
        "Verify the request verbally using a known phone number. Follow callback and dual-approval controls for any payment or bank-detail change, and report the message to security.",
        confidence=0.68,
        description="Business Email Compromise indicators: informal 'are you available' approach, urgent payment or bank-detail request, or a request to keep the matter confidential.",
    ),
    _rule(
        "CONTENT_SECRECY_REQUEST",
        "Unusual Secrecy or Confidentiality Request",
        [
            r"\b(keep|maintain|treat)\b[^.\n]{0,35}\b(confidential|secret|private|discreet|between us|to yourself)\b",
            r"\b(do not|don'?t|never)\b[^.\n]{0,20}\b(tell|inform|discuss|mention|call|contact|notify|involve)\b[^.\n]{0,45}\b(anyone|anybody|colleague|manager|bank|family|staff|it|police|accounting|finance)\b",
            r"\b(confidential|discreet)\b[^.\n]{0,25}\b(request|matter|transaction|transfer|payment|invoice)\b",
        ],
        "The sender asks the recipient to keep the request secret or avoid telling colleagues, managers, finance or the bank. Isolation from normal verification is a strong social-engineering indicator and is rarely appropriate for financial or credential requests.",
        "Do not agree to secrecy. Escalate the message to a manager or the security team and verify through normal business controls.",
        confidence=0.72,
        description="Secrecy request: the message asks the recipient to keep the matter confidential, avoid telling others, or not contact colleagues, finance or the bank.",
    ),
    _rule(
        "CONTENT_DELIVERY_SCAM",
        "Fake Delivery Notification",
        [
            r"\b(parcel|package|shipment|delivery|item|order)\b[^.\n]{0,60}\b(held|on hold|failed|pending|could not be delivered|couldn'?t be delivered|awaiting|ready for (pickup|collection)|customs|redelivery|reschedule|delayed|returned)\b",
            r"\b(reschedule|redeliver|release|collect|resend)\b[^.\n]{0,35}\b(delivery|package|parcel|shipment|item)\b",
            r"\b(small (fee|charge)|shipping fee|customs (fee|duty|charge)|redelivery fee|handling fee)\b",
        ],
        "The message claims a parcel or delivery needs attention and often requests a fee or personal details. Delivery-notification phishing is common because many recipients are regularly expecting packages.",
        "Track the order only through the retailer or carrier website you already use. Do not pay redelivery fees or enter card details from an email link.",
        confidence=0.68,
        description="Delivery scam: the message claims a parcel is held, failed delivery or requires rescheduling/fees, a common lure for collecting payment data or credentials.",
    ),
    _rule(
        "CONTENT_PRIZE_SCAM",
        "Prize or Reward Scam",
        [
            r"\b(congratulations|congrats|you have won|you'?ve won|you are a winner|you'?re a winner)\b",
            r"\b(claim|collect)\b[^.\n]{0,35}\b(prize|reward|bonus|lottery|winnings|gift|iphone|voucher)\b",
            r"\b(lottery|sweepstakes|jackpot|free gift)\b",
        ],
        "The message claims the recipient has won a prize, lottery or reward. Unexpected winnings are a classic lure to collect personal information, payment or credentials.",
        "Do not respond or click links. Delete the message unless you can independently confirm you entered a draw with that organization.",
        confidence=0.76,
        description="Prize or reward scam: the message claims the recipient won or can claim a prize, lottery, bonus or free gift.",
    ),
    _rule(
        "CONTENT_INVOICE_LURE",
        "Invoice or Receipt Lure",
        [
            r"\b(attached|see attached|find attached|attached is|attached please find|please find)\b[^.\n]{0,35}\b(invoice|receipt|statement|purchase order|remittance|bill|quote|order summary)\b",
            r"\b(unpaid|overdue|outstanding|past due|final demand)\b[^.\n]{0,25}\b(invoice|balance|payment|amount|bill)\b",
            r"\b(invoice|receipt|statement|purchase order)\b[^.\n]{0,25}\b(is attached|attached|enclosed|for payment)\b",
        ],
        "The message directs the recipient to an attached or enclosed invoice, receipt or statement. Invoice-themed emails are used to deliver malware-laden attachments and to initiate payment fraud, though they are also routine business correspondence.",
        "Confirm with the vendor or finance team that the invoice is expected. Inspect attachments only in a sandbox if unexpected, and never enable macros.",
        confidence=0.58,
        description="Invoice lure: the message refers to an attached invoice, receipt, statement or overdue balance, a common pretext for malicious attachments or payment fraud.",
    ),
    _rule(
        "CONTENT_ENABLE_MACROS",
        "Instruction to Enable Macros or Editing",
        [
            r"\b(enable|turn on|allow)\b[^.\n]{0,25}\b(macros?|editing|active content)\b",
            r"\b(click|select|press)\b[^.\n]{0,30}\b(enable (editing|content|macros?)|'?enable content'?)\b",
            r"\b(macros? (must|need to|should) be (enabled|allowed)|(enable|allow) (editing|macros?|content) (to view|to see|to read|in order to))\b",
        ],
        "The message instructs the recipient to enable macros, editing or active content to view a document. This is a strong malware-delivery indicator: malicious Office documents often display a fake 'enable content' prompt.",
        "Do not enable macros or editing for unexpected documents. Open the attachment only in a protected sandbox or after verifying the sender through an independent channel.",
        confidence=0.8,
        description="Macro lure: the email tells the recipient to enable macros, editing or active content, a common technique for executing malware in Office documents.",
    ),
]


def get_content_rule_metadata() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": rule["rule_id"],
            "title": rule["title"],
            "category": rule["category"],
            "severity": rule["severity"],
            "weight": rule["weight"],
            "confidence": rule["confidence"],
            "explanation": rule["explanation"],
            "recommended_action": rule["action"],
        }
        for rule in CONTENT_RULES
    ]
