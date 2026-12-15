from __future__ import annotations

import re


_CREDENTIAL_PATTERNS = (
    r"\\b(?:send|share|reply with|provide|confirm|verify|enter)\\b.{0,45}\\b(?:password|passcode|otp|one[- ]time password|verification code|pin|cvv|card details)\\b",
    r"\\b(?:password|otp|one[- ]time password|verification code|pin|cvv)\\b.{0,35}\\b(?:send|share|reply|provide|confirm|verify|enter)\\b",
)
_PAYMENT_PATTERNS = (
    r"\\b(?:pay|transfer|wire|send)\\b.{0,35}\\b(?:fee|money|funds|payment|gift cards?)\\b",
    r"\\b(?:gift cards?|wire transfer|crypto(?:currency)?)\\b.{0,35}\\b(?:pay|send|purchase|transfer)\\b",
)
_URGENCY = re.compile(r"\\b(?:immediately|urgent|within 24 hours|act now|final warning|account (?:will be|is) (?:suspended|closed|locked))\\b", re.I)
_IMPERSONATION = re.compile(r"\\b(?:bank security team|IT helpdesk|technical support|account verification team|payroll department|CEO|chief executive)\\b", re.I)
_BRAND_BAIT = re.compile(r"\\b(?:microsoft 365|office 365|google workspace|paypal|amazon|netflix|your bank)\\b", re.I)


def analyze_phishing_risk(sender: str | None, subject: str, body: str) -> dict:
    """Offline phishing indicators. This is a review aid, not sender authentication."""
    text = f"{subject or ''}\\n{body or ''}"
    signals: list[str] = []
    credential_request = any(re.search(pattern, text, re.I | re.S) for pattern in _CREDENTIAL_PATTERNS)
    payment_request = any(re.search(pattern, text, re.I | re.S) for pattern in _PAYMENT_PATTERNS)
    urgent = bool(_URGENCY.search(text))
    impersonation = bool(_IMPERSONATION.search(text))
    brand_bait = bool(_BRAND_BAIT.search(text))

    if credential_request:
        signals.append("The message appears to request passwords, one-time codes, PINs, or payment-card security details.")
    if payment_request:
        signals.append("The message appears to request a payment, transfer, fee, or gift-card transaction.")
    if urgent:
        signals.append("Urgency or an account-threat statement is used to pressure the recipient.")
    if impersonation:
        signals.append("The message uses language associated with an internal department or support identity.")
    if brand_bait and (credential_request or urgent):
        signals.append("A recognizable service or organization is mentioned alongside a credential request or urgency.")

    score = min(100, (35 if credential_request else 0) + (30 if payment_request else 0)
                + (15 if urgent else 0) + (10 if impersonation else 0)
                + (10 if brand_bait and (credential_request or urgent) else 0))
    level = "high" if score >= 60 else "moderate" if score >= 30 else "low"
    return {
        "score": score,
        "level": level,
        "signals": signals,
        "credential_request": credential_request,
        "payment_request": payment_request,
        "urgency_language": urgent,
        "impersonation_language": impersonation,
        "disclaimer": "Offline text-pattern analysis only. It cannot confirm who sent the message, whether a brand reference is genuine, or whether a link or attachment is malicious.",
    }
