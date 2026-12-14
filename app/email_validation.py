"""Privacy-conscious email address syntax and domain mail-routing checks.

This module deliberately does not send email, probe SMTP mailboxes, or claim
that an individual mailbox exists. DNS checks use Cloudflare's public DNS-over-HTTPS
JSON endpoint and transmit only the domain name, never the full email address.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from email_validator import EmailNotValidError, validate_email

DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"
DOH_TIMEOUT = 5
DISPOSABLE_DOMAINS = {
    "10minutemail.com", "10minutemail.net", "dispostable.com",
    "fakeinbox.com", "getnada.com", "guerrillamail.com",
    "mailinator.com", "tempmail.com", "temp-mail.org",
    "throwawaymail.com", "trashmail.com", "yopmail.com",
}
ROLE_MAILBOXES = {
    "abuse", "admin", "billing", "careers", "contact", "hello",
    "help", "info", "marketing", "no-reply", "noreply", "postmaster",
    "privacy", "sales", "security", "support", "webmaster",
}


class DNSLookupUnavailable(Exception):
    pass


def _dns_query(domain: str, record_type: str) -> dict:
    query = urllib.parse.urlencode({"name": domain, "type": record_type})
    request = urllib.request.Request(
        f"{DOH_ENDPOINT}?{query}",
        headers={"accept": "application/dns-json", "user-agent": "SynvoraithEmailValidator/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=DOH_TIMEOUT) as response:
            raw = response.read(65537)
        if len(raw) > 65536:
            raise DNSLookupUnavailable("DNS response exceeded the size limit.")
        result = json.loads(raw.decode("utf-8"))
        if not isinstance(result, dict) or "Status" not in result:
            raise DNSLookupUnavailable("DNS resolver returned an invalid response.")
        return result
    except (OSError, urllib.error.URLError, TimeoutError, ValueError, UnicodeError) as exc:
        raise DNSLookupUnavailable("The public DNS resolver could not be reached.") from exc


def _answer_records(result: dict, record_type: int) -> list[dict]:
    return [
        item for item in result.get("Answer", [])
        if isinstance(item, dict) and item.get("type") == record_type
    ]


def _domain_mail_route(domain: str) -> tuple[str, str]:
    """Return (state, explanation): valid, invalid, or unknown."""
    mx = _dns_query(domain, "MX")
    status = mx.get("Status")
    if status == 3:
        return "invalid", "The domain does not exist (DNS NXDOMAIN)."
    if status not in (0,):
        raise DNSLookupUnavailable("The domain's MX lookup did not complete.")

    mx_records = _answer_records(mx, 15)
    if mx_records:
        # RFC 7505 Null MX (priority 0, exchange '.'): explicitly no mail service.
        if any(re.match(r"^0\s+\.?$", str(record.get("data", "")).strip()) for record in mx_records):
            return "invalid", "The domain explicitly publishes a Null MX record and does not accept email."
        return "valid", "The domain publishes mail-exchange (MX) records."

    # RFC 5321 implicit-MX fallback: a domain without MX may still receive mail
    # through its address records.
    address_results = []
    for record_type in ("A", "AAAA"):
        answer = _dns_query(domain, record_type)
        if answer.get("Status") == 3:
            continue
        if answer.get("Status") != 0:
            raise DNSLookupUnavailable("The domain's address-record lookup did not complete.")
        address_results.extend(_answer_records(answer, 1 if record_type == "A" else 28))
    if address_results:
        return "valid", "No MX record was found, but the domain has an address record and may use implicit MX."
    return "invalid", "The domain has no MX or address records for receiving email."


def validate_address(raw_email: str) -> dict:
    email = raw_email.strip()
    checked_at = datetime.now(timezone.utc).isoformat()

    try:
        parsed = validate_email(email, check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError as exc:
        return {
            "email": email[:254],
            "status": "invalid",
            "summary": "The email address format is invalid.",
            "checks": {
                "syntax": {"status": "invalid", "detail": str(exc)},
                "domain": {"status": "not_checked", "detail": "Skipped because the address format is invalid."},
                "mailbox": {"status": "unknown", "detail": "Mailbox existence was not checked."},
                "recent_activity": {"status": "unknown", "detail": "Recent sending and receiving activity is not publicly observable."},
            },
            "checked_at": checked_at,
        }

    normalized = parsed.normalized
    domain = parsed.ascii_domain.lower()
    local_part = parsed.local_part.lower()
    syntax = {"status": "valid", "detail": "The address has a valid email syntax."}

    try:
        domain_state, domain_detail = _domain_mail_route(domain)
        domain_check = {"status": domain_state, "detail": domain_detail}
    except DNSLookupUnavailable:
        domain_state = "unknown"
        domain_check = {"status": "unknown", "detail": "DNS could not be confirmed at this time."}

    is_disposable = domain in DISPOSABLE_DOMAINS
    is_role = local_part in ROLE_MAILBOXES
    risk_flags = []
    if is_disposable:
        risk_flags.append("The domain is on a small known disposable-email list.")
    if is_role:
        risk_flags.append("This appears to be a shared or role-based mailbox.")

    mailbox_detail = (
        "Not confirmed. DNS records cannot prove that this specific mailbox exists."
    )
    activity_detail = (
        "Unknown. Recent send/receive history requires the mailbox owner's explicit authorization "
        "through a supported provider integration."
    )

    if domain_state == "invalid":
        status = "invalid"
        summary = "The address format is valid, but its domain does not appear configured to receive email."
    elif domain_state == "unknown":
        status = "unknown"
        summary = "The address format is valid, but the domain's mail configuration could not be confirmed."
    elif risk_flags:
        status = "risky"
        summary = "The domain has mail routing, but this address has one or more risk indicators."
    else:
        status = "valid"
        summary = "The address format and domain mail-routing records look valid. The individual mailbox is not confirmed."

    return {
        "email": normalized,
        "status": status,
        "summary": summary,
        "checks": {
            "syntax": syntax,
            "domain": domain_check,
            "mailbox": {"status": "unknown", "detail": mailbox_detail},
            "recent_activity": {"status": "unknown", "detail": activity_detail},
            "risk_flags": risk_flags,
        },
        "checked_at": checked_at,
    }
