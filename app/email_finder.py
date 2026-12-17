"""Generate likely business email address formats without probing mailboxes.

Only the company domain is sent to the public DNS resolver. Candidate mailbox
existence and recent activity are deliberately left unconfirmed.
"""
from __future__ import annotations

import re
import unicodedata

from email_validator import EmailNotValidError, validate_email

from app.email_validation import DNSLookupUnavailable, _domain_mail_route


def _name_token(value: str, field: str) -> str:
    normalized = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    token = re.sub(r"[^A-Za-z0-9]", "", normalized).lower()
    if not token:
        raise ValueError(f"{field} must contain at least one basic Latin letter or number.")
    return token


def _normalize_domain(value: str) -> str:
    candidate = value.strip().lower().rstrip(".")
    if not candidate or "@" in candidate or "/" in candidate or ":" in candidate:
        raise ValueError("Enter a company domain only, such as company.com.")
    try:
        parsed = validate_email(f"finder@{candidate}", check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError as exc:
        raise ValueError("Enter a valid company domain, such as company.com.") from exc
    return parsed.ascii_domain.lower()


def find_email_candidates(first_name: str, last_name: str, company_domain: str) -> dict:
    first = _name_token(first_name, "First name")
    last = _name_token(last_name, "Last name")
    domain = _normalize_domain(company_domain)

    patterns = [
        ("first.last", f"{first}.{last}"),
        ("firstlast", f"{first}{last}"),
        ("first_last", f"{first}_{last}"),
        ("first-last", f"{first}-{last}"),
        ("first initial + last", f"{first[0]}{last}"),
        ("first + last initial", f"{first}{last[0]}"),
        ("first name", first),
        ("last name", last),
    ]
    seen = set()
    candidates = []
    for label, local_part in patterns:
        address = f"{local_part}@{domain}"
        if address in seen:
            continue
        seen.add(address)
        candidates.append({"format": label, "email": address, "syntax_status": "valid"})

    try:
        domain_status, domain_detail = _domain_mail_route(domain)
    except DNSLookupUnavailable:
        domain_status = "unknown"
        domain_detail = "The domain's mail-routing records could not be confirmed."
    if domain_status == "valid":
        domain_summary = "The company domain publishes mail-routing records. Individual candidate mailboxes are not confirmed."
    elif domain_status == "invalid":
        domain_summary = "The company domain does not appear configured to receive email."
    else:
        domain_summary = "The company domain's mail-routing status is unknown."

    for candidate in candidates:
        candidate["domain_status"] = domain_status
        candidate["mailbox_status"] = "unknown"
        candidate["mailbox_detail"] = "Not checked. No email was sent and no SMTP mailbox probe was performed."

    return {
        "domain": domain,
        "candidate_count": len(candidates),
        "domain_status": domain_status,
        "domain_detail": domain_detail,
        "summary": domain_summary,
        "candidates": candidates,
        "privacy": "Names and candidate addresses are processed for this request only. Only the company domain is sent to public DNS; no email is sent and no mailbox is accessed.",
    }
