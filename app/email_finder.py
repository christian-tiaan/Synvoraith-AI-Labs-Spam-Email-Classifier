"""Generate common business email permutations without probing mailboxes."""
from __future__ import annotations

import re
import unicodedata

from email_validator import EmailNotValidError, validate_email

from app.email_validation import DNSLookupUnavailable, _domain_mail_route


def _split_full_name(value: str) -> tuple[str, str]:
    normalized = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode("ascii")
    words = [
        re.sub(r"[^A-Za-z0-9]", "", part).lower()
        for part in re.split(r"\s+", normalized.strip())
    ]
    words = [word for word in words if word]
    if len(words) < 2:
        raise ValueError("Enter a first and last name, for example Jane Doe.")
    return words[0], words[-1]


def _normalize_domain(value: str) -> str:
    candidate = value.strip().lower().rstrip(".")
    if not candidate or "@" in candidate or "/" in candidate or ":" in candidate:
        raise ValueError("Enter a company domain only, such as company.com.")
    try:
        parsed = validate_email(f"finder@{candidate}", check_deliverability=False, allow_smtputf8=False)
    except EmailNotValidError as exc:
        raise ValueError("Enter a valid company domain, such as company.com.") from exc
    return parsed.ascii_domain.lower()


def find_email_candidates(full_name: str, company_domain: str) -> dict:
    first, last = _split_full_name(full_name)
    domain = _normalize_domain(company_domain)

    patterns = [
        ("firstlast", f"{first}{last}"),
        ("first.last", f"{first}.{last}"),
        ("last", last),
        ("first_last", f"{first}_{last}"),
        ("first-last", f"{first}-{last}"),
        ("first initial + last", f"{first[0]}{last}"),
        ("first + last initial", f"{first}{last[0]}"),
        ("first", first),
    ]
    seen = set()
    candidates = []
    for label, local_part in patterns:
        address = f"{local_part}@{domain}"
        if address in seen:
            continue
        # Enforce RFC length limits explicitly; the syntax library does
        # not reject every overlong local part consistently across versions.
        if len(local_part.encode("utf-8")) > 64 or len(address.encode("utf-8")) > 254:
            continue
        try:
            parsed = validate_email(address, check_deliverability=False, allow_smtputf8=False)
        except EmailNotValidError:
            continue
        normalized_address = parsed.normalized.lower()
        if normalized_address in seen:
            continue
        seen.add(normalized_address)
        candidates.append({
            "format": label,
            "email": normalized_address,
            "syntax_status": "valid",
        })

    if not candidates:
        raise ValueError(
            "The supplied name is too long to form a valid email address. "
            "Try a shorter first and last name."
        )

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
