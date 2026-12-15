from __future__ import annotations

import re
from email_validator import EmailNotValidError, validate_email
from app.email_validation import DNSLookupUnavailable, _answer_records, _dns_query


def _txt_values(result: dict) -> list[str]:
    values = []
    for record in _answer_records(result, 16):
        value = str(record.get("data", "")).strip()
        # DNS-over-HTTPS represents TXT chunks as quoted strings.
        chunks = re.findall(r'"([^"]*)"', value)
        values.append("".join(chunks) if chunks else value.strip('"'))
    return values


def analyze_domain_dns(sender_email: str | None) -> dict:
    """Inspect public DNS mail configuration for the sender domain only."""
    raw = (sender_email or "").strip()
    if not raw:
        return {"status": "not_provided", "domain": None, "checks": {}, "signals": [],
                "disclaimer": "Enter a sender email address to inspect its public DNS configuration."}
    try:
        parsed = validate_email(raw, check_deliverability=False, allow_smtputf8=False)
        domain = parsed.ascii_domain.lower()
    except (EmailNotValidError, AttributeError):
        return {"status": "invalid_sender", "domain": None, "checks": {}, "signals": [
            "A valid sender email address is required to identify the domain."
        ], "disclaimer": "Only the domain portion is used for public DNS queries."}

    checks = {
        "mx": {"status": "unknown", "detail": "DNS lookup not completed."},
        "spf": {"status": "unknown", "detail": "DNS lookup not completed."},
        "dmarc": {"status": "unknown", "detail": "DNS lookup not completed."},
    }
    try:
        mx_result = _dns_query(domain, "MX")
        if mx_result.get("Status") == 3:
            checks["mx"] = {"status": "not_found", "detail": "The domain returned DNS NXDOMAIN."}
        elif mx_result.get("Status") == 0:
            mx_records = _answer_records(mx_result, 15)
            if any(re.match(r"^0\s+\.?$", str(item.get("data", "")).strip()) for item in mx_records):
                checks["mx"] = {"status": "no_mail", "detail": "The domain publishes a Null MX record and explicitly does not accept email."}
            elif mx_records:
                checks["mx"] = {"status": "present", "detail": f"{len(mx_records)} MX record(s) found."}
            else:
                checks["mx"] = {"status": "not_found", "detail": "No MX record found. An address-record fallback may still permit mail delivery."}
        else:
            checks["mx"] = {"status": "unknown", "detail": "The DNS resolver returned a non-success MX response."}

        txt_result = _dns_query(domain, "TXT")
        if txt_result.get("Status") == 0:
            spf_records = [value for value in _txt_values(txt_result) if value.lower().startswith("v=spf1")]
            if len(spf_records) == 1:
                checks["spf"] = {"status": "present", "detail": "One SPF policy record was found.", "record": spf_records[0][:500]}
                if spf_records[0].lower().endswith((" -all", "~all", "?all", "+all")):
                    checks["spf"]["all_mechanism"] = spf_records[0].split()[-1]
            elif len(spf_records) > 1:
                checks["spf"] = {"status": "multiple", "detail": f"{len(spf_records)} SPF records were found; multiple SPF policies can cause a PermError."}
            else:
                checks["spf"] = {"status": "not_found", "detail": "No SPF TXT policy was found at the sender domain."}
        else:
            checks["spf"] = {"status": "unknown", "detail": "The domain TXT lookup did not complete."}

        dmarc_result = _dns_query(f"_dmarc.{domain}", "TXT")
        if dmarc_result.get("Status") == 0:
            dmarc_records = [value for value in _txt_values(dmarc_result) if value.lower().startswith("v=dmarc1")]
            if len(dmarc_records) == 1:
                record = dmarc_records[0]
                policy = re.search(r"(?:^|;)\s*p\s*=\s*(none|quarantine|reject)\b", record, re.I)
                checks["dmarc"] = {
                    "status": "present", "detail": "One DMARC policy record was found.",
                    "policy": policy.group(1).lower() if policy else "unspecified",
                    "record": record[:500],
                }
            elif len(dmarc_records) > 1:
                checks["dmarc"] = {"status": "multiple", "detail": "Multiple DMARC records were found; this is a configuration issue."}
            else:
                checks["dmarc"] = {"status": "not_found", "detail": "No DMARC TXT policy was found at _dmarc." + domain + "."}
        else:
            checks["dmarc"] = {"status": "unknown", "detail": "The DMARC DNS lookup did not complete."}
    except DNSLookupUnavailable:
        # Keep any completed checks; only mark still-pending checks unknown.
        for check in checks.values():
            if check["detail"] == "DNS lookup not completed.":
                check["detail"] = "The public DNS resolver could not be reached for this lookup."

    signals = []
    if checks["mx"]["status"] in {"not_found", "no_mail"}:
        signals.append("Mail-routing records may be absent or explicitly disabled for this domain.")
    if checks["spf"]["status"] == "not_found":
        signals.append("No SPF policy was found; the domain's permitted sending hosts are not declared by SPF.")
    if checks["spf"]["status"] == "multiple":
        signals.append("Multiple SPF policies can invalidate SPF evaluation.")
    if checks["dmarc"]["status"] == "not_found":
        signals.append("No DMARC policy was found; receivers may have less guidance for handling spoofed mail.")
    if checks["dmarc"].get("policy") == "none":
        signals.append("DMARC policy is p=none (monitoring); it does not request quarantine or rejection.")
    if any(value["status"] == "unknown" for value in checks.values()):
        overall = "incomplete"
    elif checks["mx"]["status"] == "no_mail":
        overall = "attention"
    elif checks["spf"]["status"] == "multiple" or checks["dmarc"]["status"] == "multiple":
        overall = "attention"
    elif checks["spf"]["status"] == "not_found" or checks["dmarc"]["status"] == "not_found":
        overall = "review"
    else:
        overall = "records_found"
    return {
        "status": "analyzed", "overall": overall, "domain": domain, "checks": checks,
        "signals": signals,
        "disclaimer": (
            "This is a point-in-time public DNS configuration check, not a domain reputation or malware verdict. "
            "It does not query commercial blocklists, verify SPF against a sending IP, validate DKIM signatures, "
            "check DMARC alignment, or prove that a message is authentic. DNS changes may take time to propagate."
        ),
    }
