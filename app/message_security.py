from __future__ import annotations

import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import parse_qsl, unquote, urlsplit


_URL_RE = re.compile(r"https?://[^\s<>\"']+|www\.[^\s<>\"']+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")
_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy",
}


_BRAND_DOMAINS = {
    "amazon": ("amazon.com",),
    "apple": ("apple.com",),
    "google": ("google.com", "google.co.in"),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "paypal": ("paypal.com",),
    "netflix": ("netflix.com",),
}


def _brand_domain_mismatches(value: str, domain: str) -> list[str]:
    """Return conservative brand/domain mismatch indicators, not authentication verdicts."""
    mismatches = []
    for brand, legitimate_domains in _BRAND_DOMAINS.items():
        if re.search(rf"\b{re.escape(brand)}\b", value, re.I) and not any(
            domain == allowed or domain.endswith("." + allowed)
            for allowed in legitimate_domains
        ):
            mismatches.append(brand)
    return mismatches


_LOOKALIKE_TRANSLATION = str.maketrans({
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "8": "b",
})


def _brand_lookalike_flags(host: str) -> list[str]:
    """Conservative offline typo/confusable checks for a small set of well-known brands."""
    flags = []
    normalized_host = host.rstrip(".").lower()
    for brand, legitimate_domains in _BRAND_DOMAINS.items():
        if any(normalized_host == allowed or normalized_host.endswith("." + allowed)
               for allowed in legitimate_domains):
            continue
        labels = normalized_host.split(".")
        for label in labels:
            skeleton = label.translate(_LOOKALIKE_TRANSLATION).replace("-", "")
            if skeleton == brand:
                flags.append(
                    f"Hostname label '{label}' is a possible lookalike of the trusted brand '{brand}' after common character substitutions; verify the exact domain."
                )
                break
            # Permit a single insertion, deletion or substitution for brands of this size.
            if len(brand) >= 5 and abs(len(skeleton) - len(brand)) <= 1:
                previous = list(range(len(brand) + 1))
                for row, char in enumerate(skeleton, 1):
                    current = [row]
                    for col, expected in enumerate(brand, 1):
                        current.append(min(
                            current[-1] + 1,
                            previous[col] + 1,
                            previous[col - 1] + (char != expected),
                        ))
                    previous = current
                if previous[-1] <= 1:
                    flags.append(
                        f"Hostname label '{label}' is a close spelling of the trusted brand '{brand}'; it may be a lookalike domain."
                    )
                    break
    return flags

def _host_flags(host: str) -> list[str]:
    flags: list[str] = []
    unicode_host = host.rstrip(".").lower()
    try:
        normalized = unicode_host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        normalized = unicode_host
        flags.append("Hostname contains characters that could not be safely normalized; inspect it carefully.")
    if normalized != unicode_host or normalized.startswith("xn--") or ".xn--" in normalized:
        flags.append("Internationalized/punycode domain; inspect the spelling carefully.")
    try:
        ipaddress.ip_address(normalized.strip("[]"))
    except ValueError:
        pass
    else:
        flags.append("Link uses a raw IP address instead of a domain name.")
    if normalized in _SHORTENERS:
        flags.append("URL uses a known link-shortening service; the final destination is not visible here.")
    for brand in _brand_domain_mismatches(normalized, normalized):
        flags.append(
            f"Hostname contains the trusted-brand name '{brand}' but is not an approved domain; "
            "check for impersonation or a misleading subdomain."
        )
    flags.extend(_brand_lookalike_flags(normalized))
    return flags


def analyze_sender(sender: str | None) -> dict:
    supplied = (sender or "").strip()
    if not supplied:
        return {
            "status": "not_provided",
            "domain": None,
            "flags": [],
            "summary": "Sender address not provided; sender checks were skipped.",
        }

    display_name, address = parseaddr(supplied)
    address = address.strip()
    if not _EMAIL_RE.fullmatch(address):
        return {
            "status": "invalid",
            "domain": None,
            "flags": ["Sender address does not match a basic email-address format."],
            "summary": "The supplied sender text is not a recognizable email address.",
        }

    domain = address.rsplit("@", 1)[1].lower().rstrip(".")
    flags: list[str] = []
    try:
        ipaddress.ip_address(domain.strip("[]"))
    except ValueError:
        pass
    else:
        flags.append("Sender uses an IP-literal domain rather than a regular domain name.")

    if domain.startswith("xn--") or ".xn--" in domain:
        flags.append("Sender domain contains a punycode label; inspect for lookalike characters.")

    for brand in _brand_domain_mismatches(display_name, domain):
        flags.append(
            f"Sender display name references '{brand}', but the address uses a different domain; "
            "this may be legitimate third-party sending, so verify independently."
        )
    for brand in _brand_domain_mismatches(domain, domain):
        flags.append(
            f"Sender domain contains the trusted-brand name '{brand}' on a different domain; "
            "check for impersonation."
        )
    flags.extend(_brand_lookalike_flags(domain))

    return {
        "status": "review" if flags else "no_obvious_flags",
        "domain": domain,
        "flags": flags,
        "summary": (
            "Review the sender-domain flags below." if flags
            else "No obvious formatting or punycode flags found. This does not authenticate the sender."
        ),
    }


def analyze_links(message: str, sender_domain: str | None = None) -> dict:
    links: list[dict] = []
    seen: set[str] = set()
    # Bound per-request URL parsing so adversarial messages cannot trigger
    # unbounded URL analysis work within the 30,000-character input limit.
    raw_urls = _URL_RE.findall(message or "")
    truncated = len(raw_urls) > 50
    for raw in raw_urls[:50]:
        candidate = raw.rstrip(".,;:!?)]}")
        if candidate.lower() in seen:
            continue
        seen.add(candidate.lower())
        parsed = urlsplit(candidate if "://" in candidate else "https://" + candidate)
        raw_host = (parsed.hostname or "").lower().rstrip(".")
        if not raw_host:
            continue
        try:
            host = raw_host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            host = raw_host
        flags = _host_flags(host)
        if parsed.username is not None or parsed.password is not None:
            flags.append("URL contains user-information before the hostname; this can disguise the actual destination.")
        try:
            port = parsed.port
        except ValueError:
            port = None
            flags.append("URL contains an invalid or malformed port number.")
        if port is not None and port not in {80, 443, 8080, 8443}:
            flags.append(f"URL uses a non-standard port ({port}); review the destination carefully.")
        if parsed.scheme.lower() == "http":
            flags.append("Link uses unencrypted HTTP.")
        redirect_parameters = {"url", "redirect", "redirect_url", "redirect_uri", "next", "continue", "destination", "dest", "target", "return", "return_to"}
        redirect_targets: list[str] = []
        for key, value in parse_qsl(parsed.query, keep_blank_values=False):
            if key.lower() not in redirect_parameters:
                continue
            decoded = value.strip()
            # Decode a small bounded number of times to expose common double-encoded redirects.
            for _ in range(2):
                if "%" not in decoded:
                    break
                next_value = unquote(decoded)
                if next_value == decoded:
                    break
                decoded = next_value
            target = urlsplit(decoded if decoded.startswith("//") else decoded)
            target_host = (target.hostname or "").lower().rstrip(".")
            if target_host and target.scheme.lower() in {"http", "https"} or target_host and decoded.startswith("//"):
                try:
                    target_host = target_host.encode("idna").decode("ascii").lower()
                except UnicodeError:
                    pass
                if target_host != host and target_host not in redirect_targets:
                    redirect_targets.append(target_host)
            elif target_host and decoded.startswith("//") and target_host != host:
                if target_host not in redirect_targets:
                    redirect_targets.append(target_host)
        if redirect_targets:
            flags.append(
                "URL contains an external destination (redirect destination, possibly encoded) in a redirect parameter; "
                "the eventual destination has not been checked."
            )
        # A transparent, rule-based URL risk summary. It does not query reputation
        # services or visit the destination; severity reflects structural indicators only.
        high_markers = ("lookalike", "trusted-brand", "raw ip address", "user-information")
        moderate_markers = ("punycode", "shortening service", "non-standard port", "unencrypted http", "external destination", "redirect destination", "invalid or malformed port")
        high_reasons = [flag for flag in flags if any(marker in flag.lower() for marker in high_markers)]
        moderate_reasons = [flag for flag in flags if any(marker in flag.lower() for marker in moderate_markers)]
        score = min(100, len(high_reasons) * 40 + len(moderate_reasons) * 18)
        level = "high" if score >= 40 else "moderate" if score >= 18 else "low"
        links.append({
            "host": host,
            "scheme": parsed.scheme.lower(),
            "flags": flags,
            "risk_score": score,
            "risk_level": level,
            "risk_reasons": high_reasons + moderate_reasons,
            "redirect_targets": redirect_targets,
        })

    all_flags = sorted({flag for link in links for flag in link["flags"]})
    if truncated:
        all_flags.append("Only the first 50 URL occurrences were analyzed; additional links were omitted to keep analysis bounded.")
    if links and sender_domain:
        sender_root = ".".join(sender_domain.split(".")[-2:])
        unrelated = [
            link["host"] for link in links
            if not (link["host"] == sender_domain or link["host"].endswith("." + sender_domain)
                    or sender_domain.endswith("." + link["host"])
                    or ".".join(link["host"].split(".")[-2:]) == sender_root)
        ]
        if unrelated:
            all_flags.append("Some links use domains different from the sender domain; this can be normal for external services.")

    high_count = sum(link["risk_level"] == "high" for link in links)
    moderate_count = sum(link["risk_level"] == "moderate" for link in links)
    low_count = sum(link["risk_level"] == "low" for link in links)
    overall = "high" if high_count else "moderate" if moderate_count else "low"
    risk_analysis = {
        "overall": overall if links else "not_applicable",
        "high_count": high_count,
        "moderate_count": moderate_count,
        "low_count": low_count,
        "summary": (
            f"{high_count} high-risk, {moderate_count} moderate-risk and {low_count} low-risk URL(s) by offline structural checks."
            if links else "No URLs were found to assess."
        ),
        "disclaimer": "Rule-based URL structure assessment only. No links are opened, redirects followed, certificates inspected, or live reputation sources queried. A low result does not establish that a URL is safe.",
    }
    return {
        "count": len(links),
        "truncated": truncated,
        "links": links,
        "flags": all_flags,
        "risk_analysis": risk_analysis,
        "summary": (
            (f"Found {len(links)} distinct link(s). Review destinations before opening. "
             + ("Only the first 50 URL occurrences were analyzed." if truncated else ""))
            if links else "No web links detected in the supplied subject or message."
        ),
    }


def analyze_message_security(sender: str | None, subject: str, body: str) -> dict:
    sender_result = analyze_sender(sender)
    sender_domain = sender_result.get("domain")
    links_result = analyze_links(f"{subject or ''}\n{body or ''}", sender_domain)
    return {"sender": sender_result, "links": links_result}
