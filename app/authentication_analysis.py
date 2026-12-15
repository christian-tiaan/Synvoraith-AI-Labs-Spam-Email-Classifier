from __future__ import annotations
import re

_METHODS = ("spf", "dkim", "dmarc")
_VERDICTS = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}

def _unfold_headers(raw: str) -> list[str]:
    lines = []
    for line in (raw or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if line.startswith((" ", "\t")) and lines:
            lines[-1] += " " + line.strip()
        else:
            lines.append(line.strip())
    return lines

def analyze_authentication_results(raw_headers: str | None) -> dict:
    """Parse SPF/DKIM/DMARC verdicts reported in pasted original message headers."""
    raw = (raw_headers or "").strip()
    checks = {method: {"status": "unknown", "details": []} for method in _METHODS}
    if not raw:
        return {
            "status": "not_provided", "overall": "unknown", "checks": checks,
            "signals": ["Original Authentication-Results headers were not supplied."],
            "disclaimer": "A sender address alone cannot prove SPF, DKIM or DMARC. Paste the original message headers to inspect reported results."
        }

    lines = _unfold_headers(raw)
    auth_lines = [line.split(":", 1)[1].strip() for line in lines if re.match(r"^authentication-results\s*:", line, re.I)]
    spf_lines = [line.split(":", 1)[1].strip() for line in lines if re.match(r"^received-spf\s*:", line, re.I)]
    for content in auth_lines:
        segments = [segment.strip() for segment in content.split(";") if segment.strip()]
        authserv = segments[0] if segments else "unspecified"
        for segment in segments[1:]:
            match = re.search(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)\b", segment, re.I)
            if not match:
                continue
            method, verdict = match.group(1).lower(), match.group(2).lower()
            if verdict not in _VERDICTS:
                continue
            props = {}
            for key, value in re.findall(r"\b(header\.from|header\.d|header\.s|smtp\.mailfrom|smtp\.helo|policy\.domain)\s*=\s*([^\s;]+)", segment, re.I):
                props[key.lower()] = value.strip("<>\"'")
            checks[method]["details"].append({"status": verdict, "authserv_id": authserv, "properties": props})
    for content in spf_lines:
        match = re.match(r"\s*([a-z]+)\b", content, re.I)
        if match and match.group(1).lower() in _VERDICTS:
            checks["spf"]["details"].append({"status": match.group(1).lower(), "source": "Received-SPF", "detail": content[:500]})

    for method in _METHODS:
        statuses = [item["status"] for item in checks[method]["details"]]
        if statuses:
            if "pass" in statuses:
                checks[method]["status"] = "pass"
            elif any(value in statuses for value in ("fail", "permerror")):
                checks[method]["status"] = "fail"
            elif "temperror" in statuses:
                checks[method]["status"] = "temperror"
            elif "softfail" in statuses:
                checks[method]["status"] = "softfail"
            else:
                checks[method]["status"] = statuses[-1]

    signals = []
    if not auth_lines and not spf_lines:
        signals.append("No Authentication-Results or Received-SPF header was found in the supplied text.")
    elif not auth_lines:
        signals.append("Only Received-SPF was supplied; DKIM and DMARC remain unknown.")
    for method in _METHODS:
        if checks[method]["status"] in {"fail", "softfail", "permerror", "temperror"}:
            signals.append(f"{method.upper()} reported {checks[method]['status']}; review the original message and domain configuration.")

    observed = [checks[m]["status"] for m in _METHODS if checks[m]["status"] != "unknown"]
    if not observed:
        overall = "unknown"
    elif any(value in {"fail", "softfail", "permerror"} for value in observed):
        overall = "attention"
    elif any(value in {"temperror", "neutral", "none", "policy"} for value in observed):
        overall = "inconclusive"
    elif all(checks[m]["status"] == "pass" for m in _METHODS):
        overall = "pass"
    else:
        overall = "partial"
    return {
        "status": "analyzed", "overall": overall, "checks": checks,
        "authentication_results_headers_found": len(auth_lines),
        "received_spf_headers_found": len(spf_lines), "signals": signals,
        "disclaimer": (
            "Verdicts are parsed from pasted headers, not independently verified cryptographic results. "
            "Pasted text can be fabricated. Use the original message source and trust only the "
            "Authentication-Results header added by the receiving mail provider. No live DNS lookup, "
            "SPF evaluation, DKIM signature verification or DMARC alignment verification is performed."
        )
    }
