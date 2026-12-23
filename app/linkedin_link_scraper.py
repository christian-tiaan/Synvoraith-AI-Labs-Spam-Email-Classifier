"""Extract publicly visible LinkedIn profile links from user-supplied LinkedIn pages.

This deliberately does not authenticate, bypass access controls, evade rate limits, or
attempt to retrieve pages that LinkedIn does not make publicly accessible.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from html.parser import HTMLParser
from urllib.parse import parse_qs, urljoin, urlparse, urlunparse

import httpx

MAX_PROFILE_URLS = 500
MAX_PUBLIC_PAGES = 5
MAX_BYTES = 1_000_000
TIMEOUT = 5.0
LINKEDIN_HOSTS = {"linkedin.com", "www.linkedin.com", "m.linkedin.com"}
PROFILE_PATH = re.compile(r"^/(?:in|pub)/[A-Za-z0-9_%.-]+(?:/[^?#]*)?/?$", re.I)


class LinkedInLinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        href = dict(attrs).get("href", "")
        if href:
            self.hrefs.append(href)


def _public_linkedin_url(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in LINKEDIN_HOSTS:
        raise ValueError("Enter an HTTPS LinkedIn page URL (linkedin.com).")
    if parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("LinkedIn page URLs cannot contain credentials or custom ports.")
    if not parsed.path or parsed.path == "/":
        raise ValueError("Enter a LinkedIn profile or public page URL, not the LinkedIn home page.")
    return urlunparse(("https", parsed.netloc.lower(), parsed.path, "", parsed.query, ""))


def _public_host(host: str) -> bool:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    return bool(records) and all(
        ipaddress.ip_address(record[4][0].split("%", 1)[0]).is_global
        for record in records
    )


def _profile_url(value: str, base_url: str) -> str | None:
    candidate = urljoin(base_url, value.strip())
    parsed = urlparse(candidate)
    if parsed.scheme not in {"https", "http"} or (parsed.hostname or "").lower() not in LINKEDIN_HOSTS:
        return None
    if not PROFILE_PATH.match(parsed.path):
        return None
    # Keep only the canonical profile path; discard tracking/query fragments.
    path = re.sub(r"/+", "/", parsed.path).rstrip("/") + "/"
    return "https://www.linkedin.com" + path


def extract_linkedin_profile_links(page_urls: list[str]) -> dict:
    if not page_urls or len(page_urls) > MAX_PROFILE_URLS:
        raise ValueError(f"Supply between 1 and {MAX_PROFILE_URLS} LinkedIn profile/page URLs.")
    normalized = list(dict.fromkeys(_public_linkedin_url(url) for url in page_urls))
    public_page_count = sum(not PROFILE_PATH.match(urlparse(url).path) and urlparse(url).path.rstrip("/") != "/search/results/people" for url in normalized)
    if public_page_count > MAX_PUBLIC_PAGES:
        raise ValueError(f"Only {MAX_PUBLIC_PAGES} non-profile public pages can be inspected at once. Profile URLs can be imported in batches of up to {MAX_PROFILE_URLS}.")
    headers = {
        "User-Agent": "SynvoraithPublicLinkInspector/1.0 (+https://synvoraith-ai-labs-spam-classifier-e1vn.onrender.com)",
        "Accept": "text/html,application/xhtml+xml",
    }
    results = []
    all_profiles: set[str] = set()
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, verify=True, trust_env=False, headers=headers) as client:
        for page_url in normalized:
            parsed_page = urlparse(page_url)
            if parsed_page.path.rstrip("/") == "/search/results/people":
                keywords = " ".join(parse_qs(parsed_page.query).get("keywords", [""])[0].split())
                message = (
                    "This is a LinkedIn People search URL, not a profile URL. "
                    + (f"Search keyword detected: {keywords!r}. " if keywords else "The keywords parameter is blank, so this link does not specify a people search. ")
                    + "This tool cannot automatically collect LinkedIn search-result profiles. Open the search in LinkedIn and use an authorized LinkedIn API or an approved export/import workflow."
                )
                results.append({"page_url": page_url, "status": "search_page_not_supported", "profile_links": [], "message": message})
                continue
            if PROFILE_PATH.match(parsed_page.path):
                profile = _profile_url(page_url, page_url)
                if profile:
                    all_profiles.add(profile)
                    results.append({"page_url": page_url, "status": "profile_url", "profile_links": [profile], "message": "This input is already a LinkedIn profile URL, so it was added directly."})
                    continue
            host = (parsed_page.hostname or "").lower()
            if not _public_host(host):
                results.append({"page_url": page_url, "status": "blocked", "profile_links": [], "message": "The page host did not resolve exclusively to public IP addresses."})
                continue
            try:
                with client.stream("GET", page_url) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        results.append({"page_url": page_url, "status": "redirect_blocked", "profile_links": [], "message": "Redirects are not followed. Open the public page directly and submit its final LinkedIn URL."})
                        continue
                    if response.status_code in {401, 403, 429, 999}:
                        detail = "LinkedIn returned HTTP 999, so its automated-request protection refused this request." if response.status_code == 999 else "LinkedIn did not make this page publicly accessible."
                        results.append({"page_url": page_url, "status": "restricted", "http_status": response.status_code, "profile_links": [], "message": detail + " Sign-in, access controls and rate limits are not bypassed."})
                        continue
                    if response.status_code != 200:
                        results.append({"page_url": page_url, "status": "unavailable", "profile_links": [], "message": f"Page returned HTTP {response.status_code}."})
                        continue
                    content_type = response.headers.get("content-type", "").lower()
                    if "text/html" not in content_type:
                        results.append({"page_url": page_url, "status": "unsupported", "profile_links": [], "message": "The page did not return HTML."})
                        continue
                    chunks, size = [], 0
                    for chunk in response.iter_bytes():
                        remaining = MAX_BYTES + 1 - size
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        size += min(len(chunk), remaining)
                        if size > MAX_BYTES:
                            break
                    html = b"".join(chunks)[:MAX_BYTES].decode(response.encoding or "utf-8", errors="replace")
                parser = LinkedInLinkParser()
                parser.feed(html)
                links = sorted({link for href in parser.hrefs if (link := _profile_url(href, page_url))})
                all_profiles.update(links)
                results.append({"page_url": page_url, "status": "scanned", "profile_links": links, "message": f"Found {len(links)} publicly visible profile link(s) in the returned HTML."})
            except (httpx.HTTPError, UnicodeError, ValueError) as exc:
                results.append({"page_url": page_url, "status": "unavailable", "profile_links": [], "message": f"Could not read the public page ({type(exc).__name__})."})
    profiles = sorted(all_profiles)
    return {
        "pages_submitted": len(normalized),
        "pages_scanned": sum(item["status"] in {"scanned", "profile_url"} for item in results),
        "profile_count": len(profiles),
        "profile_links": profiles,
        "pages": results,
        "privacy": "Only user-submitted HTTPS LinkedIn URLs were requested. No login, cookies, session tokens, browser automation, access-control bypass or anti-bot evasion is used. Restricted pages may return no links.",
    }
