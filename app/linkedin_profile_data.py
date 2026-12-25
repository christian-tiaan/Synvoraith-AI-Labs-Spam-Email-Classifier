"""Authorized LinkedIn profile data inspection and CSV import.

Only reads user-supplied public HTTPS LinkedIn profile URLs without authentication,
or parses CSV data the user is authorized to provide. No login/session automation,
access-control bypass, or anti-bot evasion is performed.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import socket
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx

from app.linkedin_link_scraper import LINKEDIN_HOSTS, PROFILE_PATH, _public_host, _profile_url

MAX_PROFILE_URLS = 10
MAX_CSV_BYTES = 5_000_000
TIMEOUT = 6.0


class ProfileMetadataParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta: dict[str, str] = {}
        self.json_ld: list[str] = []
        self._in_json_ld = False
        self._script_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)
        if tag.lower() == "meta":
            key = (attrs_dict.get("property") or attrs_dict.get("name") or "").casefold()
            value = attrs_dict.get("content", "").strip()
            if key and value:
                self.meta[key] = value
        elif tag.lower() == "script" and attrs_dict.get("type", "").casefold() == "application/ld+json":
            self._in_json_ld = True
            self._script_parts = []

    def handle_data(self, data):
        if self._in_json_ld:
            self._script_parts.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "script" and self._in_json_ld:
            self.json_ld.append("".join(self._script_parts))
            self._in_json_ld = False
            self._script_parts = []


def _clean(value: str | None, limit: int = 500) -> str:
    return re.sub(r"\s+", " ", value or "").strip()[:limit]


def _is_profile_ui_noise(value: str) -> bool:
    """Identify common LinkedIn navigation and social-count lines, not profile facts."""
    line = _clean(value, 200).casefold().strip(" .")
    if not line:
        return True
    if line in {
        "linkedin", "contact info", "message", "connect", "follow", "more",
        "see more", "see all", "show all", "show less", "endorse",
        "open to", "pending", "following",
    }:
        return True
    return bool(re.match(
        r"^(?:(?:\d[\d,.]*\+?)\s*(?:connections?|followers?)|"
        r"\d+(?:st|nd|rd|th)\s+degree\s+connection|"
        r"(?:\d[\d,.]*\+?\s+)?mutual\s+connections?)$",
        line,
        re.I,
    ))


def _is_linkedin_authwall(title: str, description: str) -> bool:
    """Recognize common LinkedIn authwall metadata without flagging profile copy."""
    title_text = _clean(title, 300).casefold()
    description_text = _clean(description, 1000).casefold()
    title_markers = ("sign in", "join linkedin", "log in", "authwall")
    description_markers = ("sign in to linkedin", "join linkedin", "log in to linkedin")
    return any(marker in title_text for marker in title_markers) or any(
        marker in description_text for marker in description_markers
    )


def _person_from_jsonld(values: list[str]) -> dict:
    for raw in values:
        try:
            data = json.loads(raw)
        except (ValueError, TypeError):
            continue
        candidates = data if isinstance(data, list) else [data]
        for item in candidates:
            if not isinstance(item, dict):
                continue
            graph = item.get("@graph", [])
            candidates2 = graph if isinstance(graph, list) else [item]
            for person in candidates2:
                if not isinstance(person, dict):
                    continue
                kind = person.get("@type", "")
                if kind == "Person" or (isinstance(kind, list) and "Person" in kind):
                    works = person.get("worksFor") or person.get("works_for") or {}
                    if isinstance(works, list):
                        works = works[0] if works else {}
                    return {
                        "full_name": _clean(person.get("name"), 160),
                        "headline": _clean(person.get("jobTitle"), 300),
                        "company": _clean(works.get("name") if isinstance(works, dict) else works, 200),
                        "location": "",
                    }
    return {}


def inspect_public_profile(profile_url: str) -> dict:
    normalized = _profile_url(profile_url, profile_url)
    if not normalized:
        raise ValueError("Enter a valid LinkedIn /in/ or /pub/ profile URL.")
    host = (urlparse(normalized).hostname or "").lower()
    if host not in LINKEDIN_HOSTS or not _public_host(host):
        return {"profile_url": normalized, "status": "blocked", "message": "The profile host did not resolve exclusively to public IP addresses."}
    headers = {
        "User-Agent": "SynvoraithPublicProfileInspector/1.0 (+https://synvoraith-ai-labs-spam-classifier-e1vn.onrender.com)",
        "Accept": "text/html,application/xhtml+xml",
    }
    try:
        with httpx.Client(timeout=TIMEOUT, follow_redirects=False, verify=True, trust_env=False, headers=headers) as client:
            request_url = normalized
            response = None
            # Follow only a small number of same-provider redirects. Validate every
            # destination before requesting it so redirects cannot turn this into
            # an external-host fetch or an SSRF path.
            for redirect_count in range(6):
                request_host = (urlparse(request_url).hostname or "").lower()
                if (
                    urlparse(request_url).scheme != "https"
                    or request_host not in LINKEDIN_HOSTS
                    or not _public_host(request_host)
                ):
                    return {
                        "profile_url": normalized,
                        "status": "redirect_blocked",
                        "message": "LinkedIn redirected outside the approved public LinkedIn hosts. The external destination was not requested.",
                    }
                with client.stream("GET", request_url) as candidate:
                    if candidate.status_code in {301, 302, 303, 307, 308}:
                        location = candidate.headers.get("location", "")
                        if not location or redirect_count >= 5:
                            return {
                                "profile_url": normalized,
                                "status": "redirect_blocked",
                                "message": "LinkedIn returned an invalid or excessive redirect chain. Open the profile normally or import an authorized export.",
                            }
                        next_url = urljoin(request_url, location)
                        parsed_next = urlparse(next_url)
                        next_host = (parsed_next.hostname or "").lower()
                        if (
                            parsed_next.scheme != "https"
                            or next_host not in LINKEDIN_HOSTS
                            or not _public_host(next_host)
                        ):
                            return {
                                "profile_url": normalized,
                                "status": "redirect_blocked",
                                "message": "LinkedIn redirected outside the approved public LinkedIn hosts. The external destination was not requested.",
                            }
                        request_url = next_url
                        continue
                    response = candidate
                    if response.status_code in {401, 403, 429, 999}:
                        detail = "LinkedIn returned HTTP 999, so its automated-request protection refused this request." if response.status_code == 999 else "LinkedIn did not expose this profile publicly."
                        return {"profile_url": normalized, "status": "restricted", "http_status": response.status_code, "message": detail + " No sign-in, session, or access restriction was bypassed."}
                    if response.status_code != 200:
                        return {"profile_url": normalized, "status": "unavailable", "message": f"LinkedIn returned HTTP {response.status_code}."}
                    if "text/html" not in response.headers.get("content-type", "").lower():
                        return {"profile_url": normalized, "status": "unsupported", "message": "The profile response was not HTML."}
                    chunks, size = [], 0
                    for chunk in response.iter_bytes():
                        take = min(len(chunk), 1_000_000 - size)
                        if take <= 0:
                            break
                        chunks.append(chunk[:take])
                        size += take
                        if size >= 1_000_000:
                            break
                    html = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
                    break
            else:
                return {
                    "profile_url": normalized,
                    "status": "redirect_blocked",
                    "message": "LinkedIn returned too many redirects. No further destinations were requested.",
                }
            if response is None:
                return {
                    "profile_url": normalized,
                    "status": "redirect_blocked",
                    "message": "LinkedIn did not provide a usable public profile response.",
                }
    except (httpx.HTTPError, UnicodeError):
        return {"profile_url": normalized, "status": "unavailable", "message": "Could not retrieve the public profile page."}

    parser = ProfileMetadataParser()
    parser.feed(html)
    data = _person_from_jsonld(parser.json_ld)
    title = _clean(parser.meta.get("og:title") or parser.meta.get("twitter:title"), 300)
    description = _clean(parser.meta.get("og:description") or parser.meta.get("description") or parser.meta.get("twitter:description"), 1000)

    # LinkedIn may return a sign-in/join page with HTTP 200 instead of a profile.
    # Never mislabel generic login metadata as a successfully extracted person.
    if _is_linkedin_authwall(title, description):
        return {
            "profile_url": normalized,
            "status": "restricted",
            "message": "LinkedIn returned a sign-in or join page instead of public profile metadata. Import an authorized LinkedIn export to obtain available profile fields.",
        }

    if not data.get("full_name") and title:
        # LinkedIn titles often append a site suffix; remove it without inventing fields.
        name = re.split(r"\s*[|·]\s*LinkedIn\s*$", title, flags=re.I)[0].strip()
        if name.casefold() not in {"linkedin", "sign in", "join linkedin"}:
            data["full_name"] = name[:160]
    if not data.get("headline") and description:
        data["headline"] = description[:300]
    data = {
        "full_name": _clean(data.get("full_name"), 160),
        "headline": _clean(data.get("headline"), 300),
        "company": _clean(data.get("company"), 200),
        "location": _clean(data.get("location"), 160),
        "profile_url": normalized,
        "email": "",
        "source": "public_profile_html",
    }
    available = any(data[key] for key in ("full_name", "headline", "company", "location"))
    return {
        **data,
        "status": "extracted" if available else "no_public_data",
        "message": "Only metadata exposed in the returned public HTML was parsed. Empty fields were not available.",
    }


def parse_authorized_profile_csv(csv_text: str) -> dict:
    if not isinstance(csv_text, str) or not csv_text.strip():
        raise ValueError("Upload a non-empty CSV file.")
    if len(csv_text.encode("utf-8")) > MAX_CSV_BYTES:
        raise ValueError("CSV must be 5 MB or smaller.")
    try:
        reader = csv.DictReader(io.StringIO(csv_text.lstrip("\ufeff")))
        if not reader.fieldnames:
            raise ValueError("CSV must contain a header row.")
        rows = []
        seen = set()
        for raw in reader:
            if None in raw:
                raise ValueError("A CSV row contains more values than its header. Re-export the file as a standard CSV.")
            row = {
                re.sub(r"[^a-z0-9]", "", (key or "").casefold()): _clean(value, 500)
                for key, value in raw.items()
                if key
            }
            first = row.get("firstname", row.get("first", ""))
            last = row.get("lastname", row.get("last", ""))
            name = row.get("fullname") or " ".join(part for part in (first, last) if part)
            profile = (
                row.get("url") or row.get("profileurl") or row.get("linkedinurl")
                or row.get("publicprofileurl") or row.get("linkedinprofileurl") or ""
            )
            if profile:
                parsed = urlparse(profile)
                if parsed.scheme != "https" or (parsed.hostname or "").lower() not in LINKEDIN_HOSTS or not PROFILE_PATH.match(parsed.path):
                    profile = ""
                else:
                    profile = "https://www.linkedin.com" + re.sub(r"/+$", "", parsed.path) + "/"
            is_connections_export = "connectedon" in row or ("firstname" in row and "lastname" in row and "url" in row)
            record = {
                "full_name": _clean(name, 160),
                "headline": _clean(row.get("headline") or row.get("position") or row.get("jobtitle"), 300),
                "company": _clean(row.get("company") or row.get("currentcompany"), 200),
                "location": _clean(row.get("location"), 160),
                "profile_url": profile,
                "email": _clean(row.get("emailaddress") or row.get("email"), 254),
                "connection_date": _clean(row.get("connectedon") or row.get("connectiondate"), 80),
                "source": "linkedin_connections_csv" if is_connections_export else "authorized_csv_import",
                "status": "imported",
                "data_context": "Connection-export company and position values may reflect the time of connection, not the person's current role." if is_connections_export else "Imported from the user-provided CSV; values are not independently verified.",
            }
            if not any(record[key] for key in ("full_name", "headline", "company", "location", "profile_url", "email", "connection_date")):
                continue
            key = (record["profile_url"].casefold(), record["email"].casefold(), record["full_name"].casefold())
            if key in seen:
                continue
            seen.add(key)
            rows.append(record)
            if len(rows) > 5000:
                raise ValueError("CSV contains more than 5,000 usable records. Split it into smaller files.")
    except csv.Error as exc:
        raise ValueError("Could not parse this CSV. Export it as a standard UTF-8 CSV file.") from exc
    return {
        "record_count": len(rows),
        "records": rows,
        "fields_note": "Only columns present in the supplied CSV are imported. Connections exports may include First Name, Last Name, URL, Email Address, Company, Position and Connected On. Company and Position in a Connections export may be stale and are not treated as verified current profile details. Connections exports do not necessarily include full experience, education or skills.",
    }




def _extract_profile_sections(lines: list[str]) -> dict[str, list[str]]:
    """Collect visible Experience, Education and Skills sections from copied text.

    LinkedIn headings often include counts (for example, "Experience (5)") and
    copied pages include unrelated sections between the fields we want. Normalize
    those headings and stop collecting at every known section boundary.
    """
    aliases = {
        "experience": "experience", "work experience": "experience",
        "professional experience": "experience", "education": "education",
        "education history": "education", "skills": "skills",
        "top skills": "skills", "core skills": "skills",
    }
    boundary_headings = {
        "about", "activity", "featured", "recommendations", "interests",
        "honors", "honors and awards", "certifications", "licenses",
        "licenses & certifications", "projects", "publications",
        "volunteering", "causes", "courses", "languages", "organizations",
        "people also viewed",
    }
    sections = {"experience": [], "education": [], "skills": []}
    current = ""
    noise = re.compile(
        r"^(show all|see all|see more|show less|contact info|message|connect|follow|"
        r"1st|2nd|3rd|\d+ connections?|\d+ followers?|endorse)$", re.I
    )
    for raw in lines:
        line = _clean(raw, 500)
        if not line:
            continue
        normalized_heading = re.sub(r"\s*(?:\(\d+\+?\)|[·•|]\s*\d+\+?)\s*$", "", line.rstrip(":").strip()).casefold()
        heading = aliases.get(normalized_heading)
        if heading:
            current = heading
            continue
        if normalized_heading in boundary_headings or re.match(
            r"^(about|activity|featured|recommendations|interests|honors|certifications|"
            r"licenses|projects|publications|volunteering|courses|languages|organizations)\b",
            normalized_heading, re.I
        ):
            current = ""
            continue
        if current and not noise.match(line) and not _is_profile_ui_noise(line):
            value = re.sub(r"^[•▪◦*-]+\s*", "", line).strip()
            if value and value.casefold() not in {item.casefold() for item in sections[current]}:
                sections[current].append(value[:300])
                if len(sections[current]) >= 20:
                    current = ""
    return sections



def _structure_experience_entries(lines: list[str]) -> list[dict[str, str]]:
    """Group copied experience lines conservatively without inventing missing fields."""
    entries: list[dict[str, str]] = []
    date_pattern = re.compile(
        r"\b(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\.?\s*)?\d{4}"
        r"\s*(?:-|–|—|to)\s*(?:Present|Current|"
        r"(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\.?\s*)?\d{4})\b",
        re.I,
    )
    location_pattern = re.compile(r"\b(remote|hybrid|on-site|onsite)\b", re.I)
    index = 0
    while index < len(lines) and len(entries) < 20:
        title = _clean(lines[index], 200)
        if not title:
            index += 1
            continue
        entry = {"title": title, "company": "", "date_range": "", "location": ""}
        consumed = 1
        if index + 1 < len(lines):
            candidate = _clean(lines[index + 1], 250)
            date_match = date_pattern.search(candidate)
            if date_match:
                entry["date_range"] = date_match.group(0)
                consumed = 2
            elif candidate and not date_pattern.search(title):
                # Company is retained only when it is a distinct following line.
                entry["company"] = candidate.split(" · ", 1)[0].strip()
                consumed = 2
                if index + 2 < len(lines):
                    next_line = _clean(lines[index + 2], 250)
                    date_match = date_pattern.search(next_line)
                    if date_match:
                        entry["date_range"] = date_match.group(0)
                        consumed = 3
                    elif location_pattern.search(next_line):
                        entry["location"] = next_line
                        consumed = 3
        if date_pattern.search(title):
            entry["date_range"] = date_pattern.search(title).group(0)
            entry["title"] = ""
        if entry["title"] or entry["company"]:
            entries.append({key: value for key, value in entry.items() if value})
        index += consumed
    return entries

def parse_user_supplied_profile_text(profile_text: str) -> dict:
    """Extract labeled fields from profile text explicitly pasted by the user."""
    if not isinstance(profile_text, str) or not profile_text.strip():
        raise ValueError("Paste visible profile text before extracting.")
    if len(profile_text) > 30_000:
        raise ValueError("Pasted profile text must be 30,000 characters or fewer.")

    text = profile_text.replace("\r\n", "\n").replace("\r", "\n").replace("\\n", "\n").replace("\\r", "\n")
    raw_lines = [_clean(line, 500) for line in text.split("\n")]
    lines = [line for line in raw_lines if line]
    if not lines:
        raise ValueError("No readable profile text was found.")

    labels = {
        "name": "full_name", "full name": "full_name",
        "headline": "headline", "title": "headline", "position": "headline",
        "company": "company", "current company": "company",
        "location": "location", "email": "email", "email address": "email",
    }
    record = {key: "" for key in ("full_name", "headline", "company", "location", "email")}
    for line in lines:
        match = re.match(r"^([A-Za-z ]{2,24})\s*[:：]\s*(.+)$", line)
        if match:
            key = labels.get(match.group(1).strip().casefold())
            if key and not record[key]:
                record[key] = _clean(match.group(2), 254 if key == "email" else 300)

    if not record["full_name"]:
        first = next((line for line in lines if not _is_profile_ui_noise(line)), "")
        if first and not re.search(r"\b(experience|education|skills|connections|followers)\b", first, re.I):
            record["full_name"] = first[:160]

    if not record["headline"]:
        skip = re.compile(r"^(contact info|1st|2nd|3rd|message|connect|follow|experience|education|skills)\b", re.I)
        for line in lines[1:]:
            if _is_profile_ui_noise(line) or skip.search(line):
                continue
            if not re.match(r"^(name|full name|company|current company|location|email|email address)\s*[:：]", line, re.I):
                record["headline"] = line[:300]
                break

    if not record["email"]:
        email_match = re.search(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", text, re.I)
        if email_match:
            record["email"] = email_match.group(0)[:254]

    profile_match = re.search(r"https?://(?:[A-Za-z0-9-]+\.)?linkedin\.com/(?:in|pub)/[^\s<>]+", text, re.I)
    profile_url = ""
    if profile_match:
        candidate = profile_match.group(0).rstrip(".,);]")
        profile_url = _profile_url(candidate, candidate) or ""

    sections = _extract_profile_sections(raw_lines)
    experience_entries = _structure_experience_entries(sections["experience"])
    available = any(record.values()) or bool(profile_url) or any(sections.values())
    if not available:
        raise ValueError("No recognizable profile fields were found. Paste the visible name, headline, company or location text.")
    return {
        **record,
        "profile_url": profile_url,
        **sections,
        "experience_entries": experience_entries,
        "connection_date": "",
        "source": "user_pasted_profile_text",
        "status": "parsed_user_text",
        "data_context": "Parsed only from text you supplied. Verify each field against the profile; this is not a live or independently verified profile fetch.",
    }
