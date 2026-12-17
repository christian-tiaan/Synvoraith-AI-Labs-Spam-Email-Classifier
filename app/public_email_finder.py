"""Extract business email addresses explicitly published on a company's HTTPS website."""
from __future__ import annotations
import ipaddress, re, socket
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
import httpx
from email_validator import EmailNotValidError, validate_email
from app.email_finder import _normalize_domain
from app.email_validation import DNSLookupUnavailable, _domain_mail_route

MAX_PAGES, MAX_BYTES, TIMEOUT = 7, 750_000, 4.0
EMAIL_RE = re.compile(r"(?i)(?<![\w.+-])[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+")
PATHS = ("/", "/contact", "/contact-us", "/about", "/team", "/press", "/privacy", "/careers")

class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.emails = [], set()
    def handle_starttag(self, tag, attrs):
        href = dict(attrs).get("href", "")
        if tag == "a" and href:
            if href.lower().startswith("mailto:"):
                address = href[7:].split("?", 1)[0].strip()
                if address: self.emails.add(address)
            else: self.links.append(href)
    def handle_data(self, data):
        self.emails.update(EMAIL_RE.findall(data))

def _public_host(host):
    try: records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError: return False
    return bool(records) and all(ipaddress.ip_address(r[4][0].split("%",1)[0]).is_global for r in records)

def _clean_email(value, domain):
    value = value.strip().strip(".,;:()[]<>\\\"'").lower()
    try: address = validate_email(value, check_deliverability=False, allow_smtputf8=False).normalized.lower()
    except EmailNotValidError: return None
    email_domain = address.rsplit("@",1)[1]
    return address if email_domain == domain or email_domain.endswith("." + domain) else None

def find_public_emails(company_domain):
    domain = _normalize_domain(company_domain)
    try: domain_status, domain_detail = _domain_mail_route(domain)
    except DNSLookupUnavailable: domain_status, domain_detail = "unknown", "Domain mail-routing status could not be confirmed."
    if not _public_host(domain):
        return {"domain":domain,"domain_status":domain_status,"domain_detail":domain_detail,"pages_checked":0,"candidate_count":0,"candidates":[],"summary":"The website host could not be safely resolved to a public IP address.","privacy":"No mailbox was contacted."}
    root = "https://" + domain
    queue = deque(urljoin(root, p) for p in PATHS)
    visited, found, pages = set(), {}, 0
    headers = {"User-Agent":"SynvoraithPublicContactFinder/1.0","Accept":"text/html"}
    with httpx.Client(timeout=TIMEOUT, follow_redirects=False, verify=True, trust_env=False, headers=headers) as client:
        while queue and pages < MAX_PAGES:
            url = queue.popleft()
            parsed = urlparse(url)
            if parsed.scheme != "https" or parsed.hostname not in {domain, "www."+domain}: continue
            url = url.split("#",1)[0]
            if url in visited: continue
            visited.add(url)
            try:
                with client.stream("GET", url) as response:
                    if response.status_code != 200 or "text/html" not in response.headers.get("content-type","").lower(): continue
                    chunks, size = [], 0
                    for chunk in response.iter_bytes():
                        remaining = MAX_BYTES + 1 - size
                        if remaining <= 0: break
                        chunks.append(chunk[:remaining])
                        size += min(len(chunk), remaining)
                        if size > MAX_BYTES: break
                    raw = b"".join(chunks)[:MAX_BYTES]
                    encoding = response.encoding or "utf-8"
                parser = PageParser()
                parser.feed(raw.decode(encoding, errors="replace"))
                pages += 1
                for raw_email in parser.emails:
                    address = _clean_email(raw_email, domain)
                    if address: found.setdefault(address,set()).add(url)
                for href in parser.links:
                    link = urlparse(urljoin(url,href))
                    if link.scheme == "https" and link.hostname in {domain,"www."+domain} and any(x in link.path.lower() for x in ("contact","about","team","press","privacy","career")):
                        queue.append(link._replace(query="",fragment="").geturl())
            except (httpx.HTTPError, UnicodeError, ValueError):
                continue
    candidates = [{"email":a,"source_status":"publicly_listed","source_urls":sorted(urls),"syntax_status":"valid","domain_status":domain_status,"mailbox_status":"unknown","mailbox_detail":"Publicly listed; individual inbox existence and deliverability are not confirmed."} for a,urls in sorted(found.items())]
    summary = (f"Found {len(candidates)} publicly listed address(es) on {domain}. Individual inboxes are not verified." if candidates else f"No public address was found on {domain} in {pages} checked page(s).")
    return {"domain":domain,"domain_status":domain_status,"domain_detail":domain_detail,"pages_checked":pages,"candidate_count":len(candidates),"candidates":candidates,"summary":summary,"privacy":"Only HTTPS pages on the supplied company domain were checked. No email was sent, no SMTP mailbox probe was made, and no inbox was accessed."}
