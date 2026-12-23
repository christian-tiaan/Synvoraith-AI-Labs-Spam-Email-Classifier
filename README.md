# Synvoraith AI Labs — Email Validator & Spam Email Classifier

A zero-cost-oriented email analysis demo built with Python, FastAPI, and scikit-learn.

## Email address validation

Customers enter an email address and receive a result immediately. No OTP, email sending, account signup, or inbox access is required.

The validator performs:
- **Syntax check:** validates the address structure and normalizes the address.
- **Domain/mail-routing check:** queries public DNS over HTTPS for MX records. If no MX record exists, it checks A/AAAA records for the RFC implicit-MX fallback.
- **Risk indicators:** flags a small built-in list of disposable-email domains and common role-based mailbox names.

Possible overall results:
- `valid`: syntax and public domain mail-routing checks passed.
- `invalid`: syntax is invalid, the domain does not exist, or no mail-routing/address records were found.
- `risky`: the domain has mail routing, but a known disposable domain or role-based mailbox indicator was found.
- `unknown`: DNS could not be confirmed at the time of the request.

The DNS request sends only the domain name to Cloudflare's public DNS-over-HTTPS resolver; it does not send the full email address to that resolver. The checker does not send email or probe mailboxes.

**Important limitations:** MX records show that a domain has a mail-routing configuration; they do not prove that a particular mailbox exists, is active, or accepts messages. A definitive mailbox check is not reliably available for Gmail, Outlook, and many other providers without sending a confirmation message or using provider-authorized access. Recent send/receive activity is not publicly observable from an email address. That feature would require explicit customer authorization through a supported Gmail/Outlook OAuth integration; it is not claimed by this version.

## Read-only Outlook mailbox activity

The Outlook integration supports explicit mailbox-owner authorization using Microsoft OAuth authorization-code flow with PKCE and OIDC identity-token validation.

- `GET /api/mailbox-activity/status` reports provider configuration readiness without exposing secret values.
- `GET /api/mailbox-activity/outlook/connect` starts the owner's Microsoft sign-in.
- `GET /api/mailbox-activity/outlook/connection` reports whether this browser session has a connected Outlook mailbox.
- `GET /api/mailbox-activity/outlook/activity` checks the newest Inbox and Sent Items timestamps within the last 30 days.
- `POST /api/mailbox-activity/outlook/disconnect` removes the locally stored encrypted tokens for this browser session.

The activity check selects only `receivedDateTime` or `sentDateTime`, requests at most one result per folder, and does not read or store message bodies, subjects, sender/recipient details, attachments, or message IDs. It does not send email or probe SMTP.

A positive result means the mailbox owner-authorized account has recent Inbox and/or Sent Items activity. No activity in the checked 30-day window does not prove that an address is invalid or permanently inactive. Provider errors and expired authorization are reported as unknown/reauthorization-required, not as inactivity.

### Microsoft app registration required

Before owner sign-in can work, register an application in Microsoft Entra ID:

1. Add a **Web** platform redirect URI exactly as shown below.
2. Configure delegated Microsoft Graph permissions: `User.Read` and `Mail.ReadBasic`.
3. Request the OIDC scopes `openid` and `offline_access` through the application.
4. Create a client secret and store it only in Render's private Environment settings.

Redirect URI:

```text
https://synvoraith-ai-labs-spam-classifier-e1vn.onrender.com/api/mailbox-activity/outlook/callback
```

Required Render variables: `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET`, and `MICROSOFT_REDIRECT_URI`. The application also uses `MAILBOX_TOKEN_ENCRYPTION_SECRET`, which is already generated in Render. Never commit credentials or paste them into chat.

Gmail remains a separate, not-yet-implemented provider path. The restricted `gmail.metadata` scope can require Google's OAuth verification and security assessment for production use; do not assume it is ready merely because Gmail client credentials are configured.

## Business email finder

The Email Finder takes a full name and company domain (for example, "Tim Cook" and "apple.com"), then generates common address permutations such as firstlast, first.last, and last. It checks the domain's public mail-routing configuration once and presents each generated address as an unverified candidate.

- `POST /api/email/find` — `{"full_name":"Jane Doe","company_domain":"company.com"}`.
- No email is sent and no SMTP mailbox probing is performed.
- Candidate mailbox existence and recent sending/receiving activity remain unknown.
- The company domain, not the full candidate addresses, is sent to the public DNS resolver. Names and generated candidates are not persisted.

This is a privacy-conscious candidate generator, not an inbox-discovery guarantee or an exact reproduction of EXPERTE.com's server-side mailbox checks.

### Public-source lookup

The Email Finder also has a public-source mode that searches a small set of pages on the supplied company's HTTPS website (homepage and common Contact, About, Team, Press, Privacy, and Careers paths).

- `POST /api/email/find-public` — `{"company_domain":"company.com"}`.
- Results include the published address, the page URL where it appeared, syntax status, and the domain's mail-routing status.
- Only addresses on the supplied company domain or its subdomains are retained; the finder does not invent personal address combinations in this mode.
- The lookup is bounded to a maximum of 7 HTML pages, 750 KB per page, and a short request timeout.
- Website pages are read-only. Redirects are not followed, no email is sent, no SMTP mailbox probe is made, and no inbox is accessed.
- A publicly listed address is **not** proof that its mailbox exists or is active. Individual mailbox status remains `unknown`.

Use this mode when you need an address that the organization itself has published. If no address is found, that does not mean the organization has no working email address; it means none was found in the limited pages checked.

## Spam message classification

The separate classifier analyzes a pasted email subject and body using TF-IDF features and a Naive Bayes model trained on a public spam corpus. Its probabilities are estimates, not guarantees. Do not submit confidential email content.

## Scan summary history

After a successful classification, the browser can save a short report summary locally: timestamp, model label, spam probability, contextual risk score/level, phishing level, and counts of URLs and attachment filenames. The browser stores at most 30 entries in local storage. Message body, subject, sender address, URL values, and attachment filenames are not stored in scan history or sent to a history endpoint. History stays in that browser and can be cleared from the Reports page; clearing browser site data also removes it. The server's aggregate `/api/stats` counters remain in-memory and are not a durable audit log.

## API

- `POST /api/email/validate` — `{"email":"person@example.com"}`; returns syntax, domain/mail-routing, mailbox certainty, recent-activity certainty, risk flags, and an overall status.
- `POST /api/email/find-public` — `{"company_domain":"company.com"}`; finds addresses published on the supplied company website and returns source-page URLs. Mailbox existence remains unverified.
- `POST /api/email/find` — `{"full_name":"Jane Doe","company_domain":"company.com"}`; generates common address candidates without claiming mailbox verification.
- `POST /api/predict` — `{"subject":"...","body":"..." }`; classifies message content.
- `GET /api/stats` — in-memory classification counts and model metrics.
- `GET /api/health` — model and configured database readiness.
- `GET /docs` — interactive API documentation.

The old OTP request/confirm endpoints and Resend webhook are no longer exposed.

## Hosting and database

The Render Blueprint creates one Free Python web service. The application uses the existing Neon PostgreSQL project for persistent administrator session and login-lockout state. Set `DATABASE_URL` in Render's private Environment settings. The Blueprint generates `ADMIN_SESSION_SECRET`; set a strong `ADMIN_PASSWORD` (at least 16 characters) privately in Render if the administrator page is used.

Render Free services can sleep after inactivity and have ephemeral local storage. Neon Free has usage limits. Check both providers' current limits and keep paid upgrades/overages disabled to maintain a ₹0 budget. Do not add a payment method if you need to prevent charges.

## Security and privacy

- API responses use `Cache-Control: no-store`.
- Browser pages use a restrictive Content Security Policy and security headers.
- Email validation results are calculated on request and are not written to the database.
- Do not submit confidential email contents to the spam classifier.
- Administrator credentials, database URLs, and other secrets must stay in provider environment settings and must never be committed to GitHub.


## LinkedIn profile link scraper

The workspace includes a **LinkedIn Profile Link Scraper** under the tool directory. Submit one to five HTTPS LinkedIn profile/page URLs, one per line. The API reads only the publicly returned HTML and extracts links whose paths identify LinkedIn member profiles (/in/ or /pub/).

- UI route: /?page=linkedin-scraper
- API: POST /api/linkedin/extract-profile-links
- Request body: {"page_urls":["https://www.linkedin.com/in/example/"]}
- Response includes unique profile_links, per-page access status, and a privacy note.
- Page count and response size are bounded. Redirects are not followed.

**Access limitation:** LinkedIn may return a sign-in wall, access restriction, rate limit, or other response instead of public profile HTML. The scraper does not sign in, use cookies/session tokens, bypass access controls, evade anti-bot systems, or collect private profile data. Restricted pages may therefore return no profile links. Use only pages you are authorized to inspect and comply with LinkedIn's terms.


## LinkedIn lead generation: permitted profile URL import

The dedicated Lead Generation section accepts up to 500 LinkedIn profile URLs per batch. Users can paste profile URLs or import a UTF-8 CSV up to 5 MB; the browser extracts LinkedIn `/in/` and `/pub/` URLs, removes duplicates, and sends only those URLs for normalization. Direct profile URLs are collected without requesting the profile pages, so LinkedIn HTTP 999/login-wall responses do not prevent URL import.

The optional public-page inspector is limited to five non-profile pages per request and only extracts links from HTML LinkedIn makes publicly accessible. LinkedIn People search result pages are identified but not scraped. A People search URL with blank `keywords` does not specify a search term.

This workflow imports profile links, not profile biographies, emails, employment histories, or other member data. Use LinkedIn-authorized APIs or approved exports for data collection; the tool does not use credentials, cookies, browser sessions, access-control bypasses, or anti-bot evasion.
