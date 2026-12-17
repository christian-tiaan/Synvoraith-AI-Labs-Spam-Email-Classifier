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

## Business email finder

The Email Finder generates common address formats from a person's first and last name plus a company domain (for example, first.last, firstlast, first initial + last, and related patterns). It checks the domain's public mail-routing configuration once and presents each generated address as an unverified candidate.

- `POST /api/email/find` — `{"first_name":"Jane","last_name":"Doe","company_domain":"company.com"}`.
- No email is sent and no SMTP mailbox probing is performed.
- Candidate mailbox existence and recent sending/receiving activity remain unknown.
- The company domain, not the full candidate addresses, is sent to the public DNS resolver. Names and generated candidates are not persisted.

This is a privacy-conscious candidate generator, not an inbox-discovery guarantee or an exact reproduction of EXPERTE.com's server-side mailbox checks.

## Spam message classification

The separate classifier analyzes a pasted email subject and body using TF-IDF features and a Naive Bayes model trained on a public spam corpus. Its probabilities are estimates, not guarantees. Do not submit confidential email content.

## Scan summary history

After a successful classification, the browser can save a short report summary locally: timestamp, model label, spam probability, contextual risk score/level, phishing level, and counts of URLs and attachment filenames. The browser stores at most 30 entries in local storage. Message body, subject, sender address, URL values, and attachment filenames are not stored in scan history or sent to a history endpoint. History stays in that browser and can be cleared from the Reports page; clearing browser site data also removes it. The server's aggregate `/api/stats` counters remain in-memory and are not a durable audit log.

## API

- `POST /api/email/validate` — `{"email":"person@example.com"}`; returns syntax, domain/mail-routing, mailbox certainty, recent-activity certainty, risk flags, and an overall status.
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
