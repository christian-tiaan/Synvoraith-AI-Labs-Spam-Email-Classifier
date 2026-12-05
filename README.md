# Synvoraith AI Labs — Spam Email Classifier

An educational spam email detection demo using Python, FastAPI and scikit-learn.

## Email verification and activity monitoring
Access is gated by email ownership verification. The backend sends a six-digit code through the configured Resend HTTPS API or SMTP fallback; codes expire after 10 minutes, are single-use, and are stored as keyed hashes. Five failed attempts invalidate a code. A database-locked per-email 60-second resend cooldown and a shared 90-send rolling 24-hour cap help protect free email-provider quotas across application instances when PostgreSQL is configured. Reservations are created before provider submission and released when the provider definitively rejects the message. Successful verification creates a signed HttpOnly browser cookie lasting 12 hours; only a hash of its random session token is stored in the database, and logout revokes that token so copied cookies stop working. Classification and statistics endpoints reject unverified requests.

The activity monitor records verification requests, sender acceptance or sending failures, failed code attempts, successful verification timestamps, and provider delivery outcomes including delayed, delivered, bounced, complained, opened, clicked, failed, suppressed, and inbound received events. Responses include browser security headers, including HSTS on HTTPS connections. The two frontend pages use a Content Security Policy that blocks inline scripts; their JavaScript is served as local static assets. API responses are marked no-store to avoid caching verification and administrative data. A successful provider submission is **not** proof of inbox delivery. A successful OTP confirmation proves the user could access that mailbox at verification time.

## Persistent database (recommended for hosted use)
The app uses local SQLite when `DATABASE_URL` is not set. For hosted use, set `DATABASE_URL` to a Neon PostgreSQL connection string. Neon offers a free plan; check its current limits before use. The app creates its required tables automatically. Do not commit the connection string.

For local development, leave `DATABASE_URL` unset to use `data/verification.sqlite3`. Test the configured database with `python -m scripts.check_database`; this checks connectivity without printing the connection string.

## Email sender configuration
For local Gmail SMTP development, configure these backend environment variables:
- `SMTP_HOST=smtp.gmail.com`
- `SMTP_PORT=587`
- `SMTP_USERNAME=your-sender@gmail.com`
- `SMTP_PASSWORD=your-Google-App-Password`
- `SMTP_FROM=your-sender@gmail.com`
- `VERIFICATION_SECRET` = random secret, at least 32 characters

Generate a secret locally: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
For Gmail, use an App Password (not your regular account password). Gmail SMTP uses TLS and has sending limits. See [Google SMTP configuration](https://developers.google.com/workspace/gmail/imap/imap-smtp). For hosted Render Free deployment, use the Resend HTTPS API instead of SMTP: set `RESEND_API_KEY` and `RESEND_FROM`. Render Free blocks outbound SMTP ports 25, 465, and 587, while the Resend API uses HTTPS. The application prefers `RESEND_API_KEY` when it is present and falls back to SMTP for local development.

Never commit SMTP credentials, Resend API keys, database URLs, or other secrets. Store them in Render Environment settings or untracked local environment variables.

## Delivery and inbound email event tracking (optional)
When using Gmail SMTP, the app records SMTP acceptance and OTP confirmation only. To track provider-confirmed delivery, bounces, complaints, and inbound messages, the app optionally supports [Resend](https://resend.com/).

Resend currently advertises a $0 Free plan with 3,000 transactional emails per month, a 100-email daily limit, up to 3 domains, 3 inboxes, 30-day event retention, and 1 webhook endpoint. Each received email counts toward the transactional email quota. Inbound receiving and sender-domain requirements must be checked in your account before relying on them. Do not enable paid overages or upgrade if maintaining a zero-cost setup. Check the provider's current [pricing](https://resend.com/pricing) and [inbound documentation](https://resend.com/features/inbound) before connecting an account.

To enable provider events:
1. Create a Resend account and verify a sender domain you control. For Render Free, configure `RESEND_API_KEY` with your private Resend API key and `RESEND_FROM` with an authorized sender address from that domain. The app sends through `https://api.resend.com/emails` over HTTPS and supplies a deterministic, secret-derived idempotency key for each OTP/email pair; do not configure Resend SMTP on Render Free.
2. In Resend, create a webhook pointing to `https://YOUR-RENDER-SERVICE.onrender.com/api/webhooks/resend`.
3. Subscribe to `email.sent`, `email.delivered`, `email.delivery_delayed`, `email.bounced`, `email.complained`, `email.opened`, `email.clicked`, `email.failed`, `email.suppressed`, and `email.received` as available for your account.
4. Copy the webhook signing secret into the Render environment variable `RESEND_WEBHOOK_SECRET`. Never put it in GitHub or browser code.
5. For inbound mail, configure Resend's receiving domain/MX setup and subscribe to `email.received`. These events only cover messages routed to the Resend receiving address/domain configured for this app. Verifying a user's Gmail, Outlook, or other address with an OTP does not grant this app access to that unrelated inbox and cannot reveal incoming messages there.

The webhook validates Svix signatures against the original request body and ignores duplicate webhook message IDs. Outbound events are attributed to their recipient addresses; inbound events are attributed to the receiving addresses in `to`, not the sender in `from`. It records email address, event type, status, and timestamp only; it does not store inbound email bodies or attachments. Gmail SMTP by itself does not provide these provider delivery webhooks. Provider acceptance must not be described as confirmed inbox delivery.

## Run locally
```powershell
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.train
$env:VERIFICATION_SECRET = python -c "import secrets; print(secrets.token_urlsafe(48))"
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000. The homepage can be previewed without sender credentials, but sending a verification code requires either a Resend API key or working SMTP configuration.

For local Resend API testing, set the API key without displaying it in the terminal:
```powershell
$secure = Read-Host "Resend API key" -AsSecureString
$env:RESEND_API_KEY = [System.Net.NetworkCredential]::new("", $secure).Password
$env:RESEND_FROM = "verify@your-verified-domain.example"
```

For local Gmail SMTP instead:
```powershell
$env:SMTP_HOST = "smtp.gmail.com"
$env:SMTP_PORT = "587"
$env:SMTP_USERNAME = "your-sender@gmail.com"
$env:SMTP_FROM = $env:SMTP_USERNAME
$secure = Read-Host "Gmail App Password" -AsSecureString
$env:SMTP_PASSWORD = ([System.Net.NetworkCredential]::new("", $secure).Password).Replace(" ", "")
```
Use a Google App Password, not your normal Gmail password. These environment values apply only to the current PowerShell session. Do not save credentials in the repository.

To use the local administrator dashboard, also set:
```powershell
$secure = Read-Host "Admin password (16+ characters)" -AsSecureString
$env:ADMIN_PASSWORD = [System.Net.NetworkCredential]::new("", $secure).Password
$env:ADMIN_SESSION_SECRET = python -c "import secrets; print(secrets.token_urlsafe(48))"
```


Run the local verification/activity tests with:
```powershell
python -m unittest discover -s tests -v
```

## Administrator monitoring dashboard
Open `/admin` to access the private monitoring dashboard. Configure `ADMIN_PASSWORD` (at least 16 characters) and `ADMIN_SESSION_SECRET` (at least 32 random characters) as private environment variables. Render's Blueprint generates `ADMIN_SESSION_SECRET`; set `ADMIN_PASSWORD` manually in the service Environment settings. The dashboard uses a signed, HttpOnly, Secure-on-HTTPS, SameSite=Strict cookie with an 8-hour lifetime. Each login creates a random session token; only its hash is stored in the configured database, and logout revokes that token server-side so a copied cookie stops working. Administrator login attempts are reserved atomically in the configured database, preventing concurrent requests from bypassing the limit; five failed attempts within a 15-minute window cause subsequent requests to be blocked for 15 minutes. The client network address is stored only as a keyed digest, and a successful login clears the counter. These controls persist across application restarts when Neon PostgreSQL is configured. Never expose the admin password in frontend code or commit it. The dashboard shows aggregate activity and client email addresses, so restrict access to trusted administrators.

## API
- `GET /api/health`
- `POST /api/webhooks/resend` — signed Resend delivery and inbound-email events; requires `RESEND_WEBHOOK_SECRET`
- `GET /api/verification/status`
- `GET /api/admin/status`
- `POST /api/admin/login` — administrator password required
- `GET /api/admin/overview` — administrator session required
- `POST /api/admin/logout`
- `GET /api/verification/activity` — verified session required
- `POST /api/verification/request` — `{"email":"you@example.com"}`
- `POST /api/verification/confirm` — `{"email":"you@example.com","code":"123456"}`
- `POST /api/predict` — verified session required

## Free hosting limitations

This configuration is a zero-cost preview/test deployment, not a production hosting promise. Render states that Free instances are intended for testing and hobby projects rather than production. A Free web service spins down after 15 minutes without inbound traffic, and its next start can take about a minute. Its filesystem is ephemeral: local SQLite files and other local changes are lost on restart, redeploy, or spin-down. Use Neon PostgreSQL for persistent app data rather than the local SQLite fallback.

### Zero-cost account safeguards

Render's Hobby workspace currently includes 5 GB of outbound bandwidth per month across the workspace. Browser responses and service-initiated public traffic (including requests to Neon and Resend) count toward it. If the included amount or build-pipeline allowance is exceeded, Render can bill overages when a payment method is attached; without a payment method, it suspends Free services or pauses new builds instead. To preserve a strict ₹0 budget, do not add a payment method or enable paid usage, and verify the Billing page's Monthly Included Usage before and during testing. A Free service being marked "Free" does not by itself guarantee that all workspace usage is incapable of generating a charge.

Neon's Free plan currently lists 100 CU-hours and 1 GB of Postgres storage per project, plus 5 GB of public network transfer per project per month. Its compute scales to zero after five minutes idle and suspends when monthly compute or transfer limits are reached; stored data is retained. Keep the app's event volume modest and monitor both providers' quotas. Resend's Free plan currently lists 3,000 emails per month and 100 per day; do not enable paid overages or upgrade. Provider quotas and prices can change, so recheck the linked official pricing/limits pages before enabling the integrations.

Render Free also blocks outbound SMTP on ports 25, 465, and 587. That is why the hosted sender uses the Resend REST API over HTTPS; SMTP is retained for local development. Render includes 750 free instance hours per workspace per calendar month and can suspend Free services when usage limits are reached. Do not enable paid overages, add paid services, or upgrade while preserving the ₹0 budget. Review the current [Render Free limitations](https://render.com/docs/free) before deployment.

## Render deployment checklist
The Blueprint creates one Free web service and trains the classifier during the build. It sets `REQUIRE_DATABASE_URL=true`, so the hosted health check remains HTTP 503 until a persistent Neon `DATABASE_URL` is configured; it cannot silently report ready while using ephemeral SQLite. It intentionally asks for only `DATABASE_URL` during the initial sync. This avoids requesting a Resend API key or webhook signing secret before the public service URL exists.

Before approving the first Blueprint sync:
1. Create a Neon PostgreSQL Free project and copy its pooled connection string. Keep it private.
2. Review the proposed Render service and confirm the Free plan.
3. Approve the Blueprint sync in Render and provide `DATABASE_URL` through Render's secure approval flow or service Environment page. Do not send the connection string in chat or commit it.
4. Wait for the build and deployment to finish. Check `/api/health`; it should return HTTP 200 only after the trained model is loaded and the configured database responds successfully.

After the service is live, add these variables in the Render service Environment page:
- `RESEND_API_KEY` = your private Resend API key
- `RESEND_FROM` = a sender address authorized by your verified Resend domain
- `ADMIN_PASSWORD` = a strong unique password of at least 16 characters
- `RESEND_WEBHOOK_SECRET` = the signing secret from the Resend webhook you create after deployment

Save the environment changes and let Render deploy the updated configuration. Configure the Resend webhook URL as `https://YOUR-SERVICE.onrender.com/api/webhooks/resend`, then subscribe to the supported email events. Configure inbound receiving only if your Resend account and domain support it. The webhook signing secret cannot be set until Resend has generated it for the live endpoint.

For local development outside Render, Gmail SMTP can use `smtp.gmail.com`, port `587`, your Gmail address, and a Google App Password. Gmail SMTP does not provide Resend delivery webhooks, so provider-confirmed delivery/bounce/inbound metrics will not be populated by Gmail alone.

After the first public deployment, run the unauthenticated smoke checks from the repository root:

```powershell
python -m scripts.smoke_test https://YOUR-SERVICE.onrender.com
```

This checks that the homepage, admin page, and API schema are reachable, the trained model and database are ready, and unverified/admin-protected endpoints reject anonymous requests. It does not send email or replace the real OTP, database persistence, and provider-webhook tests.

## Hosting notes
Render Free service storage is ephemeral. Use Neon PostgreSQL via `DATABASE_URL` for verification codes, verified email records, revocable client verification sessions, activity history, administrator login lockout state, revocable administrator sessions, and OTP send-quota reservations. The model artifact is built during deployment from the historical Apache SpamAssassin public corpus. Corpus downloads are streamed and limited to 100 MB per archive. Extraction is bounded to 20,000 entries and 512 MB of uncompressed data per archive, with a 2 MB per-message read limit; failed or empty downloads are discarded. The model artifact is built during deployment. This project is a demo, not a production mail-security service. Do not submit confidential emails. Model predictions are estimates, not guarantees.
