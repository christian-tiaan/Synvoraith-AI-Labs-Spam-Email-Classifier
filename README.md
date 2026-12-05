# Synvoraith AI Labs — Spam Email Classifier

An educational spam email detection demo using Python, FastAPI and scikit-learn.

## Email verification
Access is gated by email ownership verification. The backend sends a six-digit code through SMTP; codes expire after 10 minutes, are single-use, and are stored as keyed hashes. Five failed attempts invalidate a code. Successful verification creates a signed HttpOnly browser cookie lasting 12 hours. Classification and statistics endpoints reject unverified requests.

Configure these backend environment variables:
- `SMTP_HOST=smtp.gmail.com`
- `SMTP_PORT=587`
- `SMTP_USERNAME=your-sender@gmail.com`
- `SMTP_PASSWORD=your-Google-App-Password`
- `SMTP_FROM=your-sender@gmail.com`
- `VERIFICATION_SECRET` = random secret, at least 32 characters

Generate a secret locally: `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
For Gmail, use an App Password (not your regular account password). Gmail SMTP uses TLS and has sending limits. See [Google SMTP configuration](https://developers.google.com/workspace/gmail/imap/imap-smtp).

Never commit SMTP credentials or secrets. Store them in Render Environment settings or an untracked local environment file.

## Run locally
```powershell
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.train
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000.

## API
- `GET /api/health`
- `GET /api/verification/status`
- `POST /api/verification/request` — `{"email":"you@example.com"}`
- `POST /api/verification/confirm` — `{"email":"you@example.com","code":"123456"}`
- `POST /api/predict` — verified session required

Verification records are stored in SQLite. Render Free storage is ephemeral, so users may need to verify again after a restart or redeploy. This is a demo, not a production mail-security service. Do not submit confidential emails. Model predictions are estimates, not guarantees.
