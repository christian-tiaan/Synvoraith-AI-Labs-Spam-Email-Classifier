# Synvoraith AI Labs — Spam Email Classifier

An educational, open-source email spam detection application built with Python, FastAPI and scikit-learn.

## Features
- Classifies an email subject and body as **Spam** or **Legitimate**.
- TF-IDF text features and a Multinomial Naive Bayes classifier.
- Displays probability estimates and simple message indicators.
- Responsive web interface served by the API.
- API health and session statistics endpoints.

## Dataset
The training script downloads the public Apache SpamAssassin corpus (spam and easy-ham email archives). This is a historical research corpus, not a complete representation of modern spam and phishing. Evaluate on recent, representative email data before any operational use.

## Run locally
Python 3.11 or newer is recommended.

```powershell
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m app.train
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000

## API
- `GET /api/health`
- `GET /api/stats`
- `POST /api/predict` with JSON `{"subject":"...","body":"..." }`

## Deployment
A Render Blueprint is included and configured for the **Free** plan. Model training downloads the public dataset during the build, so the first build can take several minutes. Render Free services may sleep after inactivity.

No paid APIs or subscriptions are required.

## Responsible use
This is an AI Labs demonstration, not a production mail gateway. Do not submit confidential emails or personal information. Model probabilities are estimates, not guarantees.
