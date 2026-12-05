from __future__ import annotations
import json, re
from pathlib import Path
from threading import Lock
import joblib
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web"
MODELS = ROOT / "models"
app = FastAPI(title="Synvoraith AI Labs — Spam Email Classifier", version="1.0.0")
app.mount("/assets", StaticFiles(directory=WEB), name="assets")
model = None
metrics = {}
counts = {"total": 0, "spam": 0, "legitimate": 0}
lock = Lock()

class EmailInput(BaseModel):
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=3, max_length=30000)

@app.on_event("startup")
def startup():
    global model, metrics
    model_file = MODELS / "spam_model.joblib"
    metrics_file = MODELS / "metrics.json"
    if model_file.exists():
        model = joblib.load(model_file)
    if metrics_file.exists():
        metrics = json.loads(metrics_file.read_text(encoding="utf-8"))

@app.get("/", include_in_schema=False)
def home():
    return FileResponse(WEB / "index.html")

@app.get("/api/health")
def health():
    return {"status": "ok", "model_loaded": model is not None}

@app.get("/api/stats")
def stats():
    with lock:
        return {**counts, "training_emails": metrics.get("total_emails"),
                "holdout_accuracy": metrics.get("holdout_accuracy")}

@app.post("/api/predict")
def predict(payload: EmailInput):
    if model is None:
        raise HTTPException(503, "Model not trained. Run: python -m app.train")
    message = (payload.subject + "\n" + payload.body).strip()
    probs = model.predict_proba([message])[0]
    classes = list(model.classes_)
    spam = float(probs[classes.index(1)])
    ham = float(probs[classes.index(0)])
    is_spam = spam >= .5
    patterns = [
        (r"\b(urgent|immediately|act now|limited time)\b", "Urgency-focused wording"),
        (r"\b(winner|won|prize|claim your)\b", "Prize or reward language"),
        (r"\b(verify|password|account suspended|login)\b", "Account or credential language"),
        (r"https?://|www\.", "Contains a web link"),
        (r"\b(free|cash|bonus|offer)\b", "Promotional wording"),
    ]
    indicators = [label for pattern, label in patterns if re.search(pattern, message, re.I)]
    with lock:
        counts["total"] += 1
        counts["spam" if is_spam else "legitimate"] += 1
    return {
        "label": "SPAM" if is_spam else "LEGITIMATE",
        "is_spam": is_spam,
        "spam_probability": round(spam * 100, 2),
        "legitimate_probability": round(ham * 100, 2),
        "indicators": indicators,
        "note": "Model probabilities are estimates, not guarantees.",
    }
