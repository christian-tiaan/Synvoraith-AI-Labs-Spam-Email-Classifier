from __future__ import annotations
import json, re
from pathlib import Path
from threading import Lock
import joblib
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from app.verification import request_code, confirm_code, verified_email, set_session, clear_session, get_activity

ROOT=Path(__file__).resolve().parents[1]; WEB=ROOT/"web"; MODELS=ROOT/"models"
app=FastAPI(title="Synvoraith AI Labs — Spam Email Classifier",version="1.2.0")
app.mount("/assets",StaticFiles(directory=WEB),name="assets")
model=None; metrics={}; counts={"total":0,"spam":0,"legitimate":0}; lock=Lock()
class EmailInput(BaseModel):
    subject:str=Field(default="",max_length=500)
    body:str=Field(min_length=3,max_length=30000)
class EmailRequest(BaseModel):
    email:str=Field(min_length=5,max_length=254)
class CodeRequest(EmailRequest):
    code:str=Field(min_length=6,max_length=6)
@app.on_event("startup")
def startup():
    global model,metrics
    if (MODELS/"spam_model.joblib").exists(): model=joblib.load(MODELS/"spam_model.joblib")
    if (MODELS/"metrics.json").exists(): metrics=json.loads((MODELS/"metrics.json").read_text(encoding="utf-8"))
@app.get("/",include_in_schema=False)
def home(): return FileResponse(WEB/"index.html")
@app.get("/api/health")
def health(): return {"status":"ok","model_loaded":model is not None}
@app.get("/api/verification/status")
def verification_status(request:Request):
    email=verified_email(request); return {"verified":bool(email),"email":email}
@app.get("/api/verification/activity")
def verification_activity(email:str=Depends(require_verified)):
    return {"activity":get_activity(email)}
@app.post("/api/verification/request")
def send_verification(payload:EmailRequest):
    email=payload.email.strip().lower()
    if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}",email): raise HTTPException(422,"Enter a valid email address.")
    request_code(email)
    return {"message":"Verification code sent. Check your inbox and spam folder."}
@app.post("/api/verification/confirm")
def verify(payload:CodeRequest,request:Request):
    email=payload.email.strip().lower()
    if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}",email): raise HTTPException(422,"Enter a valid email address.")
    if not confirm_code(email,payload.code): raise HTTPException(400,"Code is invalid, expired, or has exceeded the retry limit.")
    response=JSONResponse({"verified":True,"email":email})
    set_session(response,email,secure=request.url.scheme=="https")
    return response
@app.post("/api/verification/logout")
def logout():
    response=JSONResponse({"verified":False}); clear_session(response); return response
def require_verified(request:Request):
    email=verified_email(request)
    if not email: raise HTTPException(401,"Verify your email address before using the classifier.")
    return email
@app.get("/api/stats")
def stats(_email:str=Depends(require_verified)):
    with lock: return {**counts,"training_emails":metrics.get("total_emails"),"holdout_accuracy":metrics.get("holdout_accuracy")}
@app.post("/api/predict")
def predict(payload:EmailInput,_email:str=Depends(require_verified)):
    if model is None: raise HTTPException(503,"Model not trained. Run: python -m app.train")
    message=(payload.subject+"\\n"+payload.body).strip()
    probs=model.predict_proba([message])[0]; classes=list(model.classes_)
    spam=float(probs[classes.index(1)]); ham=float(probs[classes.index(0)]); is_spam=spam>=.5
    patterns=[(r"\\b(urgent|immediately|act now|limited time)\\b","Urgency-focused wording"),(r"\\b(winner|won|prize|claim your)\\b","Prize or reward language"),(r"\\b(verify|password|account suspended|login)\\b","Account or credential language"),(r"https?://|www\\.","Contains a web link"),(r"\\b(free|cash|bonus|offer)\\b","Promotional wording")]
    indicators=[label for pattern,label in patterns if re.search(pattern,message,re.I)]
    with lock:
        counts["total"]+=1; counts["spam" if is_spam else "legitimate"]+=1
    return {"label":"SPAM" if is_spam else "LEGITIMATE","is_spam":is_spam,"spam_probability":round(spam*100,2),"legitimate_probability":round(ham*100,2),"indicators":indicators,"note":"Model probabilities are estimates, not guarantees."}
