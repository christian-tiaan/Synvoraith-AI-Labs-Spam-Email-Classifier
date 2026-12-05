from __future__ import annotations
import json, re, os, hmac, hashlib, time, secrets
from email.utils import parseaddr
from svix.webhooks import Webhook
from pathlib import Path
from threading import Lock
import joblib
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from app.verification import request_code, confirm_code, verified_email, set_session, clear_session, get_activity, get_admin_overview, record_provider_event, reserve_admin_login_attempt, clear_admin_login_failures, create_admin_session, admin_session_exists, revoke_admin_session, connect

ROOT=Path(__file__).resolve().parents[1]; WEB=ROOT/"web"; MODELS=ROOT/"models"
app=FastAPI(title="Synvoraith AI Labs — Spam Email Classifier",version="1.3.0")

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.url.path in ("/", "/admin"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data:; font-src 'self' https://fonts.gstatic.com; "
            "connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response
app.mount("/assets",StaticFiles(directory=WEB),name="assets")
model=None; metrics={}; counts={"total":0,"spam":0,"legitimate":0}; lock=Lock()
class EmailInput(BaseModel):
    subject:str=Field(default="",max_length=500)
    body:str=Field(min_length=3,max_length=30000)
class EmailRequest(BaseModel):
    email:str=Field(min_length=5,max_length=254)
class CodeRequest(EmailRequest):
    code:str=Field(pattern=r"^\d{6}$")
class AdminLoginRequest(BaseModel):
    password:str=Field(min_length=1,max_length=256)
@app.on_event("startup")
def startup():
    global model,metrics
    if (MODELS/"spam_model.joblib").exists(): model=joblib.load(MODELS/"spam_model.joblib")
    if (MODELS/"metrics.json").exists(): metrics=json.loads((MODELS/"metrics.json").read_text(encoding="utf-8"))
@app.get("/",include_in_schema=False)
def home(): return FileResponse(WEB/"index.html")
@app.get("/admin",include_in_schema=False)
def admin_home(): return FileResponse(WEB/"admin.html")
@app.post("/api/webhooks/resend")
async def resend_webhook(request:Request):
    webhook_secret=os.getenv("RESEND_WEBHOOK_SECRET","")
    if not webhook_secret:
        raise HTTPException(503,"Resend webhook signing secret is not configured.")
    # Enforce the limit while streaming so oversized requests are not fully buffered.
    chunks=[]
    total=0
    async for chunk in request.stream():
        total+=len(chunk)
        if total>1024*1024:
            raise HTTPException(413,"Webhook payload is too large.")
        chunks.append(chunk)
    raw=b"".join(chunks)
    headers={name:request.headers.get(name) for name in ("svix-id","svix-timestamp","svix-signature")}
    if not all(headers.values()):
        raise HTTPException(400,"Missing webhook signature headers.")
    try:
        event=Webhook(webhook_secret).verify(raw.decode("utf-8"),headers)
    except Exception:
        raise HTTPException(400,"Webhook signature verification failed.")
    if not isinstance(event,dict) or not isinstance(event.get("data"),dict):
        raise HTTPException(400,"Invalid webhook event payload.")
    event_type=event.get("type","")
    status_map={
        "email.sent":"sent",
        "email.delivered":"delivered",
        "email.delivery_delayed":"delivery_delayed",
        "email.bounced":"bounced",
        "email.complained":"complained",
        "email.opened":"opened",
        "email.clicked":"clicked",
        "email.failed":"failed",
        "email.suppressed":"suppressed",
        "email.received":"received",
        "inbox.email.received":"received",
    }
    status=status_map.get(event_type)
    if not status:
        return {"received":True,"recorded":False,"reason":"unsupported_event"}
    data=event["data"]
    # Track inbound messages against the receiving mailbox (to), not the sender.
    raw_addresses=data.get("to") or []
    if isinstance(raw_addresses,str):
        raw_addresses=[raw_addresses]
    elif not isinstance(raw_addresses,list):
        raw_addresses=[]
    emails=set()
    for raw_address in raw_addresses:
        email=parseaddr(str(raw_address))[1].strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}",email):
            raise HTTPException(422,"Webhook event does not contain valid email addresses.")
        emails.add(email)
    if not emails:
        raise HTTPException(422,"Webhook event does not contain a valid email address.")
    event_id=headers["svix-id"]
    inserted_count=0
    for email in sorted(emails):
        inserted=record_provider_event(
            "resend",f"{event_id}:{email}",email,"email_"+status,status,
            "Resend provider event recorded; message content is not stored."
        )
        inserted_count+=int(inserted)
    return {"received":True,"recorded":inserted_count>0,"recorded_recipients":inserted_count}


@app.get("/api/health")
def health():
    if model is None:
        return JSONResponse(status_code=503,content={"status":"not_ready","model_loaded":False})
    require_database=os.getenv("REQUIRE_DATABASE_URL","").strip().lower() in {"1","true","yes"}
    if require_database and not os.getenv("DATABASE_URL","").strip():
        return JSONResponse(
            status_code=503,
            content={"status":"not_ready","model_loaded":True,"database":"not_configured"},
        )
    try:
        db=connect()
        try:
            db.execute("SELECT 1").fetchone()
        finally:
            db.close()
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"status":"not_ready","model_loaded":True,"database":"unavailable"},
        )
    return {"status":"ok","model_loaded":True,"database":"ok"}
@app.get("/api/verification/status")
def verification_status(request:Request):
    email=verified_email(request); return {"verified":bool(email),"email":email}
@app.post("/api/verification/request")
def send_verification(payload:EmailRequest):
    email=payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}",email): raise HTTPException(422,"Enter a valid email address.")
    request_code(email)
    return {"message":"Verification code sent. Check your inbox and spam folder."}
@app.post("/api/verification/confirm")
def verify(payload:CodeRequest,request:Request):
    email=payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}",email): raise HTTPException(422,"Enter a valid email address.")
    if not confirm_code(email,payload.code): raise HTTPException(400,"Code is invalid, expired, or has exceeded the retry limit.")
    response=JSONResponse({"verified":True,"email":email})
    set_session(response,email,secure=request.url.scheme=="https")
    return response
@app.post("/api/verification/logout")
def logout(request:Request):
    response=JSONResponse({"verified":False}); clear_session(response,request); return response
def require_verified(request:Request):
    email=verified_email(request)
    if not email: raise HTTPException(401,"Verify your email address before using the classifier.")
    return email
@app.get("/api/verification/activity")
def verification_activity(email:str=Depends(require_verified)):
    return {"activity":get_activity(email)}

ADMIN_COOKIE="synvoraith_admin"
ADMIN_SESSION_TTL=28800
def admin_secret():
    value=os.getenv("ADMIN_SESSION_SECRET","")
    if len(value)<32: raise HTTPException(503,"Administrator session secret is not configured.")
    return value.encode()
def admin_cookie_valid(request:Request):
    try:
        exp,token,sig=request.cookies.get(ADMIN_COOKIE,"").split("|",2)
        payload=f"admin|{exp}|{token}"
        expected=hmac.new(admin_secret(),payload.encode(),hashlib.sha256).hexdigest()
        now=int(time.time())
        return int(exp)>=now and hmac.compare_digest(sig,expected) and admin_session_exists(token,now)
    except Exception: return False
def require_admin(request:Request):
    if not admin_cookie_valid(request): raise HTTPException(401,"Administrator login required.")
@app.post("/api/admin/login")
def admin_login(payload:AdminLoginRequest,request:Request):
    password=os.getenv("ADMIN_PASSWORD","")
    if len(password)<16 or len(os.getenv("ADMIN_SESSION_SECRET",""))<32:
        raise HTTPException(503,"Set ADMIN_PASSWORD (at least 16 characters) and ADMIN_SESSION_SECRET.")
    client=request.client.host if request.client else "unknown"
    # A keyed digest avoids storing or exposing raw client network addresses.
    client_key=hmac.new(
        admin_secret(),f"admin-login|{client}".encode("utf-8"),hashlib.sha256
    ).hexdigest()
    now=int(time.time())
    _attempts,locked=reserve_admin_login_attempt(client_key,now)
    if locked:
        raise HTTPException(429,"Too many administrator login attempts. Try again in 15 minutes.")
    supplied=payload.password
    password_matches=(
        isinstance(supplied,str)
        and hmac.compare_digest(supplied.encode("utf-8"),password.encode("utf-8"))
    )
    if not password_matches:
        raise HTTPException(401,"Incorrect administrator password.")
    clear_admin_login_failures(client_key)
    exp=now+ADMIN_SESSION_TTL
    token=secrets.token_urlsafe(32)
    create_admin_session(token,exp)
    sig=hmac.new(admin_secret(),f"admin|{exp}|{token}".encode(),hashlib.sha256).hexdigest()
    response=JSONResponse({"authenticated":True})
    response.set_cookie(ADMIN_COOKIE,f"{exp}|{token}|{sig}",max_age=ADMIN_SESSION_TTL,httponly=True,secure=request.url.scheme=="https",samesite="strict",path="/")
    return response
@app.get("/api/admin/status")
def admin_status(request:Request): return {"authenticated":admin_cookie_valid(request)}
@app.post("/api/admin/logout")
def admin_logout(request:Request):
    cookie=request.cookies.get(ADMIN_COOKIE,"")
    parts=cookie.split("|",2)
    if len(parts)==3:
        try:
            revoke_admin_session(parts[1])
        except Exception as exc:
            raise HTTPException(503,"Could not revoke the administrator session. Retry logout.") from exc
    response=JSONResponse({"authenticated":False})
    response.delete_cookie(ADMIN_COOKIE,path="/",httponly=True,secure=request.url.scheme=="https",samesite="strict")
    return response
@app.get("/api/admin/overview")
def admin_overview(_admin=Depends(require_admin)): return get_admin_overview()
@app.get("/api/stats")
def stats(_email:str=Depends(require_verified)):
    with lock: return {**counts,"training_emails":metrics.get("total_emails"),"holdout_accuracy":metrics.get("holdout_accuracy")}
@app.post("/api/predict")
def predict(payload:EmailInput,_email:str=Depends(require_verified)):
    if model is None: raise HTTPException(503,"Model not trained. Run: python -m app.train")
    message=(payload.subject+"\n"+payload.body).strip()
    probs=model.predict_proba([message])[0]; classes=list(model.classes_)
    spam=float(probs[classes.index(1)]); ham=float(probs[classes.index(0)]); is_spam=spam>=.5
    patterns=[(r"\b(urgent|immediately|act now|limited time)\b","Urgency-focused wording"),(r"\b(winner|won|prize|claim your)\b","Prize or reward language"),(r"\b(verify|password|account suspended|login)\b","Account or credential language"),(r"https?://|www\.","Contains a web link"),(r"\b(free|cash|bonus|offer)\b","Promotional wording")]
    indicators=[label for pattern,label in patterns if re.search(pattern,message,re.I)]
    with lock:
        counts["total"]+=1; counts["spam" if is_spam else "legitimate"]+=1
    return {"label":"SPAM" if is_spam else "LEGITIMATE","is_spam":is_spam,"spam_probability":round(spam*100,2),"legitimate_probability":round(ham*100,2),"indicators":indicators,"note":"Model probabilities are estimates, not guarantees."}
