from __future__ import annotations
import json, re, os, hmac, hashlib, time, secrets
from pathlib import Path
from threading import Lock
import joblib
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from app.verification import get_admin_overview, reserve_admin_login_attempt, clear_admin_login_failures, create_admin_session, admin_session_exists, revoke_admin_session, connect
from app.email_validation import validate_address
from app.mailbox_activity import mailbox_activity_status
from app.outlook_oauth import router as outlook_oauth_router
from app.outlook_activity import router as outlook_activity_router
from app.email_finder import find_email_candidates
from app.public_email_finder import find_public_emails
from app.linkedin_link_scraper import extract_linkedin_profile_links
from app.linkedin_profile_data import inspect_public_profile, parse_authorized_profile_csv, parse_user_supplied_profile_text
from app.message_security import analyze_message_security
from app.phishing_analysis import analyze_phishing_risk
from app.attachment_analysis import analyze_attachments
from app.authentication_analysis import analyze_authentication_results
from app.domain_dns_analysis import analyze_domain_dns

ROOT=Path(__file__).resolve().parents[1]; WEB=ROOT/"web"; MODELS=ROOT/"models"
app=FastAPI(title="Synvoraith AI Labs — Spam Email Classifier",version="1.4.0")
app.include_router(outlook_oauth_router)
app.include_router(outlook_activity_router)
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
            "img-src 'self' data: https://raw.githubusercontent.com; font-src 'self' https://fonts.gstatic.com; "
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
    sender_email:str=Field(default="",max_length=254)
    subject:str=Field(default="",max_length=500)
    body:str=Field(min_length=3,max_length=30000)
    attachment_names:list[str]=Field(default_factory=list,max_length=20)
    authentication_headers:str=Field(default="",max_length=12000)

    @field_validator("sender_email", "subject", "body", mode="before")
    @classmethod
    def trim_text_fields(cls, value):
        return value.strip() if isinstance(value, str) else value

    @field_validator("body")
    @classmethod
    def require_non_whitespace_body(cls, value):
        if not value:
            raise ValueError("Email content must contain at least one non-whitespace character.")
        return value

    @field_validator("authentication_headers", mode="before")
    @classmethod
    def trim_authentication_headers(cls, value):
        return value.strip() if isinstance(value, str) else value

    @field_validator("attachment_names", mode="before")
    @classmethod
    def clean_attachment_names(cls, value):
        if value is None:
            return []
        if not isinstance(value, list):
            raise ValueError("Attachment names must be supplied as a list.")
        if len(value) > 20:
            raise ValueError("A maximum of 20 attachment names can be checked at once.")
        cleaned = []
        for name in value:
            if not isinstance(name, str):
                raise ValueError("Each attachment name must be text.")
            name = name.strip()
            if len(name) > 255:
                raise ValueError("Attachment filenames must be 255 characters or fewer.")
            if name:
                cleaned.append(name)
        return cleaned
class EmailValidationRequest(BaseModel):
    email:str=Field(min_length=1,max_length=254)
class EmailFinderRequest(BaseModel):
    full_name:str=Field(min_length=1,max_length=160)
    company_domain:str=Field(min_length=3,max_length=253)

class PublicEmailFinderRequest(BaseModel):
    company_domain:str=Field(min_length=3,max_length=253)

    @field_validator("company_domain", mode="before")
    @classmethod
    def trim_public_finder_domain(cls, value):
        return value.strip() if isinstance(value, str) else value
class LinkedInLinkScraperRequest(BaseModel):
    page_urls:list[str]=Field(min_length=1,max_length=500)

    @field_validator("page_urls", mode="before")
    @classmethod
    def clean_page_urls(cls, value):
        if not isinstance(value, list):
            raise ValueError("Page URLs must be supplied as a list.")
        cleaned=[item.strip() for item in value if isinstance(item, str) and item.strip()]
        if len(cleaned) != len(value):
            raise ValueError("Every page URL must be a non-empty string.")
        if len(cleaned)>500:
            raise ValueError("A maximum of 500 LinkedIn profile URLs can be imported at once.")
        return cleaned

class LinkedInProfileInspectRequest(BaseModel):
    profile_urls:list[str]=Field(min_length=1,max_length=10)

    @field_validator("profile_urls", mode="before")
    @classmethod
    def clean_profile_urls(cls, value):
        if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
            raise ValueError("Every profile URL must be a non-empty string.")
        return list(dict.fromkeys(item.strip() for item in value))

class LinkedInProfileCsvRequest(BaseModel):
    csv_text:str=Field(min_length=1,max_length=5_000_000)

class LinkedInPastedProfileRequest(BaseModel):
    profile_text:str=Field(min_length=1,max_length=30_000)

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
    return {"status":"ok","model_loaded":True,"database":"ok","build_commit":os.getenv("RENDER_GIT_COMMIT","unknown")}
@app.get("/api/mailbox-activity/status")
def mailbox_activity_readiness():
    """Report setup only; this endpoint never accesses an inbox."""
    return mailbox_activity_status()


@app.post("/api/email/validate")
def email_validate(payload:EmailValidationRequest):
    return validate_address(payload.email)

@app.post("/api/email/find-public")
def email_find_public(payload:PublicEmailFinderRequest):
    try:
        return find_public_emails(payload.company_domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/api/linkedin/extract-profile-links")
def linkedin_extract_profile_links(payload:LinkedInLinkScraperRequest):
    try:
        return extract_linkedin_profile_links(payload.page_urls)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/api/linkedin/inspect-profiles")
def linkedin_inspect_profiles(payload:LinkedInProfileInspectRequest):
    results=[]
    for profile_url in payload.profile_urls:
        try:
            results.append(inspect_public_profile(profile_url))
        except ValueError as exc:
            results.append({"profile_url":profile_url,"status":"invalid_url","message":str(exc)})
    return {
        "requested":len(payload.profile_urls),
        "extracted":sum(item.get("status")=="extracted" for item in results),
        "restricted":sum(item.get("status") in {"restricted","redirect_blocked","blocked"} for item in results),
        "records":results,
        "privacy":"Only publicly returned profile HTML is inspected. No login, cookies, session tokens, access-control bypass or anti-bot evasion is used."
    }

@app.post("/api/linkedin/import-profile-csv")
def linkedin_import_profile_csv(payload:LinkedInProfileCsvRequest):
    try:
        return parse_authorized_profile_csv(payload.csv_text)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/api/linkedin/parse-profile-text")
def linkedin_parse_profile_text(payload:LinkedInPastedProfileRequest):
    try:
        record=parse_user_supplied_profile_text(payload.profile_text)
        return {"record_count":1,"records":[record],"source":"user_pasted_profile_text","message":"Parsed only the text supplied by the user; verify the extracted fields."}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.post("/api/email/find")
def email_find(payload:EmailFinderRequest):
    try:
        return find_email_candidates(payload.full_name, payload.company_domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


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
def public_model_evaluation():
    if not metrics:
        return None
    fields = (
        "dataset", "evaluation_method", "training_emails", "test_emails",
        "holdout_accuracy", "balanced_accuracy",
        "spam_precision", "spam_recall", "spam_f1",
        "legitimate_precision", "legitimate_recall", "legitimate_f1",
        "confusion_matrix", "cross_validation", "model_comparison",
    )
    return {key: metrics[key] for key in fields if key in metrics}


@app.get("/api/stats")
def stats():
    with lock:
        return {
            **counts,
            "training_emails": metrics.get("total_emails"),
            "holdout_accuracy": metrics.get("holdout_accuracy"),
            "model_evaluation": public_model_evaluation(),
        }
@app.post("/api/predict")
def predict(payload:EmailInput):
    if model is None: raise HTTPException(503,"Model not trained. Run: python -m app.train")
    message=(payload.subject+"\n"+payload.body).strip()
    probs=model.predict_proba([message])[0]; classes=list(model.classes_)
    spam=float(probs[classes.index(1)]); ham=float(probs[classes.index(0)]); is_spam=spam>=.5
    patterns=[(r"\b(urgent|immediately|act now|limited time)\b","Urgency-focused wording"),(r"\b(winner|won|prize|claim your)\b","Prize or reward language"),(r"\b(verify|password|account suspended|login)\b","Account or credential language"),(r"https?://|www\.","Contains a web link"),(r"\b(free|cash|bonus|offer)\b","Promotional wording")]
    indicators=[label for pattern,label in patterns if re.search(pattern,message,re.I)]
    # Categorized spam-language lexicon. These are indicators, not a definitive spam verdict.
    spam_lexicon={
        "urgency_and_threats": [
            "urgent","urgently","immediately","act now","action required","action needed",
            "response required","respond immediately","respond now","reply immediately",
            "limited time","limited time offer","time is running out","expires today",
            "offer expires","last chance","final chance","final notice","final warning",
            "important notice","urgent notice","security alert","immediate action",
            "within 24 hours","within 48 hours","today only","ends today","hurry",
            "don't delay","do not delay","don't miss out","before it is too late",
            "your account will be closed","account will be suspended","account will be terminated",
            "service will be disconnected","legal action","arrest warrant","court case",
            "penalty will apply","failure to respond","avoid suspension","avoid closure",
            "your access will be blocked","final reminder","overdue notice"
        ],
        "money_prizes_and_gifts": [
            "winner","you won","you have won","congratulations","congratulations you won",
            "prize","cash prize","grand prize","jackpot","lottery","lottery winner",
            "lucky winner","selected winner","claim your prize","claim your reward",
            "claim your gift","claim now","free gift","gift card","gift voucher",
            "shopping voucher","cashback","cash back","bonus","welcome bonus",
            "sign up bonus","reward","exclusive reward","free money","easy money",
            "make money","earn money","earn extra income","guaranteed income",
            "double your money","instant payout","instant cash","cash transfer",
            "unclaimed money","unclaimed funds","unclaimed assets","inheritance",
            "beneficiary","fund release","funds waiting","payment released",
            "tax refund","government grant","grant approved","compensation payment",
            "you are eligible","pre-approved","no purchase necessary","risk free",
            "100% free","absolutely free","free of charge","free trial","special offer",
            "exclusive offer","once in a lifetime","too good to be true"
        ],
        "banking_payments_and_investments": [
            "bank account","credit card","debit card","card details","card number",
            "cvv","security code","bank details","account number","routing number",
            "wire transfer","bank transfer","international transfer","payment required",
            "payment failed","payment declined","payment overdue","update payment",
            "confirm payment","verify payment","refund pending","pending refund",
            "invoice attached","overdue invoice","fake invoice","unpaid invoice",
            "payment receipt","transaction failed","unauthorized transaction",
            "suspicious transaction","investment opportunity","high returns",
            "guaranteed returns","daily profit","profit guaranteed","double returns",
            "crypto investment","bitcoin investment","cryptocurrency giveaway",
            "forex signals","trading bot","passive income","no risk investment",
            "limited investment slots","send funds","send money","western union",
            "moneygram","gift cards payment","pay with gift cards"
        ],
        "account_identity_and_credentials": [
            "verify your account","verify account","confirm your account",
            "validate your account","account verification","identity verification",
            "confirm your identity","verify your identity","update your details",
            "update your information","confirm your details","password expired",
            "reset your password","change your password","password reset",
            "login attempt","new login","unusual login","unusual activity",
            "suspicious activity","account suspended","account locked",
            "account restricted","account compromised","account disabled",
            "account on hold","sign in","log in","re enter your password",
            "one time password","one-time password","otp","verification code",
            "authentication code","security code","pin number","Aadhaar",
            "aadhaar","pan card","kyc update","complete your kyc","kyc pending",
            "update kyc","upi pin","upi account","net banking","internet banking",
            "social security number","date of birth","personal information",
            "confidential information","sensitive information","upload your id",
            "identity document","passport details","tax identification"
        ],
        "links_downloads_and_attachments": [
            "click here","click below","click the link","click this link",
            "tap here","open this link","visit this link","follow this link",
            "download now","download the attachment","open attachment",
            "see attached file","enable macros","enable content","view document",
            "view invoice","view statement","track your package","track shipment",
            "confirm delivery","secure link","login link","redirect link",
            "shortened link","bit.ly","tinyurl","t.co","http://","https://","www."
        ],
        "impersonation_and_deception": [
            "dear customer","dear user","dear account holder","dear beneficiary",
            "dear valued customer","dear friend","undisclosed recipient",
            "we noticed unusual activity","we detected unusual activity",
            "your account needs attention","we have detected","verify immediately",
            "on behalf of","official notification","government notice",
            "tax department","income tax department","customs department",
            "police department","law enforcement","court authority",
            "bank security department","support team","technical support",
            "customer care","help desk","microsoft support","apple support",
            "amazon support","paypal support","netflix support","bank alert",
            "impersonation","spoofed sender","fake support","fake website",
            "phishing","scam","fraud","fraudulent","deceptive","confidential",
            "keep this private","do not tell anyone","do not share",
            "secret deal","no questions asked","act discreetly",
            "you have been selected","selected beneficiary","randomly selected"
        ],
        "delivery_customs_and_order_scams": [
            "package delivery failed","delivery attempt failed","parcel on hold",
            "package on hold","customs fee","customs charge","delivery fee",
            "redelivery fee","shipping fee","unpaid shipping","address incomplete",
            "confirm delivery address","tracking number","shipment delayed",
            "your parcel","your package","order confirmation","order cancelled",
            "order on hold","payment for order","pay import duty","customs clearance",
            "release your package","delivery notification"
        ],
        "employment_and_business_opportunities": [
            "work from home","earn from home","no experience needed",
            "no experience required","easy work","part time job","remote job offer",
            "job offer","instant hiring","hiring immediately","work at home",
            "make money online","earn from your phone","daily payment",
            "weekly payout","typing job","data entry job","registration fee",
            "pay to apply","processing fee","training fee","guaranteed placement",
            "business opportunity","be your own boss","financial freedom",
            "multi level marketing","mlm opportunity","investment required"
        ],
        "health_adult_and_personal_claims": [
            "miracle cure","miracle treatment","cure all","instant weight loss",
            "lose weight fast","burn fat fast","weight loss pills","anti aging",
            "look younger","enhancement pills","doctor recommended",
            "clinically proven","100% guaranteed","no side effects",
            "limited medical offer","adult content","explicit photos",
            "private photos","meet singles","dating opportunity"
        ],
        "charity_emergency_and_emotional_pressure": [
            "urgent donation","donate now","help a family","humanitarian crisis",
            "emergency relief fund","disaster relief donation","charity donation",
            "support our cause","act of kindness","god bless you",
            "you are our only hope","orphanage donation","medical emergency",
            "hospital bill","help me transfer","stranded abroad",
            "family emergency","send assistance","urgent help needed"
        ],
        "suspicious_sender_and_message_patterns": [
            "reply with your details","send your details","send your password",
            "share your otp","share the verification code","provide your pin",
            "provide your bank details","confirm your card details",
            "wire the money","pay the fee first","processing charge",
            "advance fee","upfront fee","release fee","activation fee",
            "account reactivation","claim within","limited slots available",
            "act before midnight","you must respond","failure to comply",
            "this is not a joke","you have been chosen","do not ignore",
            "kindly respond","kindly verify","kindly click","dear sir or madam"
        ]
    }
    spam_lexicon["urgency_and_threats"].extend(["act now","act immediately","act fast","act before midnight","apply here","apply online","before it's too late","cancel now","cancellation required","claim now","click now","click me to download","click to remove","contact us immediately","deal ending soon","do it now","don't hesitate","don't waste time","expires today","final call","for instant access","get now","get started now","hurry up","information you requested","must read","now only","offer expires","only 24 hours left","purchase now","sign up free today","supplies are limited","take action now","time limited","top urgent","what are you waiting for","while supplies last"])
    spam_lexicon["money_prizes_and_gifts"].extend(["claim your prize","free prize","50% off","affordable deal","avoid bankruptcy","bad credit","billion dollars","billionaire","cash out","claim your discount","double your wealth","earn cash","earn extra income","earn from home","earn monthly","earn per month","earn per week","earn per year","easy income","for just $","increase revenue","instant earnings","instant income","make money fast","money-back guarantee","one hundred percent free","only $","price protection","profits","save $","subject to credit","unbeatable offer","why pay more","your income","free priority mail","guaranteed deposit"])
    spam_lexicon["banking_payments_and_investments"].extend(["accept cash cards","cashcashcash","credit or debit","credit bureaus","dollars","earn $","investment advice","no risk investment","double your wealth","guaranteed 5% roi","cash-out","mortgage","refinance","subject to credit","us dollars","for only","check or money order"])
    spam_lexicon["account_identity_and_credentials"].extend(["access your account","account update","activate now","change password","click to verify","confirm your details","confidential information","data breach","free antivirus","important update","improve security","install now","last warning","log in now","new login detected","online account","payment details needed","phishing alert","secure payment","security breach","security update","update account","verify identity","warning message","aadhaar card","pan details","upi pin required"])
    spam_lexicon["links_downloads_and_attachments"].extend(["click me to download","click this link","click to get","click to remove","download attachment","download now","enable macros","enable content","for instant access","open attachment","view invoice","view statement","short url","url shortener","bit.ly link","tinyurl link"])
    spam_lexicon["impersonation_and_deception"].extend(["as seen on","bulk email","direct email","mass email","not junk","not spam","this isn't a scam","this isn't junk","this isn't spam","we hate spam","undisclosed","unsecured credit","unsecured debt","unsolicited","no catch","no gimmick","no hidden costs","no hidden fees","no strings attached","no questions asked","no purchase necessary","cancel at any time","confidentiality","direct marketing","internet marketing","marketing solution","online marketing","sent in compliance","terms and conditions"])
    spam_lexicon["delivery_customs_and_order_scams"].extend(["delivery notification","parcel delivery failed","package delivery failed","shipping notification","customs clearance","import duty","pay import duty","release your package","redelivery fee","tracking update","shipment tracking"])
    spam_lexicon["employment_and_business_opportunities"].extend(["additional income","be your own boss","earn per day","earn weekly","easy money online","fast cash","get paid","join millions","work at home","work from home opportunity","no experience needed","no experience required","instant hiring","registration fee required","processing fee required","requires initial investment","business opportunity","multi-level marketing"])
    spam_lexicon["health_adult_and_personal_claims"].extend(["100% natural","all natural","certified organic","clinical trial","cure for","diet pill","doctor recommended","double blind study","fat burner","fast weight loss","get slim","guaranteed weight loss","hair growth","lose weight fast","medical breakthrough","natural remedy","no prescription needed","online pharmacy","over-the-counter","pain relief","prescription drugs","reverse aging","safe and effective","scientifically proven","secret formula","youthful skin","human growth hormone","weight loss","meet singles","viagra","valium","vicodin","xanax"])
    spam_lexicon["charity_emergency_and_emotional_pressure"].extend(["emergency relief fund","disaster relief donation","humanitarian crisis","you are our only hope","help a family","orphanage donation","hospital bill","stranded abroad","family emergency","urgent help needed","send assistance"])
    spam_lexicon["money_prizes_and_gifts"].extend(["free","guaranteed"])
    spam_lexicon["suspicious_sender_and_message_patterns"].extend(["$$","€€€","£££","f r e e","f r e e trial","cashcashcash","can we have a minute of your time","kindly respond","kindly verify","kindly click","reply asap","answer asap","for your eyes only","guaranteed winner","winning numbers","casino bonus","free chips","free spins","gamble online","online betting","online casino","poker tournament","risk-free bet","slots jackpot","spin to win","bet now","big win","jackpot","vip offer","xxx","adult content","exclusive access"])
    # Expanded phrase coverage from the supplied industry reference list.
    # Phrases remain contextual indicators; none is a standalone spam verdict.
    expanded_terms={
        "urgency_and_threats": """act immediately|apply now|apply here|apply online|access now|become a member|before it's too late|buy direct|buy now|buy today|call free|call me|call now|can't live without|claim your discount|click|click to get|click to remove|deal ending soon|do it today|don't delete|ending soon|exclusive deal|expires|final call|for instant access|get it now|great offer|hurry up|immediate|instant|new customers only|now|now only|one time|order shipped by|order status|order today|please read|rush|see for yourself|sign up free|special offer|take action|this won't last|too late|urgent response needed|what are you waiting for|will not believe your eyes""",
        "money_prizes_and_gifts": """$$|100% free|50% off|accept credit cards|additional income|amazing|bargain|best price|best rates|big bucks|billion|billion dollars|cash bonus|cashcashcash|cents on the dollar|check or money order|collect|compare rates|consolidate debt|consolidate your debt|credit bureaus|credit card offers|double your|double your cash|double your income|earn $|earn cash|earn extra cash|earn per week|easy terms|eliminate bad credit|eliminate debt|expect to earn|extra cash|extra income|fast cash|financial freedom|financially independent|for free|free access|free consultation|free grant money|free hosting|free info|free installation|free investment|free leads|free membership|free money|free preview|free priority mail|free quote|free sample|free website|full refund|get out of debt|get paid|giveaway|hidden assets|hidden charges|home based|home employment|homebased business|income from home|increase sales|increase traffic|increase your sales|incredible deal|join millions|join millions of americans|lowest insurance rates|lowest price|luxury car|make $|make money|million dollars|money back|money making|month trial offer|more internet traffic|mortgage rates|no age restrictions|no catch|no claim forms|no cost|no credit check|no deposit required|no disappointment|no experience|no fees|no gimmick|no hidden|no hidden costs|no interest|no inventory|no investment|no medical exams|no middleman|no obligation|no purchase necessary|no questions asked|no selling|no strings attached|one hundred percent free|one hundred percent guaranteed|pennies a day|potential earnings|price|prices|pure profit|refinance home|requires initial investment|reserves the right|risk free|risk-free|save big money|save up to|serious cash|serious only|shopping spree|stock alert|stock disclaimer statement|stock pick|the best rates|thousands|unbeatable|unconsolidated debt|university diplomas|unlimited|unsecured credit|unsecured debt|us dollars|vacation offers|valuables|warranty|weekend getaway|win|winning|won|you have been selected|your income""",
        "banking_payments_and_investments": """accept credit cards|billing|billing address|cash|check|claims|consolidate debt|credit|debt|finance|insurance|investment decision|mortgage|mortgage rates|pre-approved|refinance|stock alert|stock pick|subject to credit|unsecured credit|unsecured debt""",
        "account_identity_and_credentials": """passwords|social security number|verify your account|confidential information|billing address|copy accurately|print form signature""",
        "links_downloads_and_attachments": """download|email harvest|form|print out and fax|visit our website|web traffic|search engine|search engine listings|search engines|new domain extensions""",
        "impersonation_and_deception": """according to laws|as seen on|auto email removal|avoids bankruptcy|beneficiary|bulk email|cannot be combined with any other offer|celebrity|certified|compliance|confidentially on all orders|copy dvds|dear email|dear friend|dear somebody|diagnostic|dig up dirt on friends|direct email|direct marketing|divorce|email marketing|freedom|friend|gift certificate|gold|hello|hidden|if only it were that easy|important information regarding|in accordance with laws|info you requested|information you requested|internet market|internet marketing|junk|legal|life insurance|loan|maintained|mass email|medicine|medium|meet singles|message contains|message contains disclaimer|mlm|multi level marketing|multi-level marketing|name brand|never|nigerian|not junk|notspam|online biz opportunity|online degree|online marketing|opt in|performance|phone|problem|produced and sent out|promise|promise you|real thing|refinancing|removal|removal instructions|removes wrinkles|replied|request|responds|reversing aging|round the world|safeguards|satisfaction|satisfaction guaranteed|section 301|sent in compliance|solution|spam|special promotion|stainless steel|stop|stop snoring|strong buy|stuff on sale|success|teen|terms and conditions|the following form|they keep your money — no refund!|they're just giving it away|this isn't a spam|this isn't junk|this isn't spam|trial|undiluted|unsolicited|unsubscribe|verify|we honor all|what's keeping you?|while you sleep|who really wins?|why pay more?|wife""",
        "delivery_customs_and_order_scams": """order shipped by|order status|order confirmation|order today|tracking number|delivery fee|shipping fee|customs fee|customs charge""",
        "employment_and_business_opportunities": """be your own boss|home based|home employment|homebased business|income from home|online biz opportunity|work at home|work from home|additional income|financial freedom""",
        "health_adult_and_personal_claims": """all natural|lose weight|lose weight fast|removes wrinkles|reversing aging|stop snoring|weight loss|medicine|meet singles|wife""",
        "charity_emergency_and_emotional_pressure": """collect child support|beneficiary|help me transfer|you are a winner""",
        "suspicious_sender_and_message_patterns": """bulk email|mass email|direct email|email harvest|undisclosed recipient|auto email removal|notspam|not junk|this isn't spam|this isn't junk|we hate spam|message contains disclaimer|print out and fax|copy accurately|sent in compliance|unsubscribe|stop|remove"""
    }
    for category, raw_terms in expanded_terms.items():
        existing={term.casefold() for term in spam_lexicon[category]}
        spam_lexicon[category].extend(
            term for term in raw_terms.split("|")
            if term and term.casefold() not in existing
        )

    # Additional high-signal phrases from the supplied reference list.
    # Common single words are deliberately not treated as decisive evidence.
    additional_terms={
        "urgency_and_threats": """apply now|buy today|call now|claim your discount|contact us immediately|deal ending soon|don't hesitate|don't miss out|expires today|final call|last chance|limited offer|limited time|new customers only|offer expires|order now|supplies are limited|take action now|urgent response needed|while supplies last""",
        "money_prizes_and_gifts": """100% free|50% off|additional income|cash bonus|double your cash|double your income|earn extra cash|fast cash|financially independent|free consultation|free gift|free grant money|free hosting|free installation|free investment|free leads|free membership|free money|free offer|free preview|free quote|free sample|full refund|get out of debt|home based business|income from home|increase your sales|make money|money back|no credit check|no deposit required|no hidden costs|no obligation|no purchase necessary|one hundred percent guaranteed|potential earnings|pure profit|risk free|save big money|save up to|shopping spree|unsecured debt|weekend getaway|you have been selected""",
        "banking_payments_and_investments": """accept credit cards|billing address|cash advance|credit card offers|eliminate debt|investment decision|lowest insurance rates|lowest price|mortgage rates|pre-approved|refinance home|stock disclaimer statement|stock pick|subject to credit|wire transfer fee""",
        "account_identity_and_credentials": """account update|passwords|print form signature|social security number|verify your account|update your details|update your information|copy accurately""",
        "links_downloads_and_attachments": """auto email removal|click to get|download attachment|email harvest|print out and fax|search engine listings|visit our website""",
        "impersonation_and_deception": """according to laws|cannot be combined with any other offer|confidentially on all orders|dear somebody|dig up dirt on friends|if only it were that easy|important information regarding|info you requested|message contains disclaimer|online degree|print out and fax|promise you|satisfaction guaranteed|the following form|they keep your money — no refund!|they're just giving it away|this isn't a spam|what's keeping you?|who really wins?|why pay more?""",
        "delivery_customs_and_order_scams": """order shipped by|order status|pay import duty|release your package|redelivery fee|shipping notification|shipment tracking|tracking update""",
        "employment_and_business_opportunities": """be your own boss|earn per week|home employment|homebased business|online biz opportunity|work at home|work from home|no experience required""",
        "health_adult_and_personal_claims": """all natural|lose weight|removes wrinkles|reversing aging|stop snoring|weight loss pills|miracle cure|no medical exams""",
        "charity_emergency_and_emotional_pressure": """collect child support|emergency relief fund|help a family|orphanage donation|you are our only hope""",
        "suspicious_sender_and_message_patterns": """bulk email|direct email|mass email|notspam|not junk|this isn't junk|this isn't spam|we hate spam|undisclosed recipient|unsubscribe|sent in compliance"""
    }
    for category, raw_terms in additional_terms.items():
        existing={term.casefold() for term in spam_lexicon[category]}
        spam_lexicon[category].extend(
            term for term in raw_terms.split("|")
            if term and term.casefold() not in existing
        )

    def normalize_spam_text(value):
        # Normalize common visual obfuscation without changing the original email.
        value=re.sub(r"[\u200b-\u200f\ufeff]","",value or "")
        value=re.sub(r"(?<=[A-Za-z0-9])[._-](?=[A-Za-z0-9])","",value)
        value=value.translate(str.maketrans({"0":"o","1":"i","3":"e","4":"a","5":"s","7":"t","@":"a","$":"s"}))
        return value.casefold()

    generic_terms={"free","for free","urgent","urgently","offer","bonus","cash","winner","prize","account","verify","login","password","payment","gift","congratulations","guaranteed","click","now","download","trial","stop","remove","unsubscribe","hello","friend","phone","problem","legal","gold","medicine","request","respond","instant","expires","billing","credit","insurance","check","success","solution","never","price","prices","order today","special offer","great offer","best price","lowest price","visit our website","search engine","web traffic","terms and conditions"}
    def matched_terms(text, suppress_generic=True):
        found=[]
        normalized=normalize_spam_text(text)
        for category,terms in spam_lexicon.items():
            for term in terms:
                normalized_term=normalize_spam_text(term)
                pattern=(r"(?<![a-z0-9_])"+re.escape(normalized_term)+r"(?![a-z0-9_])") if term not in {"http://","https://","www."} else re.escape(normalized_term)
                if re.search(pattern,normalized):
                    # Generic words are useful context, but should not be highlighted
                    # as standalone spam evidence when the ML model considers the email legitimate.
                    if suppress_generic and term.casefold() in generic_terms and spam < 0.5:
                        continue
                    found.append({"term":term,"category":category})
        return found
    # Keep raw lexical matches for the separate risk score, while suppressing weak generic words in the display for likely legitimate messages.
    subject_raw_matches=matched_terms(payload.subject, suppress_generic=False)
    body_raw_matches=matched_terms(payload.body, suppress_generic=False)
    subject_matches=matched_terms(payload.subject)
    body_matches=matched_terms(payload.body)
    spam_word_matches=[]
    for category in spam_lexicon:
        for item in spam_lexicon[category]:
            locations=[]
            if any(match["term"].casefold()==item.casefold() for match in subject_matches): locations.append("subject")
            if any(match["term"].casefold()==item.casefold() for match in body_matches): locations.append("content")
            if locations: spam_word_matches.append({"term":item,"category":category,"locations":locations})
    subject_terms=[item["term"] for item in subject_matches]
    body_terms=[item["term"] for item in body_matches]
    # Contextual heuristic: supporting evidence only; it does not override the ML label.
    subject_norm=normalize_spam_text(payload.subject)
    body_norm=normalize_spam_text(payload.body)
    subject_words=re.findall(r"\b[\w$%]+\b", payload.subject)
    all_caps_words=[word for word in subject_words if len(word)>1 and word.isalpha() and word.isupper()]
    caps_ratio=(len(all_caps_words)/len(subject_words)) if subject_words else 0.0
    punctuation_bursts=len(re.findall(r"[!?]{3,}|\${3,}", payload.subject+" "+payload.body))
    raw_subject_terms=[item["term"] for item in subject_raw_matches]
    raw_body_terms=[item["term"] for item in body_raw_matches]
    generic_hits=sum(1 for term in raw_subject_terms+raw_body_terms if term.casefold() in generic_terms)
    strong_subject=[term for term in raw_subject_terms if term.casefold() not in generic_terms]
    strong_body=[term for term in raw_body_terms if term.casefold() not in generic_terms]
    strong_total=len(strong_subject)+len(strong_body)
    # Weak generic vocabulary must not inflate category diversity or contextual risk.
    distinct_categories=len({item["category"] for item in subject_raw_matches+body_raw_matches if item["term"].casefold() not in generic_terms})
    repeated_terms=[]
    for term in set(strong_subject+strong_body):
        normalized_term=normalize_spam_text(term)
        pattern=(r"(?<![a-z0-9_])"+re.escape(normalized_term)+r"(?![a-z0-9_])")
        occurrences=len(re.findall(pattern,subject_norm))+len(re.findall(pattern,body_norm))
        if occurrences>1: repeated_terms.append(term)
    score=min(100,
        min(strong_total,6)*9 + min(generic_hits,3)*2 + min(distinct_categories,4)*4
        + (8 if len(strong_subject)>=2 else 0)
        + (7 if caps_ratio>=0.5 and len(subject_words)>=4 else 0)
        + (6 if punctuation_bursts else 0)
        + (7 if repeated_terms else 0)
    )
    risk_signals=[]
    if strong_total>=2: risk_signals.append("Multiple spam-related phrases appear in the message.")
    if len(strong_subject)>=2: risk_signals.append("Several spam indicators are concentrated in the subject line.")
    if generic_hits: risk_signals.append("Generic promotional or urgency words appear; these are weak signals on their own.")
    if caps_ratio>=0.5 and len(subject_words)>=4: risk_signals.append("The subject uses excessive ALL CAPS.")
    if punctuation_bursts: risk_signals.append("The message contains repeated promotional punctuation.")
    if repeated_terms: risk_signals.append("A spam-related phrase is repeated.")
    if distinct_categories>=3: risk_signals.append("Indicators span several risk categories.")
    risk_level="high" if score>=45 else "moderate" if score>=20 else "low"
    risk_analysis={"score":score,"level":risk_level,"signals":risk_signals,"matched_phrase_count":strong_total,"generic_word_count":generic_hits,"subject_indicator_count":len(strong_subject),"all_caps_subject_ratio":round(caps_ratio,2),"repeated_punctuation":punctuation_bursts}
    with lock:
        counts["total"]+=1; counts["spam" if is_spam else "legitimate"]+=1
    security_checks=analyze_message_security(payload.sender_email,payload.subject,payload.body)
    phishing_analysis=analyze_phishing_risk(payload.sender_email,payload.subject,payload.body)
    attachment_analysis=analyze_attachments(payload.attachment_names,payload.subject,payload.body)
    authentication_analysis=analyze_authentication_results(payload.authentication_headers)
    domain_dns_analysis=analyze_domain_dns(payload.sender_email)
    return {"label":"SPAM" if is_spam else "LEGITIMATE","is_spam":is_spam,"spam_probability":round(spam*100,2),"legitimate_probability":round(ham*100,2),"indicators":indicators,"matched_terms":{"subject":subject_terms,"content":body_terms},"spam_word_matches":spam_word_matches,"risk_analysis":risk_analysis,"security_checks":security_checks,"url_risk_analysis":{**security_checks["links"].get("risk_analysis",{}),"links":security_checks["links"].get("links",[]),"count":security_checks["links"].get("count",0),"flags":security_checks["links"].get("flags",[])},"phishing_analysis":phishing_analysis,"attachment_analysis":attachment_analysis,"authentication_analysis":authentication_analysis,"domain_dns_analysis":domain_dns_analysis,"note":"Highlighted terms are common spam-related signals, not proof of spam. Sender and link checks are offline indicators, not authentication or reputation verification."}
