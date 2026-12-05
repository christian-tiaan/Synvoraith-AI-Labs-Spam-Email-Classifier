import hashlib, hmac, os, secrets, smtplib, sqlite3, time
from email.message import EmailMessage
from pathlib import Path
from fastapi import HTTPException, Request
from fastapi.responses import Response

DB=Path(os.getenv("VERIFICATION_DB","data/verification.sqlite3"))
COOKIE="synvoraith_verified"
TTL=600
SESSION_TTL=43200

def secret():
    value=os.getenv("VERIFICATION_SECRET","")
    if len(value)<32:
        raise HTTPException(503,"Set VERIFICATION_SECRET to a random value of at least 32 characters.")
    return value.encode()

def connect():
    DB.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(DB,timeout=15)
    db.execute("CREATE TABLE IF NOT EXISTS codes(email TEXT PRIMARY KEY,digest TEXT,expires INTEGER,sent INTEGER,attempts INTEGER DEFAULT 0)")
    db.execute("CREATE TABLE IF NOT EXISTS verified(email TEXT PRIMARY KEY,at INTEGER)")
    db.commit()
    return db

def send_code(email,code):
    host=os.getenv("SMTP_HOST",""); user=os.getenv("SMTP_USERNAME","")
    password=os.getenv("SMTP_PASSWORD",""); sender=os.getenv("SMTP_FROM",user)
    if not all((host,user,password,sender)):
        raise HTTPException(503,"SMTP is not configured. Add SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM.")
    msg=EmailMessage()
    msg["Subject"]="Your Synvoraith AI Labs verification code"
    msg["From"]=sender; msg["To"]=email
    msg.set_content(f"Your verification code is {code}. It expires in 10 minutes and can be used once. Ignore this email if you did not request it.")
    try:
        with smtplib.SMTP(host,int(os.getenv("SMTP_PORT","587")),timeout=20) as smtp:
            smtp.ehlo(); smtp.starttls(); smtp.ehlo(); smtp.login(user,password); smtp.send_message(msg)
    except (OSError,smtplib.SMTPException) as exc:
        raise HTTPException(502,"Could not send verification email. Check SMTP settings.") from exc

def request_code(email):
    now=int(time.time()); db=connect()
    try:
        old=db.execute("SELECT sent FROM codes WHERE email=?",(email,)).fetchone()
        if old and now-old[0]<60: raise HTTPException(429,"Wait 60 seconds before requesting another code.")
        recent=db.execute("SELECT COUNT(*) FROM codes WHERE sent>?",(now-3600,)).fetchone()[0]
        if recent>=100: raise HTTPException(429,"Verification sending limit reached. Try later.")
        code=f"{secrets.randbelow(1000000):06d}"
        digest=hmac.new(secret(),f"{email}:{code}".encode(),hashlib.sha256).hexdigest()
        send_code(email,code)
        db.execute("INSERT OR REPLACE INTO codes VALUES(?,?,?,?,0)",(email,digest,now+TTL,now)); db.commit()
    finally: db.close()

def confirm_code(email,code):
    now=int(time.time()); db=connect()
    try:
        row=db.execute("SELECT digest,expires,attempts FROM codes WHERE email=?",(email,)).fetchone()
        if not row or row[1]<now or row[2]>=5: return False
        digest=hmac.new(secret(),f"{email}:{code}".encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(digest,row[0]):
            db.execute("UPDATE codes SET attempts=attempts+1 WHERE email=?",(email,)); db.commit(); return False
        db.execute("UPDATE codes SET attempts=5 WHERE email=?",(email,))
        db.execute("INSERT OR REPLACE INTO verified VALUES(?,?)",(email,now)); db.commit()
        return True
    finally: db.close()

def set_session(response:Response,email:str,secure=True):
    exp=int(time.time())+SESSION_TTL; payload=f"{email}|{exp}"
    sig=hmac.new(secret(),payload.encode(),hashlib.sha256).hexdigest()
    response.set_cookie(COOKIE,f"{payload}|{sig}",max_age=SESSION_TTL,httponly=True,secure=secure,samesite="lax",path="/")

def verified_email(request:Request):
    try:
        email,exp,sig=request.cookies.get(COOKIE,"").rsplit("|",2)
        payload=f"{email}|{exp}"
        expected=hmac.new(secret(),payload.encode(),hashlib.sha256).hexdigest()
        if int(exp)<int(time.time()) or not hmac.compare_digest(sig,expected): return None
        db=connect()
        try: return email if db.execute("SELECT 1 FROM verified WHERE email=?",(email,)).fetchone() else None
        finally: db.close()
    except Exception: return None

def clear_session(response:Response):
    response.delete_cookie(COOKIE,path="/",httponly=True,samesite="lax")
