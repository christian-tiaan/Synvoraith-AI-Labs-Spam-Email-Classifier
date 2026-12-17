"""Owner-authorized Microsoft identity connection.

This module only establishes and disconnects a delegated Outlook connection.
It does not read messages or report activity. Tokens are encrypted at rest.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import uuid

import jwt
from urllib.parse import urlencode, urlsplit

import httpx
from cryptography.fernet import Fernet
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.verification import connect, execute

router = APIRouter()
COOKIE = "synvoraith_mailbox_session"
STATE_TTL = 600
SESSION_TTL = 30 * 24 * 60 * 60
SCOPES = "openid offline_access User.Read Mail.ReadBasic"


def _config():
    values = {
        "client_id": os.getenv("MICROSOFT_CLIENT_ID", "").strip(),
        "client_secret": os.getenv("MICROSOFT_CLIENT_SECRET", "").strip(),
        "redirect_uri": os.getenv("MICROSOFT_REDIRECT_URI", "").strip(),
        "tenant": os.getenv("MICROSOFT_TENANT_ID", "common").strip() or "common",
    }
    if not all(values[k] for k in ("client_id", "client_secret", "redirect_uri")):
        raise HTTPException(503, "Outlook connection is not configured by the application owner.")

    # These values are interpolated into Microsoft authorization/token URLs.
    # Reject malformed callback URLs and tenant path injection at startup time.
    try:
        callback = urlsplit(values["redirect_uri"])
        callback_port = callback.port
    except (TypeError, ValueError):
        raise HTTPException(503, "Outlook OAuth configuration is invalid.")

    tenant_is_guid = False
    if values["tenant"] not in {"common", "organizations", "consumers"}:
        try:
            tenant_is_guid = str(uuid.UUID(values["tenant"])) == values["tenant"].lower()
        except (TypeError, ValueError):
            tenant_is_guid = False
    if (
        callback.scheme != "https"
        or not callback.hostname
        or callback.username is not None
        or callback.password is not None
        or callback.query
        or callback.fragment
        or callback.path != "/api/mailbox-activity/outlook/callback"
        or callback_port not in (None, 443)
        or callback.hostname.lower() in {"localhost", "127.0.0.1", "::1"}
    ):
        raise HTTPException(503, "Outlook OAuth callback must be a public HTTPS callback URL.")
    if values["tenant"] not in {"common", "organizations", "consumers"} and not tenant_is_guid:
        raise HTTPException(503, "Outlook OAuth tenant must be a supported tenant name or directory ID.")
    return values


def _fernet():
    secret = os.getenv("MAILBOX_TOKEN_ENCRYPTION_SECRET", "")
    if len(secret) < 32:
        raise HTTPException(503, "Mailbox token encryption is not configured.")
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _new_session() -> str:
    """Issue a fresh high-entropy browser session after authentication."""
    return secrets.token_urlsafe(48)


def _validate_id_token(id_token: str, nonce: str, client_id: str,
                       discovery: dict, jwks: dict) -> dict:
    """Validate Microsoft OIDC signature and owner-bound identity claims."""
    try:
        header = jwt.get_unverified_header(id_token)
        if header.get("alg") != "RS256" or not header.get("kid"):
            raise ValueError("Unexpected ID token signing algorithm.")
        untrusted = jwt.decode(
            id_token, options={"verify_signature": False, "verify_exp": False,
                               "verify_aud": False, "verify_iss": False,
                               "verify_iat": False, "verify_nbf": False},
        )
        tenant_id = str(uuid.UUID(str(untrusted.get("tid", ""))))
        expected_issuer = f"https://login.microsoftonline.com/{tenant_id}/v2.0"
        metadata_issuer = str(discovery.get("issuer", ""))
        if metadata_issuer.replace("{tenantid}", tenant_id) != expected_issuer:
            raise ValueError("Unexpected Microsoft issuer metadata.")
        jwks_uri = str(discovery.get("jwks_uri", ""))
        parsed_jwks_uri = urlsplit(jwks_uri)
        if parsed_jwks_uri.scheme != "https" or parsed_jwks_uri.hostname != "login.microsoftonline.com":
            raise ValueError("Unexpected Microsoft signing-key endpoint.")
        if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
            raise ValueError("Microsoft signing-key response is invalid.")
        key_data = next((item for item in jwks["keys"]
                         if isinstance(item, dict) and item.get("kid") == header["kid"]), None)
        if (not key_data or key_data.get("kty") != "RSA"
                or key_data.get("use") not in (None, "sig")
                or key_data.get("alg") not in (None, "RS256")):
            raise ValueError("Microsoft signing key was not found or has an invalid type.")
        signing_key = jwt.PyJWK.from_dict(key_data, algorithm="RS256").key
        claims = jwt.decode(
            id_token, signing_key, algorithms=["RS256"], audience=client_id,
            issuer=expected_issuer, leeway=60,
            options={"require": ["exp", "iat", "aud", "iss", "nonce", "tid", "oid"]},
        )
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise ValueError("OIDC nonce did not match.")
        return claims
    except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
        raise HTTPException(502, "Microsoft identity token validation failed.") from exc


def _db():
    db = connect()
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS mailbox_oauth_states (
            state_hash TEXT PRIMARY KEY, session_hash TEXT NOT NULL,
            verifier TEXT NOT NULL, expires BIGINT NOT NULL)""")
        db.execute("""CREATE TABLE IF NOT EXISTS mailbox_connections (
            session_hash TEXT PRIMARY KEY, provider_user_id TEXT NOT NULL,
            display_name TEXT NOT NULL, token_ciphertext TEXT NOT NULL,
            expires BIGINT NOT NULL, connected_at BIGINT NOT NULL)""")
        db.commit()
    except Exception:
        db.rollback()
        db.close()
        raise
    return db


def _session(request: Request, response: RedirectResponse | None = None) -> tuple[str, str]:
    raw = request.cookies.get(COOKIE, "")
    if len(raw) < 40:
        raw = secrets.token_urlsafe(48)
    return raw, _digest(raw)


@router.get("/api/mailbox-activity/outlook/connect")
async def outlook_connect(request: Request):
    cfg = _config()
    _fernet()
    raw_session, session_hash = _session(request)
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    nonce = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    now = int(time.time())
    db = _db()
    try:
        execute(db, "DELETE FROM mailbox_oauth_states WHERE expires < ?", (now,))
        execute(db, "INSERT INTO mailbox_oauth_states(state_hash,session_hash,verifier,expires) VALUES(?,?,?,?)",
                (_digest(state), session_hash, json.dumps({"verifier": verifier, "nonce": nonce}), now + STATE_TTL))
        db.commit()
    finally:
        db.close()
    params = {
        "client_id": cfg["client_id"], "response_type": "code",
        "redirect_uri": cfg["redirect_uri"], "response_mode": "query",
        "scope": SCOPES, "state": state, "nonce": nonce, "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"https://login.microsoftonline.com/{cfg['tenant']}/oauth2/v2.0/authorize?{urlencode(params)}"
    response = RedirectResponse(url, status_code=303)
    response.set_cookie(COOKIE, raw_session, max_age=SESSION_TTL, httponly=True,
                        secure=request.url.scheme == "https", samesite="lax", path="/")
    return response


@router.get("/api/mailbox-activity/outlook/callback")
async def outlook_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        raise HTTPException(400, "Outlook authorization was not completed.")
    if not code or not state:
        raise HTTPException(400, "The Outlook authorization response is incomplete.")
    raw_session = request.cookies.get(COOKIE, "")
    if len(raw_session) < 40:
        raise HTTPException(400, "The Outlook authorization session is missing. Please try connecting again.")
    session_hash = _digest(raw_session)
    now = int(time.time())
    db = _db()
    try:
        # Consume the state in one database statement. A SELECT followed by
        # DELETE permits two concurrent callbacks to read the same state.
        # Binding the DELETE to the browser session also prevents a callback
        # from another session from invalidating the legitimate owner's flow.
        row = execute(
            db,
            """DELETE FROM mailbox_oauth_states
               WHERE state_hash=? AND session_hash=?
               RETURNING verifier,expires""",
            (_digest(state), session_hash),
        ).fetchone()
        db.commit()
    finally:
        db.close()
    if not row or int(row[1]) < now:
        raise HTTPException(400, "The Outlook authorization state is invalid, expired, or already used.")

    cfg = _config()
    try:
        state_payload = json.loads(row[0])
        verifier, nonce = state_payload["verifier"], state_payload["nonce"]
    except (TypeError, ValueError, KeyError):
        raise HTTPException(400, "The Outlook authorization state is invalid. Please reconnect.")
    token_url = f"https://login.microsoftonline.com/{cfg['tenant']}/oauth2/v2.0/token"
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        token_response = await client.post(token_url, data={
            "client_id": cfg["client_id"], "client_secret": cfg["client_secret"],
            "grant_type": "authorization_code", "code": code,
            "redirect_uri": cfg["redirect_uri"], "code_verifier": verifier,
            "scope": SCOPES,
        })
        if token_response.status_code != 200:
            raise HTTPException(502, "Microsoft token exchange failed. No mailbox connection was saved.")
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        id_token = token_data.get("id_token")
        if not access_token or not token_data.get("refresh_token") or not id_token:
            raise HTTPException(502, "Microsoft did not return the required delegated identity tokens.")
        discovery_response = await client.get(
            "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration")
        if discovery_response.status_code != 200:
            raise HTTPException(502, "Microsoft identity metadata could not be verified.")
        discovery = discovery_response.json()
        jwks_uri = str(discovery.get("jwks_uri", ""))
        parsed_jwks_uri = urlsplit(jwks_uri)
        if parsed_jwks_uri.scheme != "https" or parsed_jwks_uri.hostname != "login.microsoftonline.com":
            raise HTTPException(502, "Microsoft signing-key metadata is invalid.")
        jwks_response = await client.get(jwks_uri)
        if jwks_response.status_code != 200:
            raise HTTPException(502, "Microsoft signing keys could not be retrieved.")
        identity_claims = _validate_id_token(
            id_token, nonce, cfg["client_id"], discovery, jwks_response.json())
        profile_response = await client.get(
            "https://graph.microsoft.com/v1.0/me?$select=id,displayName",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        )
        if profile_response.status_code != 200:
            raise HTTPException(502, "Microsoft account identity could not be verified.")
        profile = profile_response.json()
        if not secrets.compare_digest(str(profile.get("id", "")), str(identity_claims["oid"])):
            raise HTTPException(502, "Microsoft account identity did not match the validated sign-in.")

    encrypted = _fernet().encrypt(json.dumps({
        "access_token": token_data["access_token"],
        "refresh_token": token_data["refresh_token"],
        "scope": token_data.get("scope", ""),
        "token_type": token_data.get("token_type", "Bearer"),
    }).encode()).decode()
    expires = now + max(60, int(token_data.get("expires_in", 3600)))
    # Rotate the pre-authentication browser identifier after Microsoft verifies
    # the mailbox owner. This prevents a caller-supplied session ID from
    # remaining the authenticated session identifier.
    authenticated_session = _new_session()
    authenticated_session_hash = _digest(authenticated_session)
    db = _db()
    try:
        execute(db, "DELETE FROM mailbox_connections WHERE session_hash=?", (session_hash,))
        execute(db, "DELETE FROM mailbox_oauth_states WHERE session_hash=?", (session_hash,))
        execute(db, """INSERT INTO mailbox_connections(
            session_hash,provider_user_id,display_name,token_ciphertext,expires,connected_at)
            VALUES(?,?,?,?,?,?)
            ON CONFLICT(session_hash) DO UPDATE SET
              provider_user_id=excluded.provider_user_id,display_name=excluded.display_name,
              token_ciphertext=excluded.token_ciphertext,expires=excluded.expires,
              connected_at=excluded.connected_at""",
            (authenticated_session_hash, str(profile.get("id", "")), str(profile.get("displayName", "Outlook account"))[:160],
             encrypted, expires, now))
        db.commit()
    finally:
        db.close()
    response = RedirectResponse("/?page=email&mailbox=connected", status_code=303)
    response.set_cookie(COOKIE, authenticated_session, max_age=SESSION_TTL, httponly=True,
                        secure=request.url.scheme == "https", samesite="lax", path="/")
    return response


@router.get("/api/mailbox-activity/outlook/connection")
def outlook_connection(request: Request):
    raw = request.cookies.get(COOKIE, "")
    if len(raw) < 40:
        return {"connected": False, "provider": "outlook", "activity": "unknown"}
    db = _db()
    try:
        row = execute(db, "SELECT display_name,expires FROM mailbox_connections WHERE session_hash=?",
                      (_digest(raw),)).fetchone()
    finally:
        db.close()
    if not row:
        return {"connected": False, "provider": "outlook", "activity": "unknown"}
    return {"connected": True, "provider": "outlook", "account": row[0],
            "token_expiry": int(row[1]), "activity": "not_checked"}


@router.post("/api/mailbox-activity/outlook/disconnect")
def outlook_disconnect(request: Request):
    raw = request.cookies.get(COOKIE, "")
    if len(raw) >= 40:
        db = _db()
        try:
            execute(db, "DELETE FROM mailbox_connections WHERE session_hash=?", (_digest(raw),))
            execute(db, "DELETE FROM mailbox_oauth_states WHERE session_hash=?", (_digest(raw),))
            db.commit()
        finally:
            db.close()
    response = RedirectResponse("/?page=email&mailbox=disconnected", status_code=303)
    response.delete_cookie(COOKIE, path="/", httponly=True,
                           secure=request.url.scheme == "https", samesite="lax")
    return response
