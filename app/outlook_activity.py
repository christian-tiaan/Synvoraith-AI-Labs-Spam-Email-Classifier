"""Read-only Outlook Inbox/Sent timestamp activity checks.

Only the newest receivedDateTime and sentDateTime values within a bounded
window are requested. Message content and identifying message fields are
never selected or persisted.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import APIRouter, HTTPException, Request

from app.outlook_oauth import COOKIE, SCOPES, _config, _db, _digest, _fernet
from app.verification import execute

router = APIRouter()
WINDOW_DAYS = 30
GRAPH_ROOT = "https://graph.microsoft.com/v1.0"


def graph_query(folder: str, field: str, start_iso: str) -> tuple[str, dict[str, str]]:
    """Build a minimal Graph query; only a timestamp field is selected."""
    if (folder, field) not in {
        ("inbox", "receivedDateTime"),
        ("sentitems", "sentDateTime"),
    }:
        raise ValueError("Unsupported mailbox folder or timestamp field.")
    return (
        f"{GRAPH_ROOT}/me/mailFolders/{folder}/messages",
        {
            "$select": field,
            "$filter": f"{field} ge {start_iso}",
            "$orderby": f"{field} desc",
            "$top": "1",
        },
    )


def summarize_activity(inbox_timestamp: str | None, sent_timestamp: str | None) -> dict:
    recent_incoming = bool(inbox_timestamp)
    recent_outgoing = bool(sent_timestamp)
    return {
        "activity": "recent_activity" if recent_incoming or recent_outgoing else "no_recent_activity",
        "recent_incoming": recent_incoming,
        "recent_outgoing": recent_outgoing,
        "last_received_at": inbox_timestamp,
        "last_sent_at": sent_timestamp,
    }


def _load_connection(session_hash: str):
    db = _db()
    try:
        row = execute(
            db,
            "SELECT token_ciphertext,expires FROM mailbox_connections WHERE session_hash=?",
            (session_hash,),
        ).fetchone()
        return row
    finally:
        db.close()


def _save_tokens(session_hash: str, token_data: dict, previous: dict) -> tuple[str, int]:
    access_token = token_data.get("access_token")
    refresh_token = token_data.get("refresh_token") or previous.get("refresh_token")
    if not access_token or not refresh_token:
        raise ValueError("Microsoft did not return a usable refreshed token.")
    stored = {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "scope": token_data.get("scope", previous.get("scope", "")),
        "token_type": token_data.get("token_type", "Bearer"),
    }
    encrypted = _fernet().encrypt(json.dumps(stored).encode("utf-8")).decode("ascii")
    expires = int(time.time()) + max(60, int(token_data.get("expires_in", 3600)))
    db = _db()
    try:
        execute(
            db,
            "UPDATE mailbox_connections SET token_ciphertext=?,expires=? WHERE session_hash=?",
            (encrypted, expires, session_hash),
        )
        db.commit()
    finally:
        db.close()
    return access_token, expires


async def _refresh(session_hash: str, token_data: dict) -> tuple[str, int, dict]:
    cfg = _config()
    token_url = f"https://login.microsoftonline.com/{cfg['tenant']}/oauth2/v2.0/token"
    async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
        response = await client.post(
            token_url,
            data={
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "grant_type": "refresh_token",
                "refresh_token": token_data["refresh_token"],
                "scope": SCOPES,
            },
        )
    if response.status_code != 200:
        payload = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
        error = str(payload.get("error", ""))
        if error in {"invalid_grant", "interaction_required", "invalid_client"}:
            raise HTTPException(401, "Outlook authorization has expired. Disconnect and reconnect the mailbox.")
        raise HTTPException(502, "Microsoft could not refresh the Outlook session.")
    refreshed = response.json()
    access_token, expires = _save_tokens(session_hash, refreshed, token_data)
    token_data.update(refreshed)
    token_data["refresh_token"] = refreshed.get("refresh_token") or token_data["refresh_token"]
    return access_token, expires, token_data


async def _latest_timestamp(client: httpx.AsyncClient, access_token: str,
                             folder: str, field: str, start_iso: str) -> str | None:
    url, params = graph_query(folder, field, start_iso)
    response = await client.get(
        url,
        params=params,
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
    )
    if response.status_code == 401:
        raise HTTPException(401, "The Outlook access token was rejected.")
    if response.status_code != 200:
        raise HTTPException(502, "Microsoft Graph did not return mailbox activity.")
    values = response.json().get("value", [])
    if not values:
        return None
    value = values[0].get(field)
    return value if isinstance(value, str) and value else None


@router.get("/api/mailbox-activity/outlook/activity")
async def outlook_recent_activity(request: Request):
    raw_session = request.cookies.get(COOKIE, "")
    if len(raw_session) < 40:
        raise HTTPException(401, "Connect your Outlook mailbox before checking activity.")
    session_hash = _digest(raw_session)
    row = _load_connection(session_hash)
    if not row:
        raise HTTPException(401, "No Outlook mailbox is connected to this browser session.")

    try:
        token_data = json.loads(_fernet().decrypt(row[0].encode("ascii")))
        if not isinstance(token_data, dict) or not token_data.get("refresh_token"):
            raise ValueError("Stored Outlook token data is incomplete.")
    except Exception as exc:
        raise HTTPException(503, "The encrypted Outlook connection could not be opened. Reconnect the mailbox.") from exc

    now = datetime.now(timezone.utc)
    start_iso = (now - timedelta(days=WINDOW_DAYS)).isoformat(timespec="seconds").replace("+00:00", "Z")
    expires = int(row[1])
    try:
        if expires <= int(time.time()) + 180 or not token_data.get("access_token"):
            access_token, expires, token_data = await _refresh(session_hash, token_data)
        else:
            access_token = token_data["access_token"]

        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            try:
                received = await _latest_timestamp(client, access_token, "inbox", "receivedDateTime", start_iso)
                sent = await _latest_timestamp(client, access_token, "sentitems", "sentDateTime", start_iso)
            except HTTPException as graph_error:
                if graph_error.status_code != 401:
                    raise
                # A 401 may mean the access token was revoked before its expiry.
                refreshed_token, expires, token_data = await _refresh(session_hash, token_data)
                received = await _latest_timestamp(client, refreshed_token, "inbox", "receivedDateTime", start_iso)
                sent = await _latest_timestamp(client, refreshed_token, "sentitems", "sentDateTime", start_iso)

        result = summarize_activity(received, sent)
        return {
            **result,
            "provider": "outlook",
            "account": "Connected mailbox",
            "window_days": WINDOW_DAYS,
            "window_start": start_iso,
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "message": (
                "Recent Inbox and Sent Items timestamps were checked. No message content was read or stored."
                if result["activity"] == "recent_activity"
                else "No Inbox or Sent Items messages were found in the last 30 days. This is not proof that the address is invalid."
            ),
        }
    except HTTPException as exc:
        if exc.status_code == 401:
            return {"provider": "outlook", "activity": "reauth_required", "authorization": "expired",
                    "message": str(exc.detail), "window_days": WINDOW_DAYS}
        return {"provider": "outlook", "activity": "unknown", "message": str(exc.detail),
                "window_days": WINDOW_DAYS}
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return {"provider": "outlook", "activity": "unknown",
                "message": "Outlook activity could not be checked. No inactive or invalid verdict was inferred.",
                "window_days": WINDOW_DAYS}
