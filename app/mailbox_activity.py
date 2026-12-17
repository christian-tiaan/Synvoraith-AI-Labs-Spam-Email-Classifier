"""Read-only mailbox activity integration readiness."""
from __future__ import annotations
import os

PROVIDER_ENV = {
    "gmail": ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"),
    "outlook": ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI", "MAILBOX_TOKEN_ENCRYPTION_SECRET"),
}
PROVIDER_PERMISSIONS = {
    "gmail": {
        "scope": "https://www.googleapis.com/auth/gmail.metadata",
        "access": "Read-only message metadata; no message bodies or sending.",
        "review": "Google classifies gmail.metadata as a restricted scope. Production use may require OAuth verification and a security assessment when restricted data is stored or transmitted by the server.",
    },
    "outlook": {
        "scope": "Mail.ReadBasic (delegated) + User.Read + offline_access",
        "access": "Read basic message properties, including sent/received timestamps; no message body or attachments.",
        "review": "Delegated permission requires the mailbox owner's consent. Use authorization-code flow with PKCE and validate issuer, audience, state, and nonce as applicable.",
    },
}

def mailbox_activity_status() -> dict:
    """Report configuration only; never access an inbox or infer activity."""
    provider = os.getenv("MAILBOX_ACTIVITY_PROVIDER", "").strip().lower()
    supported = ["outlook"]
    planned = ["gmail"]
    if not provider:
        return {
            "status": "not_configured", "provider": None, "supported_providers": supported, "planned_providers": planned,
            "authorization": "not_started", "activity": "unknown",
            "message": "No provider is configured. Recent activity has not been checked. Explicit read-only mailbox-owner authorization is required.",
            "required_permissions": PROVIDER_PERMISSIONS,
        }
    if provider not in PROVIDER_ENV:
        return {
            "status": "invalid_configuration", "provider": provider, "supported_providers": supported, "planned_providers": planned,
            "authorization": "not_started", "activity": "unknown",
            "message": "MAILBOX_ACTIVITY_PROVIDER must be outlook; Gmail activity integration is not implemented.",
            "required_permissions": PROVIDER_PERMISSIONS,
        }
    # Gmail OAuth and activity queries are not implemented. Do not imply that
    # adding credentials would enable the Gmail connection button or API path.
    if provider == "gmail":
        return {
            "status": "not_implemented", "provider": provider,
            "supported_providers": supported, "planned_providers": planned,
            "authorization": "not_started", "activity": "unknown",
            "message": "Gmail mailbox activity is not implemented. Gmail credentials, if present, are not used. No Gmail mailbox has been accessed; Outlook is the currently implemented owner-authorized provider.",
            "required_permissions": {"gmail": PROVIDER_PERMISSIONS["gmail"]},
        }
    missing = [key for key in PROVIDER_ENV[provider] if not os.getenv(key, "").strip()]
    if missing:
        return {
            "status": "credentials_missing", "provider": provider, "supported_providers": supported, "planned_providers": planned,
            "authorization": "not_started", "activity": "unknown", "missing_settings": missing,
            "message": "Provider settings are incomplete. No mailbox has been accessed and no activity has been checked.",
            "required_permissions": {provider: PROVIDER_PERMISSIONS[provider]},
        }
    return {
        "status": "oauth_setup_required", "provider": provider, "supported_providers": supported, "planned_providers": planned,
        "authorization": "not_started", "activity": "unknown",
        "message": "Provider settings are present. The owner can connect their mailbox; recent Inbox and Sent Items timestamps are checked only after explicit authorization.",
        "required_permissions": {provider: PROVIDER_PERMISSIONS[provider]},
    }
