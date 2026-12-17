"""Read-only mailbox activity integration readiness."""
from __future__ import annotations
import os

PROVIDER_ENV = {
    "gmail": ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"),
    "outlook": ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI"),
}

def mailbox_activity_status() -> dict:
    """Report configuration only; never access an inbox or infer activity."""
    provider = os.getenv("MAILBOX_ACTIVITY_PROVIDER", "").strip().lower()
    supported = ["gmail", "outlook"]
    if not provider:
        return {"status": "not_configured", "provider": None, "supported_providers": supported,
                "authorization": "not_started", "activity": "unknown",
                "message": "No provider is configured. Recent activity has not been checked. Explicit read-only mailbox-owner authorization is required."}
    if provider not in PROVIDER_ENV:
        return {"status": "invalid_configuration", "provider": provider, "supported_providers": supported,
                "authorization": "not_started", "activity": "unknown",
                "message": "MAILBOX_ACTIVITY_PROVIDER must be gmail or outlook."}
    missing = [key for key in PROVIDER_ENV[provider] if not os.getenv(key, "").strip()]
    if missing:
        return {"status": "credentials_missing", "provider": provider, "supported_providers": supported,
                "authorization": "not_started", "activity": "unknown", "missing_settings": missing,
                "message": "Provider settings are incomplete. No mailbox has been accessed and no activity has been checked."}
    return {"status": "oauth_setup_required", "provider": provider, "supported_providers": supported,
            "authorization": "not_started", "activity": "unknown",
            "message": "Provider settings are present, but OAuth authorization and read-only activity checks are not implemented or connected yet."}
