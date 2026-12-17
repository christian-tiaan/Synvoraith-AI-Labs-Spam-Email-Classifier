"""Read-only mailbox activity integration readiness and fail-closed config checks."""
from __future__ import annotations

import base64
import os
import re
from urllib.parse import urlsplit

PROVIDER_ENV = {
    "gmail": ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"),
    "outlook": (
        "MICROSOFT_CLIENT_ID",
        "MICROSOFT_CLIENT_SECRET",
        "MICROSOFT_REDIRECT_URI",
        "MAILBOX_TOKEN_ENCRYPTION_KEY",
    ),
}
PROVIDER_PERMISSIONS = {
    "gmail": {
        "scope": "https://www.googleapis.com/auth/gmail.metadata",
        "access": "Read-only message metadata; no message bodies or sending.",
        "review": "Google classifies gmail.metadata as a restricted scope. Production use may require OAuth verification and a security assessment when restricted data is stored or transmitted by the server.",
    },
    "outlook": {
        "scope": "Mail.ReadBasic (delegated) + offline_access",
        "access": "Read basic message properties, including sent/received timestamps; no message body or attachments.",
        "review": "Delegated permission requires the mailbox owner's consent. Use authorization-code flow with PKCE, exact redirect URI matching, cryptographically random state, and server-side encrypted token storage.",
    },
}


def _valid_redirect_uri(value: str) -> bool:
    """Require HTTPS except for explicit loopback development addresses."""
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            return False
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            return False
        if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            return False
        return True
    except ValueError:
        return False


def _valid_fernet_key(value: str) -> bool:
    """Fernet keys are URL-safe base64 encodings of exactly 32 random bytes."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}=", value or ""):
        return False
    try:
        return len(base64.urlsafe_b64decode(value.encode("ascii"))) == 32
    except (ValueError, UnicodeEncodeError):
        return False


def mailbox_activity_status() -> dict:
    """Report configuration only; never access an inbox or infer activity."""
    provider = os.getenv("MAILBOX_ACTIVITY_PROVIDER", "").strip().lower()
    supported = ["gmail", "outlook"]
    if not provider:
        return {
            "status": "not_configured", "provider": None, "supported_providers": supported,
            "authorization": "not_started", "activity": "unknown",
            "message": "No provider is configured. Recent activity has not been checked. Explicit read-only mailbox-owner authorization is required.",
            "required_permissions": PROVIDER_PERMISSIONS,
        }
    if provider not in PROVIDER_ENV:
        return {
            "status": "invalid_configuration", "provider": provider, "supported_providers": supported,
            "authorization": "not_started", "activity": "unknown",
            "message": "MAILBOX_ACTIVITY_PROVIDER must be gmail or outlook.",
            "required_permissions": PROVIDER_PERMISSIONS,
        }

    missing = [key for key in PROVIDER_ENV[provider] if not os.getenv(key, "").strip()]
    if missing:
        return {
            "status": "credentials_missing", "provider": provider, "supported_providers": supported,
            "authorization": "not_started", "activity": "unknown", "missing_settings": missing,
            "message": "Provider settings are incomplete. No mailbox has been accessed and no activity has been checked.",
            "required_permissions": {provider: PROVIDER_PERMISSIONS[provider]},
        }

    invalid = []
    if provider == "outlook":
        if not _valid_redirect_uri(os.getenv("MICROSOFT_REDIRECT_URI", "").strip()):
            invalid.append("MICROSOFT_REDIRECT_URI must be an HTTPS URL (HTTP is allowed only for localhost development) without credentials, query, or fragment.")
        if not _valid_fernet_key(os.getenv("MAILBOX_TOKEN_ENCRYPTION_KEY", "").strip()):
            invalid.append("MAILBOX_TOKEN_ENCRYPTION_KEY must be a valid Fernet key generated from 32 random bytes.")
    if invalid:
        return {
            "status": "invalid_configuration", "provider": provider, "supported_providers": supported,
            "authorization": "not_started", "activity": "unknown", "configuration_errors": invalid,
            "message": "Security configuration checks failed. OAuth authorization remains disabled.",
            "required_permissions": {provider: PROVIDER_PERMISSIONS[provider]},
        }

    return {
        "status": "oauth_setup_required", "provider": provider, "supported_providers": supported,
        "authorization": "not_started", "activity": "unknown",
        "configuration_checks": {"redirect_uri": "passed", "token_encryption_key": "passed"} if provider == "outlook" else {},
        "message": "Configuration checks passed, but OAuth authorization and read-only activity checks are not implemented or connected yet.",
        "required_permissions": {provider: PROVIDER_PERMISSIONS[provider]},
    }
