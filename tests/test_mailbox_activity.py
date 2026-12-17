import base64

from app.mailbox_activity import mailbox_activity_status


def clear_mailbox_env(monkeypatch):
    for key in (
        "MAILBOX_ACTIVITY_PROVIDER",
        "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI",
        "MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI",
        "MAILBOX_TOKEN_ENCRYPTION_KEY",
    ):
        monkeypatch.delenv(key, raising=False)


def configure_outlook(monkeypatch, redirect="https://example.onrender.com/api/mailbox-activity/outlook/callback"):
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "outlook")
    monkeypatch.setenv("MICROSOFT_CLIENT_ID", "client-id")
    monkeypatch.setenv("MICROSOFT_CLIENT_SECRET", "client-secret")
    monkeypatch.setenv("MICROSOFT_REDIRECT_URI", redirect)
    monkeypatch.setenv("MAILBOX_TOKEN_ENCRYPTION_KEY", base64.urlsafe_b64encode(b"x" * 32).decode())


def test_unconfigured_status_never_claims_activity(monkeypatch):
    clear_mailbox_env(monkeypatch)
    result = mailbox_activity_status()
    assert result["status"] == "not_configured"
    assert result["authorization"] == "not_started"
    assert result["activity"] == "unknown"
    assert "gmail" in result["required_permissions"]
    assert "outlook" in result["required_permissions"]


def test_invalid_provider_is_rejected(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "imap")
    result = mailbox_activity_status()
    assert result["status"] == "invalid_configuration"
    assert result["activity"] == "unknown"


def test_gmail_requires_all_oauth_settings(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "gmail")
    result = mailbox_activity_status()
    assert result["status"] == "credentials_missing"
    assert set(result["missing_settings"]) == {
        "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"
    }
    assert result["required_permissions"]["gmail"]["scope"].endswith("gmail.metadata")
    assert "restricted" in result["required_permissions"]["gmail"]["review"].lower()


def test_outlook_requires_encryption_key(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "outlook")
    for key in ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI"):
        monkeypatch.setenv(key, "configured")
    result = mailbox_activity_status()
    assert result["status"] == "credentials_missing"
    assert result["missing_settings"] == ["MAILBOX_TOKEN_ENCRYPTION_KEY"]
    assert result["activity"] == "unknown"


def test_outlook_rejects_insecure_redirect_uri(monkeypatch):
    clear_mailbox_env(monkeypatch)
    configure_outlook(monkeypatch, "http://example.com/callback")
    result = mailbox_activity_status()
    assert result["status"] == "invalid_configuration"
    assert any("HTTPS" in item for item in result["configuration_errors"])
    assert result["activity"] == "unknown"


def test_outlook_rejects_malformed_encryption_key(monkeypatch):
    clear_mailbox_env(monkeypatch)
    configure_outlook(monkeypatch)
    monkeypatch.setenv("MAILBOX_TOKEN_ENCRYPTION_KEY", "not-a-fernet-key")
    result = mailbox_activity_status()
    assert result["status"] == "invalid_configuration"
    assert any("Fernet" in item for item in result["configuration_errors"])


def test_outlook_configuration_preflight_does_not_claim_authorization(monkeypatch):
    clear_mailbox_env(monkeypatch)
    configure_outlook(monkeypatch)
    result = mailbox_activity_status()
    assert result["status"] == "oauth_setup_required"
    assert result["authorization"] == "not_started"
    assert result["activity"] == "unknown"
    assert result["configuration_checks"] == {
        "redirect_uri": "passed", "token_encryption_key": "passed"
    }
    assert result["required_permissions"]["outlook"]["scope"] == "Mail.ReadBasic (delegated) + offline_access"


def test_localhost_http_redirect_is_allowed_for_development(monkeypatch):
    clear_mailbox_env(monkeypatch)
    configure_outlook(monkeypatch, "http://localhost:8000/callback")
    result = mailbox_activity_status()
    assert result["status"] == "oauth_setup_required"
