from app.mailbox_activity import mailbox_activity_status

def clear_mailbox_env(monkeypatch):
    for key in (
        "MAILBOX_ACTIVITY_PROVIDER",
        "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI",
        "MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI", "MAILBOX_TOKEN_ENCRYPTION_SECRET",
    ):
        monkeypatch.delenv(key, raising=False)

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

def test_outlook_permissions_are_basic_and_delegated(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "outlook")
    for key in ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI", "MAILBOX_TOKEN_ENCRYPTION_SECRET"):
        monkeypatch.setenv(key, "configured")
    result = mailbox_activity_status()
    assert result["status"] == "oauth_setup_required"
    assert result["required_permissions"]["outlook"]["scope"] == "Mail.ReadBasic (delegated) + User.Read + offline_access"
    assert result["activity"] == "unknown"
