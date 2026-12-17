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
    assert result["supported_providers"] == ["outlook"]
    assert result["planned_providers"] == ["gmail"]
    assert "gmail" in result["required_permissions"]
    assert "outlook" in result["required_permissions"]

def test_invalid_provider_is_rejected(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "imap")
    result = mailbox_activity_status()
    assert result["status"] == "invalid_configuration"
    assert result["activity"] == "unknown"
    assert result["supported_providers"] == ["outlook"]
    assert result["planned_providers"] == ["gmail"]
    assert "not implemented" in result["message"].lower()

def test_gmail_is_not_implemented_even_when_oauth_settings_exist(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "gmail")
    result_without_credentials = mailbox_activity_status()
    assert result_without_credentials["status"] == "not_implemented"
    assert result_without_credentials["authorization"] == "not_started"
    assert result_without_credentials["activity"] == "unknown"

    for key in ("GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_REDIRECT_URI"):
        monkeypatch.setenv(key, "configured")
    result_with_credentials = mailbox_activity_status()
    assert result_with_credentials["status"] == "not_implemented"
    assert result_with_credentials["activity"] == "unknown"
    assert "not used" in result_with_credentials["message"].lower()
    assert result_with_credentials["supported_providers"] == ["outlook"]
    assert result_with_credentials["required_permissions"]["gmail"]["scope"].endswith("gmail.metadata")
    assert "restricted" in result_with_credentials["required_permissions"]["gmail"]["review"].lower()

def test_outlook_permissions_are_basic_and_delegated(monkeypatch):
    clear_mailbox_env(monkeypatch)
    monkeypatch.setenv("MAILBOX_ACTIVITY_PROVIDER", "outlook")
    for key in ("MICROSOFT_CLIENT_ID", "MICROSOFT_CLIENT_SECRET", "MICROSOFT_REDIRECT_URI", "MAILBOX_TOKEN_ENCRYPTION_SECRET"):
        monkeypatch.setenv(key, "configured")
    result = mailbox_activity_status()
    assert result["status"] == "oauth_setup_required"
    assert result["supported_providers"] == ["outlook"]
    assert result["planned_providers"] == ["gmail"]
    assert result["required_permissions"]["outlook"]["scope"] == "Mail.ReadBasic (delegated) + User.Read + offline_access"
    assert result["activity"] == "unknown"
