import pytest
from fastapi import HTTPException

from app.outlook_oauth import _digest, _fernet


def test_session_digest_is_stable_and_one_way():
    value = "session-token-that-is-not-stored"
    assert _digest(value) == _digest(value)
    assert _digest(value) != value
    assert len(_digest(value)) == 64


def test_token_encryption_round_trip(monkeypatch):
    monkeypatch.setenv("MAILBOX_TOKEN_ENCRYPTION_SECRET", "x" * 48)
    cipher = _fernet()
    encrypted = cipher.encrypt(b'{"refresh_token":"test-only"}')
    assert cipher.decrypt(encrypted) == b'{"refresh_token":"test-only"}'
    assert b"test-only" not in encrypted


def test_token_encryption_fails_closed_without_secret(monkeypatch):
    monkeypatch.delenv("MAILBOX_TOKEN_ENCRYPTION_SECRET", raising=False)
    with pytest.raises(HTTPException) as exc:
        _fernet()
    assert exc.value.status_code == 503
