import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from app.outlook_oauth import _digest, _fernet, _new_session


class OutlookOAuthSecurityTests(unittest.TestCase):
    def test_session_digest_is_stable_and_one_way(self):
        value = "session-token-that-is-not-stored"
        self.assertEqual(_digest(value), _digest(value))
        self.assertNotEqual(_digest(value), value)
        self.assertEqual(len(_digest(value)), 64)

    def test_authenticated_session_ids_are_fresh_and_high_entropy(self):
        first = _new_session()
        second = _new_session()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 64)
        self.assertEqual(len(_digest(first)), 64)

    @patch.dict(os.environ, {"MAILBOX_TOKEN_ENCRYPTION_SECRET": "x" * 48}, clear=True)
    def test_token_encryption_round_trip(self):
        cipher = _fernet()
        encrypted = cipher.encrypt(b'{"refresh_token":"test-only"}')
        self.assertEqual(cipher.decrypt(encrypted), b'{"refresh_token":"test-only"}')
        self.assertNotIn(b"test-only", encrypted)

    @patch.dict(os.environ, {}, clear=True)
    def test_token_encryption_fails_closed_without_secret(self):
        with self.assertRaises(HTTPException) as raised:
            _fernet()
        self.assertEqual(raised.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
