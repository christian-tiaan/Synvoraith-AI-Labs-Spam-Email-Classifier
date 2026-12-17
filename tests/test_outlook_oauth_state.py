import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from app import outlook_oauth


class OutlookOAuthStateConsumptionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = os.path.join(self.temp_dir.name, "oauth.sqlite3")
        self.connect_patch = patch(
            "app.outlook_oauth.connect",
            side_effect=lambda: sqlite3.connect(self.database_path),
        )
        self.env_patch = patch.dict(os.environ, {
            "DATABASE_URL": "",
            "MICROSOFT_CLIENT_ID": "",
            "MICROSOFT_CLIENT_SECRET": "",
            "MICROSOFT_REDIRECT_URI": "",
        })
        self.connect_patch.start()
        self.env_patch.start()
        self.raw_session = "owner-browser-session-" + ("x" * 48)
        self.state = "one-time-oauth-state-" + ("s" * 32)
        self.now = 1_800_000_000
        self._insert_state(self.raw_session, self.state, self.now + 600)

    def tearDown(self):
        self.env_patch.stop()
        self.connect_patch.stop()
        self.temp_dir.cleanup()

    def _insert_state(self, raw_session, state, expires):
        db = outlook_oauth._db()
        try:
            outlook_oauth.execute(
                db,
                """INSERT INTO mailbox_oauth_states
                   (state_hash,session_hash,verifier,expires) VALUES(?,?,?,?)""",
                (
                    outlook_oauth._digest(state),
                    outlook_oauth._digest(raw_session),
                    '{"verifier":"test-verifier","nonce":"test-nonce"}',
                    expires,
                ),
            )
            db.commit()
        finally:
            db.close()

    def _state_exists(self):
        db = outlook_oauth._db()
        try:
            return outlook_oauth.execute(
                db,
                "SELECT 1 FROM mailbox_oauth_states WHERE state_hash=?",
                (outlook_oauth._digest(self.state),),
            ).fetchone() is not None
        finally:
            db.close()

    def _request(self, raw_session):
        cookie = f"{outlook_oauth.COOKIE}={raw_session}".encode("ascii")
        return Request({
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": "/api/mailbox-activity/outlook/callback",
            "raw_path": b"/api/mailbox-activity/outlook/callback",
            "query_string": b"",
            "headers": [(b"cookie", cookie)],
            "client": ("test-client", 12345),
            "server": ("testserver", 443),
        })

    async def test_other_browser_session_cannot_consume_owner_state(self):
        other_session = "different-browser-session-" + ("y" * 48)
        with patch("app.outlook_oauth.time.time", return_value=self.now):
            with self.assertRaises(HTTPException) as raised:
                await outlook_oauth.outlook_callback(
                    self._request(other_session), code="authorization-code", state=self.state
                )
        self.assertEqual(raised.exception.status_code, 400)
        self.assertTrue(self._state_exists())

    async def test_owner_callback_consumes_state_once_before_token_exchange(self):
        with patch("app.outlook_oauth.time.time", return_value=self.now):
            with self.assertRaises(HTTPException) as first:
                await outlook_oauth.outlook_callback(
                    self._request(self.raw_session), code="authorization-code", state=self.state
                )
            self.assertEqual(first.exception.status_code, 503)  # OAuth app credentials absent in this test.
            self.assertFalse(self._state_exists())

            with self.assertRaises(HTTPException) as replay:
                await outlook_oauth.outlook_callback(
                    self._request(self.raw_session), code="authorization-code", state=self.state
                )
        self.assertEqual(replay.exception.status_code, 400)

    async def test_expired_owner_state_is_rejected_and_consumed(self):
        self._insert_state(self.raw_session, "expired-state-" + ("e" * 32), self.now - 1)
        expired_state = "expired-state-" + ("e" * 32)
        with patch("app.outlook_oauth.time.time", return_value=self.now):
            with self.assertRaises(HTTPException) as raised:
                await outlook_oauth.outlook_callback(
                    self._request(self.raw_session), code="authorization-code", state=expired_state
                )
        self.assertEqual(raised.exception.status_code, 400)
        db = outlook_oauth._db()
        try:
            remaining = outlook_oauth.execute(
                db, "SELECT 1 FROM mailbox_oauth_states WHERE state_hash=?",
                (outlook_oauth._digest(expired_state),),
            ).fetchone()
        finally:
            db.close()
        self.assertIsNone(remaining)


if __name__ == "__main__":
    unittest.main()
