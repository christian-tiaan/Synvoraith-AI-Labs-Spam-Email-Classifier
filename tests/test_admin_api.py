import os
import hashlib
import hmac
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app import verification


class AdminApiSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db = verification.SQLITE_DB
        self.old_database_url = os.environ.get("DATABASE_URL")
        verification.SQLITE_DB = Path(self.temp_dir.name) / "admin-api.sqlite3"
        os.environ["DATABASE_URL"] = ""
        self.old_password = os.environ.get("ADMIN_PASSWORD")
        self.old_secret = os.environ.get("ADMIN_SESSION_SECRET")
        self.old_verification_secret = os.environ.get("VERIFICATION_SECRET")
        os.environ["VERIFICATION_SECRET"] = "test-verification-session-secret-0123456789"
        os.environ["ADMIN_PASSWORD"] = "test-admin-password-long-enough"
        os.environ["ADMIN_SESSION_SECRET"] = "test-admin-session-secret-value-0123456789"
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        verification.SQLITE_DB = self.original_db
        if self.old_database_url is None:
            os.environ.pop("DATABASE_URL", None)
        else:
            os.environ["DATABASE_URL"] = self.old_database_url
        self.temp_dir.cleanup()
        if self.old_password is None:
            os.environ.pop("ADMIN_PASSWORD", None)
        else:
            os.environ["ADMIN_PASSWORD"] = self.old_password
        if self.old_secret is None:
            os.environ.pop("ADMIN_SESSION_SECRET", None)
        else:
            os.environ["ADMIN_SESSION_SECRET"] = self.old_secret
        if self.old_verification_secret is None:
            os.environ.pop("VERIFICATION_SECRET", None)
        else:
            os.environ["VERIFICATION_SECRET"] = self.old_verification_secret

    def test_overview_requires_admin_session(self):
        response = self.client.get("/api/admin/overview")
        self.assertEqual(response.status_code, 401)

    def test_admin_can_login_view_overview_and_logout(self):
        with patch("app.main.get_admin_overview", return_value={
            "totals": {"unique_clients": 2},
            "clients": [],
            "recent": [],
        }):
            login = self.client.post(
                "/api/admin/login",
                json={"password": "test-admin-password-long-enough"},
            )
            self.assertEqual(login.status_code, 200)
            self.assertTrue(login.json()["authenticated"])
            cookie = login.headers.get("set-cookie", "")
            self.assertIn("httponly", cookie.lower())
            self.assertIn("samesite=strict", cookie.lower())
            saved_admin_cookie = login.cookies.get("synvoraith_admin")
            self.assertTrue(saved_admin_cookie)
            admin_parts = saved_admin_cookie.split("|", 2)
            admin_token = admin_parts[1]
            db = verification.connect()
            try:
                stored_admin_token = verification.execute(
                    db, "SELECT token_hash FROM admin_sessions"
                ).fetchone()[0]
            finally:
                db.close()
            self.assertEqual(
                stored_admin_token, hashlib.sha256(admin_token.encode("utf-8")).hexdigest()
            )
            self.assertNotEqual(stored_admin_token, admin_token)

            overview = self.client.get("/api/admin/overview")
            self.assertEqual(overview.status_code, 200)
            self.assertEqual(overview.json()["totals"]["unique_clients"], 2)

            logout = self.client.post("/api/admin/logout")
            self.assertEqual(logout.status_code, 200)
            denied = self.client.get("/api/admin/overview")
            self.assertEqual(denied.status_code, 401)

            # A copied cookie must also fail after server-side logout revokes it.
            with TestClient(app) as copied_session_client:
                copied_session_client.cookies.set("synvoraith_admin", saved_admin_cookie)
                copied = copied_session_client.get("/api/admin/overview")
                self.assertEqual(copied.status_code, 401)


    def test_admin_password_supports_unicode_characters(self):
        unicode_password = "test-🔐-admin-password-long-enough"
        os.environ["ADMIN_PASSWORD"] = unicode_password
        response = self.client.post(
            "/api/admin/login", json={"password": unicode_password}
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["authenticated"])

    def test_wrong_password_is_rejected(self):
        response = self.client.post(
            "/api/admin/login",
            json={"password": "incorrect-admin-password"},
        )
        self.assertEqual(response.status_code, 401)


    def test_admin_lockout_resets_after_fifteen_minutes(self):
        key = "client-key"
        now = int(verification.time.time())
        for _ in range(5):
            _attempts, locked = verification.reserve_admin_login_attempt(key, now)
            self.assertFalse(locked)
        _attempts, locked = verification.reserve_admin_login_attempt(key, now + 1)
        self.assertTrue(locked)
        attempts, locked = verification.reserve_admin_login_attempt(
            key, now + verification.ADMIN_LOGIN_WINDOW + 1
        )
        self.assertEqual(attempts, 1)
        self.assertFalse(locked)


    def test_admin_login_throttle_blocks_after_five_failures(self):
        for _ in range(5):
            response = self.client.post(
                "/api/admin/login",
                json={"password": "incorrect-admin-password"},
            )
            self.assertEqual(response.status_code, 401)
        blocked = self.client.post(
            "/api/admin/login",
            json={"password": "incorrect-admin-password"},
        )
        self.assertEqual(blocked.status_code, 429)

    def test_admin_throttle_stores_only_a_keyed_client_digest(self):
        response = self.client.post(
            "/api/admin/login",
            json={"password": "incorrect-admin-password"},
        )
        self.assertEqual(response.status_code, 401)
        expected = hmac.new(
            os.environ["ADMIN_SESSION_SECRET"].encode("utf-8"),
            b"admin-login|testclient",
            hashlib.sha256,
        ).hexdigest()
        db = verification.connect()
        try:
            stored = verification.execute(
                db, "SELECT client_key FROM admin_login_attempts"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(stored, expected)
        self.assertNotIn("testclient", stored)


if __name__ == "__main__":
    unittest.main()
