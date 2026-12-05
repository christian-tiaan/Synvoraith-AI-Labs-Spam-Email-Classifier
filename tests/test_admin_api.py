import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class AdminApiSecurityTests(unittest.TestCase):
    def setUp(self):
        self.old_password = os.environ.get("ADMIN_PASSWORD")
        self.old_secret = os.environ.get("ADMIN_SESSION_SECRET")
        os.environ["ADMIN_PASSWORD"] = "test-admin-password-long-enough"
        os.environ["ADMIN_SESSION_SECRET"] = "test-admin-session-secret-value-0123456789"
        self.client = TestClient(app)
        import app.main as main
        main.admin_failures.clear()

    def tearDown(self):
        self.client.close()
        if self.old_password is None:
            os.environ.pop("ADMIN_PASSWORD", None)
        else:
            os.environ["ADMIN_PASSWORD"] = self.old_password
        if self.old_secret is None:
            os.environ.pop("ADMIN_SESSION_SECRET", None)
        else:
            os.environ["ADMIN_SESSION_SECRET"] = self.old_secret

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

            overview = self.client.get("/api/admin/overview")
            self.assertEqual(overview.status_code, 200)
            self.assertEqual(overview.json()["totals"]["unique_clients"], 2)

            logout = self.client.post("/api/admin/logout")
            self.assertEqual(logout.status_code, 200)
            denied = self.client.get("/api/admin/overview")
            self.assertEqual(denied.status_code, 401)

    def test_wrong_password_is_rejected(self):
        response = self.client.post(
            "/api/admin/login",
            json={"password": "incorrect-admin-password"},
        )
        self.assertEqual(response.status_code, 401)

    def test_otp_must_be_exactly_six_digits(self):
        for invalid_code in ("12345", "1234567", "12ab56", "abcdef"):
            response = self.client.post(
                "/api/verification/confirm",
                json={"email": "client@example.com", "code": invalid_code},
            )
            self.assertEqual(response.status_code, 422, invalid_code)


    def test_admin_login_throttle_blocks_after_five_failures(self):
        import app.main as main
        main.admin_failures.clear()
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
        main.admin_failures.clear()


if __name__ == "__main__":
    unittest.main()
