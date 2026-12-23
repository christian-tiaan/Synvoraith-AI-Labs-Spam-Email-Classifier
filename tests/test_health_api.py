import os
import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.main import app


class HealthCheckTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_health_is_not_ready_when_model_is_missing(self):
        with patch("app.main.model", None), patch("app.main.connect") as connect:
            response = self.client.get("/api/health")
        connect.assert_not_called()

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"status": "not_ready", "model_loaded": False},
        )


    def test_security_headers_are_set(self):
        db = MagicMock()
        with patch("app.main.model", object()), patch("app.main.connect", return_value=db):
            response = self.client.get("/api/health")

        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertEqual(response.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(response.headers.get("cache-control"), "no-store")
        self.assertIsNone(response.headers.get("strict-transport-security"))


    def test_frontend_pages_have_strict_script_content_security_policy(self):
        for path in ("/", "/admin"):
            response = self.client.get(path)
            policy = response.headers.get("content-security-policy", "")
            self.assertIn("default-src 'self'", policy)
            self.assertIn("script-src 'self'", policy)
            self.assertNotIn("unsafe-inline", policy.split("script-src", 1)[1].split(";", 1)[0])
            self.assertIn("object-src 'none'", policy)
            self.assertIn("frame-ancestors 'none'", policy)
            self.assertIn("https://fonts.googleapis.com", policy)
            self.assertIn("https://fonts.gstatic.com", policy)
            self.assertIn("img-src 'self' data: https://raw.githubusercontent.com", policy)

    def test_api_docs_are_not_broken_by_frontend_content_security_policy(self):
        response = self.client.get("/docs")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.headers.get("content-security-policy"))

    def test_hsts_is_only_added_to_https_responses(self):
        db = MagicMock()
        with TestClient(app, base_url="https://testserver") as secure_client:
            with patch("app.main.model", object()), patch("app.main.connect", return_value=db):
                response = secure_client.get("/api/health")
        self.assertEqual(
            response.headers.get("strict-transport-security"),
            "max-age=31536000",
        )

    def test_health_requires_persistent_database_when_configured(self):
        with patch.dict(os.environ, {
            "REQUIRE_DATABASE_URL": "true",
            "DATABASE_URL": "",
        }), patch("app.main.model", object()), patch("app.main.connect") as connect:
            response = self.client.get("/api/health")
        connect.assert_not_called()
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"status": "not_ready", "model_loaded": True, "database": "not_configured"},
        )

    def test_health_is_ready_when_model_and_database_are_available(self):
        db = MagicMock()
        db.execute.return_value.fetchone.return_value = (1,)
        with patch("app.main.model", object()), patch("app.main.connect", return_value=db):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ok", "model_loaded": True, "database": "ok", "build_commit": os.getenv("RENDER_GIT_COMMIT", "unknown")},
        )
        db.execute.assert_called_once_with("SELECT 1")
        db.close.assert_called_once()

    def test_health_is_not_ready_when_database_is_unavailable(self):
        with patch("app.main.model", object()), patch(
            "app.main.connect", side_effect=RuntimeError("database unavailable")
        ):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"status": "not_ready", "model_loaded": True, "database": "unavailable"},
        )


if __name__ == "__main__":
    unittest.main()
