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


    def test_hsts_is_only_added_to_https_responses(self):
        db = MagicMock()
        with TestClient(app, base_url="https://testserver") as secure_client:
            with patch("app.main.model", object()), patch("app.main.connect", return_value=db):
                response = secure_client.get("/api/health")
        self.assertEqual(
            response.headers.get("strict-transport-security"),
            "max-age=31536000",
        )

    def test_health_is_ready_when_model_and_database_are_available(self):
        db = MagicMock()
        db.execute.return_value.fetchone.return_value = (1,)
        with patch("app.main.model", object()), patch("app.main.connect", return_value=db):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ok", "model_loaded": True, "database": "ok"},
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
