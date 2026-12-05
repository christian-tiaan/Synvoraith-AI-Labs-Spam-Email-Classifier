import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class HealthCheckTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_health_is_not_ready_when_model_is_missing(self):
        with patch("app.main.model", None):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {"status": "not_ready", "model_loaded": False},
        )


    def test_security_headers_are_set(self):
        with patch("app.main.model", object()):
            response = self.client.get("/api/health")

        self.assertEqual(response.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(response.headers.get("x-frame-options"), "DENY")
        self.assertEqual(response.headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(response.headers.get("cache-control"), "no-store")
        self.assertIsNone(response.headers.get("strict-transport-security"))


    def test_hsts_is_only_added_to_https_responses(self):
        with TestClient(app, base_url="https://testserver") as secure_client:
            with patch("app.main.model", object()):
                response = secure_client.get("/api/health")
        self.assertEqual(
            response.headers.get("strict-transport-security"),
            "max-age=31536000",
        )

    def test_health_is_ready_when_model_is_loaded(self):
        with patch("app.main.model", object()):
            response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"status": "ok", "model_loaded": True},
        )


if __name__ == "__main__":
    unittest.main()
