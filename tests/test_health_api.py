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
