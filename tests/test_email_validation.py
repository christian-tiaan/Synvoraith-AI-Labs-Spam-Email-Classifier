import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.email_validation import validate_address
from app.main import app


class EmailValidationTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    @patch("app.email_validation._domain_mail_route", return_value=("valid", "The domain publishes MX records."))
    def test_valid_domain_does_not_claim_mailbox_or_activity(self, _lookup):
        result = validate_address("Person@example.com")
        self.assertEqual(result["status"], "valid")
        self.assertEqual(result["checks"]["syntax"]["status"], "valid")
        self.assertEqual(result["checks"]["domain"]["status"], "valid")
        self.assertEqual(result["checks"]["mailbox"]["status"], "unknown")
        self.assertEqual(result["checks"]["recent_activity"]["status"], "unknown")
        self.assertIn("not confirmed", result["summary"].lower())

    @patch("app.email_validation._domain_mail_route", return_value=("invalid", "The domain does not exist."))
    def test_domain_without_mail_route_is_invalid(self, _lookup):
        result = validate_address("person@example.com")
        self.assertEqual(result["status"], "invalid")
        self.assertEqual(result["checks"]["domain"]["status"], "invalid")
        self.assertEqual(result["checks"]["mailbox"]["status"], "unknown")

    @patch("app.email_validation._domain_mail_route", return_value=("unknown", "DNS lookup unavailable."))
    def test_dns_failure_is_unknown_not_invalid(self, _lookup):
        result = validate_address("person@example.com")
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["checks"]["domain"]["status"], "unknown")

    def test_api_exposes_mailbox_and_activity_limitations(self):
        with patch("app.email_validation._domain_mail_route", return_value=("valid", "MX records found.")):
            response = self.client.post("/api/email/validate", json={"email": "person@example.com"})
        self.assertEqual(response.status_code, 200)
        checks = response.json()["checks"]
        self.assertEqual(checks["mailbox"]["status"], "unknown")
        self.assertEqual(checks["recent_activity"]["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
