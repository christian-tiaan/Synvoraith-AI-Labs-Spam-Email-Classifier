import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.email_validation import validate_address
from app.mailbox_activity import mailbox_activity_status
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

    @patch.dict("os.environ", {}, clear=True)
    def test_mailbox_activity_not_configured(self):
        result = mailbox_activity_status()
        self.assertEqual(result["status"], "not_configured")
        self.assertEqual(result["activity"], "unknown")

    @patch.dict("os.environ", {"MAILBOX_ACTIVITY_PROVIDER": "gmail"}, clear=True)
    def test_gmail_is_reported_as_not_implemented(self):
        result = mailbox_activity_status()
        self.assertEqual(result["status"], "not_implemented")
        self.assertEqual(result["authorization"], "not_started")
        self.assertEqual(result["activity"], "unknown")
        self.assertIn("not implemented", result["message"].lower())

    @patch.dict("os.environ", {"MAILBOX_ACTIVITY_PROVIDER": "outlook",
        "MICROSOFT_CLIENT_ID": "id", "MICROSOFT_CLIENT_SECRET": "secret",
        "MICROSOFT_REDIRECT_URI": "https://example.test/callback",
        "MAILBOX_TOKEN_ENCRYPTION_SECRET": "x" * 48}, clear=True)
    def test_outlook_settings_do_not_mean_authorized(self):
        result = mailbox_activity_status()
        self.assertEqual(result["status"], "oauth_setup_required")
        self.assertEqual(result["authorization"], "not_started")
        self.assertEqual(result["activity"], "unknown")

    @patch.dict("os.environ", {"MAILBOX_ACTIVITY_PROVIDER": "other"}, clear=True)
    def test_unknown_provider_is_invalid_configuration(self):
        self.assertEqual(mailbox_activity_status()["status"], "invalid_configuration")

    def test_mailbox_activity_status_api_is_readiness_only(self):
        response = self.client.get("/api/mailbox-activity/status")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["activity"], "unknown")

    def test_api_exposes_mailbox_and_activity_limitations(self):
        with patch("app.email_validation._domain_mail_route", return_value=("valid", "MX records found.")):
            response = self.client.post("/api/email/validate", json={"email": "person@example.com"})
        self.assertEqual(response.status_code, 200)
        checks = response.json()["checks"]
        self.assertEqual(checks["mailbox"]["status"], "unknown")
        self.assertEqual(checks["recent_activity"]["status"], "unknown")


if __name__ == "__main__":
    unittest.main()
