import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app import verification


class ResendWebhookTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.old_db = verification.SQLITE_DB
        verification.SQLITE_DB = Path(self.temp_dir.name) / "webhooks.sqlite3"
        os.environ["DATABASE_URL"] = ""
        os.environ["RESEND_WEBHOOK_SECRET"] = "whsec_test_signing_secret"
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        verification.SQLITE_DB = self.old_db
        os.environ.pop("DATABASE_URL", None)
        os.environ.pop("RESEND_WEBHOOK_SECRET", None)
        self.temp_dir.cleanup()

    def headers(self):
        return {
            "svix-id": "msg_unique_123",
            "svix-timestamp": "1790000000",
            "svix-signature": "v1,test-signature",
        }

    def test_inbound_event_is_recorded_once_even_when_retried(self):
        event = {
            "type": "email.received",
            "data": {
                "from": "Customer <customer@example.com>",
                "to": ["support@example.com"],
                "email_id": "email_123",
            },
        }
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.return_value = event
            first = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.received"}',
                headers=self.headers(),
            )
            second = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.received"}',
                headers=self.headers(),
            )

        self.assertEqual(first.status_code, 200)
        self.assertTrue(first.json()["recorded"])
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.json()["recorded"])
        events = verification.get_activity("customer@example.com")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "email_received")
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["email_received"], 1)
        self.assertEqual(overview["clients"][0]["email_received"], 1)

    def test_webhook_rejects_invalid_signature(self):
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.side_effect = ValueError("bad signature")
            response = self.client.post(
                "/api/webhooks/resend", content=b'{}', headers=self.headers()
            )
        self.assertEqual(response.status_code, 400)

    def test_webhook_requires_signing_secret(self):
        os.environ.pop("RESEND_WEBHOOK_SECRET", None)
        response = self.client.post(
            "/api/webhooks/resend", content=b'{}', headers=self.headers()
        )
        self.assertEqual(response.status_code, 503)


if __name__ == "__main__":
    unittest.main()
