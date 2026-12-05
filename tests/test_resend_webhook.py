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
        events = verification.get_activity("support@example.com")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "email_received")
        self.assertEqual(verification.get_activity("customer@example.com"), [])
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["email_received"], 1)
        self.assertEqual(overview["clients"][0]["email_received"], 1)


    def test_inbound_event_never_persists_message_content_or_attachments(self):
        private_subject = "PRIVATE_SUBJECT_SENTINEL"
        private_body = "PRIVATE_BODY_SENTINEL"
        private_attachment = "PRIVATE_ATTACHMENT_SENTINEL"
        event = {
            "type": "email.received",
            "data": {
                "from": "Customer <customer@example.com>",
                "to": ["support@example.com"],
                "subject": private_subject,
                "text": private_body,
                "html": f"<p>{private_body}</p>",
                "attachments": [{"filename": private_attachment}],
            },
        }
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.return_value = event
            response = self.client.post(
                "/api/webhooks/resend",
                content=b'{"type":"email.received"}',
                headers=self.headers(),
            )
        self.assertEqual(response.status_code, 200)
        activity = verification.get_activity("support@example.com")
        self.assertEqual(len(activity), 1)
        self.assertEqual(activity[0]["event"], "email_received")
        self.assertNotIn(private_subject, str(activity))
        self.assertNotIn(private_body, str(activity))
        self.assertNotIn(private_attachment, str(activity))
        overview = verification.get_admin_overview()
        self.assertNotIn(private_subject, str(overview))
        self.assertNotIn(private_body, str(overview))
        self.assertNotIn(private_attachment, str(overview))

    def test_webhook_rejects_invalid_recipient_without_recording_activity(self):
        event = {
            "type": "email.received",
            "data": {
                "from": "sender@example.com",
                "to": ["not-an-email-address"],
                "text": "message body must not be stored",
            },
        }
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.return_value = event
            response = self.client.post(
                "/api/webhooks/resend",
                content=b'{"type":"email.received"}',
                headers=self.headers(),
            )
        self.assertEqual(response.status_code, 422)
        self.assertEqual(verification.get_admin_overview()["totals"]["total_events"], 0)

    def test_multi_recipient_delivery_is_recorded_for_each_client_once(self):
        event = {
            "type": "email.delivered",
            "data": {
                "to": ["first@example.com", "Second <second@example.com>", "first@example.com"],
                "from": "support@example.com",
            },
        }
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.return_value = event
            first = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.delivered"}',
                headers=self.headers(),
            )
            second = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.delivered"}',
                headers=self.headers(),
            )

        self.assertEqual(first.status_code, 200)
        self.assertTrue(first.json()["recorded"])
        self.assertEqual(first.json()["recorded_recipients"], 2)
        self.assertEqual(second.status_code, 200)
        self.assertFalse(second.json()["recorded"])
        self.assertEqual(second.json()["recorded_recipients"], 0)
        self.assertEqual(len(verification.get_activity("first@example.com")), 1)
        self.assertEqual(len(verification.get_activity("second@example.com")), 1)

    def test_delivery_and_bounce_events_are_aggregated(self):
        delivered = {
            "type": "email.delivered",
            "data": {"to": "Client@Example.com", "from": "support@example.com"},
        }
        bounced = {
            "type": "email.bounced",
            "data": {"to": ["client@example.com"], "from": "support@example.com"},
        }
        delivered_headers = self.headers()
        bounced_headers = {**self.headers(), "svix-id": "msg_unique_bounce"}
        with patch("app.main.Webhook") as webhook:
            webhook.return_value.verify.side_effect = [delivered, bounced]
            first = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.delivered"}',
                headers=delivered_headers,
            )
            second = self.client.post(
                "/api/webhooks/resend", content=b'{"type":"email.bounced"}',
                headers=bounced_headers,
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["email_delivered"], 1)
        self.assertEqual(overview["totals"]["email_bounced"], 1)
        self.assertEqual(overview["clients"][0]["email"], "client@example.com")

    def test_webhook_requires_all_signature_headers(self):
        response = self.client.post(
            "/api/webhooks/resend", content=b'{}',
            headers={"svix-id": "message-id"},
        )
        self.assertEqual(response.status_code, 400)

    def test_webhook_rejects_oversized_payload(self):
        response = self.client.post(
            "/api/webhooks/resend", content=b"x" * (1024 * 1024 + 1),
            headers=self.headers(),
        )
        self.assertEqual(response.status_code, 413)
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
