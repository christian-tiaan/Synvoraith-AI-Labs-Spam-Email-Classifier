import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class FixedModel:
    classes_ = [0, 1]

    def __init__(self, spam_probability):
        self.spam_probability = spam_probability

    def predict_proba(self, messages):
        return [[1 - self.spam_probability, self.spam_probability]]


class PredictionApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_spam_terms_are_separated_by_subject_and_content(self):
        with patch("app.main.model", FixedModel(0.98)):
            response = self.client.post("/api/predict", json={
                "subject": "Urgent action required",
                "body": "cl1ck here to claim your pr1ze",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertTrue(data["is_spam"])
        matches = {item["term"]: item["locations"] for item in data["spam_word_matches"]}
        self.assertIn("urgent", matches)
        self.assertIn("subject", matches["urgent"])
        self.assertIn("click here", matches)
        self.assertIn("content", matches["click here"])
        self.assertIn("prize", matches)
        self.assertIn("content", matches["prize"])


    def test_expanded_spam_phrases_are_categorized(self):
        with patch("app.main.model", FixedModel(0.99)):
            response = self.client.post("/api/predict", json={
                "subject": "Act immediately: 50% off",
                "body": "Access your account to download now. Try our fat burner and free spins.",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        matches = {
            (item["term"], item["category"], tuple(item["locations"]))
            for item in data["spam_word_matches"]
        }
        self.assertIn(("act immediately", "urgency_and_threats", ("subject",)), matches)
        self.assertIn(("50% off", "money_prizes_and_gifts", ("subject",)), matches)
        self.assertIn(("access your account", "account_identity_and_credentials", ("content",)), matches)
        self.assertIn(("fat burner", "health_adult_and_personal_claims", ("content",)), matches)
        self.assertIn(("free spins", "suspicious_sender_and_message_patterns", ("content",)), matches)

    def test_stacked_pressure_phrases_and_caps_raise_contextual_risk(self):
        with patch("app.main.model", FixedModel(0.98)):
            response = self.client.post("/api/predict", json={
                "subject": "ACT NOW!!! CLAIM YOUR FREE PRIZE",
                "body": "Limited time offer. Guaranteed reward. Click here now!!!",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        risk = data["risk_analysis"]
        self.assertGreaterEqual(risk["score"], 45)
        self.assertEqual(risk["level"], "high")
        self.assertGreaterEqual(risk["subject_indicator_count"], 2)
        self.assertTrue(any("ALL CAPS" in signal for signal in risk["signals"]))
        self.assertTrue(any("punctuation" in signal for signal in risk["signals"]))

    def test_single_generic_word_is_a_weak_signal(self):
        with patch("app.main.model", FixedModel(0.02)):
            response = self.client.post("/api/predict", json={
                "subject": "A free community workshop",
                "body": "Registration is free for all local participants.",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertFalse(data["is_spam"])
        self.assertLessEqual(data["risk_analysis"]["score"], 10)
        self.assertEqual(data["risk_analysis"]["level"], "low")
        self.assertNotIn("free", {item["term"].casefold() for item in data["spam_word_matches"]})

    def test_repeated_phrase_is_reported_as_a_contextual_signal(self):
        with patch("app.main.model", FixedModel(0.85)):
            response = self.client.post("/api/predict", json={
                "subject": "Limited time offer",
                "body": "This is a limited time offer. Act now before the limited time offer expires.",
            })

        self.assertEqual(response.status_code, 200)
        risk = response.json()["risk_analysis"]
        self.assertTrue(any("repeated" in signal for signal in risk["signals"]))

    def test_generic_words_are_not_highlighted_for_legitimate_prediction(self):
        with patch("app.main.model", FixedModel(0.02)):
            response = self.client.post("/api/predict", json={
                "subject": "Payment confirmation",
                "body": "Your payment for free software was received successfully.",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertFalse(data["is_spam"])
        highlighted = {item["term"].casefold() for item in data["spam_word_matches"]}
        self.assertNotIn("payment", highlighted)
        self.assertNotIn("free", highlighted)
        self.assertEqual(data["matched_terms"]["subject"], [])
        self.assertEqual(data["matched_terms"]["content"], [])


    def test_reference_list_phrases_are_detected_in_both_email_fields(self):
        with patch("app.main.model", FixedModel(0.99)):
            response = self.client.post("/api/predict", json={
                "subject": "FINAL CALL: Claim your discount — 50% off",
                "body": (
                    "Verify your account and download the invoice. "
                    "Free consultation, work from home, shipping notification."
                ),
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        matches = {
            (item["term"].casefold(), item["category"], tuple(item["locations"]))
            for item in data["spam_word_matches"]
        }
        self.assertIn(("final call", "urgency_and_threats", ("subject",)), matches)
        self.assertIn(("claim your discount", "urgency_and_threats", ("subject",)), matches)
        self.assertIn(("50% off", "money_prizes_and_gifts", ("subject",)), matches)
        self.assertIn(("verify your account", "account_identity_and_credentials", ("content",)), matches)
        self.assertIn(("free consultation", "money_prizes_and_gifts", ("content",)), matches)
        self.assertIn(("work from home", "employment_and_business_opportunities", ("content",)), matches)
        self.assertIn(("shipping notification", "delivery_customs_and_order_scams", ("content",)), matches)


    def test_legitimate_business_emails_do_not_highlight_generic_vocabulary(self):
        examples = [
            (
                "Your account statement is ready",
                "The monthly account summary is attached for your records.",
            ),
            (
                "Community newsletter",
                "You can unsubscribe at any time. The event details are on our website.",
            ),
            (
                "Invoice available for download",
                "Click to download the invoice. Payment was received successfully.",
            ),
            (
                "A free workshop for members",
                "Registration is free. We look forward to seeing you.",
            ),
        ]

        for subject, body in examples:
            with self.subTest(subject=subject), patch("app.main.model", FixedModel(0.01)):
                response = self.client.post("/api/predict", json={
                    "subject": subject,
                    "body": body,
                })

                self.assertEqual(response.status_code, 200)
                data = response.json()
                self.assertFalse(data["is_spam"])
                self.assertEqual(data["spam_word_matches"], [])
                self.assertEqual(data["matched_terms"]["subject"], [])
                self.assertEqual(data["matched_terms"]["content"], [])
                self.assertEqual(data["risk_analysis"]["level"], "low")
                self.assertLessEqual(data["risk_analysis"]["score"], 10)



    def test_whitespace_only_email_content_is_rejected(self):
        response = self.client.post("/api/predict", json={
            "subject": "   ",
            "body": "   \n\t  ",
        })

        self.assertEqual(response.status_code, 422)

    def test_email_text_fields_are_trimmed_before_classification(self):
        class RecordingModel(FixedModel):
            received_messages = None

            def predict_proba(self, messages):
                self.received_messages = messages
                return super().predict_proba(messages)

        model_instance = RecordingModel(0.01)
        with patch("app.main.model", model_instance):
            response = self.client.post("/api/predict", json={
                "sender_email": " sender@example.com ",
                "subject": "  Project update  ",
                "body": "  The meeting starts at 10 AM.  ",
            })

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            model_instance.received_messages,
            ["Project update\nThe meeting starts at 10 AM."],
        )


if __name__ == "__main__":
    unittest.main()
