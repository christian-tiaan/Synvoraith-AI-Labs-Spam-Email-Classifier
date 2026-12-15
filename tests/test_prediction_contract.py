import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class PredictionContractTests(unittest.TestCase):
    def test_prediction_response_contains_independent_analysis_sections(self):
        class FixedModel:
            classes_ = [0, 1]

            def predict_proba(self, messages):
                return [[0.12, 0.88]]

        with TestClient(app) as client, patch("app.main.model", FixedModel()):
            response = client.post("/api/predict", json={
                "sender_email": "alerts@example.test",
                "subject": "URGENT: Verify your account now",
                "body": (
                    "Your account will be suspended. Reply with your password "
                    "and one-time code immediately. Visit "
                    "http://paypal.security-check.example/login"
                ),
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()

        required = {
            "label", "is_spam", "spam_probability", "legitimate_probability",
            "indicators", "matched_terms", "spam_word_matches",
            "risk_analysis", "security_checks", "phishing_analysis", "note",
        }
        self.assertTrue(required.issubset(data))
        self.assertEqual(data["label"], "SPAM")
        self.assertIs(data["is_spam"], True)
        self.assertAlmostEqual(
            data["spam_probability"] + data["legitimate_probability"], 100.0, places=2
        )

        risk = data["risk_analysis"]
        self.assertIn(risk["level"], {"low", "moderate", "high"})
        self.assertGreaterEqual(risk["score"], 0)
        self.assertLessEqual(risk["score"], 100)

        security = data["security_checks"]
        self.assertIn(security["sender"]["status"], {
            "not_provided", "invalid", "review", "no_obvious_flags"
        })
        self.assertGreaterEqual(security["links"]["count"], 1)
        self.assertTrue(any(
            "trusted-brand" in flag.lower()
            for flag in security["links"]["flags"]
        ))

        phishing = data["phishing_analysis"]
        self.assertIn(phishing["level"], {"low", "moderate", "high"})
        self.assertGreaterEqual(phishing["score"], 0)
        self.assertLessEqual(phishing["score"], 100)
        self.assertTrue(phishing["credential_request"])
        self.assertTrue(phishing["urgency_language"])
        self.assertIn("cannot confirm who sent", phishing["disclaimer"].lower())


if __name__ == "__main__":
    unittest.main()
