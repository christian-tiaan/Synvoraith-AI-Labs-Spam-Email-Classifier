import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app


class AttachmentApiTests(unittest.TestCase):
    def test_prediction_api_returns_attachment_analysis(self):
        class FixedModel:
            classes_ = [0, 1]

            def predict_proba(self, messages):
                return [[0.9, 0.1]]

        with TestClient(app) as client, patch("app.main.model", FixedModel()):
            response = client.post("/api/predict", json={
                "sender_email": "finance@example.test",
                "subject": "Invoice attached",
                "body": "Please open the attached file and enable macros to view it.",
                "attachment_names": ["invoice.pdf.exe", "report.docx"],
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()["attachment_analysis"]
        self.assertEqual(data["attachment_count"], 2)
        self.assertEqual(data["high_risk_count"], 1)
        self.assertEqual(data["level"], "high")
        self.assertTrue(any("double extension" in flag.lower() for flag in data["attachments"][0]["flags"]))
        self.assertTrue(data["social_engineering_signals"])
        self.assertIn("not uploaded", data["disclaimer"])

    def test_prediction_api_rejects_more_than_twenty_attachment_names(self):
        class FixedModel:
            classes_ = [0, 1]

            def predict_proba(self, messages):
                return [[0.9, 0.1]]

        with TestClient(app) as client, patch("app.main.model", FixedModel()):
            response = client.post("/api/predict", json={
                "body": "Please review this message.",
                "attachment_names": [f"file-{index}.pdf" for index in range(21)],
            })
        self.assertEqual(response.status_code, 422)

    def test_prediction_api_trims_attachment_names_and_ignores_blank_entries(self):
        class FixedModel:
            classes_ = [0, 1]

            def predict_proba(self, messages):
                return [[0.9, 0.1]]

        with TestClient(app) as client, patch("app.main.model", FixedModel()):
            response = client.post("/api/predict", json={
                "body": "Please review this message.",
                "attachment_names": ["  notes.pdf  ", "   "],
            })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["attachment_analysis"]["attachments"][0]["filename"],
            "notes.pdf",
        )


if __name__ == "__main__":
    unittest.main()
