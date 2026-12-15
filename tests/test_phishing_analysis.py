import unittest

from app.phishing_analysis import analyze_phishing_risk


class PhishingAnalysisTests(unittest.TestCase):
    def test_credential_request_with_urgency_is_high_risk(self):
        result = analyze_phishing_risk(
            "security@example.test",
            "Microsoft 365 account suspended",
            "Act now. Reply with your password and one-time code immediately.",
        )
        self.assertEqual(result["level"], "high")
        self.assertTrue(result["credential_request"])
        self.assertTrue(result["urgency_language"])
        self.assertTrue(any("recognizable service" in item for item in result["signals"]))

    def test_payment_request_is_flagged_separately(self):
        result = analyze_phishing_risk(
            "",
            "Invoice",
            "Please wire transfer the processing fee today.",
        )
        self.assertTrue(result["payment_request"])
        self.assertGreaterEqual(result["score"], 30)

    def test_ordinary_work_message_has_no_phishing_signals(self):
        result = analyze_phishing_risk(
            "colleague@example.test",
            "Project meeting",
            "The project review is scheduled for Thursday at 10 AM.",
        )
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["signals"], [])

    def test_phishing_analysis_does_not_authenticate_sender(self):
        result = analyze_phishing_risk(
            "ceo@example.test",
            "Quick request",
            "Please send the funds immediately.",
        )
        self.assertIn("cannot confirm who sent", result["disclaimer"])


if __name__ == "__main__":
    unittest.main()
