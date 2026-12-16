import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app
from app.message_security import analyze_message_security


class MessageSecurityTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_missing_sender_is_not_treated_as_suspicious(self):
        result = analyze_message_security("", "Meeting notes", "Please review the agenda.")
        self.assertEqual(result["sender"]["status"], "not_provided")
        self.assertEqual(result["sender"]["flags"], [])
        self.assertEqual(result["links"]["count"], 0)

    def test_sender_punycode_and_link_patterns_are_flagged(self):
        result = analyze_message_security(
            "alerts@xn--pple-43d.com",
            "Security update",
            "Open http://192.0.2.10/login or https://bit.ly/example",
        )
        self.assertEqual(result["sender"]["status"], "review")
        self.assertTrue(any("punycode" in flag.lower() for flag in result["sender"]["flags"]))
        self.assertEqual(result["links"]["count"], 2)
        all_link_flags = " ".join(result["links"]["flags"] + [
            flag for link in result["links"]["links"] for flag in link["flags"]
        ]).lower()
        self.assertIn("ip address", all_link_flags)
        self.assertIn("shortening", all_link_flags)
        self.assertIn("http", all_link_flags)

    def test_url_userinfo_and_nonstandard_port_are_flagged(self):
        result = analyze_message_security(
            "",
            "Review",
            "Open https://trusted.example@evil.example:4443/login",
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertIn("user-information", flags)
        self.assertIn("non-standard port", flags)

    def test_brand_word_on_unrelated_domain_is_flagged(self):
        result = analyze_message_security(
            "",
            "Account",
            "Visit https://paypal.security-check.example/login",
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertIn("trusted-brand", flags)
        self.assertIn("paypal", flags)

    def test_legitimate_brand_domain_is_not_flagged_as_lookalike(self):
        result = analyze_message_security("", "", "Visit https://www.paypal.com/signin")
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertNotIn("trusted-brand", flags)


    def test_brand_display_name_on_unrelated_sender_domain_is_flagged(self):
        result = analyze_message_security(
            '"PayPal Security" <alerts@mailer-example.test>',
            "Account notice",
            "Please review the notice.",
        )
        self.assertEqual(result["sender"]["status"], "review")
        flags = " ".join(result["sender"]["flags"]).lower()
        self.assertIn("display name", flags)
        self.assertIn("paypal", flags)
        self.assertIn("third-party sending", flags)

    def test_brand_word_in_sender_domain_is_flagged(self):
        result = analyze_message_security(
            "alerts@paypal-security.example",
            "Account notice",
            "Please review the notice.",
        )
        self.assertEqual(result["sender"]["status"], "review")
        flags = " ".join(result["sender"]["flags"]).lower()
        self.assertIn("trusted-brand", flags)
        self.assertIn("paypal", flags)

    def test_brand_display_name_with_matching_brand_domain_is_not_flagged(self):
        result = analyze_message_security(
            '"PayPal Security" <alerts@paypal.com>',
            "Account notice",
            "Please review the notice.",
        )
        self.assertEqual(result["sender"]["status"], "no_obvious_flags")
        self.assertEqual(result["sender"]["flags"], [])


    def test_misleading_trusted_brand_subdomain_is_flagged(self):
        result = analyze_message_security(
            "", "", "Visit https://paypal.com.login.evil.example/signin"
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertIn("trusted-brand", flags)
        self.assertIn("misleading subdomain", flags)

    def test_unicode_lookalike_hostname_is_normalized_and_flagged(self):
        result = analyze_message_security(
            "", "", "Visit https://раypal.example/login"
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertIn("punycode", flags)
        self.assertIn("xn--", result["links"]["links"][0]["host"])

    def test_external_redirect_parameter_is_flagged_without_following_it(self):
        result = analyze_message_security(
            "", "", "Visit https://trusted.example/continue?next=https%3A%2F%2Fevil.example%2Flogin"
        )
        link = result["links"]["links"][0]
        flags = " ".join(link["flags"]).lower()
        self.assertIn("external destination", flags)
        self.assertIn("not been checked", flags)
        self.assertEqual(link["redirect_targets"], ["evil.example"])

    def test_double_encoded_and_protocol_relative_redirects_are_detected(self):
        samples = [
            "https://trusted.example/go?url=https%253A%252F%252Fevil.example%252Flogin",
            "https://trusted.example/go?next=%252F%252Fevil.example%252Flogin",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                link = analyze_message_security("", "", sample)["links"]["links"][0]
                self.assertIn("evil.example", link["redirect_targets"])
                self.assertTrue(any("redirect destination" in flag.lower() for flag in link["flags"]))

    def test_legitimate_brand_subdomain_is_not_flagged(self):
        result = analyze_message_security(
            "", "", "Visit https://login.paypal.com/signin"
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertNotIn("trusted-brand", flags)

    def test_common_character_substitution_lookalike_is_flagged(self):
        result = analyze_message_security(
            "security@paypa1.com", "Account alert", "Please review your account."
        )
        flags = " ".join(result["sender"]["flags"]).lower()
        self.assertIn("lookalike", flags)
        self.assertEqual(result["sender"]["status"], "review")

    def test_close_brand_typo_in_link_host_is_flagged(self):
        result = analyze_message_security(
            "", "Verify account", "Open https://paypaI.com/login"
        )
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertIn("lookalike", flags)
        self.assertIn("paypal", flags)

    def test_legitimate_google_co_in_is_not_flagged_as_lookalike(self):
        result = analyze_message_security("", "", "Visit https://accounts.google.co.in/")
        flags = " ".join(result["links"]["links"][0]["flags"]).lower()
        self.assertNotIn("lookalike", flags)
        self.assertNotIn("trusted-brand", flags)

    def test_url_risk_report_scores_structural_indicators_without_opening_urls(self):
        result = analyze_message_security(
            "", "Review", "Open https://paypa1.example/login and https://bit.ly/offer"
        )
        report = result["links"]["risk_analysis"]
        self.assertEqual(report["high_count"], 1)
        self.assertEqual(report["moderate_count"], 1)
        self.assertEqual(report["overall"], "high")
        by_host = {item["host"]: item for item in result["links"]["links"]}
        self.assertEqual(by_host["paypa1.example"]["risk_level"], "high")
        self.assertEqual(by_host["bit.ly"]["risk_level"], "moderate")
        self.assertIn("no links are opened", report["disclaimer"].lower())

    def test_clean_structural_url_is_low_not_a_safety_verdict(self):
        result = analyze_message_security("", "", "See https://example.org/help")
        report = result["links"]["risk_analysis"]
        self.assertEqual(report["overall"], "low")
        self.assertEqual(report["low_count"], 1)
        self.assertIn("does not establish", report["disclaimer"])

    def test_each_url_has_explainable_risk_fields(self):
        result = analyze_message_security(
            "", "Notice", "Visit https://bit.ly/deal and https://example.org/info"
        )
        links = result["links"]["links"]
        self.assertEqual(len(links), 2)
        for link in links:
            self.assertIn(link["risk_level"], {"low", "moderate", "high"})
            self.assertGreaterEqual(link["risk_score"], 0)
            self.assertLessEqual(link["risk_score"], 100)
            self.assertIsInstance(link["risk_reasons"], list)
            self.assertIsInstance(link["flags"], list)

    def test_url_analysis_is_bounded_for_messages_with_many_links(self):
        message = " ".join(f"https://host{index}.example/path" for index in range(51))
        result = analyze_message_security("", "", message)["links"]
        self.assertEqual(result["count"], 50)
        self.assertTrue(result["truncated"])
        self.assertTrue(any("first 50" in flag.lower() for flag in result["flags"]))
        self.assertIn("first 50", result["summary"].lower())

    def test_invalid_sender_format_is_reported_without_blocking_analysis(self):
        result = analyze_message_security("not-an-email", "", "Normal message body.")
        self.assertEqual(result["sender"]["status"], "invalid")
        self.assertEqual(result["links"]["count"], 0)

    def test_prediction_api_returns_sender_and_link_checks_separately(self):
        with patch("app.main.model", type("FixedModel", (), {
            "classes_": [0, 1],
            "predict_proba": lambda self, messages: [[0.9, 0.1]],
        })()):
            response = self.client.post("/api/predict", json={
                "sender_email": "alerts@xn--pple-43d.com",
                "subject": "Account notice",
                "body": "Visit https://bit.ly/example to review the notice.",
            })

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertFalse(data["is_spam"])
        self.assertIn("security_checks", data)
        self.assertEqual(data["security_checks"]["sender"]["status"], "review")
        self.assertEqual(data["security_checks"]["links"]["count"], 1)
        self.assertIn("punycode", " ".join(data["security_checks"]["sender"]["flags"]).lower())


if __name__ == "__main__":
    unittest.main()
