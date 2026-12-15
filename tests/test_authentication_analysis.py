import unittest
from app.authentication_analysis import analyze_authentication_results

class AuthenticationAnalysisTests(unittest.TestCase):
    def test_missing_headers_are_unknown_not_pass(self):
        result = analyze_authentication_results("")
        self.assertEqual(result["overall"], "unknown")
        self.assertTrue(all(item["status"] == "unknown" for item in result["checks"].values()))

    def test_all_three_pass_verdicts_are_parsed(self):
        raw = "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=sender.example.com; dkim=pass header.d=example.com header.s=mail; dmarc=pass header.from=example.com"
        result = analyze_authentication_results(raw)
        self.assertEqual(result["overall"], "pass")
        self.assertEqual([result["checks"][m]["status"] for m in ("spf", "dkim", "dmarc")], ["pass"] * 3)
        self.assertEqual(result["checks"]["dkim"]["details"][0]["properties"]["header.d"], "example.com")

    def test_failed_verdicts_need_attention(self):
        result = analyze_authentication_results("Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail")
        self.assertEqual(result["overall"], "attention")
        self.assertEqual(len(result["signals"]), 3)

    def test_received_spf_can_supply_spf_only(self):
        result = analyze_authentication_results("Received-SPF: pass (domain of sender@example.com designates permitted sender)")
        self.assertEqual(result["checks"]["spf"]["status"], "pass")
        self.assertEqual(result["checks"]["dkim"]["status"], "unknown")
        self.assertEqual(result["overall"], "partial")

    def test_folded_header_is_unfolded(self):
        raw = "Authentication-Results: mx.example; spf=pass smtp.mailfrom=example.com;\r\n dkim=pass header.d=example.com; dmarc=pass header.from=example.com"
        self.assertEqual(analyze_authentication_results(raw)["overall"], "pass")

    def test_unlabeled_verdict_text_is_not_trusted(self):
        self.assertEqual(analyze_authentication_results("spf=pass; dkim=pass; dmarc=pass")["overall"], "unknown")

    def test_received_spf_fail_is_reported(self):
        result = analyze_authentication_results("Received-SPF: fail (example.com does not designate this host)")
        self.assertEqual(result["checks"]["spf"]["status"], "fail")
        self.assertEqual(result["overall"], "attention")

if __name__ == "__main__":
    unittest.main()
