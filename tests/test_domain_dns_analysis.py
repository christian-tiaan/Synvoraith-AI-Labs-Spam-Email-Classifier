import unittest
from unittest.mock import patch
from app.domain_dns_analysis import analyze_domain_dns
from app.email_validation import DNSLookupUnavailable


def txt_result(*values):
    return {"Status": 0, "Answer": [{"type": 16, "data": '"' + value + '"'} for value in values]}


class DomainDnsAnalysisTests(unittest.TestCase):
    @patch("app.domain_dns_analysis._dns_query")
    def test_reports_spf_dmarc_and_mx_records(self, query):
        query.side_effect = [
            {"Status": 0, "Answer": [{"type": 15, "data": "10 mx.example.com."}]},
            txt_result("v=spf1 include:_spf.example.com -all"),
            txt_result("v=DMARC1; p=reject; rua=mailto:dmarc@example.com"),
        ]
        result = analyze_domain_dns("admin@example.com")
        self.assertEqual(result["overall"], "records_found")
        self.assertEqual(result["checks"]["mx"]["status"], "present")
        self.assertEqual(result["checks"]["spf"]["status"], "present")
        self.assertEqual(result["checks"]["dmarc"]["policy"], "reject")

    @patch("app.domain_dns_analysis._dns_query")
    def test_missing_spf_and_dmarc_are_review_not_malicious(self, query):
        query.side_effect = [
            {"Status": 0, "Answer": [{"type": 15, "data": "10 mx.example.com."}]},
            txt_result("google-site-verification=abc"),
            txt_result("google-site-verification=abc"),
        ]
        result = analyze_domain_dns("user@example.com")
        self.assertEqual(result["overall"], "review")
        self.assertEqual(result["checks"]["spf"]["status"], "not_found")
        self.assertEqual(result["checks"]["dmarc"]["status"], "not_found")

    @patch("app.domain_dns_analysis._dns_query")
    def test_multiple_spf_records_are_flagged(self, query):
        query.side_effect = [
            {"Status": 0, "Answer": []},
            txt_result("v=spf1 -all", "v=spf1 ~all"),
            txt_result("v=DMARC1; p=quarantine"),
        ]
        result = analyze_domain_dns("user@example.com")
        self.assertEqual(result["checks"]["spf"]["status"], "multiple")
        self.assertEqual(result["overall"], "attention")

    @patch("app.domain_dns_analysis._dns_query")
    def test_null_mx_is_not_treated_as_receiving_mail(self, query):
        query.side_effect = [
            {"Status": 0, "Answer": [{"type": 15, "data": "0 ."}]},
            txt_result("v=spf1 -all"),
            txt_result("v=DMARC1; p=reject"),
        ]
        result = analyze_domain_dns("user@example.com")
        self.assertEqual(result["checks"]["mx"]["status"], "no_mail")
        self.assertEqual(result["overall"], "attention")

    def test_missing_or_invalid_sender_does_not_query_dns(self):
        self.assertEqual(analyze_domain_dns("")["status"], "not_provided")
        self.assertEqual(analyze_domain_dns("not-an-email")["status"], "invalid_sender")

    @patch("app.domain_dns_analysis._dns_query", side_effect=DNSLookupUnavailable("offline"))
    def test_dns_outage_is_reported_as_incomplete(self, query):
        result = analyze_domain_dns("user@example.com")
        self.assertEqual(result["overall"], "incomplete")
        self.assertTrue(all(item["status"] == "unknown" for item in result["checks"].values()))
        self.assertIn("not a domain reputation", result["disclaimer"].lower())


if __name__ == "__main__":
    unittest.main()
