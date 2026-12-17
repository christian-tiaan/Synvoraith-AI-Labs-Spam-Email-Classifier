import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.email_finder import find_email_candidates
from app.main import app


class EmailFinderTests(unittest.TestCase):
    @patch("app.email_finder._domain_mail_route", return_value=("valid", "MX records found."))
    def test_generates_reference_patterns(self, _dns):
        result = find_email_candidates("Jane Doe", "example.com")
        addresses = [item["email"] for item in result["candidates"]]
        self.assertEqual(result["candidate_count"], 8)
        self.assertEqual(addresses[0], "janedoe@example.com")
        self.assertEqual(addresses[1], "jane.doe@example.com")
        self.assertEqual(addresses[2], "doe@example.com")
        self.assertEqual(len(addresses), len(set(addresses)))
        self.assertTrue(all(item["mailbox_status"] == "unknown" for item in result["candidates"]))
        self.assertTrue(all(item["domain_status"] == "valid" for item in result["candidates"]))

    @patch("app.email_finder._domain_mail_route", return_value=("valid", "MX records found."))
    def test_long_names_only_return_syntactically_valid_candidates(self, _dns):
        result = find_email_candidates(f'{"a" * 65} Doe', "example.com")
        self.assertGreater(result["candidate_count"], 0)
        self.assertTrue(all(len(item["email"].split("@", 1)[0]) <= 64 for item in result["candidates"]))
        self.assertTrue(all(item["syntax_status"] == "valid" for item in result["candidates"]))

    def test_rejects_names_that_cannot_form_any_valid_candidate(self):
        with self.assertRaisesRegex(ValueError, "too long"):
            find_email_candidates(f'{"a" * 65} {"b" * 65}', "example.com")

    @patch("app.email_finder._domain_mail_route", return_value=("unknown", "DNS unavailable."))
    def test_dns_uncertainty_does_not_claim_mailbox_validity(self, _dns):
        result = find_email_candidates("Jane Doe", "example.com")
        self.assertEqual(result["domain_status"], "unknown")
        self.assertTrue(all(item["mailbox_status"] == "unknown" for item in result["candidates"]))

    def test_rejects_email_address_instead_of_domain(self):
        with self.assertRaises(ValueError):
            find_email_candidates("Jane Doe", "jane@example.com")

    def test_requires_first_and_last_name(self):
        with self.assertRaises(ValueError):
            find_email_candidates("Jane", "example.com")


class EmailFinderApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    @patch("app.main.find_email_candidates", return_value={
        "domain": "example.com", "candidate_count": 1, "domain_status": "valid",
        "domain_detail": "MX records found.", "summary": "Candidates generated.",
        "candidates": [{"format": "first.last", "email": "jane.doe@example.com",
                        "syntax_status": "valid", "domain_status": "valid",
                        "mailbox_status": "unknown", "mailbox_detail": "Not checked."}],
        "privacy": "No message was sent.",
    })
    def test_email_finder_endpoint(self, finder):
        response = self.client.post("/api/email/find", json={
            "full_name": "Jane Doe", "company_domain": "example.com"
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["candidates"][0]["email"], "jane.doe@example.com")
        finder.assert_called_once_with("Jane Doe", "example.com")

    def test_email_finder_rejects_invalid_input(self):
        response = self.client.post("/api/email/find", json={
            "full_name": "", "company_domain": "example.com"
        })
        self.assertEqual(response.status_code, 422)

    @patch("app.main.find_email_candidates", side_effect=ValueError("Enter a valid company domain."))
    def test_email_finder_returns_422_for_invalid_domain(self, _finder):
        response = self.client.post("/api/email/find", json={
            "full_name": "Jane Doe", "company_domain": "not a domain"
        })
        self.assertEqual(response.status_code, 422)
        self.assertIn("valid company domain", response.json()["detail"])

    @patch("app.main.find_email_candidates", side_effect=ValueError("The supplied name is too long."))
    def test_email_finder_returns_422_when_name_cannot_form_address(self, _finder):
        response = self.client.post("/api/email/find", json={
            "full_name": "A very long name", "company_domain": "example.com"
        })
        self.assertEqual(response.status_code, 422)
        self.assertIn("too long", response.json()["detail"])


if __name__ == "__main__":
    unittest.main()
