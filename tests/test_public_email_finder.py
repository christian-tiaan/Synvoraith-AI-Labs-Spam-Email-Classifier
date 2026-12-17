import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.public_email_finder import PageParser, _clean_email
from app.main import app

class PublicEmailFinderTests(unittest.TestCase):
    def test_extracts_visible_and_mailto_addresses(self):
        parser=PageParser()
        parser.feed('<a href="mailto:hello@example.com">Email</a><p>sales@example.com</p>')
        self.assertIn("hello@example.com",parser.emails)
        self.assertIn("sales@example.com",parser.emails)
    def test_rejects_other_domains_and_malformed_addresses(self):
        self.assertEqual(_clean_email("sales@example.com","example.com"),"sales@example.com")
        self.assertIsNone(_clean_email("person@elsewhere.com","example.com"))
        self.assertIsNone(_clean_email("not-an-email","example.com"))

class PublicEmailFinderApiTests(unittest.TestCase):
    def setUp(self): self.client=TestClient(app)
    def tearDown(self): self.client.close()
    @patch("app.main.find_public_emails",return_value={"domain":"example.com","domain_status":"valid","domain_detail":"MX found","pages_checked":1,"candidate_count":1,"candidates":[{"email":"hello@example.com","source_status":"publicly_listed","source_urls":["https://example.com/contact"],"syntax_status":"valid","domain_status":"valid","mailbox_status":"unknown","mailbox_detail":"Not verified"}],"summary":"Found one","privacy":"No mailbox access"})
    def test_public_finder_endpoint(self,finder):
        response=self.client.post("/api/email/find-public",json={"company_domain":"example.com"})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json()["candidates"][0]["source_status"],"publicly_listed")
        finder.assert_called_once_with("example.com")
    def test_rejects_missing_domain(self):
        self.assertEqual(self.client.post("/api/email/find-public",json={}).status_code,422)

if __name__=="__main__": unittest.main()
