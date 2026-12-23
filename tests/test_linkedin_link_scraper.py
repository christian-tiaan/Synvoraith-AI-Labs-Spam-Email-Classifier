import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.linkedin_link_scraper import LinkedInLinkParser, _public_linkedin_url, _profile_url
from app.main import app


class LinkedInLinkParserTests(unittest.TestCase):
    def test_extracts_profile_links_from_relative_and_absolute_anchors(self):
        parser = LinkedInLinkParser()
        parser.feed('<a href="/in/alex-example/">Alex</a><a href="https://www.linkedin.com/in/sam-example/?trk=abc">Sam</a><a href="https://example.com/in/nope">No</a>')
        links = {_profile_url(href, "https://www.linkedin.com/in/source/") for href in parser.hrefs}
        links.discard(None)
        self.assertEqual(links, {"https://www.linkedin.com/in/alex-example/", "https://www.linkedin.com/in/sam-example/"})

    def test_rejects_non_linkedin_and_non_https_input(self):
        with self.assertRaises(ValueError):
            _public_linkedin_url("https://example.com/in/person")
        with self.assertRaises(ValueError):
            _public_linkedin_url("http://linkedin.com/in/person")

    def test_people_search_url_is_identified_and_blank_keywords_reported(self):
        from app.linkedin_link_scraper import extract_linkedin_profile_links
        result = extract_linkedin_profile_links([
            "https://www.linkedin.com/search/results/people/?keywords=%20%20&origin=SWITCH_SEARCH_VERTICAL"
        ])
        self.assertEqual(result["profile_count"], 0)
        self.assertEqual(result["pages"][0]["status"], "search_page_not_supported")
        self.assertIn("keywords parameter is blank", result["pages"][0]["message"])

    def test_profile_url_input_is_returned_directly_without_network_access(self):
        from app.linkedin_link_scraper import extract_linkedin_profile_links
        result = extract_linkedin_profile_links(["https://www.linkedin.com/in/alex-example/"])
        self.assertEqual(result["profile_count"], 1)
        self.assertEqual(result["profile_links"], ["https://www.linkedin.com/in/alex-example/"])
        self.assertEqual(result["pages"][0]["status"], "profile_url")

    def test_bulk_profile_urls_are_collected_without_network_access(self):
        from app.linkedin_link_scraper import extract_linkedin_profile_links
        urls = [f"https://www.linkedin.com/in/person-{index}/" for index in range(25)]
        result = extract_linkedin_profile_links(urls)
        self.assertEqual(result["profile_count"], 25)
        self.assertEqual(result["pages_scanned"], 25)
        self.assertTrue(all(page["status"] == "profile_url" for page in result["pages"]))

    def test_rejects_more_than_five_non_profile_pages(self):
        from app.linkedin_link_scraper import extract_linkedin_profile_links
        urls = [f"https://www.linkedin.com/company/example-{index}/" for index in range(6)]
        with self.assertRaises(ValueError):
            extract_linkedin_profile_links(urls)

    def test_ignores_non_profile_links(self):
        self.assertIsNone(_profile_url("https://www.linkedin.com/company/example/", "https://www.linkedin.com/in/source/"))
        self.assertIsNone(_profile_url("https://example.com/in/person", "https://www.linkedin.com/in/source/"))


class LinkedInLinkScraperApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    @patch("app.main.extract_linkedin_profile_links", return_value={"pages_submitted": 1, "pages_scanned": 1, "profile_count": 1, "profile_links": ["https://www.linkedin.com/in/alex-example/"], "pages": [], "privacy": "Public pages only"})
    def test_extract_endpoint(self, scraper):
        response = self.client.post("/api/linkedin/extract-profile-links", json={"page_urls": ["https://www.linkedin.com/in/source/"]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["profile_count"], 1)
        scraper.assert_called_once()

    def test_rejects_non_linkedin_input(self):
        response = self.client.post("/api/linkedin/extract-profile-links", json={"page_urls": ["https://example.com/profile"]})
        self.assertEqual(response.status_code, 422)

    def test_requires_at_least_one_page(self):
        response = self.client.post("/api/linkedin/extract-profile-links", json={"page_urls": []})
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
