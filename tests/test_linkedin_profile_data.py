import unittest
from contextlib import nullcontext
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from app.linkedin_profile_data import (
    ProfileMetadataParser,
    _is_linkedin_authwall,
    _is_profile_ui_noise,
    inspect_public_profile,
    parse_authorized_profile_csv,
    parse_user_supplied_profile_text,
)
from app.main import app


class LinkedInProfileMetadataParserTests(unittest.TestCase):
    def test_detects_sign_in_title_as_authwall(self):
        self.assertTrue(_is_linkedin_authwall("Sign In | LinkedIn", "Welcome back"))

    def test_detects_join_linkedin_description_as_authwall(self):
        self.assertTrue(_is_linkedin_authwall("LinkedIn", "Join LinkedIn to connect with people"))

    def test_does_not_flag_normal_profile_copy_about_login(self):
        self.assertFalse(_is_linkedin_authwall(
            "Alex Example | LinkedIn",
            "Founder helping teams improve how customers log in to their accounts",
        ))

    @patch("app.linkedin_profile_data._public_host", return_value=True)
    @patch("app.linkedin_profile_data.httpx.Client")
    def test_follows_safe_same_host_profile_redirect(self, client_factory, _public_host):
        redirect = MagicMock(status_code=302)
        redirect.headers = {"location": "/in/alex-example/"}
        profile = MagicMock(status_code=200)
        profile.headers = {"content-type": "text/html; charset=utf-8"}
        profile.encoding = "utf-8"
        profile.iter_bytes.return_value = [
            b'<meta property="og:title" content="Alex Example | LinkedIn">'
            b'<meta property="og:description" content="Founder at Example Labs">'
        ]
        client = client_factory.return_value.__enter__.return_value
        client.stream.side_effect = [nullcontext(redirect), nullcontext(profile)]

        result = inspect_public_profile("https://www.linkedin.com/in/alex-example-old/")

        self.assertEqual(result["status"], "extracted")
        self.assertEqual(result["full_name"], "Alex Example")
        self.assertEqual(result["headline"], "Founder at Example Labs")
        self.assertEqual(client.stream.call_count, 2)
        self.assertEqual(
            client.stream.call_args_list[1].args[1],
            "https://www.linkedin.com/in/alex-example/",
        )

    @patch("app.linkedin_profile_data._public_host", return_value=True)
    @patch("app.linkedin_profile_data.httpx.Client")
    def test_rejects_external_redirect_without_requesting_destination(self, client_factory, _public_host):
        redirect = MagicMock(status_code=302)
        redirect.headers = {"location": "https://example.com/collect"}
        client = client_factory.return_value.__enter__.return_value
        client.stream.return_value = nullcontext(redirect)

        result = inspect_public_profile("https://www.linkedin.com/in/alex-example/")

        self.assertEqual(result["status"], "redirect_blocked")
        self.assertEqual(client.stream.call_count, 1)

    def test_parses_open_graph_metadata(self):
        parser = ProfileMetadataParser()
        parser.feed(
            '<meta property="og:title" content="Alex Example | LinkedIn">'
            '<meta property="og:description" content="Founder at Example Labs">'
        )
        self.assertEqual(parser.meta["og:title"], "Alex Example | LinkedIn")
        self.assertEqual(parser.meta["og:description"], "Founder at Example Labs")

    def test_parses_authorized_connections_csv(self):
        result = parse_authorized_profile_csv(
            "First Name,Last Name,URL,Email Address,Company,Position,Location\n"
            "Alex,Example,https://www.linkedin.com/in/alex-example/,alex@example.com,Example Labs,Founder,Chennai\n"
        )
        self.assertEqual(result["record_count"], 1)
        record = result["records"][0]
        self.assertEqual(record["full_name"], "Alex Example")
        self.assertEqual(record["headline"], "Founder")
        self.assertEqual(record["company"], "Example Labs")
        self.assertEqual(record["location"], "Chennai")
        self.assertEqual(record["profile_url"], "https://www.linkedin.com/in/alex-example/")
        self.assertEqual(record["email"], "alex@example.com")

    def test_imports_connections_export_date_and_marks_role_context(self):
        result = parse_authorized_profile_csv(
            "First Name,Last Name,URL,Email Address,Company,Position,Connected On\n"
            "Alex,Example,https://www.linkedin.com/in/alex-example/,alex@example.com,Example Labs,Founder,12 Jan 2024\n"
        )
        record = result["records"][0]
        self.assertEqual(record["connection_date"], "12 Jan 2024")
        self.assertEqual(record["source"], "linkedin_connections_csv")
        self.assertIn("may reflect the time of connection", record["data_context"])
        self.assertIn("not treated as verified current", result["fields_note"])

    def test_deduplicates_csv_records(self):
        result = parse_authorized_profile_csv(
            "First Name,Last Name,URL\n"
            "Alex,Example,https://www.linkedin.com/in/alex-example/\n"
            "Alex,Example,https://www.linkedin.com/in/alex-example/\n"
        )
        self.assertEqual(result["record_count"], 1)

    def test_discards_non_linkedin_profile_urls(self):
        result = parse_authorized_profile_csv(
            "First Name,Last Name,URL\nAlex,Example,https://example.com/in/alex\n"
        )
        self.assertEqual(result["records"][0]["profile_url"], "")


    def test_ignores_linkedin_navigation_and_social_counts(self):
        self.assertTrue(_is_profile_ui_noise("500+ connections"))
        self.assertTrue(_is_profile_ui_noise("1,234 followers"))
        self.assertTrue(_is_profile_ui_noise("2nd degree connection"))
        self.assertTrue(_is_profile_ui_noise("Connect"))
        self.assertFalse(_is_profile_ui_noise("Founder at Example Labs"))

    def test_headline_fallback_skips_social_counts_and_actions(self):
        result = parse_user_supplied_profile_text(
            "Alex Example\\n500+ connections\\n1,234 followers\\n"
            "Connect\\nMessage\\nFounder at Example Labs\\n"
            "Location: Chennai, Tamil Nadu"
        )
        self.assertEqual(result["full_name"], "Alex Example")
        self.assertEqual(result["headline"], "Founder at Example Labs")

    def test_parses_user_pasted_profile_text(self):
        result = parse_user_supplied_profile_text(
            "Alex Example\nFounder at Example Labs\n"
            "Location: Chennai, Tamil Nadu\nEmail: alex@example.com\n"
            "https://www.linkedin.com/in/alex-example/"
        )
        self.assertEqual(result["full_name"], "Alex Example")
        self.assertEqual(result["headline"], "Founder at Example Labs")
        self.assertEqual(result["location"], "Chennai, Tamil Nadu")
        self.assertEqual(result["email"], "alex@example.com")
        self.assertEqual(result["profile_url"], "https://www.linkedin.com/in/alex-example/")
        self.assertEqual(result["source"], "user_pasted_profile_text")

    def test_extracts_experience_education_and_skills_sections(self):
        result = parse_user_supplied_profile_text(
            "Alex Example\\nProduct Manager\\n"
            "Experience\\nSenior Product Manager\\nExample Labs\\n"
            "Jan 2022 - Present\\nProduct Analyst\\nOld Company\\n"
            "Education\\nMBA, Business Administration\\nExample University\\n"
            "Skills\\nProduct Strategy\\nRoadmapping\\nStakeholder Management"
        )
        self.assertEqual(result["experience"][:2], ["Senior Product Manager", "Example Labs"])
        self.assertEqual(result["education"], ["MBA, Business Administration", "Example University"])
        self.assertEqual(result["skills"], ["Product Strategy", "Roadmapping", "Stakeholder Management"])
        self.assertEqual(result["experience_entries"][0], {
            "title": "Senior Product Manager",
            "company": "Example Labs",
            "date_range": "Jan 2022 - Present",
        })
        self.assertEqual(result["experience_entries"][1]["title"], "Product Analyst")
        self.assertEqual(result["experience_entries"][1]["company"], "Old Company")

    def test_recognizes_counted_section_headings_and_stops_at_next_section(self):
        result = parse_user_supplied_profile_text(
            "Alex Example\\nEngineering Leader\\n"
            "Experience (2)\\nStaff Engineer\\nExample Systems\\n"
            "Jan 2021 - Present\\n"
            "Education (1)\\nBSc Computer Science\\n"
            "Skills (2)\\nPython\\nDistributed Systems\\n"
            "Certifications\\nAWS Certified Solutions Architect"
        )
        self.assertEqual(result["experience"], [
            "Staff Engineer", "Example Systems", "Jan 2021 - Present"
        ])
        self.assertEqual(result["education"], ["BSc Computer Science"])
        self.assertEqual(result["skills"], ["Python", "Distributed Systems"])
        self.assertNotIn("AWS Certified Solutions Architect", result["skills"])

    def test_handles_dot_count_headings_and_social_noise_inside_sections(self):
        result = parse_user_supplied_profile_text(
            "Alex Example\\nFounder\\n"
            "Experience · 2\\n500+ connections\\nSenior Engineer\\nExample Labs\\n"
            "Jan 2022 - Present\\nEducation • 1\\nExample University\\n"
            "Skills | 2\\n1,234 followers\\nPython\\nSystem Design"
        )
        self.assertEqual(result["experience"], ["Senior Engineer", "Example Labs", "Jan 2022 - Present"])
        self.assertEqual(result["education"], ["Example University"])
        self.assertEqual(result["skills"], ["Python", "System Design"])

    def test_rejects_empty_pasted_profile_text(self):
        with self.assertRaises(ValueError):
            parse_user_supplied_profile_text("  ")

    def test_rejects_empty_csv(self):
        with self.assertRaises(ValueError):
            parse_authorized_profile_csv("  ")

    def test_supports_linkedin_profile_url_header_alias(self):
        result = parse_authorized_profile_csv(
            "First Name,Last Name,LinkedIn Profile URL,Current Company,Job Title\n"
            "Alex,Example,https://www.linkedin.com/in/alex-example/,Example Labs,Founder\n"
        )
        record = result["records"][0]
        self.assertEqual(record["profile_url"], "https://www.linkedin.com/in/alex-example/")
        self.assertEqual(record["company"], "Example Labs")
        self.assertEqual(record["headline"], "Founder")

    def test_rejects_rows_with_more_columns_than_header(self):
        with self.assertRaisesRegex(ValueError, "more values than its header"):
            parse_authorized_profile_csv("First Name,Last Name\nAlex,Example,unexpected\n")


class LinkedInProfileDataApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()

    def test_authorized_csv_import_endpoint(self):
        response = self.client.post(
            "/api/linkedin/import-profile-csv",
            json={"csv_text": "First Name,Last Name,Company\nAlex,Example,Example Labs\n"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["record_count"], 1)
        self.assertEqual(response.json()["records"][0]["company"], "Example Labs")


    def test_pasted_profile_text_endpoint(self):
        response = self.client.post(
            "/api/linkedin/parse-profile-text",
            json={"profile_text": "Alex Example\nProduct Manager\nExperience\nSenior Product Manager\nExample Labs\nJan 2022 - Present\nEducation\nMBA, Business Administration\nSkills\nProduct Strategy\nRoadmapping"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["record_count"], 1)
        record = response.json()["records"][0]
        self.assertEqual(record["full_name"], "Alex Example")
        self.assertEqual(record["experience_entries"][0]["title"], "Senior Product Manager")
        self.assertEqual(record["experience_entries"][0]["company"], "Example Labs")
        self.assertEqual(record["experience_entries"][0]["date_range"], "Jan 2022 - Present")
        self.assertEqual(record["education"], ["MBA, Business Administration"])
        self.assertEqual(record["skills"], ["Product Strategy", "Roadmapping"])

    def test_csv_import_rejects_empty_input(self):
        response = self.client.post("/api/linkedin/import-profile-csv", json={"csv_text": ""})
        self.assertEqual(response.status_code, 422)

    @patch("app.main.inspect_public_profile", return_value={
        "full_name": "Alex Example",
        "headline": "Founder",
        "company": "",
        "location": "",
        "profile_url": "https://www.linkedin.com/in/alex-example/",
        "email": "",
        "source": "public_profile_html",
        "status": "extracted",
        "message": "Public metadata only",
    })
    def test_public_profile_inspection_endpoint(self, inspect):
        response = self.client.post(
            "/api/linkedin/inspect-profiles",
            json={"profile_urls": ["https://www.linkedin.com/in/alex-example/"]},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["extracted"], 1)
        self.assertEqual(response.json()["records"][0]["full_name"], "Alex Example")
        inspect.assert_called_once()

    def test_profile_inspection_rejects_empty_list(self):
        response = self.client.post("/api/linkedin/inspect-profiles", json={"profile_urls": []})
        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
