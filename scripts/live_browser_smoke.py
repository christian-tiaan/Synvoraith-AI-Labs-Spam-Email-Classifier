"""Browser-level smoke checks for the deployed Synvoraith email workspace.

Run after the live API smoke test with:
  python -m pip install playwright
  python -m playwright install --with-deps chromium
  python scripts/live_browser_smoke.py
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from playwright.sync_api import sync_playwright, expect

BASE_URL = os.getenv(
    "SYNVORAITH_BASE_URL",
    "https://synvoraith-ai-labs-spam-classifier-e1vn.onrender.com",
).rstrip("/")
ARTIFACTS = Path(os.getenv("BROWSER_ARTIFACT_DIR", "browser-artifacts"))
ARTIFACTS.mkdir(parents=True, exist_ok=True)


def main() -> None:
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors: list[str] = []
        console_errors: list[str] = []
        api_responses: list[str] = []
        page.on("pageerror", lambda error: errors.append(error.stack or str(error)))
        page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
        page.on("response", lambda response: api_responses.append(
            f"{response.status} {response.url} [{response.headers.get('content-type', '')}]"
        ) if "/api/predict" in response.url else None)

        # Render's free instance can briefly return a wake-up/proxy response even
        # after the API health check succeeds. Retry the browser's initial document
        # navigation and report each HTTP status instead of failing on one transient.
        homepage_statuses: list[str] = []
        response = None
        for attempt in range(1, 6):
            try:
                response = page.goto(BASE_URL, wait_until="domcontentloaded", timeout=90000)
                status = str(response.status) if response else "no-main-document-response"
                homepage_statuses.append(f"attempt {attempt}: {status}")
                if response and response.status == 200:
                    break
            except Exception as exc:
                homepage_statuses.append(f"attempt {attempt}: {type(exc).__name__}: {exc}")
            if attempt < 5:
                time.sleep(3)
        assert response and response.status == 200, (
            "Live homepage did not return HTTP 200 after retries: "
            + "; ".join(homepage_statuses)
        )
        expect(page.locator("header")).to_be_visible()
        expect(page.locator("#tool-directory")).to_be_visible()

        # Desktop navigation and compact classifier form.
        page.get_by_role("link", name="Spam classifier", exact=False).first.click()
        expect(page.locator("body")).to_have_attribute("data-page", "classifier")
        expect(page.locator("#form")).to_be_visible()
        page.screenshot(path=str(ARTIFACTS / "classifier-desktop.png"), full_page=True)
        desktop_width = page.evaluate("document.documentElement.scrollWidth")
        assert desktop_width <= 1440, f"Desktop page overflows horizontally: {desktop_width}px."

        # Submit a normal message through the actual browser UI and live API.
        page.locator("#subject").fill("Project status update and meeting notes")
        page.locator("#body").fill(
            "Hello team, attached are the meeting notes and the latest project status "
            "summary. Please review the open tasks before our scheduled discussion "
            "tomorrow. Let me know if you have any questions. Thank you."
        )
        page.locator("#submit").click()
        try:
            expect(page.locator("#result")).to_be_visible(timeout=60000)
        except AssertionError:
            print("Browser prediction API responses:", api_responses)
            print("Visible classifier error:", page.locator("#error").inner_text())
            print("Browser JavaScript error stacks:", errors)
            print("Browser console errors:", console_errors)
            raise
        expect(page.locator("#state")).to_contain_text("ANALYSIS COMPLETE")
        expect(page.locator("#spam-score")).to_contain_text("%")
        page.locator("#reset-form").click()
        expect(page.locator("#empty")).to_be_visible()
        expect(page.locator("#body")).to_have_value("")

        # Responsive layouts at tablet and mobile widths.
        for width, height, label in (
            (1024, 900, "tablet"),
            (390, 844, "mobile"),
        ):
            page.set_viewport_size({"width": width, "height": height})
            page.reload(wait_until="networkidle")
            page.goto(f"{BASE_URL}/?page=classifier", wait_until="networkidle")
            expect(page.locator("#form")).to_be_visible()
            actual_width = page.evaluate("document.documentElement.scrollWidth")
            assert actual_width <= width, (
                f"{label.title()} page overflows horizontally: "
                f"{actual_width}px for a {width}px viewport."
            )
            page.screenshot(
                path=str(ARTIFACTS / f"classifier-{label}.png"),
                full_page=True,
            )

        # Ensure the separate email-validation view can be opened.
        page.goto(f"{BASE_URL}/?page=email", wait_until="networkidle")
        expect(page.locator("#email-check-form")).to_be_visible()
        expect(page.locator("#mailbox-activity-panel")).to_be_visible()

        # Confirm the live deployment reports only implemented providers and
        # never claims mailbox activity before owner authorization.
        status_response = page.request.get(f"{BASE_URL}/api/mailbox-activity/status")
        assert status_response.status == 200, "Mailbox readiness endpoint did not return HTTP 200."
        mailbox_status = status_response.json()
        assert mailbox_status.get("supported_providers") == ["outlook"], mailbox_status
        assert mailbox_status.get("planned_providers") == ["gmail"], mailbox_status
        assert mailbox_status.get("authorization") == "not_started", mailbox_status
        assert mailbox_status.get("activity") == "unknown", mailbox_status
        expect(page.locator("#gmail-connection-state")).to_contain_text(
            "NOT IMPLEMENTED", timeout=20000
        )
        expect(page.locator("#outlook-connection-state")).to_contain_text(
            "CREDENTIALS MISSING", timeout=20000
        )

        connection_response = page.request.get(
            f"{BASE_URL}/api/mailbox-activity/outlook/connection"
        )
        assert connection_response.status == 200, "Outlook connection status endpoint failed."
        assert connection_response.json().get("connected") is False, (
            "A clean browser session must not appear connected to a mailbox."
        )
        unauthenticated_activity = page.request.get(
            f"{BASE_URL}/api/mailbox-activity/outlook/activity"
        )
        assert unauthenticated_activity.status == 401, (
            "Mailbox activity must require the owner's authenticated browser session."
        )

        # Verify the LinkedIn public profile-link scraper page and controls.
        page.set_viewport_size({"width": 1440, "height": 1000})
        page.goto(f"{BASE_URL}/?page=linkedin-scraper", wait_until="networkidle")
        expect(page.locator("body")).to_have_attribute("data-page", "linkedin-scraper")
        expect(page.locator("#linkedin-scraper-panel")).to_be_visible()
        expect(page.locator("#linkedin-page-urls")).to_be_visible()
        expect(page.locator("#linkedin-scraper-button")).to_be_visible()
        page.locator("#linkedin-page-urls").fill(
            "https://www.linkedin.com/in/example-profile/\n"
            "https://www.linkedin.com/in/another-profile/"
        )
        entered_profile_urls = [
            line.strip()
            for line in page.locator("#linkedin-page-urls").input_value().splitlines()
            if line.strip()
        ]
        assert entered_profile_urls == [
            "https://www.linkedin.com/in/example-profile/",
            "https://www.linkedin.com/in/another-profile/",
        ], entered_profile_urls
        # Verify CSV import extracts, deduplicates and fills the same editor.
        page.locator("#linkedin-csv-file").set_input_files({
            "name": "linkedin-profiles.csv",
            "mimeType": "text/csv",
            "buffer": (
                b"name,profile_url\n"
                b'Example,"https://www.linkedin.com/in/example-profile/"\n'
                b'Another,"https://www.linkedin.com/in/another-profile/"\n'
                b'Duplicate,"https://www.linkedin.com/in/example-profile/"\n'
            ),
        })
        expect(page.locator("#linkedin-csv-status")).to_contain_text(
            "Imported 2 unique LinkedIn profile URL(s)", timeout=10000
        )
        imported_profile_urls = [
            line.strip()
            for line in page.locator("#linkedin-page-urls").input_value().splitlines()
            if line.strip()
        ]
        assert imported_profile_urls == [
            "https://www.linkedin.com/in/example-profile/",
            "https://www.linkedin.com/in/another-profile/",
        ], imported_profile_urls
        direct_profile_response = page.request.post(
            f"{BASE_URL}/api/linkedin/extract-profile-links",
            data={"page_urls": ["https://www.linkedin.com/in/example-profile/"]},
        )
        assert direct_profile_response.status == 200, (
            "Direct LinkedIn profile URL extraction endpoint failed."
        )
        direct_profile_result = direct_profile_response.json()
        assert direct_profile_result.get("profile_links") == [
            "https://www.linkedin.com/in/example-profile/"
        ], direct_profile_result
        assert direct_profile_result.get("profile_count") == 1, direct_profile_result

        # Exercise the complete UI flow with deterministic mocked public responses.
        # This verifies that URL collection is shown immediately and profile
        # inspection outcomes are visible without depending on LinkedIn availability.
        def mock_link_collection(route):
            route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps({
                    "pages_scanned": 1,
                    "profile_count": 1,
                    "profile_links": ["https://www.linkedin.com/in/example-profile/"],
                    "pages": [],
                    "privacy": "Mocked public link collection for browser test.",
                }),
            )

        def mock_profile_inspection(route):
            route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps({
                    "requested": 1,
                    "extracted": 1,
                    "restricted": 0,
                    "records": [{
                        "profile_url": "https://www.linkedin.com/in/example-profile/",
                        "full_name": "Example Profile",
                        "headline": "Founder at Example Labs",
                        "company": "Example Labs",
                        "location": "Chennai",
                        "status": "extracted",
                        "message": "Mocked public metadata.",
                    }],
                }),
            )

        page.route("**/api/linkedin/extract-profile-links", mock_link_collection)
        page.route("**/api/linkedin/inspect-profiles", mock_profile_inspection)
        page.locator("#linkedin-page-urls").fill(
            "https://www.linkedin.com/in/example-profile/"
        )
        page.locator("#linkedin-scraper-button").click()
        expect(page.locator("#linkedin-scraper-results")).to_be_visible()
        expect(page.locator("#linkedin-page-results")).to_contain_text(
            "Example Profile", timeout=15000
        )
        expect(page.locator("#linkedin-page-results")).to_contain_text(
            "Founder at Example Labs"
        )
        expect(page.locator("#linkedin-scraper-summary")).to_contain_text(
            "Public profile data extracted: 1"
        )
        page.unroute("**/api/linkedin/extract-profile-links", mock_link_collection)
        page.unroute("**/api/linkedin/inspect-profiles", mock_profile_inspection)

        # A failed inspection must not hide successfully collected profile URLs.
        def fail_profile_inspection(route):
            route.abort("failed")

        page.route("**/api/linkedin/extract-profile-links", mock_link_collection)
        page.route("**/api/linkedin/inspect-profiles", fail_profile_inspection)
        page.locator("#linkedin-page-urls").fill(
            "https://www.linkedin.com/in/example-profile/"
        )
        page.locator("#linkedin-scraper-button").click()
        expect(page.locator("#linkedin-scraper-results")).to_be_visible()
        expect(page.locator("#linkedin-profile-links")).to_contain_text(
            "example-profile"
        )
        expect(page.locator("#linkedin-page-results")).to_contain_text(
            "INSPECTION FAILED", timeout=15000
        )
        expect(page.locator("#linkedin-page-results")).to_contain_text(
            "Profile inspection could not be completed"
        )
        page.unroute("**/api/linkedin/extract-profile-links", mock_link_collection)
        page.unroute("**/api/linkedin/inspect-profiles", fail_profile_inspection)
        page.goto(BASE_URL, wait_until="networkidle")
        expect(page.locator("#lead-generation-tools")).to_be_visible()
        expect(page.locator("#lead-generation-tools").get_by_role(
            "link", name="LinkedIn Profile Link Scraper"
        )).to_be_visible()
        page.screenshot(path=str(ARTIFACTS / "linkedin-scraper-desktop.png"), full_page=True)

        # The dedicated page must remain usable on a narrow mobile viewport.
        page.set_viewport_size({"width": 390, "height": 844})
        page.goto(f"{BASE_URL}/?page=linkedin-scraper", wait_until="networkidle")
        expect(page.locator("body")).to_have_attribute("data-page", "linkedin-scraper")
        expect(page.locator("#linkedin-scraper-panel")).to_be_visible()
        mobile_width = page.evaluate("document.documentElement.scrollWidth")
        assert mobile_width <= 390, (
            f"LinkedIn scraper page overflows horizontally: {mobile_width}px."
        )
        page.screenshot(path=str(ARTIFACTS / "linkedin-scraper-mobile.png"), full_page=True)

        assert not errors, "Browser JavaScript errors: " + "; ".join(errors)
        browser.close()

    print("Live browser checks passed: navigation, classification, reset, email view,")
    print("mailbox readiness/authorization boundaries, Email Finder, and responsive layouts.")
    print(f"Screenshots saved under {ARTIFACTS}.")


if __name__ == "__main__":
    main()
