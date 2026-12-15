from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
JS = (ROOT / "web" / "classifier.js").read_text(encoding="utf-8")
CSS = (ROOT / "web" / "style.css").read_text(encoding="utf-8")


class ClassifierInterfaceTests(unittest.TestCase):
    def test_email_validation_explains_mailbox_and_activity_limits(self):
        self.assertIn("does not confirm an individual inbox exists", HTML)
        self.assertIn("recently sent or received messages", HTML)
        self.assertIn("does not access the inbox or send an email", HTML)

    def test_classifier_has_accessible_subject_and_body_inputs(self):
        self.assertIn('id="subject"', HTML)
        self.assertIn('id="body"', HTML)
        self.assertIn('for="subject"', HTML)
        self.assertIn('for="body"', HTML)

    def test_classifier_exposes_clear_action(self):
        self.assertIn('id="reset-form"', HTML)
        self.assertIn('type="button"', HTML)
        self.assertIn('classifierForm.reset()', JS)
        self.assertIn('id="spam-word-groups"', HTML)
        self.assertIn('id="highlighted-content"', HTML)

    def test_clear_action_resets_scanner_and_result_state(self):
        self.assertIn('textContent="0 FOUND"', JS)
        self.assertIn('textContent="AWAITING INPUT"', JS)
        self.assertIn('view("empty")', JS)
        self.assertIn(".secondary-button", CSS)

    def test_highlighter_normalizes_obfuscated_terms_without_replacing_source_text(self):
        self.assertIn("function normalizeHighlightText", JS)
        self.assertIn('"1":"i"', JS)
        self.assertIn('"@":"a"', JS)
        self.assertIn("normalizedSource.positions", JS)
        self.assertIn("source.slice(candidate.start,candidate.end)", JS)
        self.assertIn("document.createTextNode", JS)

    def test_spam_scanner_keeps_all_eleven_category_labels(self):
        categories = (
            "urgency_and_threats",
            "money_prizes_and_gifts",
            "banking_payments_and_investments",
            "account_identity_and_credentials",
            "links_downloads_and_attachments",
            "impersonation_and_deception",
            "delivery_customs_and_order_scams",
            "employment_and_business_opportunities",
            "health_adult_and_personal_claims",
            "charity_emergency_and_emotional_pressure",
            "suspicious_sender_and_message_patterns",
        )
        for category in categories:
            with self.subTest(category=category):
                self.assertIn(category, HTML)


if __name__ == "__main__":
    unittest.main()


def test_clear_action_resets_sender_and_link_inspection():
    from pathlib import Path

    script = (Path(__file__).parents[1] / "web" / "classifier.js").read_text(encoding="utf-8")
    assert '$("sender-check-status").textContent="NOT CHECKED";' in script
    assert '$("sender-check-flags").replaceChildren();' in script
    assert '$("link-host-list").replaceChildren();' in script
