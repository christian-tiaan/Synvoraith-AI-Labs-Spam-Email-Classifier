from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
ADMIN_PAGE = ROOT / "web" / "admin.html"


class AdminPrivacyMarkupTests(unittest.TestCase):
    def test_admin_page_describes_actual_privacy_boundaries(self):
        html = ADMIN_PAGE.read_text(encoding="utf-8")
        self.assertIn("Customer email-validation submissions are not stored", html)
        self.assertIn("NOT STORED", html)
        self.assertIn("NOT CONNECTED", html)
        self.assertIn("NOT AVAILABLE", html)
        self.assertNotIn("OTP CODES SENT", html)
        self.assertNotIn("INBOUND RECEIVED", html)


if __name__ == "__main__":
    unittest.main()
