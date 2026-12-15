import unittest

from app.attachment_analysis import analyze_attachments


class AttachmentAnalysisTests(unittest.TestCase):
    def test_executable_and_script_extensions_are_high_risk(self):
        result = analyze_attachments(["invoice.exe", "setup.ps1"])
        self.assertEqual(result["level"], "high")
        self.assertEqual(result["high_risk_count"], 2)
        self.assertTrue(any("executable" in flag.lower() for flag in result["attachments"][0]["flags"]))

    def test_double_extension_is_flagged(self):
        result = analyze_attachments(["invoice.pdf.exe"])
        self.assertEqual(result["attachments"][0]["risk"], "high")
        self.assertTrue(any("double extension" in flag.lower() for flag in result["attachments"][0]["flags"]))

    def test_executable_hidden_before_document_suffix_is_flagged(self):
        result = analyze_attachments(["invoice.exe.pdf", "photo.scr.jpg", "report.js.docx"])
        self.assertEqual(result["high_risk_count"], 3)
        for item in result["attachments"]:
            self.assertTrue(any("extension mismatch" in flag.lower() for flag in item["flags"]))

    def test_archive_contents_are_not_claimed_to_be_scanned(self):
        result = analyze_attachments(["documents.zip"])
        self.assertEqual(result["attachments"][0]["risk"], "review")
        self.assertTrue(any("not inspected" in flag.lower() for flag in result["attachments"][0]["flags"]))

    def test_multiple_archive_suffixes_are_reviewed(self):
        result = analyze_attachments(["backup.tar.gz", "bundle.zip.7z"])
        self.assertEqual(result["review_count"], 2)
        for item in result["attachments"]:
            self.assertTrue(any("multiple archive suffixes" in flag.lower() for flag in item["flags"]))

    def test_macro_enabled_office_document_is_review_only(self):
        result = analyze_attachments(["proposal.docm", "budget.xlsm", "slides.pptm"])
        self.assertEqual(result["high_risk_count"], 0)
        self.assertEqual(result["review_count"], 3)
        self.assertTrue(all(item["risk"] == "review" for item in result["attachments"]))

    def test_document_extension_is_not_assumed_malicious(self):
        result = analyze_attachments(["meeting-notes.docx"])
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["attachments"][0]["risk"], "no_obvious_flags")

    def test_bidirectional_controls_are_flagged(self):
        result = analyze_attachments(["invoice\\u202egpj.exe"])
        self.assertEqual(result["attachments"][0]["risk"], "high")
        self.assertTrue(any("bidirectional" in flag.lower() for flag in result["attachments"][0]["flags"]))

    def test_attachment_social_engineering_language_is_detected(self):
        result = analyze_attachments(
            ["report.docx"],
            "Urgent document",
            "Please enable macros and disable antivirus to view the attached file.",
        )
        self.assertEqual(result["level"], "moderate")
        self.assertGreaterEqual(len(result["social_engineering_signals"]), 2)

    def test_no_attachment_data_is_neutral(self):
        result = analyze_attachments([], "Weekly update", "Please review the meeting notes.")
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["attachment_count"], 0)
        self.assertEqual(result["signals"], [])
        self.assertIn("not uploaded", result["disclaimer"])


if __name__ == "__main__":
    unittest.main()
