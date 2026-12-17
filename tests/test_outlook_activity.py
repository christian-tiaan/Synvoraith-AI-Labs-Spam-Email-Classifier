import unittest

from app.outlook_activity import graph_query, summarize_activity


class OutlookActivityQueryTests(unittest.TestCase):
    def test_inbox_query_selects_only_received_timestamp(self):
        url, params = graph_query("inbox", "receivedDateTime", "2026-11-17T00:00:00Z")
        self.assertTrue(url.endswith("/me/mailFolders/inbox/messages"))
        self.assertEqual(params["$select"], "receivedDateTime")
        self.assertEqual(params["$top"], "1")
        self.assertEqual(params["$orderby"], "receivedDateTime desc")
        self.assertIn("receivedDateTime ge ", params["$filter"])
        self.assertNotIn("body", str(params).lower())
        self.assertNotIn("subject", str(params).lower())

    def test_sent_query_selects_only_sent_timestamp(self):
        _, params = graph_query("sentitems", "sentDateTime", "2026-11-17T00:00:00Z")
        self.assertEqual(params["$select"], "sentDateTime")
        self.assertEqual(params["$top"], "1")

    def test_rejects_unapproved_fields_or_folders(self):
        with self.assertRaises(ValueError):
            graph_query("inbox", "body", "2026-11-17T00:00:00Z")
        with self.assertRaises(ValueError):
            graph_query("drafts", "sentDateTime", "2026-11-17T00:00:00Z")

    def test_activity_summary_distinguishes_incoming_and_outgoing(self):
        result = summarize_activity("2026-12-16T10:00:00Z", None)
        self.assertEqual(result["activity"], "recent_activity")
        self.assertTrue(result["recent_incoming"])
        self.assertFalse(result["recent_outgoing"])

    def test_empty_activity_is_not_an_invalid_address_verdict(self):
        result = summarize_activity(None, None)
        self.assertEqual(result["activity"], "no_recent_activity")
        self.assertFalse(result["recent_incoming"])
        self.assertFalse(result["recent_outgoing"])
        self.assertNotIn("valid", result)


if __name__ == "__main__":
    unittest.main()
