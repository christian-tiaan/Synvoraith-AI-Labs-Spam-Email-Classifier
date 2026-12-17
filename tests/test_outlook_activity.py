import unittest

import httpx
from fastapi import HTTPException

from app.outlook_activity import _latest_timestamp, graph_query, summarize_activity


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


class OutlookGraphRequestTests(unittest.IsolatedAsyncioTestCase):
    async def test_latest_timestamp_requests_and_returns_timestamp_only(self):
        captured = {}

        def handler(request):
            captured["request"] = request
            return httpx.Response(200, json={"value": [{
                "receivedDateTime": "2026-12-16T10:00:00Z",
                "subject": "must not be used",
                "body": {"content": "must not be used"},
                "from": {"emailAddress": {"address": "private@example.com"}},
            }]})

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await _latest_timestamp(
                client, "access-token", "inbox", "receivedDateTime",
                "2026-11-17T00:00:00Z",
            )

        self.assertEqual(result, "2026-12-16T10:00:00Z")
        request = captured["request"]
        self.assertEqual(request.url.params["$select"], "receivedDateTime")
        self.assertEqual(request.url.params["$top"], "1")
        self.assertEqual(request.headers["authorization"], "Bearer access-token")
        self.assertNotIn("subject", request.url.query.decode().lower())
        self.assertNotIn("body", request.url.query.decode().lower())

    async def test_latest_timestamp_returns_none_for_empty_folder(self):
        transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"value": []}))
        async with httpx.AsyncClient(transport=transport) as client:
            result = await _latest_timestamp(
                client, "access-token", "sentitems", "sentDateTime",
                "2026-11-17T00:00:00Z",
            )
        self.assertIsNone(result)

    async def test_latest_timestamp_marks_expired_access_token_as_401(self):
        transport = httpx.MockTransport(lambda request: httpx.Response(401, json={"error": "invalid_token"}))
        async with httpx.AsyncClient(transport=transport) as client:
            with self.assertRaises(HTTPException) as raised:
                await _latest_timestamp(
                    client, "access-token", "inbox", "receivedDateTime",
                    "2026-11-17T00:00:00Z",
                )
        self.assertEqual(raised.exception.status_code, 401)

    async def test_latest_timestamp_does_not_turn_graph_errors_into_inactive(self):
        for status in (403, 429, 500):
            with self.subTest(status=status):
                transport = httpx.MockTransport(
                    lambda request, status=status: httpx.Response(status, json={"error": "unavailable"})
                )
                async with httpx.AsyncClient(transport=transport) as client:
                    with self.assertRaises(HTTPException) as raised:
                        await _latest_timestamp(
                            client, "access-token", "inbox", "receivedDateTime",
                            "2026-11-17T00:00:00Z",
                        )
                self.assertEqual(raised.exception.status_code, 502)


if __name__ == "__main__":
    unittest.main()
