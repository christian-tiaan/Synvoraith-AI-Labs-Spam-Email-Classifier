import contextlib
import io
import json
import sys
import unittest
from unittest.mock import patch

from scripts import smoke_test


class DeploymentSmokeTestTests(unittest.TestCase):
    def response(self, status=200, content_type="text/plain", body=b"", headers=None):
        return status, content_type, body, headers or {}

    def run_smoke_test(self, responses, url="https://classifier.example.com"):
        output = io.StringIO()
        with patch.object(sys, "argv", ["smoke_test.py", url]), patch.object(
            smoke_test, "request", side_effect=responses
        ) as mocked_request, contextlib.redirect_stdout(output):
            result = smoke_test.main()
        return result, output.getvalue(), mocked_request

    def successful_responses(self):
        csp = {"content-security-policy": "default-src 'self'; script-src 'self'"}
        return [
            self.response(200, "text/html; charset=utf-8", b"<html>home</html>", csp),
            self.response(200, "text/html; charset=utf-8", b"<html>admin</html>", csp),
            self.response(200, "text/javascript", b"console.log('classifier')"),
            self.response(200, "text/javascript", b"console.log('admin')"),
            self.response(200, "application/json", b'{"paths":{"/api/email/validate":{},"/api/predict":{}}}'),
            self.response(200, "application/json", json.dumps({
                "status": "ok", "model_loaded": True, "database": "ok"
            }).encode()),
            self.response(200, "application/json", b'{"total":0,"spam":0,"legitimate":0}'),
            self.response(401, "application/json", b'{"detail":"Administrator login required"}'),
        ]

    def test_all_public_deployment_checks_pass(self):
        result, output, mocked_request = self.run_smoke_test(self.successful_responses())
        self.assertEqual(result, 0, output)
        self.assertIn("Public deployment checks passed.", output)
        self.assertEqual(mocked_request.call_count, 8)

    def test_deployment_check_fails_when_database_is_not_ready(self):
        responses = self.successful_responses()
        responses[5] = self.response(503, "application/json", json.dumps({
            "status": "not_ready", "model_loaded": True, "database": "not_configured"
        }).encode())
        result, output, _ = self.run_smoke_test(responses)
        self.assertEqual(result, 1)
        self.assertIn("[FAIL] trained model and database ready", output)

    def test_deployment_check_fails_when_frontend_csp_is_missing(self):
        responses = self.successful_responses()
        responses[0] = self.response(
            200, "text/html", b"<html>home</html>",
            {"content-security-policy": "default-src 'self'"},
        )
        result, output, _ = self.run_smoke_test(responses)
        self.assertEqual(result, 1)
        self.assertIn("[FAIL] homepage CSP blocks inline scripts", output)

    def test_deployment_check_requires_https_without_network_requests(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["smoke_test.py", "http://classifier.example.com"]), patch.object(
            smoke_test, "request"
        ) as mocked_request, contextlib.redirect_stdout(output):
            result = smoke_test.main()
        self.assertEqual(result, 2)
        self.assertIn("Use the public HTTPS service URL.", output.getvalue())
        mocked_request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
