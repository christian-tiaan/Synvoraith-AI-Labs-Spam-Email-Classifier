import os
import unittest
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from fastapi import HTTPException

from app.outlook_oauth import _config, _digest, _fernet, _new_session, _validate_id_token


class OutlookOAuthSecurityTests(unittest.TestCase):
    def test_session_digest_is_stable_and_one_way(self):
        value = "session-token-that-is-not-stored"
        self.assertEqual(_digest(value), _digest(value))
        self.assertNotEqual(_digest(value), value)
        self.assertEqual(len(_digest(value)), 64)

    def test_authenticated_session_ids_are_fresh_and_high_entropy(self):
        first = _new_session()
        second = _new_session()
        self.assertNotEqual(first, second)
        self.assertGreaterEqual(len(first), 64)
        self.assertEqual(len(_digest(first)), 64)

    @patch.dict(os.environ, {
        "MICROSOFT_CLIENT_ID": "test-client",
        "MICROSOFT_CLIENT_SECRET": "test-secret",
        "MICROSOFT_REDIRECT_URI": "https://example.com/api/mailbox-activity/outlook/callback",
        "MICROSOFT_TENANT_ID": "common",
    }, clear=True)
    def test_valid_outlook_oauth_configuration(self):
        config = _config()
        self.assertEqual(config["tenant"], "common")
        self.assertEqual(config["redirect_uri"],
                         "https://example.com/api/mailbox-activity/outlook/callback")

    def _assert_invalid_oauth_config(self, redirect_uri, tenant="common"):
        env = {
            "MICROSOFT_CLIENT_ID": "test-client",
            "MICROSOFT_CLIENT_SECRET": "test-secret",
            "MICROSOFT_REDIRECT_URI": redirect_uri,
            "MICROSOFT_TENANT_ID": tenant,
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(HTTPException) as raised:
                _config()
        self.assertEqual(raised.exception.status_code, 503)

    def test_rejects_http_callback(self):
        self._assert_invalid_oauth_config(
            "http://example.com/api/mailbox-activity/outlook/callback")

    def test_rejects_callback_with_userinfo(self):
        self._assert_invalid_oauth_config(
            "https://attacker@example.com/api/mailbox-activity/outlook/callback")

    def test_rejects_callback_with_query_or_fragment(self):
        self._assert_invalid_oauth_config(
            "https://example.com/api/mailbox-activity/outlook/callback?next=attacker")
        self._assert_invalid_oauth_config(
            "https://example.com/api/mailbox-activity/outlook/callback#fragment")

    def test_rejects_wrong_callback_path_and_localhost(self):
        self._assert_invalid_oauth_config("https://example.com/callback")
        self._assert_invalid_oauth_config(
            "https://localhost/api/mailbox-activity/outlook/callback")

    def test_rejects_invalid_tenant_path_injection(self):
        self._assert_invalid_oauth_config(
            "https://example.com/api/mailbox-activity/outlook/callback",
            tenant="common/../../attacker")

    @patch.dict(os.environ, {
        "MICROSOFT_CLIENT_ID": "test-client",
        "MICROSOFT_CLIENT_SECRET": "test-secret",
        "MICROSOFT_REDIRECT_URI": "https://example.com/api/mailbox-activity/outlook/callback",
        "MICROSOFT_TENANT_ID": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    }, clear=True)
    def test_accepts_directory_guid_tenant(self):
        self.assertEqual(_config()["tenant"], "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")

    def _signed_id_token(self, private_key, **overrides):
        import base64
        import time
        tenant = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        claims = {
            "iss": f"https://login.microsoftonline.com/{tenant}/v2.0",
            "aud": "test-client", "tid": tenant, "oid": "user-object-id", "nonce": "expected-nonce",
            "iat": int(time.time()), "exp": int(time.time()) + 300,
        }
        claims.update(overrides)
        token = jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "test-key"})
        public = private_key.public_key().public_numbers()
        def b64int(value):
            raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        jwks = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "test-key",
                          "n": b64int(public.n), "e": b64int(public.e)}]}
        discovery = {"issuer": "https://login.microsoftonline.com/{tenantid}/v2.0",
                     "jwks_uri": "https://login.microsoftonline.com/common/discovery/v2.0/keys"}
        return token, discovery, jwks

    def test_valid_oidc_identity_token_and_nonce(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(private_key)
        claims = _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)
        self.assertEqual(claims["aud"], "test-client")
        self.assertEqual(claims["oid"], "user-object-id")

    def test_oidc_nonce_mismatch_is_rejected(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(private_key)
        with self.assertRaises(HTTPException) as raised:
            _validate_id_token(token, "wrong-nonce", "test-client", discovery, jwks)
        self.assertEqual(raised.exception.status_code, 502)

    def test_oidc_wrong_audience_is_rejected(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(private_key, aud="other-client")
        with self.assertRaises(HTTPException):
            _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)

    def test_oidc_expired_token_is_rejected(self):
        import time
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(
            private_key, exp=int(time.time()) - 600, iat=int(time.time()) - 900
        )
        with self.assertRaises(HTTPException):
            _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)

    def test_oidc_wrong_issuer_is_rejected(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(
            private_key, iss="https://attacker.example/tenant/v2.0"
        )
        with self.assertRaises(HTTPException):
            _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)

    def test_oidc_unknown_signing_key_is_rejected(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(private_key)
        jwks["keys"][0]["kid"] = "different-key"
        with self.assertRaises(HTTPException):
            _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)

    def test_oidc_invalid_signature_is_rejected(self):
        signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(signing_key)
        other_token, _, _ = self._signed_id_token(other_key)
        with self.assertRaises(HTTPException):
            _validate_id_token(other_token, "expected-nonce", "test-client", discovery, jwks)

    def test_oidc_invalid_jwks_metadata_is_rejected(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        token, discovery, jwks = self._signed_id_token(private_key)
        discovery["jwks_uri"] = "http://login.microsoftonline.com/keys"
        with self.assertRaises(HTTPException):
            _validate_id_token(token, "expected-nonce", "test-client", discovery, jwks)

    @patch.dict(os.environ, {"MAILBOX_TOKEN_ENCRYPTION_SECRET": "x" * 48}, clear=True)
    def test_token_encryption_round_trip(self):
        cipher = _fernet()
        encrypted = cipher.encrypt(b'{"refresh_token":"test-only"}')
        self.assertEqual(cipher.decrypt(encrypted), b'{"refresh_token":"test-only"}')
        self.assertNotIn(b"test-only", encrypted)

    @patch.dict(os.environ, {}, clear=True)
    def test_token_encryption_fails_closed_without_secret(self):
        with self.assertRaises(HTTPException) as raised:
            _fernet()
        self.assertEqual(raised.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
