import os
import tempfile
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from fastapi import HTTPException
from app import verification


class VerificationActivityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_db = verification.SQLITE_DB
        verification.SQLITE_DB = Path(self.temp_dir.name) / "verification.sqlite3"
        os.environ["DATABASE_URL"] = ""
        os.environ["VERIFICATION_SECRET"] = "test-secret-that-is-long-enough-123456"
        self.codes = []

    def tearDown(self):
        verification.SQLITE_DB = self.original_db
        os.environ.pop("DATABASE_URL", None)
        os.environ.pop("VERIFICATION_SECRET", None)
        self.temp_dir.cleanup()

    def test_request_and_confirm_are_recorded(self):
        def capture_code(email, code):
            self.codes.append((email, code))

        with patch.object(verification, "send_code", side_effect=capture_code):
            verification.request_code("client@example.com")

        self.assertEqual(len(self.codes), 1)
        self.assertEqual(self.codes[0][0], "client@example.com")
        wrong_code = "000000" if self.codes[0][1] != "000000" else "000001"
        self.assertFalse(verification.confirm_code("client@example.com", wrong_code))
        self.assertTrue(
            verification.confirm_code("client@example.com", self.codes[0][1])
        )

        events = verification.get_activity("client@example.com")
        statuses = {(item["event"], item["status"]) for item in events}
        self.assertIn(("verification_code", "sent"), statuses)
        self.assertIn(("verification_attempt", "failed"), statuses)
        self.assertIn(("verification", "confirmed"), statuses)

    def test_daily_limit_counts_reserved_sends_across_database_connections(self):
        now = int(verification.time.time())
        for index in range(90):
            reservation, blocked = verification.reserve_otp_send(
                f"client{index}@example.com", now
            )
            self.assertIsNotNone(reservation)
            self.assertIsNone(blocked)
        with patch.object(verification, "send_code") as send:
            with self.assertRaises(HTTPException) as error:
                verification.request_code("new-client@example.com")
        self.assertEqual(error.exception.status_code, 429)
        self.assertIn("Daily", error.exception.detail)
        send.assert_not_called()



    def test_independent_otp_emails_can_send_concurrently(self):
        barrier = Barrier(2)
        def concurrent_send(_email, _code):
            barrier.wait(timeout=5)

        with patch.object(verification, "send_code", side_effect=concurrent_send):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [
                    pool.submit(verification.request_code, "parallel-a@example.com"),
                    pool.submit(verification.request_code, "parallel-b@example.com"),
                ]
                for future in futures:
                    future.result(timeout=8)

    def test_concurrent_otp_reservations_cannot_exceed_shared_limit(self):
        original_limit = verification.OTP_DAILY_LIMIT
        verification.OTP_DAILY_LIMIT = 3
        now = int(verification.time.time())

        def reserve(index):
            return verification.reserve_otp_send(
                f"parallel{index}@example.com", now
            )

        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(reserve, range(12)))
        finally:
            verification.OTP_DAILY_LIMIT = original_limit

        allowed = [reservation for reservation, blocked in results if reservation is not None]
        daily_blocked = [blocked for reservation, blocked in results if blocked == "daily_limit"]
        self.assertEqual(len(allowed), 3)
        self.assertEqual(len(daily_blocked), 9)

    def test_email_cooldown_is_reserved_atomically(self):
        now = int(verification.time.time())
        first, blocked = verification.reserve_otp_send("same@example.com", now)
        self.assertIsNotNone(first)
        self.assertIsNone(blocked)
        second, blocked = verification.reserve_otp_send("same@example.com", now + 59)
        self.assertIsNone(second)
        self.assertEqual(blocked, "cooldown")
        third, blocked = verification.reserve_otp_send("same@example.com", now + 60)
        self.assertIsNotNone(third)
        self.assertIsNone(blocked)


    def test_missing_verification_secret_does_not_reserve_send_quota(self):
        with patch.dict(os.environ, {"VERIFICATION_SECRET": ""}):
            with self.assertRaises(HTTPException) as error:
                verification.request_code("missing-secret@example.com")
        self.assertEqual(error.exception.status_code, 503)
        db = verification.connect()
        try:
            count = verification.execute(
                db, "SELECT COUNT(*) FROM otp_send_reservations"
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(count, 0)


    def test_pending_code_is_persisted_before_smtp_send(self):
        captured = []
        def inspect_before_send(email, code):
            db = verification.connect()
            try:
                row = verification.execute(
                    db, "SELECT digest FROM codes WHERE email=?", (email,)
                ).fetchone()
            finally:
                db.close()
            expected = verification.hmac.new(
                verification.secret(), f"{email}:{code}".encode(), verification.hashlib.sha256
            ).hexdigest()
            captured.append(row[0] == expected)
        with patch.object(verification, "send_code", side_effect=inspect_before_send):
            verification.request_code("prewrite@example.com")
        self.assertEqual(captured, [True])

    def test_failed_resend_restores_previous_live_code(self):
        email = "restore@example.com"
        old_code = ("previous-digest", int(verification.time.time()) + 300,
                    int(verification.time.time()) - 61, 1)
        db = verification.connect()
        try:
            verification.execute(
                db, "INSERT INTO codes(email,digest,expires,sent,attempts) VALUES(?,?,?,?,?)",
                (email, *old_code),
            )
            db.commit()
        finally:
            db.close()
        with patch.object(verification, "send_code", side_effect=HTTPException(502, "SMTP failed")):
            with self.assertRaises(HTTPException):
                verification.request_code(email)
        db = verification.connect()
        try:
            restored = verification.execute(
                db, "SELECT digest,expires,sent,attempts FROM codes WHERE email=?",
                (email,),
            ).fetchone()
        finally:
            db.close()
        self.assertEqual(tuple(restored), old_code)

    def test_ambiguous_send_error_keeps_quota_reservation(self):
        with patch.object(verification, "send_code", side_effect=RuntimeError("post-send logging failed")):
            with self.assertRaises(RuntimeError):
                verification.request_code("ambiguous@example.com")
        db = verification.connect()
        try:
            count = verification.execute(
                db, "SELECT COUNT(*) FROM otp_send_reservations WHERE email=?",
                ("ambiguous@example.com",),
            ).fetchone()[0]
        finally:
            db.close()
        self.assertEqual(count, 1)

    def test_failed_smtp_send_releases_quota_reservation_and_removes_pending_code(self):
        with patch.object(verification, "send_code", side_effect=HTTPException(502, "SMTP failed")):
            with self.assertRaises(HTTPException):
                verification.request_code("retry@example.com")
        db = verification.connect()
        try:
            count = verification.execute(
                db, "SELECT COUNT(*) FROM otp_send_reservations"
            ).fetchone()[0]
            code = verification.execute(
                db, "SELECT digest FROM codes WHERE email=?",
                ("retry@example.com",),
            ).fetchone()
        finally:
            db.close()
        self.assertEqual(count, 0)
        self.assertIsNone(code)

    def test_admin_overview_aggregates_events_without_otp_values(self):
        verification.record_event(
            "client@example.com", "verification_email", "accepted_by_smtp", "accepted"
        )
        verification.record_event(
            "client@example.com", "verification", "confirmed", "mailbox confirmed"
        )
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["unique_clients"], 1)
        self.assertEqual(overview["totals"]["smtp_accepted"], 1)
        self.assertEqual(overview["totals"]["verified"], 1)
        self.assertEqual(overview["clients"][0]["email"], "client@example.com")
        self.assertNotIn("123456", str(overview))


    def test_admin_overview_includes_all_delivery_events(self):
        statuses = (
            ("email_delivery_delayed", "delayed"),
            ("email_complained", "complained"),
            ("email_opened", "opened"),
            ("email_clicked", "clicked"),
            ("email_failed", "failed"),
            ("email_suppressed", "suppressed"),
        )
        for event, status in statuses:
            verification.record_event("delivery@example.com", event, status, "test event")
        overview = verification.get_admin_overview()
        for event, _status in statuses:
            self.assertEqual(overview["totals"][event], 1)
            self.assertEqual(overview["clients"][0][event], 1)


    def test_admin_overview_counts_resend_api_acceptance(self):
        verification.record_event(
            "resend-client@example.com",
            "verification_email",
            "accepted_by_resend",
            "Resend API accepted message",
        )
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["smtp_accepted"], 1)
        self.assertEqual(overview["clients"][0]["smtp_accepted"], 1)


    def test_admin_overview_counts_uncertain_sender_outcomes(self):
        verification.record_event(
            "uncertain-client@example.com",
            "verification_email",
            "outcome_uncertain",
            "Provider response was ambiguous",
        )
        overview = verification.get_admin_overview()
        self.assertEqual(overview["totals"]["sender_uncertain"], 1)
        self.assertEqual(overview["clients"][0]["sender_uncertain"], 1)

    def test_activity_is_scoped_to_email(self):
        verification.record_event(
            "first@example.com", "verification_email", "accepted_by_smtp", "accepted"
        )
        self.assertEqual(verification.get_activity("second@example.com"), [])
        self.assertEqual(len(verification.get_activity("first@example.com")), 1)



    def test_confirmation_and_activity_record_roll_back_together(self):
        captured = []
        with patch.object(verification, "send_code", side_effect=lambda email, code: captured.append(code)):
            verification.request_code("atomic-confirm@example.com")

        original_execute = verification.execute
        def fail_activity_insert(db, sql, params=()):
            if "INSERT INTO activity" in sql:
                raise RuntimeError("activity database write failed")
            return original_execute(db, sql, params)

        with patch.object(verification, "execute", side_effect=fail_activity_insert):
            with self.assertRaises(RuntimeError):
                verification.confirm_code("atomic-confirm@example.com", captured[0])

        db = verification.connect()
        try:
            row = verification.execute(
                db, "SELECT attempts FROM codes WHERE email=?",
                ("atomic-confirm@example.com",),
            ).fetchone()
        finally:
            db.close()
        self.assertEqual(row[0], 0)
        self.assertTrue(
            verification.confirm_code("atomic-confirm@example.com", captured[0])
        )

    def test_consumed_code_hash_is_deleted_after_successful_confirmation(self):
        captured = []
        with patch.object(verification, "send_code", side_effect=lambda email, code: captured.append(code)):
            verification.request_code("cleanup@example.com")
        self.assertTrue(
            verification.confirm_code("cleanup@example.com", captured[0])
        )
        db = verification.connect()
        try:
            row = verification.execute(
                db, "SELECT digest FROM codes WHERE email=?",
                ("cleanup@example.com",),
            ).fetchone()
        finally:
            db.close()
        self.assertIsNone(row)

    def test_one_time_code_cannot_be_reused(self):
        captured = []
        with patch.object(verification, "send_code", side_effect=lambda email, code: captured.append(code)):
            verification.request_code("once@example.com")

        code = captured[0]
        self.assertTrue(verification.confirm_code("once@example.com", code))
        self.assertFalse(verification.confirm_code("once@example.com", code))

    def test_expired_code_is_rejected(self):
        captured = []
        with patch.object(verification, "send_code", side_effect=lambda email, code: captured.append(code)):
            verification.request_code("expired@example.com")

        db = verification.connect()
        try:
            verification.execute(db, "UPDATE codes SET expires=? WHERE email=?",
                                 (int(verification.time.time()) - 1, "expired@example.com"))
            db.commit()
        finally:
            db.close()
        self.assertFalse(verification.confirm_code("expired@example.com", captured[0]))




    def test_expired_admin_lockout_records_are_pruned(self):
        now = int(verification.time.time())
        old_key = "expired-client"
        current_key = "current-client"
        for _ in range(5):
            verification.reserve_admin_login_attempt(
                old_key, now - verification.ADMIN_LOGIN_WINDOW - 1
            )
        verification.reserve_admin_login_attempt(current_key, now)
        db = verification.connect()
        try:
            rows = verification.execute(
                db, "SELECT client_key FROM admin_login_attempts"
            ).fetchall()
        finally:
            db.close()
        self.assertEqual(rows, [(current_key,)])

    def test_admin_login_reservations_persist_and_lock_after_five(self):
        key = "keyed-client-identifier"
        now = 1_800_000_000
        for index in range(5):
            attempts, locked = verification.reserve_admin_login_attempt(key, now + index)
            self.assertEqual(attempts, index + 1)
            self.assertFalse(locked)
        # A separate database connection reads the same persistent state.
        attempts, locked = verification.reserve_admin_login_attempt(key, now + 5)
        self.assertEqual(attempts, 5)
        self.assertTrue(locked)
        attempts, locked = verification.reserve_admin_login_attempt(key, now + 6)
        self.assertEqual(attempts, 5)
        self.assertTrue(locked)
        attempts, locked = verification.reserve_admin_login_attempt(
            key, now + verification.ADMIN_LOGIN_WINDOW + 6
        )
        self.assertEqual(attempts, 1)
        self.assertFalse(locked)
        verification.clear_admin_login_failures(key)
        db = verification.connect()
        try:
            remaining = verification.execute(
                db, "SELECT 1 FROM admin_login_attempts WHERE client_key=?", (key,)
            ).fetchone()
        finally:
            db.close()
        self.assertIsNone(remaining)

    def test_concurrent_admin_login_reservations_enforce_five_attempt_limit(self):
        key = "concurrent-key"
        now = 1_800_100_000
        def reserve(_index):
            return verification.reserve_admin_login_attempt(key, now)
        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(reserve, range(12)))
        allowed = [result for result in results if not result[1]]
        blocked = [result for result in results if result[1]]
        self.assertEqual(len(allowed), 5)
        self.assertEqual(len(blocked), 7)
        self.assertTrue(all(result[0] == 5 for result in blocked))


    def test_resend_api_sends_over_https_and_records_provider_acceptance(self):
        response = MagicMock()
        response.status = 200
        with patch.dict(os.environ, {
            "RESEND_API_KEY": "re_test_secret",
            "RESEND_FROM": "verify@example.com",
            "SMTP_HOST": "",
            "SMTP_USERNAME": "",
            "SMTP_PASSWORD": "",
        }), patch("app.verification.urllib.request.urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value = response
            verification.send_code("client@example.com", "123456")

        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.resend.com/emails")
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.headers.get("Authorization"), "Bearer re_test_secret")
        self.assertTrue(request.headers.get("Idempotency-key"))
        self.assertEqual(len(request.headers["Idempotency-key"]), 64)
        payload = verification.json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["from"], "verify@example.com")
        self.assertEqual(payload["to"], ["client@example.com"])
        self.assertIn("123456", payload["text"])
        events = verification.get_activity("client@example.com")
        self.assertTrue(any(
            item["event"] == "verification_email" and item["status"] == "accepted_by_resend"
            for item in events
        ))


    def test_resend_timeout_keeps_pending_code_and_quota_reservation(self):
        with patch.dict(os.environ, {
            "RESEND_API_KEY": "re_test_secret",
            "RESEND_FROM": "verify@example.com",
        }), patch(
            "app.verification.urllib.request.urlopen",
            side_effect=TimeoutError("response timed out"),
        ):
            with self.assertRaises(HTTPException) as error:
                verification.request_code("uncertain@example.com")
        self.assertEqual(error.exception.status_code, 504)
        db = verification.connect()
        try:
            code_row = verification.execute(
                db, "SELECT digest FROM codes WHERE email=?",
                ("uncertain@example.com",),
            ).fetchone()
            reservation = verification.execute(
                db, "SELECT COUNT(*) FROM otp_send_reservations WHERE email=?",
                ("uncertain@example.com",),
            ).fetchone()[0]
        finally:
            db.close()
        self.assertIsNotNone(code_row)
        self.assertEqual(reservation, 1)
        events = verification.get_activity("uncertain@example.com")
        self.assertTrue(any(
            item["status"] == "outcome_uncertain" for item in events
        ))

    def test_definitive_resend_rejection_releases_pending_code_and_quota(self):
        error_response = verification.urllib.error.HTTPError(
            "https://api.resend.com/emails", 400, "bad request", {}, None
        )
        with patch.dict(os.environ, {
            "RESEND_API_KEY": "re_test_secret",
            "RESEND_FROM": "verify@example.com",
        }), patch(
            "app.verification.urllib.request.urlopen",
            side_effect=error_response,
        ):
            with self.assertRaises(HTTPException) as error:
                verification.request_code("rejected@example.com")
        self.assertEqual(error.exception.status_code, 502)
        db = verification.connect()
        try:
            code_row = verification.execute(
                db, "SELECT digest FROM codes WHERE email=?",
                ("rejected@example.com",),
            ).fetchone()
            reservation = verification.execute(
                db, "SELECT COUNT(*) FROM otp_send_reservations WHERE email=?",
                ("rejected@example.com",),
            ).fetchone()[0]
        finally:
            db.close()
        self.assertIsNone(code_row)
        self.assertEqual(reservation, 0)

    def test_resend_api_failure_is_recorded_without_exposing_api_key(self):
        with patch.dict(os.environ, {
            "RESEND_API_KEY": "re_sensitive_key",
            "RESEND_FROM": "verify@example.com",
            "SMTP_HOST": "",
        }), patch(
            "app.verification.urllib.request.urlopen",
            side_effect=verification.urllib.error.HTTPError(
                "https://api.resend.com/emails", 401, "unauthorized", {}, None
            ),
        ):
            with self.assertRaises(HTTPException) as error:
                verification.send_code("client@example.com", "123456")
        self.assertEqual(error.exception.status_code, 502)
        self.assertNotIn("re_sensitive_key", error.exception.detail)
        events = verification.get_activity("client@example.com")
        self.assertTrue(any(
            item["event"] == "verification_email" and item["status"] == "failed"
            for item in events
        ))

    def test_resend_api_is_preferred_when_both_sender_configs_exist(self):
        response = MagicMock()
        response.status = 200
        with patch.dict(os.environ, {
            "RESEND_API_KEY": "re_test_secret",
            "RESEND_FROM": "verify@example.com",
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "mailer@example.com",
            "SMTP_PASSWORD": "smtp-password",
            "SMTP_FROM": "mailer@example.com",
        }), patch("app.verification.urllib.request.urlopen") as urlopen, patch(
            "app.verification.smtplib.SMTP"
        ) as smtp:
            urlopen.return_value.__enter__.return_value = response
            verification.send_code("client@example.com", "123456")
        urlopen.assert_called_once()
        smtp.assert_not_called()

    def test_smtp_uses_starttls_before_authentication(self):
        smtp = patch("app.verification.smtplib.SMTP").start()
        self.addCleanup(patch.stopall)
        smtp_instance = smtp.return_value.__enter__.return_value
        with patch.dict(os.environ, {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "mailer@example.com",
            "SMTP_PASSWORD": "test-password",
            "SMTP_FROM": "mailer@example.com",
        }):
            verification.send_code("client@example.com", "123456")
        smtp.assert_called_once_with("smtp.example.com", 587, timeout=20)
        calls = [call[0] for call in smtp_instance.method_calls]
        self.assertLess(calls.index("starttls"), calls.index("login"))
        self.assertLess(calls.index("login"), calls.index("send_message"))

    def test_smtp_failure_does_not_record_code_as_sent(self):
        with patch.dict(os.environ, {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USERNAME": "mailer@example.com",
            "SMTP_PASSWORD": "test-password",
            "SMTP_FROM": "mailer@example.com",
        }), patch("app.verification.smtplib.SMTP", side_effect=OSError("connection failed")):
            with self.assertRaises(HTTPException) as error:
                verification.send_code("client@example.com", "123456")
        self.assertEqual(error.exception.status_code, 502)
        events = verification.get_activity("client@example.com")
        self.assertTrue(any(
            item["event"] == "verification_email" and item["status"] == "failed"
            for item in events
        ))
        self.assertFalse(any(
            item["event"] == "verification_code" and item["status"] == "sent"
            for item in events
        ))


if __name__ == "__main__":
    unittest.main()
