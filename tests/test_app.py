"""End-to-end tests: they use the real Flask app with a temporary database.

Run from the project root:   python -m unittest discover tests -v
"""
import io
import os
import re
import shutil
import tempfile
import unittest

from werkzeug.security import generate_password_hash

import config
import db
from services.detector import detect_repeated_failures
from services.log_parser import parse_log_text

import app as app_module

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_LOG = os.path.join(ROOT, "sample_logs", "sample_attack.log")
NORMAL_LOG = os.path.join(ROOT, "sample_logs", "sample_normal.log")
USERNAME = "tester"
PASSWORD = "StrongPass123"


class AppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.old_database = config.DATABASE_PATH
        config.DATABASE_PATH = os.path.join(self.tmp, "test.db")   # temporary database

        self.app = app_module.app
        self.old_upload_folder = self.app.config["UPLOAD_FOLDER"]
        self.app.config.update(TESTING=True, UPLOAD_FOLDER=os.path.join(self.tmp, "uploads"))

        db.init_db()
        conn = db.get_connection()
        conn.execute("INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                     (USERNAME, generate_password_hash(PASSWORD)))
        conn.commit()
        conn.close()
        self.client = self.app.test_client()

    def tearDown(self):
        config.DATABASE_PATH = self.old_database
        self.app.config["UPLOAD_FOLDER"] = self.old_upload_folder
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ----- helpers -----
    def token(self, path):
        html = self.client.get(path).get_data(as_text=True)
        found = re.search(r'name="csrf_token" value="([0-9a-f]+)"', html)
        self.assertIsNotNone(found, "no CSRF token found on " + path)
        return found.group(1)

    def login(self, username=USERNAME, password=PASSWORD):
        return self.client.post("/login", data={
            "username": username, "password": password, "csrf_token": self.token("/login"),
        })

    def upload(self, filename, content, follow=True):
        return self.client.post("/upload", data={
            "csrf_token": self.token("/upload"),
            "logfile": (io.BytesIO(content), filename),
        }, content_type="multipart/form-data", follow_redirects=follow)

    def query(self, sql, params=()):
        conn = db.get_connection()
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def read_sample(self, path):
        with open(path, "rb") as f:
            return f.read()


class AuthenticationTests(AppTestCase):
    def test_login_page_loads(self):
        response = self.client.get("/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Log in", response.data)

    def test_correct_login_opens_dashboard(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))
        page = self.client.get("/dashboard")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Welcome, tester", page.data)

    def test_wrong_password(self):
        response = self.client.post("/login", data={
            "username": USERNAME, "password": "wrong", "csrf_token": self.token("/login")},
            follow_redirects=True)
        self.assertIn(b"Invalid username or password.", response.data)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_unknown_user_gets_same_message(self):
        response = self.client.post("/login", data={
            "username": "nobody", "password": PASSWORD, "csrf_token": self.token("/login")},
            follow_redirects=True)
        self.assertIn(b"Invalid username or password.", response.data)

    def test_sql_injection_attempts_fail(self):
        for payload in ("' OR '1'='1", "admin' --", "' OR 1=1 --", "x'; DROP TABLE admins; --"):
            response = self.client.post("/login", data={
                "username": payload, "password": "abc", "csrf_token": self.token("/login")},
                follow_redirects=True)
            self.assertIn(b"Invalid username or password.", response.data, payload)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)
        self.assertEqual(len(self.query("SELECT * FROM admins")), 1)      # table still exists

    def test_protected_pages_redirect_when_logged_out(self):
        for path in ("/dashboard", "/upload", "/alerts"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 302, path)
            self.assertTrue(response.headers["Location"].endswith("/login"), path)

    def test_logout_ends_the_session(self):
        self.login()
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        self.client.post("/logout", data={"csrf_token": self.token("/dashboard")})
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/login", data={"username": USERNAME, "password": PASSWORD})
        self.assertEqual(response.status_code, 400)

    def test_post_with_wrong_csrf_token_is_rejected(self):
        self.token("/login")                    # creates the session token
        response = self.client.post("/login", data={
            "username": USERNAME, "password": PASSWORD, "csrf_token": "0" * 32})
        self.assertEqual(response.status_code, 400)

    def test_security_headers_are_present(self):
        self.login()
        response = self.client.get("/dashboard")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])


class UploadAndDetectionTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def test_attack_log_creates_expected_data(self):
        text = self.read_sample(ATTACK_LOG).decode("utf-8")
        events, invalid = parse_log_text(text)
        expected_alerts = detect_repeated_failures(events, 5, 10)

        response = self.upload("sample_attack.log", self.read_sample(ATTACK_LOG))
        self.assertIn(b"alert(s) created", response.data)
        self.assertIn(b"Skipped 4 invalid line(s)", response.data)

        self.assertEqual(self.query("SELECT COUNT(*) FROM log_events")[0][0], len(events))
        saved = self.query("SELECT ip_address, failed_count, severity, status FROM alerts "
                           "ORDER BY failed_count DESC")
        self.assertEqual(len(saved), len(expected_alerts))
        self.assertEqual(len(saved), 3)
        self.assertEqual([row["severity"] for row in saved], ["High", "Medium", "Low"])
        self.assertTrue(all(row["status"] == "Open" for row in saved))

        file_row = self.query("SELECT valid_lines, invalid_lines FROM log_files")[0]
        self.assertEqual((file_row["valid_lines"], file_row["invalid_lines"]), (len(events), 4))

    def test_normal_log_creates_no_alerts(self):
        response = self.upload("sample_normal.log", self.read_sample(NORMAL_LOG))
        self.assertIn(b"0 alert(s) created", response.data)
        self.assertEqual(self.query("SELECT COUNT(*) FROM alerts")[0][0], 0)

    def test_uploaded_file_is_stored_under_a_random_name(self):
        self.upload("sample_normal.log", self.read_sample(NORMAL_LOG))
        stored = self.query("SELECT stored_name FROM log_files")[0]["stored_name"]
        self.assertNotIn("sample_normal", stored)
        self.assertTrue(os.path.exists(os.path.join(self.app.config["UPLOAD_FOLDER"], stored)))

    def test_dangerous_file_name_is_cleaned(self):
        self.upload("../../evil name.log", self.read_sample(NORMAL_LOG))
        name = self.query("SELECT original_name FROM log_files")[0]["original_name"]
        self.assertNotIn("/", name)
        self.assertNotIn("..", name)

    def test_wrong_file_type_is_rejected(self):
        for name in ("run.exe", "page.html", "data.csv"):
            response = self.upload(name, self.read_sample(NORMAL_LOG))
            self.assertIn(b"Only .log and .txt files are allowed.", response.data, name)
        self.assertEqual(self.query("SELECT COUNT(*) FROM log_files")[0][0], 0)

    def test_binary_file_is_rejected(self):
        response = self.upload("fake.log", b"\x00\x01\x02\xff\xfe binary")
        self.assertEqual(self.query("SELECT COUNT(*) FROM log_files")[0][0], 0)
        self.assertTrue(b"not valid UTF-8" in response.data or b"binary" in response.data)

    def test_empty_file_is_rejected(self):
        response = self.upload("empty.log", b"")
        self.assertIn(b"The file is empty.", response.data)

    def test_file_with_no_valid_lines_is_rejected(self):
        response = self.upload("junk.log", b"hello\nworld\nnot a log\n")
        self.assertIn(b"No valid log lines were found", response.data)
        self.assertEqual(self.query("SELECT COUNT(*) FROM log_files")[0][0], 0)
        stored_files = os.listdir(self.app.config["UPLOAD_FOLDER"]) if os.path.isdir(
            self.app.config["UPLOAD_FOLDER"]) else []
        self.assertEqual(stored_files, [])        # nothing left on disk

    def test_oversized_upload_is_rejected(self):
        too_big = b"a" * (config.MAX_CONTENT_LENGTH + 1024)
        response = self.upload("big.log", too_big)
        self.assertEqual(response.status_code, 413)
        self.assertIn(b"too large", response.data)

    def test_upload_without_csrf_token_is_rejected(self):
        response = self.client.post("/upload", data={
            "logfile": (io.BytesIO(self.read_sample(NORMAL_LOG)), "a.log")},
            content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)

    def test_upload_without_choosing_a_file(self):
        response = self.client.post("/upload", data={"csrf_token": self.token("/upload")},
                                    follow_redirects=True)
        self.assertIn(b"Please choose a file", response.data)

    def test_delete_file_removes_events_alerts_and_stored_copy(self):
        self.upload("sample_attack.log", self.read_sample(ATTACK_LOG))
        file_id = self.query("SELECT file_id FROM log_files")[0]["file_id"]
        stored = self.query("SELECT stored_name FROM log_files")[0]["stored_name"]
        response = self.client.post("/files/{}/delete".format(file_id),
                                    data={"csrf_token": self.token("/upload")},
                                    follow_redirects=True)
        self.assertIn(b"deleted", response.data)
        for table in ("log_files", "log_events", "alerts"):
            self.assertEqual(self.query("SELECT COUNT(*) FROM " + table)[0][0], 0, table)
        self.assertFalse(os.path.exists(os.path.join(self.app.config["UPLOAD_FOLDER"], stored)))

    def test_delete_unknown_file_gives_404(self):
        response = self.client.post("/files/999/delete", data={"csrf_token": self.token("/upload")})
        self.assertEqual(response.status_code, 404)


class AlertAndDashboardTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()
        self.upload("sample_attack.log", self.read_sample(ATTACK_LOG))

    def test_alert_list_shows_attackers_and_counts(self):
        page = self.client.get("/alerts").get_data(as_text=True)
        for ip in ("192.0.2.77", "203.0.113.45", "198.51.100.23"):
            self.assertIn(ip, page)
        self.assertNotIn("192.0.2.99", page)                    # only 4 failures: no alert
        self.assertIn("All (3)", page)
        self.assertIn("Open (3)", page)

    def test_alerts_are_listed_high_severity_first(self):
        page = self.client.get("/alerts").get_data(as_text=True)
        self.assertLess(page.index("192.0.2.77"), page.index("203.0.113.45"))
        self.assertLess(page.index("203.0.113.45"), page.index("198.51.100.23"))

    def test_change_alert_status(self):
        alert_id = self.query("SELECT alert_id FROM alerts ORDER BY failed_count DESC")[0]["alert_id"]
        response = self.client.post("/alerts/{}/status".format(alert_id), data={
            "status": "Reviewed", "current": "", "csrf_token": self.token("/alerts")},
            follow_redirects=True)
        self.assertIn(b"marked as Reviewed", response.data)
        self.assertEqual(self.query("SELECT status FROM alerts WHERE alert_id = ?", (alert_id,))[0][0],
                         "Reviewed")
        page = self.client.get("/alerts?status=Reviewed").get_data(as_text=True)
        self.assertIn("192.0.2.77", page)
        self.assertNotIn("203.0.113.45", page)

    def test_invalid_status_is_rejected(self):
        alert_id = self.query("SELECT alert_id FROM alerts")[0]["alert_id"]
        response = self.client.post("/alerts/{}/status".format(alert_id), data={
            "status": "Deleted'; --", "csrf_token": self.token("/alerts")})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.query("SELECT COUNT(*) FROM alerts WHERE status = 'Open'")[0][0], 3)

    def test_unknown_alert_gives_404(self):
        response = self.client.post("/alerts/9999/status", data={
            "status": "Closed", "csrf_token": self.token("/alerts")})
        self.assertEqual(response.status_code, 404)

    def test_unknown_filter_shows_all_alerts(self):
        page = self.client.get("/alerts?status=%27%20OR%201%3D1").get_data(as_text=True)
        self.assertIn("All (3)", page)

    def test_dashboard_numbers_match_the_database(self):
        events = self.query("SELECT COUNT(*) FROM log_events")[0][0]
        failed = self.query("SELECT COUNT(*) FROM log_events WHERE event_type = 'LOGIN_FAILED'")[0][0]
        page = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn('id="chart-data"', page)
        self.assertIn(">{}<".format(events), page)
        self.assertIn(">{}<".format(failed), page)

    def test_empty_dashboard_shows_upload_prompt(self):
        conn = db.get_connection()
        conn.execute("DELETE FROM log_files")
        conn.commit()
        conn.close()
        page = self.client.get("/dashboard").get_data(as_text=True)
        self.assertIn("No data yet", page)
        self.assertNotIn('id="chart-data"', page)


class ErrorPageTests(AppTestCase):
    def test_unknown_page_gives_friendly_404(self):
        response = self.client.get("/no-such-page")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"not found", response.data)
        self.assertNotIn(b"Traceback", response.data)

    def test_wrong_method_gives_friendly_405(self):
        response = self.client.get("/logout")
        self.assertEqual(response.status_code, 405)
        self.assertNotIn(b"Traceback", response.data)


if __name__ == "__main__":
    unittest.main()
