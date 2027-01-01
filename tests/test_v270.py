import http.cookiejar
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import auth
from infrapilot.qrcode import qr_matrix
from infrapilot.server import InfraPilotServer
from infrapilot.storage import Storage


class Client:
    def __init__(self, origin):
        self.origin = origin
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar)
        )

    def call(self, path, body=None, method="POST", csrf=True):
        headers = {"Content-Type": "application/json",
                   "User-Agent": "InfraPilot-Test/2.7"}
        if csrf:
            headers["X-InfraPilot"] = "1"
        request = urllib.request.Request(
            self.origin + path,
            data=json.dumps(body or {}).encode() if method == "POST" else None,
            headers=headers, method=method,
        )
        try:
            with self.opener.open(request, timeout=10) as response:
                return response.status, json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            with exc:
                raw = exc.read() or b"{}"
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {}


class CompactQrTests(unittest.TestCase):
    def test_compact_uri_version(self):
        secret = auth.new_totp_secret()
        self.assertEqual(len(secret), 32)
        uri = auth.otpauth_uri(secret, "ahmed")
        self.assertLessEqual(len(uri), 76)
        self.assertLessEqual(len(qr_matrix(uri)), 41)
        long_uri = auth.otpauth_uri(secret, "a" * 32)
        self.assertLessEqual(len(qr_matrix(long_uri)), 41)
        self.assertTrue(auth.verify_totp(
            secret, auth.totp_code(secret)))


class EnterpriseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self.tmp.name) / "data" / "test.db")
        self.server = InfraPilotServer(
            ("127.0.0.1", 0), [], self.storage, public_ip=False)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.admin = Client(self.origin)
        status, _ = self.admin.call("/api/setup", {
            "username": "admin1", "password": "adminpass123"})
        self.assertEqual(status, 200)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.storage.close()
        self.tmp.cleanup()

    def enroll_admin(self):
        status, setup = self.admin.call("/api/totp/setup", {"password": "adminpass123"})
        self.assertEqual(status, 200, setup)
        code = auth.totp_code(setup["secret"])
        status, data = self.admin.call("/api/totp/enable", {"code": code, "password": "adminpass123"})
        self.assertEqual(status, 200, data)
        return setup["secret"], data["recovery_codes"]

    def test_temp_password_then_forced_enrollment(self):
        self.enroll_admin()
        status, data = self.admin.call("/api/policy/2fa", {"enabled": True})
        self.assertEqual(status, 200, data)
        status, _ = self.admin.call("/api/users", {
            "username": "employe1", "password": "temppass123",
            "role": "user"})
        self.assertEqual(status, 200)
        emp = Client(self.origin)
        status, data = emp.call("/api/login", {
            "username": "employe1", "password": "temppass123"})
        self.assertEqual(status, 200)
        self.assertTrue(data["must_change_password"])
        self.assertEqual(emp.call("/api/status", method="GET")[0], 401)
        self.assertEqual(emp.call("/api/users", method="GET")[0], 401)
        status, me = emp.call("/api/me", method="GET")
        self.assertEqual(me["pending"]["state"], "must_change_password")
        self.assertEqual(emp.call("/api/change-password", {
            "new_password": "temppass123"})[0], 400)
        status, data = emp.call("/api/change-password", {
            "new_password": "employepass123"})
        self.assertEqual(status, 200, data)
        self.assertTrue(data["enrollment_required"])
        self.assertEqual(emp.call("/api/status", method="GET")[0], 401)
        self.assertEqual(emp.call("/api/audit", method="GET")[0], 401)
        self.assertEqual(emp.call("/api/policy/2fa",
                                  {"enabled": False})[0], 401)
        status, setup = emp.call("/api/totp/setup")
        self.assertEqual(status, 200, setup)
        self.assertIn("<svg", setup["qr_svg"])
        status, data = emp.call("/api/totp/enable", {
            "code": auth.totp_code(setup["secret"])})
        self.assertEqual(status, 200, data)
        self.assertEqual(len(data["recovery_codes"]), 8)
        status, me = emp.call("/api/me", method="GET")
        self.assertEqual(me["user"]["username"], "employe1")
        status, users = self.admin.call("/api/users", method="GET")
        row = [u for u in users["users"]
               if u["username"] == "employe1"][0]
        self.assertTrue(row["totp_enabled"])
        self.assertFalse(row["must_change_password"])
        self.assertIsNotNone(row["last_login_at"])
        self.assertNotIn("secret", json.dumps(users))
        emp.call("/api/logout")
        status, data = emp.call("/api/login", {
            "username": "employe1", "password": "employepass123"})
        self.assertTrue(data["totp_required"])
        status, data = emp.call("/api/login/totp", {
            "code": auth.totp_code(setup["secret"], at=time.time() + 30)})
        self.assertEqual(status, 200, data)
        self.assertEqual(emp.call("/api/users", method="GET")[0], 403)
        self.assertEqual(emp.call("/api/audit", method="GET")[0], 403)
        self.assertEqual(emp.call("/api/policy/2fa",
                                  {"enabled": False}, csrf=False)[0], 403)

    def test_policy_forces_admin_no_deadlock(self):
        status, data = self.admin.call("/api/policy/2fa", {"enabled": True})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.admin.call("/api/status", method="GET")[0], 401)
        status, data = self.admin.call("/api/login", {
            "username": "admin1", "password": "adminpass123"})
        self.assertTrue(data["enrollment_required"])
        status, setup = self.admin.call("/api/totp/setup")
        self.assertEqual(status, 200, setup)
        status, data = self.admin.call("/api/totp/enable", {
            "code": auth.totp_code(setup["secret"])})
        self.assertEqual(status, 200, data)
        status, me = self.admin.call("/api/me", method="GET")
        self.assertEqual(me["user"]["role"], "admin")
        status, data = self.admin.call("/api/totp/disable", {
            "password": "adminpass123",
            "code": auth.totp_code(setup["secret"])})
        self.assertEqual(status, 403)

    def test_disable_reset2fa_sessions_audit(self):
        secret, _ = self.enroll_admin()
        self.admin.call("/api/users", {
            "username": "employe2", "password": "temppass123",
            "role": "user"})
        emp = Client(self.origin)
        emp.call("/api/login", {"username": "employe2",
                                "password": "temppass123"})
        status, data = emp.call("/api/change-password", {
            "new_password": "employepass123"})
        self.assertEqual(status, 200, data)
        status, sessions = self.admin.call("/api/sessions", method="GET")
        self.assertEqual(status, 200)
        self.assertTrue(all("token_hash" not in s
                            for s in sessions["sessions"]))
        emp_sessions = [s for s in sessions["sessions"]
                        if s["username"] == "employe2"]
        self.assertEqual(len(emp_sessions), 1)
        self.assertEqual(emp_sessions[0]["ip"], "127.0.0.1")
        self.assertIn("InfraPilot-Test", emp_sessions[0]["user_agent"])
        status, own = emp.call("/api/sessions", method="GET")
        self.assertTrue(all(s["username"] == "employe2"
                            for s in own["sessions"]))
        status, data = self.admin.call("/api/users/reset-2fa", {
            "username": "employe2"})
        self.assertEqual(status, 200)
        self.assertEqual(emp.call("/api/me", method="GET")[1]["user"], None)
        emp.call("/api/login", {"username": "employe2",
                                "password": "employepass123"})
        status, data = self.admin.call("/api/users/disable", {
            "username": "employe2", "disabled": True})
        self.assertEqual(status, 200)
        self.assertEqual(emp.call("/api/me", method="GET")[1]["user"], None)
        status, data = emp.call("/api/login", {
            "username": "employe2", "password": "employepass123"})
        self.assertEqual(status, 401)
        self.assertEqual(self.admin.call("/api/users/disable", {
            "username": "admin1", "disabled": True})[0], 400)
        status, data = self.admin.call("/api/audit", method="GET")
        actions = [row["action"] for row in data["audit"]]
        for expected in ("account_created", "login_success",
                         "password_changed", "2fa_reset",
                         "account_disabled", "login_failure"):
            self.assertIn(expected, actions)
        self.assertNotIn("employepass123", json.dumps(data))
        self.assertNotIn(secret, json.dumps(data))

    def test_audit_retention_and_storage_flags(self):
        for index in range(5010):
            self.storage.audit("2026-01-01T00:00:00+00:00", "a",
                               "login_failure", "b", str(index), "127.0.0.1")
        rows = self.storage.audit_log(5000)
        self.assertEqual(len(rows), 5000)


if __name__ == "__main__":
    unittest.main()
