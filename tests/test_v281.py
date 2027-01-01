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
from infrapilot.server import InfraPilotServer
from infrapilot.storage import Storage


class TotpReplayUnitTests(unittest.TestCase):
    def test_counter_claim_is_single_use(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Storage(Path(tmp) / "t.db")
            store.create_first_user("admin1", auth.hash_password("password123"),
                                    "2027-01-01T00:00:00+00:00")
            secret = auth.new_totp_secret()
            code = auth.totp_code(secret)
            counter = auth.totp_counter(secret, code)
            self.assertIsNotNone(counter)
            store.set_totp_pending("admin1", secret)
            store.enable_totp("admin1", secret, [], counter=counter)
            self.assertFalse(store.claim_totp_counter("admin1", counter))
            self.assertFalse(store.claim_totp_counter("admin1", counter - 1))
            self.assertTrue(store.claim_totp_counter("admin1", counter + 1))
            self.assertFalse(store.claim_totp_counter("admin1", counter + 1))
            store.close()

    def test_totp_counter_rejects_garbage(self):
        secret = auth.new_totp_secret()
        self.assertIsNone(auth.totp_counter(secret, "abcdef"))
        self.assertIsNone(auth.totp_counter(secret, "12345"))
        self.assertIsNone(auth.totp_counter(secret, None))


class LiveV281Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Storage(Path(self.tmp.name) / "t.db")
        self.server = InfraPilotServer(("127.0.0.1", 0), [], self.store,
                                       public_ip=False)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.store.close()
        self.tmp.cleanup()

    def req(self, path, method="GET", data=None, cookie=None, csrf=True):
        headers = {"Content-Type": "application/json"}
        if csrf:
            headers["X-InfraPilot"] = "1"
        if cookie:
            headers["Cookie"] = cookie
        body = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(self.base + path, data=body,
                                         method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=10) as resp:
                return resp.status, dict(resp.headers), json.loads(
                    resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, dict(exc.headers), json.loads(
                    exc.read() or b"{}")

    def test_csrf_required_on_setup_and_login(self):
        status, _, _ = self.req("/api/setup", "POST",
                                {"username": "admin1",
                                 "password": "password123"}, csrf=False)
        self.assertEqual(status, 403)
        status, headers, _ = self.req("/api/setup", "POST",
                                      {"username": "admin1",
                                       "password": "password123"})
        self.assertEqual(status, 200)
        status, _, _ = self.req("/api/login", "POST",
                                {"username": "admin1",
                                 "password": "password123"}, csrf=False)
        self.assertEqual(status, 403)

    def test_totp_replay_and_session_rotation(self):
        _, headers, _ = self.req("/api/setup", "POST",
                                 {"username": "admin1",
                                  "password": "password123"})
        cookie = headers["Set-Cookie"].split(";")[0]
        _, _, setup = self.req("/api/totp/setup", "POST", {"password": "password123"}, cookie)
        code = auth.totp_code(setup["secret"])
        status, _, _ = self.req("/api/totp/enable", "POST",
                                {"code": code, "password": "password123"}, cookie)
        self.assertEqual(status, 200)
        self.req("/api/logout", "POST", {}, cookie)
        _, headers, login = self.req("/api/login", "POST",
                                     {"username": "admin1",
                                      "password": "password123"})
        self.assertTrue(login["totp_required"])
        pending = headers["Set-Cookie"].split(";")[0]
        status, _, _ = self.req("/api/login/totp", "POST",
                                {"code": code}, pending)
        self.assertEqual(status, 401)
        next_code = auth.totp_code(setup["secret"], at=time.time() + 30)
        status, headers, _ = self.req("/api/login/totp", "POST",
                                      {"code": next_code}, pending)
        self.assertEqual(status, 200)
        full = headers["Set-Cookie"].split(";")[0]
        self.assertNotEqual(full, pending)
        self.assertEqual(self.req("/api/status", cookie=pending)[0], 401)
        self.assertEqual(self.req("/api/status", cookie=full)[0], 200)
        self.req("/api/logout", "POST", {}, full)
        _, headers, _ = self.req("/api/login", "POST",
                                 {"username": "admin1",
                                  "password": "password123"})
        pending2 = headers["Set-Cookie"].split(";")[0]
        status, _, _ = self.req("/api/login/totp", "POST",
                                {"code": next_code}, pending2)
        self.assertEqual(status, 401)

    def test_change_password_revokes_other_sessions(self):
        _, headers, _ = self.req("/api/setup", "POST",
                                 {"username": "admin1",
                                  "password": "password123"})
        first = headers["Set-Cookie"].split(";")[0]
        _, headers, _ = self.req("/api/login", "POST",
                                 {"username": "admin1",
                                  "password": "password123"})
        second = headers["Set-Cookie"].split(";")[0]
        status, headers, _ = self.req(
            "/api/change-password", "POST",
            {"current_password": "password123",
             "new_password": "password456"}, first)
        self.assertEqual(status, 200)
        first = headers["Set-Cookie"].split(";")[0]
        self.assertEqual(self.req("/api/status", cookie=first)[0], 200)
        self.assertEqual(self.req("/api/status", cookie=second)[0], 401)


if __name__ == "__main__":
    unittest.main()


class AuditRegressionTests(unittest.TestCase):
    def test_snmp_huge_uptime_and_wrong_community_rejected(self):
        from infrapilot.snmp import _integer, _oid, _tlv, parse_response, OIDS
        varbind = _tlv(0x30, _oid(OIDS["sys_uptime"]) + _tlv(0x43, b"\x01" * 7000))
        pdu = _tlv(0xA2, _integer(42) + _integer(0) + _integer(0)
                   + _tlv(0x30, varbind))
        message = _tlv(0x30, _integer(1) + _tlv(0x04, b"public") + pdu)
        self.assertEqual(parse_response(message, "public", 42), {})
        self.assertEqual(parse_response(message, "secret", 42), {})
        self.assertEqual(parse_response(message, "public", 43), {})

    def test_clean_text_and_agent_sanitize(self):
        from infrapilot.security import clean_text, sanitize_agent
        self.assertNotIn('"', clean_text('x" onmouseover="alert(1)'))
        self.assertNotIn("\u202e", clean_text("a\u202eb"))
        cleaned = sanitize_agent(
            {"hostname": "h", "generated_at": "2027-01-01T00:00:00+00:00",
             "cpu": {"percent": float("nan")},
             "network": {"local_ips": ["8.8.8.8", "192.168.1.5", "junk"]}},
            {"score": float("nan"), "alerts": []})
        self.assertIsNone(cleaned[0]["cpu"]["percent"])
        self.assertEqual(cleaned[0]["network"]["local_ips"], ["192.168.1.5"])
        self.assertEqual(cleaned[1]["score"], 0)

    def test_storage_parent_not_chmodded_and_retention(self):
        import os
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            store = Storage(Path(tmp) / "t.db")
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(tmp).st_mode), 0o755)
            for index in range(60):
                store.save_scan({"scanned_at": f"2027-01-01T00:{index:02d}:00",
                                 "devices": []})
            count = store._conn.execute(
                "SELECT COUNT(*) FROM scans").fetchone()[0]
            self.assertLessEqual(count, 50)
            store.close()

    def test_webauthn_cross_origin_and_b64_strict(self):
        from infrapilot import webauthn
        import json as json_module
        raw = json_module.dumps({
            "type": "webauthn.get", "origin": "http://localhost:8765",
            "challenge": webauthn.b64url_encode(b"x" * 32),
            "crossOrigin": True}).encode()
        self.assertFalse(webauthn.parse_client_data(
            raw, "webauthn.get", b"x" * 32, "http://localhost:8765"))
        with self.assertRaises(ValueError):
            webauthn.b64url_decode("aGVsbG8!!!")
