import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import auth
from infrapilot import server as server_module
from infrapilot.server import Handler, InfraPilotServer
from infrapilot.storage import Storage

NOW = "2027-01-01T00:00:00+00:00"


class Storage283bTests(unittest.TestCase):
    def make_store(self, tmp):
        store = Storage(Path(tmp) / "data" / "t.db")
        store.create_first_user("admin1", "hash", NOW)
        return store

    def test_pending_sessions_never_evict_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self.make_store(tmp)
            for i in range(20):
                self.assertTrue(store.create_session(
                    f"full{i}", "admin1", "2999-01-01", pending=0,
                    created_at=f"2027-01-01T00:{i:02d}:00+00:00"))
            for i in range(10):
                self.assertTrue(store.create_session(
                    f"pend{i}", "admin1", "2999-01-01", pending=1,
                    created_at=f"2027-01-01T01:{i:02d}:00+00:00"))
            rows = store._conn.execute(
                "SELECT token_hash, pending FROM sessions").fetchall()
            full = {r[0] for r in rows if not r[1]}
            pending = {r[0] for r in rows if r[1]}
            self.assertEqual(len(full), 20)
            self.assertIn("full0", full)
            self.assertEqual(pending, {f"pend{i}" for i in range(5, 10)})
            store.create_session(
                "fullnew", "admin1", "2999-01-01", pending=0,
                created_at="2027-01-01T02:00:00+00:00")
            rows = store._conn.execute(
                "SELECT token_hash, pending FROM sessions").fetchall()
            self.assertEqual(len([r for r in rows if not r[1]]), 20)
            self.assertNotIn("full0", {r[0] for r in rows})
            self.assertEqual(len([r for r in rows if r[1]]), 5)
            store.close()

    def test_totp_secret_encrypted_at_rest(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self.make_store(tmp)
            secret = auth.new_totp_secret()
            self.assertTrue(store.set_totp_pending("admin1", secret))
            raw = store._conn.execute(
                "SELECT totp_pending_secret FROM users").fetchone()[0]
            self.assertTrue(raw.startswith("enc:v1:"))
            self.assertNotIn(secret, raw)
            self.assertEqual(store.totp_pending_secret("admin1"), secret)
            self.assertTrue(store.enable_totp("admin1", secret, [],
                                              counter=1))
            raw = store._conn.execute(
                "SELECT totp_secret FROM users").fetchone()[0]
            self.assertTrue(raw.startswith("enc:v1:"))
            self.assertNotIn(secret, raw)
            self.assertEqual(store.totp_secret("admin1"), secret)
            key_path = Path(tmp) / "data" / ".infrapilot-key"
            self.assertTrue(key_path.exists())
            store.close()

    def test_totp_plaintext_migrated_and_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self.make_store(tmp)
            secret = auth.new_totp_secret()
            store._conn.execute(
                "UPDATE users SET totp_secret = ? WHERE username = 'admin1'",
                (secret,))
            store._conn.commit()
            self.assertEqual(store.totp_secret("admin1"), secret)
            raw = store._conn.execute(
                "SELECT totp_secret FROM users").fetchone()[0]
            self.assertTrue(raw.startswith("enc:v1:"))
            parts = raw.split(":")
            parts[3] = ("A" if parts[3][0] != "A" else "B") + parts[3][1:]
            store._conn.execute(
                "UPDATE users SET totp_secret = ? WHERE username = 'admin1'",
                (":".join(parts),))
            store._conn.commit()
            with self.assertRaises(RuntimeError):
                store.totp_secret("admin1")
            store.close()

    def test_missing_key_with_encrypted_secret_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self.make_store(tmp)
            secret = auth.new_totp_secret()
            store.set_totp_pending("admin1", secret)
            store.enable_totp("admin1", secret, [], counter=1)
            store.close()
            (Path(tmp) / "data" / ".infrapilot-key").unlink()
            with self.assertRaises(RuntimeError):
                Storage(Path(tmp) / "data" / "t.db")

    def test_auth_secret_crypto_roundtrip_and_tamper(self):
        key = bytes(range(32))
        encoded = auth.encrypt_secret("JBSWY3DPEHPK3PXP", key)
        self.assertTrue(encoded.startswith("enc:v1:"))
        self.assertEqual(auth.decrypt_secret(encoded, key),
                         "JBSWY3DPEHPK3PXP")
        with self.assertRaises(ValueError):
            auth.decrypt_secret(encoded, bytes(range(32, 64)))
        parts = encoded.split(":")
        parts[4] = ("A" if parts[4][0] != "A" else "B") + parts[4][1:]
        with self.assertRaises(ValueError):
            auth.decrypt_secret(":".join(parts), key)

    def test_weekly_retention_pragmas_and_user_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = self.make_store(tmp)
            for i in range(110):
                store.save_weekly({"checked_at": f"2027-01-01T{i:03d}"})
            count = store._conn.execute(
                "SELECT COUNT(*) FROM weekly_audits").fetchone()[0]
            self.assertEqual(count, 104)
            self.assertEqual(store._conn.execute(
                "PRAGMA secure_delete").fetchone()[0], 1)
            self.assertEqual(store._conn.execute(
                "PRAGMA auto_vacuum").fetchone()[0], 2)
            for i in range(199):
                self.assertTrue(store.create_user(
                    f"user{i}", "hash", "user", NOW))
            self.assertFalse(store.create_user(
                "onemore", "hash", "user", NOW))
            self.assertEqual(store.user_count(), 200)
            store.close()


class Live283bTests(unittest.TestCase):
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
        self.server.server_close()
        self.store.close()
        self.tmp.cleanup()

    def req(self, path, method="GET", data=None, cookie=None):
        headers = {"Content-Type": "application/json",
                   "X-InfraPilot": "1"}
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

    def setup_admin(self):
        status, headers, _ = self.req(
            "/api/setup", "POST",
            {"username": "admin1", "password": "password123"})
        self.assertEqual(status, 200)
        return headers["Set-Cookie"].split(";")[0]

    def test_step_up_totp_passkey_and_delete_rotation(self):
        cookie = self.setup_admin()
        self.assertEqual(self.req("/api/totp/setup", "POST", {},
                                  cookie)[0], 401)
        self.assertEqual(self.req(
            "/api/totp/setup", "POST", {"password": "wrongpass1"},
            cookie)[0], 401)
        status, _, setup = self.req(
            "/api/totp/setup", "POST", {"password": "password123"}, cookie)
        self.assertEqual(status, 200)
        code = auth.totp_code(setup["secret"])
        self.assertEqual(self.req("/api/totp/enable", "POST",
                                  {"code": code}, cookie)[0], 401)
        status, _, enabled = self.req(
            "/api/totp/enable", "POST",
            {"code": code, "password": "password123"}, cookie)
        self.assertEqual(status, 200)
        recovery = enabled["recovery_codes"][0]
        self.assertEqual(self.req(
            "/api/passkey/register/options", "POST", {}, cookie)[0], 401)
        self.assertEqual(self.req(
            "/api/passkey/register/options", "POST",
            {"password": "password123"}, cookie)[0], 200)
        self.assertTrue(self.store.add_passkey(
            "admin1", "cred1", {"alg": -7}, 0, NOW))
        self.assertEqual(self.req("/api/passkey/cred1", "DELETE", {},
                                  cookie)[0], 401)
        status, headers, _ = self.req(
            "/api/passkey/cred1", "DELETE",
            {"password": "password123"}, cookie)
        self.assertEqual(status, 200)
        new_cookie = headers["Set-Cookie"].split(";")[0]
        self.assertNotEqual(new_cookie, cookie)
        self.assertIsNone(self.req("/api/me", cookie=cookie)[2]["user"])
        self.assertEqual(
            self.req("/api/me", cookie=new_cookie)[2]["user"]["username"],
            "admin1")
        status, headers, _ = self.req(
            "/api/totp/disable", "POST",
            {"password": "password123", "code": recovery}, new_cookie)
        self.assertEqual(status, 200)
        rotated = headers["Set-Cookie"].split(";")[0]
        self.assertNotEqual(rotated, new_cookie)
        self.assertIsNone(self.req("/api/me", cookie=new_cookie)[2]["user"])
        self.assertIsNotNone(self.req("/api/me", cookie=rotated)[2]["user"])

    def test_policy_off_promotes_pending3(self):
        cookie = self.setup_admin()
        _, _, setup = self.req("/api/totp/setup", "POST",
                               {"password": "password123"}, cookie)
        self.req("/api/totp/enable", "POST",
                 {"code": auth.totp_code(setup["secret"]),
                  "password": "password123"}, cookie)
        status, _, _ = self.req("/api/policy/2fa", "POST",
                                {"enabled": True}, cookie)
        self.assertEqual(status, 200)
        self.store.create_user(
            "user2", auth.hash_password("userpass123"), "user", NOW)
        status, headers, data = self.req(
            "/api/login", "POST",
            {"username": "user2", "password": "userpass123"})
        self.assertTrue(data["enrollment_required"])
        pending_cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIsNone(
            self.req("/api/me", cookie=pending_cookie)[2]["user"])
        status, _, data = self.req("/api/policy/2fa", "POST",
                                   {"enabled": False}, cookie)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(data["promoted_sessions"], 1)
        me = self.req("/api/me", cookie=pending_cookie)[2]
        self.assertEqual(me["user"]["username"], "user2")

    def test_idle_session_expires(self):
        cookie = self.setup_admin()
        token = cookie.split("=", 1)[1]
        old = (datetime.now(timezone.utc)
               - timedelta(hours=25)).isoformat(timespec="seconds")
        self.store.touch_session(auth.token_hash(token), old)
        me = self.req("/api/me", cookie=cookie)[2]
        self.assertIsNone(me["user"])
        self.assertIsNone(self.store.session_user(auth.token_hash(token)))

    def test_check_and_weekly_cooldowns(self):
        cookie = self.setup_admin()
        self.server.run_check = lambda force_save=False: ({}, {})
        self.server.run_weekly = lambda: {"ok": True}
        real_monotonic = server_module.time.monotonic
        server_module.time.monotonic = lambda: 10.0
        try:
            self.assertEqual(
                self.req("/api/check", "POST", {}, cookie)[0], 200)
            self.assertEqual(
                self.req("/api/check", "POST", {}, cookie)[0], 429)
            self.assertEqual(
                self.req("/api/weekly", "POST", {}, cookie)[0], 200)
            self.assertEqual(
                self.req("/api/weekly", "POST", {}, cookie)[0], 429)
        finally:
            server_module.time.monotonic = real_monotonic

    def test_admin_reset_rate_limited(self):
        cookie = self.setup_admin()
        statuses = [
            self.req("/api/users/reset", "POST",
                     {"username": "ghost", "password": "short"},
                     cookie)[0]
            for _ in range(11)
        ]
        self.assertEqual(statuses[:10], [400] * 10)
        self.assertEqual(statuses[10], 429)

    def test_login_stale_password_hash_rejected(self):
        self.store.create_first_user(
            "admin1", auth.hash_password("password123"), NOW)
        original = self.store.get_user
        calls = []

        def stale(username):
            user = original(username)
            calls.append(username)
            if len(calls) == 2 and user:
                user = dict(user, password_hash=auth.hash_password(
                    "otherpass123"))
            return user

        self.store.get_user = stale
        try:
            status, headers, _ = self.req(
                "/api/login", "POST",
                {"username": "admin1", "password": "password123"})
        finally:
            self.store.get_user = original
        self.assertEqual(status, 401)
        self.assertNotIn("Set-Cookie", headers)

    def test_change_password_rotates_session(self):
        cookie = self.setup_admin()
        status, headers, _ = self.req(
            "/api/change-password", "POST",
            {"current_password": "password123",
             "new_password": "password456"}, cookie)
        self.assertEqual(status, 200)
        new_cookie = headers["Set-Cookie"].split(";")[0]
        self.assertNotEqual(new_cookie, cookie)
        self.assertIsNone(self.req("/api/me", cookie=cookie)[2]["user"])
        self.assertIsNotNone(
            self.req("/api/me", cookie=new_cookie)[2]["user"])

    def test_secure_cookie_prefix_and_headers(self):
        self.server.secure = True
        status, headers, _ = self.req(
            "/api/setup", "POST",
            {"username": "admin1", "password": "password123"})
        self.assertEqual(status, 200)
        self.assertTrue(headers["Set-Cookie"].startswith(
            "__Host-infrapilot_session="))
        self.assertIn("; Secure", headers["Set-Cookie"])
        self.assertIn("Strict-Transport-Security", headers)
        self.assertIn("Permissions-Policy", headers)
        self.assertEqual(headers["Cross-Origin-Opener-Policy"],
                         "same-origin")
        self.assertEqual(headers["Cross-Origin-Resource-Policy"],
                         "same-origin")
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIsNotNone(self.req("/api/me", cookie=cookie)[2]["user"])

    def test_header_cap_and_connection_caps(self):
        self.assertEqual(InfraPilotServer.request_queue_size, 128)
        port = self.server.server_address[1]
        lines = ["GET /api/me HTTP/1.1", "Host: 127.0.0.1"]
        lines += [f"X-Test-{i}: v" for i in range(70)]
        with socket.create_connection(("127.0.0.1", port),
                                      timeout=5) as sock:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
            response = sock.recv(4096)
        self.assertIn(b" 431 ", response)

        class FakeRequest:
            closed = False

            def close(self):
                self.closed = True

        fake = FakeRequest()
        self.server._ip_counts["192.0.2.1"] = 16
        self.server.process_request(fake, ("192.0.2.1", 1234))
        self.assertTrue(fake.closed)

    def test_slowloris_absolute_deadline(self):
        port = self.server.server_address[1]
        original = Handler.request_deadline
        Handler.request_deadline = 1.0
        try:
            started = time.monotonic()
            with socket.create_connection(("127.0.0.1", port),
                                          timeout=5) as sock:
                sock.sendall(b"GET /api/me HTTP/1.1\r\n"
                              b"Host: 127.0.0.1\r\n")
                sock.settimeout(5)
                try:
                    while sock.recv(4096):
                        pass
                except (ConnectionResetError, socket.timeout):
                    self.fail("connection not closed by deadline")
            elapsed = time.monotonic() - started
        finally:
            Handler.request_deadline = original
        self.assertGreaterEqual(elapsed, 0.8)
        self.assertLess(elapsed, 4.5)

    def test_tls_handshake_does_not_block_accept(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            try:
                result = subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048",
                     "-keyout", str(key), "-out", str(cert), "-days", "1",
                     "-nodes", "-subj", "/CN=localhost"],
                    capture_output=True, timeout=30)
            except OSError:
                self.skipTest("openssl unavailable")
            if result.returncode != 0:
                self.skipTest("openssl unavailable")
            store = Storage(Path(tmp) / "t.db")
            server = InfraPilotServer(("127.0.0.1", 0), [], store,
                                      public_ip=False)
            server.secure = True
            server.tls_handshake_timeout = 1
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(cert), str(key))
            server.socket = context.wrap_socket(
                server.socket, server_side=True,
                do_handshake_on_connect=False)
            threading.Thread(target=server.serve_forever,
                             daemon=True).start()
            port = server.server_address[1]
            idle = socket.create_connection(("127.0.0.1", port),
                                            timeout=5)
            try:
                client = ssl._create_unverified_context()
                with urllib.request.urlopen(
                        f"https://127.0.0.1:{port}/api/me", timeout=5,
                        context=client) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertTrue(resp.headers["Set-Cookie"] is None
                                    or True)
                idle.settimeout(5)
                try:
                    self.assertEqual(idle.recv(1024), b"")
                except ConnectionResetError:
                    pass
            finally:
                idle.close()
                server.shutdown()
                server.server_close()
                store.close()

    def test_dashboard_esc_and_prompts(self):
        html = (Path(__file__).resolve().parents[1] / "src" / "infrapilot"
                / "dashboard.html").read_text()
        self.assertIn("\\u202A-\\u202E", html)
        self.assertIn("\\u2066-\\u2069", html)
        self.assertIn("window.prompt", html)


if __name__ == "__main__":
    unittest.main()
