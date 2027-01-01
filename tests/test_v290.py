import hashlib
import json
import os
import stat
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import auth, netdiag, webauthn
from infrapilot.agent import run_agent, send_report
from infrapilot.cli import load_config_full
from infrapilot.qrcode import qr_matrix
from infrapilot.server import (InfraPilotServer, is_loopback_host, serve,
                              subnet_key)
from infrapilot.storage import Storage

ROOT = Path(__file__).resolve().parents[1]


def call(origin, path, body=None, cookie="", ua="InfraPilot-Test/2.9",
         method="POST"):
    headers = {"Content-Type": "application/json", "User-Agent": ua,
               "X-InfraPilot": "1"}
    if cookie:
        headers["Cookie"] = cookie
    request = urllib.request.Request(
        origin + path,
        data=json.dumps(body or {}).encode() if method == "POST" else None,
        headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return (response.status,
                    json.loads(response.read() or b"{}"),
                    response.headers.get("Set-Cookie", ""))
    except urllib.error.HTTPError as exc:
        with exc:
            raw = exc.read() or b"{}"
        try:
            payload = json.loads(raw)
        except ValueError:
            payload = {}
        return exc.code, payload, exc.headers.get("Set-Cookie", "")


def cookie_of(set_cookie):
    return set_cookie.split(";")[0]


class ServerCase(unittest.TestCase):
    binding = "strict"
    allow_uv = False

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.storage = Storage(Path(self.tmp.name) / "data" / "t.db")
        self.server = InfraPilotServer(
            ("127.0.0.1", 0), [], self.storage, public_ip=False,
            session_binding=self.binding,
            allow_uv_preferred=self.allow_uv)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        status, _, set_cookie = call(
            self.origin, "/api/setup",
            {"username": "admin1", "password": "adminpass123"})
        self.assertEqual(status, 200)
        self.cookie = cookie_of(set_cookie)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.storage.close()
        self.tmp.cleanup()


class HttpLanTests(unittest.TestCase):
    def test_serve_refuses_http_lan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                serve("0.0.0.0", 0, [], str(Path(tmp) / "t.db"))
            self.assertIn("--allow-http-lan", str(ctx.exception))
            with self.assertRaises(ValueError):
                serve("192.168.1.5", 0, [], str(Path(tmp) / "t.db"))
            with self.assertRaises(ValueError):
                serve("evil.example", 0, [], str(Path(tmp) / "t.db"))

    def test_loopback_hosts(self):
        for host in ("127.0.0.1", "127.0.0.2", "::1", "localhost"):
            self.assertTrue(is_loopback_host(host), host)
        for host in ("0.0.0.0", "192.168.1.1", "example.com", ""):
            self.assertFalse(is_loopback_host(host), host)

    def test_agent_refuses_http_lan(self):
        with self.assertRaises(ValueError):
            send_report("http://192.168.1.5:8765", "x" * 20, [])
        with self.assertRaises(ValueError):
            run_agent("http://nas.local:8765", "x" * 20, [])


class KeyFileTests(unittest.TestCase):
    def _enroll(self, storage):
        storage.create_first_user(
            "admin1", auth.hash_password("adminpass123"),
            "2027-01-01T00:00:00+00:00")
        secret = auth.new_totp_secret()
        self.assertTrue(storage.set_totp_pending("admin1", secret))
        codes = auth.new_recovery_codes()
        self.assertTrue(storage.enable_totp(
            "admin1", secret,
            [auth.hash_recovery_code(c) for c in codes], counter=1))
        return secret, codes

    def test_external_key_file_and_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "data" / "t.db"
            key = Path(tmp) / "vault" / "key.hex"
            storage = Storage(db, key_file=key)
            secret, _ = self._enroll(storage)
            storage.close()
            self.assertTrue(key.exists())
            self.assertFalse((db.parent / ".infrapilot-key").exists())
            if os.name != "nt":
                self.assertEqual(
                    stat.S_IMODE(key.stat().st_mode), 0o600)
            with mock.patch.dict(os.environ,
                                 {"INFRAPILOT_KEY_FILE": str(key)}):
                reopened = Storage(db)
                self.assertEqual(reopened.totp_secret("admin1"), secret)
                reopened.close()

    def test_world_readable_key_refused(self):
        if os.name == "nt":
            self.skipTest("POSIX only")
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "data" / "t.db"
            key = Path(tmp) / "key.hex"
            storage = Storage(db, key_file=key)
            self._enroll(storage)
            storage.close()
            os.chmod(key, 0o644)
            with self.assertRaises(RuntimeError):
                Storage(db, key_file=key)

    def test_missing_external_key_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "data" / "t.db"
            key = Path(tmp) / "key.hex"
            storage = Storage(db, key_file=key)
            self._enroll(storage)
            storage.close()
            key.unlink()
            with self.assertRaises(RuntimeError):
                Storage(db, key_file=key)


class TotpRecoveryTests(unittest.TestCase):
    def test_secret_160_bit_qr_version(self):
        secret = auth.new_totp_secret()
        self.assertEqual(len(secret), 32)
        for user in ("ahmed", "a" * 32):
            uri = auth.otpauth_uri(secret, user)
            version = (len(qr_matrix(uri)) - 17) // 4
            self.assertLessEqual(version, 6)
        self.assertTrue(auth.verify_totp(secret, auth.totp_code(secret)))

    def test_recovery_16_chars_salted_and_legacy(self):
        codes = auth.new_recovery_codes()
        self.assertEqual(len(codes), 8)
        for code in codes:
            self.assertEqual(len(code.replace("-", "")), 16)
            self.assertEqual(len(code.split("-")), 4)
        stored = auth.hash_recovery_code(codes[0])
        self.assertTrue(stored.startswith("rc2$"))
        self.assertNotEqual(stored, auth.hash_recovery_code(codes[0]))
        self.assertTrue(auth.recovery_code_matches(
            codes[0].lower().replace("-", ""), stored))
        self.assertFalse(auth.recovery_code_matches(codes[1], stored))
        legacy_code = "ABCD-EFGH-JKMN"
        legacy = hashlib.sha256(
            legacy_code.replace("-", "").encode()).hexdigest()
        self.assertTrue(auth.recovery_code_matches(legacy_code, legacy))

    def test_recovery_value_single_use_salted_and_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "t.db")
            storage.create_first_user(
                "admin1", auth.hash_password("adminpass123"),
                "2027-01-01T00:00:00+00:00")
            secret = auth.new_totp_secret()
            storage.set_totp_pending("admin1", secret)
            codes = auth.new_recovery_codes()
            hashes = [auth.hash_recovery_code(c) for c in codes]
            legacy = hashlib.sha256(b"LEGACYCODE1234").hexdigest()
            storage.enable_totp("admin1", secret, hashes + [legacy],
                                counter=1)
            self.assertTrue(storage.use_recovery_code_value(
                "admin1", codes[0]))
            self.assertFalse(storage.use_recovery_code_value(
                "admin1", codes[0]))
            self.assertTrue(storage.use_recovery_code_value(
                "admin1", "LEGACY-CODE-1234"))
            storage.close()


class SessionBindingTests(ServerCase):
    def test_ua_mismatch_revokes(self):
        status, payload, _ = call(self.origin, "/api/me", method="GET",
                                  cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertIsNotNone(payload["user"])
        status, payload, _ = call(self.origin, "/api/me", method="GET",
                                  cookie=self.cookie,
                                  ua="OtherBrowser/1.0")
        self.assertIsNone(payload["user"])
        status, _, _ = call(self.origin, "/api/status", method="GET",
                            cookie=self.cookie)
        self.assertEqual(status, 401)
        actions = [row["action"] for row in self.storage.audit_log()]
        self.assertIn("session_binding_mismatch", actions)

    def test_subnet_keys(self):
        self.assertEqual(subnet_key("192.168.1.10"), "192.168.1.0/24")
        self.assertEqual(subnet_key("192.168.2.10"), "192.168.2.0/24")
        self.assertEqual(subnet_key("127.0.0.1"), "loopback")
        self.assertEqual(subnet_key("2001:db8:1:2::5"),
                         "2001:db8:1:2::/64")
        self.assertEqual(subnet_key("junk"), "")


class SessionBindingOffTests(ServerCase):
    binding = "off"

    def test_ua_mismatch_allowed_when_off(self):
        status, _, _ = call(self.origin, "/api/me", method="GET",
                            cookie=self.cookie, ua="OtherBrowser/1.0")
        self.assertEqual(status, 200)


class RateLimitTests(ServerCase):
    def test_per_username_limit_across_ips(self):
        for _ in range(5):
            status, _, _ = call(
                self.origin, "/api/login",
                {"username": "admin1", "password": "wrongpass1"})
            self.assertEqual(status, 401)
        status, _, _ = call(
            self.origin, "/api/login",
            {"username": "admin1", "password": "adminpass123"})
        self.assertEqual(status, 429)

    def test_other_username_not_blocked_by_username_limit(self):
        for _ in range(5):
            call(self.origin, "/api/login",
                 {"username": "ghost1", "password": "wrongpass1"})
        status, _, _ = call(
            self.origin, "/api/login",
            {"username": "admin1", "password": "adminpass123"})
        self.assertEqual(status, 200)


class IdentifyConfirmTests(ServerCase):
    def test_credentials_require_confirmation(self):
        with mock.patch("infrapilot.server.identify",
                        return_value={"ip": "192.168.1.10"}) as mocked:
            status, payload, _ = call(
                self.origin, "/api/identify",
                {"ip": "192.168.1.10", "username": "admin",
                 "password": "secret123"}, cookie=self.cookie)
            self.assertEqual(status, 400)
            self.assertIn("NTLM", payload["error"])
            mocked.assert_not_called()
            status, _, _ = call(
                self.origin, "/api/identify",
                {"ip": "192.168.1.10", "username": "admin",
                 "password": "secret123",
                 "confirm_credentials": True}, cookie=self.cookie)
            self.assertEqual(status, 200)
            mocked.assert_called_once()

    def test_no_credentials_no_confirmation_needed(self):
        with mock.patch("infrapilot.server.identify",
                        return_value={"ip": "192.168.1.10"}):
            status, _, _ = call(self.origin, "/api/identify",
                                {"ip": "192.168.1.10"},
                                cookie=self.cookie)
            self.assertEqual(status, 200)

    def test_credentials_refused_http_lan_bind(self):
        self.server.bind_host = "0.0.0.0"
        with mock.patch("infrapilot.server.identify") as mocked:
            status, payload, _ = call(
                self.origin, "/api/identify",
                {"ip": "192.168.1.10", "username": "admin",
                 "password": "secret123",
                 "confirm_credentials": True}, cookie=self.cookie)
            self.assertEqual(status, 403)
            self.assertIn("HTTPS", payload["error"])
            mocked.assert_not_called()


class UvTests(ServerCase):
    def test_options_require_uv_by_default(self):
        status, payload, _ = call(
            self.origin, "/api/passkey/register/options",
            {"password": "adminpass123"}, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(
            payload["authenticatorSelection"]["userVerification"],
            "required")


class UvPreferredTests(ServerCase):
    allow_uv = True

    def test_options_preferred_when_configured(self):
        status, payload, _ = call(
            self.origin, "/api/passkey/register/options",
            {"password": "adminpass123"}, cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(
            payload["authenticatorSelection"]["userVerification"],
            "preferred")


class WebAuthnUvUnitTests(unittest.TestCase):
    def test_parse_auth_data_uv_flag(self):
        rp = "127.0.0.1"
        for flags, expected in ((0x01, False), (0x05, True)):
            raw = (hashlib.sha256(rp.encode()).digest()
                   + bytes([flags]) + struct.pack(">I", 1))
            parsed = webauthn.parse_auth_data(raw, rp)
            self.assertEqual(parsed["user_verified"], expected)


class ConfigTests(unittest.TestCase):
    def test_security_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({
                "session_binding": "off",
                "allow_uv_preferred": True}))
            _, _, _, options = load_config_full(str(path))
            self.assertEqual(options["session_binding"], "off")
            self.assertTrue(options["allow_uv_preferred"])
            path.write_text(json.dumps({"session_binding": "bogus"}))
            with self.assertRaises(ValueError):
                load_config_full(str(path))
            path.write_text(json.dumps({"allow_uv_preferred": "yes"}))
            with self.assertRaises(ValueError):
                load_config_full(str(path))


class WindowsScriptLintTests(unittest.TestCase):
    def test_bat_scripts_quoted_and_errorlevel(self):
        for name in ("run.bat", "run-https.bat", "install-autostart.bat",
                     "install-domain.bat", "remove-domain.bat",
                     "make-cert.bat"):
            text = (ROOT / name).read_text()
            self.assertIn('cd /d "%~dp0"', text, name)
            self.assertNotIn("cd %~dp0", text, name)
        for name in ("install-autostart.bat", "install-domain.bat",
                     "remove-domain.bat", "make-cert.bat"):
            self.assertIn("errorlevel", (ROOT / name).read_text(), name)
        for name in ("install-domain.bat", "remove-domain.bat"):
            text = (ROOT / name).read_text()
            self.assertIn("RunAs", text, name)
            self.assertIn("INFRAPILOT_SELF", text, name)
            self.assertIn(
                r"%SystemRoot%\System32\WindowsPowerShell", text, name)
        make_cert = (ROOT / "make-cert.bat").read_text()
        self.assertIn("icacls", make_cert)
        self.assertIn("refus d'ecraser", make_cert)

    def test_sh_scripts_strict(self):
        for name in ("install-autostart.sh", "install-domain.sh",
                     "remove-domain.sh", "make-cert.sh"):
            self.assertIn("set -eu", (ROOT / name).read_text(), name)

    def test_powershell_exe_absolute(self):
        with mock.patch.dict(os.environ,
                             {"SystemRoot": r"C:\Windows"}):
            self.assertEqual(
                netdiag._powershell_exe(),
                r"C:\Windows\System32\WindowsPowerShell\v1.0"
                r"\powershell.exe")

    def test_elevated_windows_escapes_quotes(self):
        with mock.patch.object(netdiag, "_run",
                               return_value=(0, "")) as run:
            netdiag._run_elevated_windows(
                "Restart-NetAdapter -Name 'Wi-Fi''; evil'")
            script = run.call_args[0][0][-1]
            self.assertIn("RunAs", script)
            self.assertIn("Wi-Fi''''; evil", script)

    def test_windows_fix_uac_only_on_permission_denied(self):
        with mock.patch.object(netdiag, "_run",
                               return_value=(1, "some other error")), \
                mock.patch.object(netdiag, "_is_elevated",
                                  return_value=False), \
                mock.patch.object(
                    netdiag, "_run_elevated_windows") as elevated:
            result = netdiag._windows_fix(
                "renew_ip", ["ipconfig", "/renew"], "ipconfig /renew")
            self.assertFalse(result["ok"])
            elevated.assert_not_called()
        with mock.patch.object(
                netdiag, "_run",
                return_value=(1, "Access is denied")), \
                mock.patch.object(netdiag, "_is_elevated",
                                  return_value=False), \
                mock.patch.object(netdiag, "_run_elevated_windows",
                                  return_value=(0, "")) as elevated:
            result = netdiag._windows_fix(
                "renew_ip", ["ipconfig", "/renew"], "ipconfig /renew")
            self.assertTrue(result["ok"])
            elevated.assert_called_once()

    def test_adapter_name_allowlist(self):
        self.assertTrue(netdiag._valid_adapter_name("Wi-Fi"))
        self.assertFalse(netdiag._valid_adapter_name("Wi-Fi'; evil"))
        self.assertFalse(netdiag._valid_adapter_name("a" * 200))


if __name__ == "__main__":
    unittest.main()
