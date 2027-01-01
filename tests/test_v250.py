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
from infrapilot.netdiag import (
    _decode,
    apply_fix,
    parse_netsh_networks,
    parse_netsh_wlan,
    parse_powershell_wifi,
)
from infrapilot.security import (
    autorun_finding,
    parse_cim_processes,
    startup_findings,
)
from infrapilot.server import InfraPilotServer
from infrapilot.storage import Storage

RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


class TotpTests(unittest.TestCase):
    def test_rfc6238_vectors(self):
        self.assertEqual(auth.totp_code(RFC_SECRET, at=59, digits=8), "94287082")
        self.assertEqual(auth.totp_code(RFC_SECRET, at=1111111109, digits=8), "07081804")
        self.assertEqual(auth.totp_code(RFC_SECRET, at=1234567890, digits=8), "89005924")
        self.assertEqual(auth.totp_code(RFC_SECRET, at=59), "287082")

    def test_verify_window_and_format(self):
        code = auth.totp_code(RFC_SECRET, at=300)
        self.assertTrue(auth.verify_totp(RFC_SECRET, code, at=300))
        self.assertTrue(auth.verify_totp(RFC_SECRET, code, at=329))
        self.assertFalse(auth.verify_totp(RFC_SECRET, code, at=900))
        self.assertFalse(auth.verify_totp(RFC_SECRET, "abcdef", at=300))
        self.assertFalse(auth.verify_totp(RFC_SECRET, "12345", at=300))
        self.assertFalse(auth.verify_totp("!!!", code, at=300))

    def test_secret_uri_recovery(self):
        secret = auth.new_totp_secret()
        self.assertEqual(len(secret), 32)
        uri = auth.otpauth_uri(secret, "ahmed")
        self.assertTrue(uri.startswith("otpauth://totp/InfraPilot:ahmed?"))
        self.assertIn("secret=" + secret, uri)
        codes = auth.new_recovery_codes()
        self.assertEqual(len(codes), 8)
        self.assertEqual(len(set(codes)), 8)
        stored = auth.hash_recovery_code(codes[0])
        self.assertTrue(auth.recovery_code_matches(codes[0].lower().replace("-", ""), stored))
        self.assertFalse(auth.recovery_code_matches(codes[1], stored))


class WifiParseTests(unittest.TestCase):
    def test_fr_netsh_dbm_comma_colons(self):
        output = (
            "    Nom                    : Wi-Fi\n"
            "    Description            : Intel Wireless-AC\n"
            "    État                   : connecté\n"
            "    SSID                   : Maison:5G\n"
            "    BSSID                  : aa:bb:cc:dd:ee:ff\n"
            "    Type de radio          : 802.11ax\n"
            "    Canal                  : 36\n"
            "    Vitesse de réception (Mbps)    : 866,7\n"
            "    Vitesse de transmission (Mbps) : 433,3\n"
            "    Signal                 : -57 dBm\n"
        )
        wifi = parse_netsh_wlan(output)
        self.assertTrue(wifi["connected"])
        self.assertEqual(wifi["ssid"], "Maison:5G")
        self.assertEqual(wifi["bssid"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(wifi["signal_percent"], 86)
        self.assertEqual(wifi["channel"], 36)
        self.assertEqual(wifi["receive_mbps"], 866.7)
        self.assertEqual(wifi["adapter"], "Wi-Fi")

    def test_disconnected_not_connected(self):
        wifi = parse_netsh_wlan("Nom : Wi-Fi\nÉtat : déconnecté\n")
        self.assertFalse(wifi["connected"])
        self.assertEqual(wifi["adapter"], "Wi-Fi")

    def test_networks_strongest_bssid(self):
        output = (
            "SSID 1 : Maison\n"
            "    BSSID 1 : aa:bb:cc:dd:ee:01\n"
            "         Signal : 40%\n"
            "         Canal : 1\n"
            "    BSSID 2 : aa:bb:cc:dd:ee:02\n"
            "         Signal : 81%\n"
            "         Canal : 36\n"
            "         Type de radio : 802.11ax\n"
            "SSID 2 : Autre\n"
            "    BSSID 1 : aa:bb:cc:dd:ee:03\n"
            "         Signal : 99%\n"
        )
        found = parse_netsh_networks(output, "Maison")
        self.assertEqual(found["signal_percent"], 81)
        self.assertEqual(found["channel"], 36)
        self.assertEqual(parse_netsh_networks(output, "Absent")["signal_percent"], None)

    def test_powershell_and_decode(self):
        parsed = parse_powershell_wifi(json.dumps([
            {"Name": "Wi-Fi", "InterfaceDescription": "Intel Wireless",
             "Status": "Up", "LinkSpeed": "866.7 Mbps"},
            {"Name": "Maison", "InterfaceAlias": "Wi-Fi"},
        ]))
        self.assertEqual(parsed["adapter"], "Wi-Fi")
        self.assertEqual(parsed["ssid"], "Maison")
        self.assertEqual(parse_powershell_wifi("not json"), {})
        text = "État : connecté, réception"
        for encoding in ("utf-8", "cp850", "cp1252"):
            self.assertEqual(_decode(text.encode(encoding)), text)

    def test_unknown_fix_state(self):
        result = apply_fix("nope")
        self.assertFalse(result["ok"])
        self.assertEqual(result["state"], "failed")


class WindowsSecurityParseTests(unittest.TestCase):
    def test_autorun(self):
        self.assertIsNotNone(autorun_finding("x", r"C:\Users\a\AppData\Local\Temp\run.exe"))
        self.assertIsNotNone(autorun_finding("x", r'"C:\Tools\a.ps1" -hidden'))
        self.assertIsNone(autorun_finding("x", r"C:\Program Files\App\app.exe"))
        self.assertIsNone(autorun_finding("x", r"C:\Windows\System32\app.lnk"))

    def test_startup(self):
        findings = startup_findings([
            r"C:\Users\a\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.ps1",
            r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\app.lnk",
            r"C:\Users\a\Downloads\setup.exe",
        ])
        self.assertEqual(len(findings), 2)

    def test_cim_processes(self):
        single = parse_cim_processes('{"Name":"xmrig.exe","ExecutablePath":"C:\\\\x\\\\xmrig.exe"}')
        self.assertEqual(single[0]["name"], "xmrig.exe")
        self.assertEqual(len(parse_cim_processes('[{"Name":"a"},{"Name":"b"}]')), 2)
        self.assertEqual(parse_cim_processes("bad"), [])


class LiveV250Tests(unittest.TestCase):
    def test_2fa_reset_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Storage(Path(tmp) / "t.db")
            server = InfraPilotServer(("127.0.0.1", 0), [], store, public_ip=False)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"

            def req(path, method="GET", data=None, cookie=None):
                headers = {"X-InfraPilot": "1"}
                body = None
                if data is not None:
                    body = json.dumps(data).encode()
                    headers["Content-Type"] = "application/json"
                if cookie:
                    headers["Cookie"] = cookie
                request = urllib.request.Request(base + path, data=body,
                                                 method=method, headers=headers)
                try:
                    with urllib.request.urlopen(request, timeout=15) as resp:
                        return resp.status, dict(resp.headers), json.loads(resp.read() or b"{}")
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code, dict(exc.headers), json.loads(exc.read() or b"{}")

            try:
                status, headers, _ = req("/api/setup", "POST",
                                         {"username": "admin1", "password": "password123"})
                self.assertEqual(status, 200)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(req("/api/agent/test", "POST", {}, cookie)[0], 400)
                status, _, setup = req("/api/totp/setup", "POST", {"password": "password123"}, cookie)
                self.assertEqual(status, 200)
                code = auth.totp_code(setup["secret"])
                status, _, enabled = req("/api/totp/enable", "POST", {"code": code, "password": "password123"}, cookie)
                self.assertEqual(status, 200)
                recovery = enabled["recovery_codes"]
                self.assertEqual(len(recovery), 8)
                req("/api/logout", "POST", {}, cookie)
                status, headers, login = req("/api/login", "POST",
                                             {"username": "admin1", "password": "password123"})
                self.assertEqual(status, 200)
                self.assertTrue(login["totp_required"])
                pending = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(req("/api/status", cookie=pending)[0], 401)
                self.assertEqual(req("/api/login/totp", "POST", {"code": "000000"}, pending)[0], 401)
                status, headers, _ = req("/api/login/totp", "POST",
                                         {"code": recovery[0]}, pending)
                self.assertEqual(status, 200)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(req("/api/totp", cookie=cookie)[2]["recovery_remaining"], 7)
                req("/api/logout", "POST", {}, cookie)
                _, headers, _ = req("/api/login", "POST",
                                    {"username": "admin1", "password": "password123"})
                pending = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(req("/api/login/totp", "POST",
                                     {"code": recovery[0]}, pending)[0], 401)
                status, headers, _ = req("/api/login/totp", "POST",
                                         {"code": auth.totp_code(setup["secret"], at=time.time() + 30)}, pending)
                self.assertEqual(status, 200)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertEqual(req("/api/users", "POST",
                                     {"username": "user1", "password": "password456",
                                      "role": "user"}, cookie)[0], 200)
                self.assertEqual(req("/api/users/reset", "POST",
                                     {"username": "admin1", "password": "password789"},
                                     cookie)[0], 400)
                self.assertEqual(req("/api/users/reset", "POST",
                                     {"username": "user1", "password": "newpassword1"},
                                     cookie)[0], 200)
                self.assertEqual(req("/api/totp/disable", "POST",
                                     {"password": "wrongpass", "code": recovery[1]},
                                     cookie)[0], 401)
                self.assertEqual(req("/api/totp", cookie=cookie)[2]["recovery_remaining"], 7)
                status, headers, _ = req("/api/totp/disable", "POST",
                                     {"password": "password123",
                                      "code": recovery[1]}, cookie)
                self.assertEqual(status, 200)
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertFalse(req("/api/totp", cookie=cookie)[2]["enabled"])
            finally:
                server.shutdown()
                store.close()


if __name__ == "__main__":
    unittest.main()
