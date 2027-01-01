import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import auth, webauthn
from infrapilot.agent import send_report
from infrapilot.cli import load_config
from infrapilot.netdiag import _channel, _rate, _signal_percent
from infrapilot.scan import parse_ipconfig_masks
from infrapilot.security import sanitize_agent
from infrapilot.storage import Storage


class Audit282Tests(unittest.TestCase):
    def test_totp_unicode_digits_rejected(self):
        secret = auth.new_totp_secret()
        self.assertIsNone(auth.totp_counter(secret, "١٢٣٤٥٦"))
        self.assertFalse(auth.verify_totp(secret, "１２３４５６"))

    def test_agent_huge_int_and_scheme(self):
        cleaned = sanitize_agent(
            {"hostname": "h", "generated_at": "2027-01-01T00:00:00+00:00",
             "cpu": {"percent": 10 ** 309}},
            {"score": 10 ** 309, "alerts": []})
        self.assertIsNone(cleaned[0]["cpu"]["percent"])
        self.assertEqual(cleaned[1]["score"], 0)
        with self.assertRaises(ValueError):
            send_report("file:///etc/passwd", "x" * 20, [])

    def test_webauthn_response_and_cbor_types(self):
        with self.assertRaises(ValueError):
            webauthn.verify_registration({"response": "x"}, b"x" * 32,
                                         "http://localhost", "localhost")
        with self.assertRaises(ValueError):
            webauthn.cbor_decode(bytes.fromhex("5f6161ff"))
        self.assertFalse(webauthn.parse_client_data(
            b"[" * 10050 + b"]" * 10050, "webauthn.get", b"x" * 32,
            "http://localhost"))

    def test_parsers_bounded(self):
        self.assertEqual(parse_ipconfig_masks(
            "IPv4 Address: 192.168.1.5\nSubnet Mask: 999.255.255.0\n"), [])
        self.assertEqual(_signal_percent("9" * 400), 100)
        self.assertIsNotNone(_channel("9" * 5000))
        self.assertLess(_rate("9" * 400), float("inf"))

    def test_config_strict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps(
                {"targets": [{"host": "h", "port": True}]}))
            with self.assertRaises(ValueError):
                load_config(str(path))
            path.write_text(json.dumps({"public_ip": "false"}))
            with self.assertRaises(ValueError):
                load_config(str(path))

    def test_storage_races_and_orphans(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "t.db"
            stores = [Storage(db), Storage(db)]
            results = []
            threads = [
                threading.Thread(target=lambda i=i: results.append(
                    stores[i].create_first_user(
                        f"admin{i}", "hash", "2027-01-01")))
                for i in range(2)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(sorted(results), [False, True])
            store = stores[0]
            self.assertFalse(store.create_session(
                "orphan", "ghost", "2999-01-01"))
            self.assertFalse(store.set_totp_pending("ghost", "SECRET"))
            for item in stores:
                item.close()

    def test_storage_symlink_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "victim.db"
            target.write_text("x")
            link = Path(tmp) / "link.db"
            try:
                link.symlink_to(target)
            except OSError:
                self.skipTest("symlink unavailable")
            if not link.is_symlink():
                self.skipTest("symlink not detectable on this platform")
            with self.assertRaises(ValueError):
                Storage(link)


if __name__ == "__main__":
    unittest.main()
