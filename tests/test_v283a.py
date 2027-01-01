import ipaddress
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import discovery, presence, scan
from infrapilot.discovery import http_title, parse_ssdp_response, parse_upnp_description
from infrapilot.report import _esc, render_report
from infrapilot.scan import device_name, parse_nbtstat, scan_changes, vendor_of
from infrapilot.security import clean_text
from infrapilot.snmp import OIDS, _integer, _oid, _tlv, parse_response

# OSC 52 clipboard write, CSI colour, bidi override/isolate, C1 CSI, newlines.
EVIL = "\x1b]52;c;aGVsbG8=\x07\x1b[31m\u202e\u2066\x9b\n\r"
EVIL_TOKEN = "\x1b]52;c;aGVsbG8=\x07\x1b[31m\u202e\u2066\x9b"
BIDI = set("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
           "\u2066\u2067\u2068\u2069\ufeff")


def assert_clean(case, value):
    case.assertIsInstance(value, str)
    for char in value:
        case.assertNotIn(char, BIDI)
        case.assertFalse(ord(char) < 32 or 127 <= ord(char) <= 159,
                         f"control char U+{ord(char):04X} in {value!r}")


class DiscoveryCleanTests(unittest.TestCase):
    def test_upnp_fields_cleaned_and_legit_name_survives(self):
        xml = (
            f"<root><device><friendlyName>Imprimante Café - Bureau{EVIL}X"
            f"</friendlyName><manufacturer>TP-Link{EVIL}Y</manufacturer>"
            f"<modelName>Archer{EVIL}Z</modelName></device></root>"
        )
        info = parse_upnp_description(xml)
        for value in info.values():
            assert_clean(self, value)
        self.assertTrue(info["friendly_name"].startswith(
            "Imprimante Café - Bureau"))
        self.assertTrue(info["manufacturer"].startswith("TP-Link"))

    def test_http_title_cleaned(self):
        body = f"<html><title>Routeur Café-Maison{EVIL}X</title></html>".encode()
        with mock.patch.object(discovery, "fetch_limited",
                               return_value=(body, {})):
            title = http_title("192.168.1.1")
        assert_clean(self, title)
        self.assertTrue(title.startswith("Routeur Café-Maison"))

    def test_ssdp_server_cleaned_location_kept(self):
        data = (f"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/root.xml"
                f"\r\nSERVER: Linux{EVIL_TOKEN} UPnP\r\n\r\n").encode()
        entry = parse_ssdp_response(data, "192.168.1.1")
        assert_clean(self, entry["server"])
        self.assertEqual(entry["location"], "http://192.168.1.1:1900/root.xml")


class SnmpCleanTests(unittest.TestCase):
    def test_sys_name_and_descr_cleaned(self):
        def varbind(oid, text):
            return _tlv(0x30, _oid(oid) + _tlv(0x04, text.encode()))

        varbinds = (
            varbind(OIDS["sys_name"], f"Routeur Café-Maison{EVIL}X")
            + varbind(OIDS["sys_descr"], f"Linux printer{EVIL}Y")
        )
        pdu = _tlv(0xA2, _integer(42) + _integer(0) + _integer(0)
                   + _tlv(0x30, varbinds))
        message = _tlv(0x30, _integer(1) + _tlv(0x04, b"public") + pdu)
        values = parse_response(message, "public", 42)
        assert_clean(self, values[OIDS["sys_name"]])
        assert_clean(self, values[OIDS["sys_descr"]])
        self.assertTrue(values[OIDS["sys_name"]].startswith(
            "Routeur Café-Maison"))


class ScanCleanTests(unittest.TestCase):
    def test_nbtstat_cleaned(self):
        output = f"    DESKTOP-AHMED{EVIL_TOKEN}  <00>  UNIQUE  Registered\nFAKE\n"
        name = parse_nbtstat(output)
        assert_clean(self, name)
        self.assertTrue(name.startswith("DESKTOP-AHMED"))

    def test_netbios_and_mdns_cleaned(self):
        with mock.patch.object(scan.platform, "system", return_value="Linux"), \
                mock.patch.object(scan.shutil, "which",
                                  return_value="/usr/bin/nmblookup"), \
                mock.patch.object(scan, "_run",
                                  return_value=f"PC-CAFE{EVIL_TOKEN} <00>\n"):
            assert_clean(self, scan._netbios_name("192.168.1.5"))
        with mock.patch.object(scan.shutil, "which",
                               return_value="/usr/bin/avahi-resolve"), \
                mock.patch.object(
                    scan, "_run",
                    return_value=f"192.168.1.5 pc-café{EVIL_TOKEN}.local\n"):
            name = scan._mdns_name("192.168.1.5")
        assert_clean(self, name)
        self.assertTrue(name.startswith("pc-café"))

    def test_reverse_dns_and_device_name_cleaned(self):
        with mock.patch.object(scan.socket, "gethostbyaddr",
                               return_value=(f"pc-café{EVIL}X.local", [], [])):
            name = scan._hostname("192.168.1.5")
        assert_clean(self, name)
        self.assertTrue(name.startswith("pc-café"))
        with mock.patch.object(scan, "_hostname", return_value=""):
            name = device_name("192.168.1.5",
                               {"sys_name": f"Routeur{EVIL}X"})
        assert_clean(self, name)
        self.assertTrue(name.startswith("Routeur"))

    def test_device_name_falls_back_when_snmp_name_only_controls(self):
        with mock.patch.object(scan, "_hostname", return_value=""), \
                mock.patch.object(scan, "_netbios_name",
                                  return_value="DESKTOP-AHMED"):
            self.assertEqual(
                device_name("192.168.1.5",
                            {"sys_name": "\x1b\x07\u202e\n\r"}),
                "DESKTOP-AHMED")

    def test_vendor_legit(self):
        self.assertEqual(vendor_of("b8:27:eb:11:22:33"), "Raspberry Pi")

    def _scan_one(self, snmp, upnp, title=""):
        network = ipaddress.IPv4Network("192.168.1.0/30")
        with mock.patch.object(scan, "local_network",
                               return_value=(network, "192.168.1.2")), \
                mock.patch.object(scan, "_ping", return_value=True), \
                mock.patch.object(
                    scan, "_devices",
                    return_value=[{"ip": "192.168.1.2",
                                   "mac": "00:11:22:33:44:55"}]), \
                mock.patch.object(scan, "_open_ports",
                                  return_value=[{"port": 80,
                                                 "service": "HTTP"}]), \
                mock.patch.object(scan, "snmp_get", return_value=snmp), \
                mock.patch.object(scan, "ssdp_discover", return_value=upnp), \
                mock.patch.object(scan, "http_title", return_value=title), \
                mock.patch.object(scan, "_hostname", return_value=""), \
                mock.patch.object(scan, "_netbios_name", return_value=""), \
                mock.patch.object(scan, "_mdns_name", return_value=""), \
                mock.patch("infrapilot.collector._gateway",
                           return_value="192.168.1.1"):
            result = scan.scan_network()
        devices = [d for d in result["devices"] if d["ip"] == "192.168.1.2"]
        self.assertEqual(len(devices), 1)
        return devices[0]

    def test_describe_snmp_and_upnp_manufacturer_cleaned(self):
        device = self._scan_one(
            {"sys_name": f"Routeur Café{EVIL}X",
             "sys_descr": f"Linux{EVIL}Y", "sys_uptime_days": 3.0},
            {"192.168.1.2": {"manufacturer": f"Acme{EVIL}Z"}},
        )
        assert_clean(self, device["hostname"])
        assert_clean(self, device["vendor"])
        assert_clean(self, device["snmp"]["sys_name"])
        assert_clean(self, device["snmp"]["sys_descr"])
        self.assertTrue(device["hostname"].startswith("Routeur Café"))
        self.assertTrue(device["vendor"].startswith("Acme"))
        self.assertEqual(device["snmp"]["sys_uptime_days"], 3.0)

    def test_describe_upnp_friendly_name_cleaned(self):
        device = self._scan_one(
            {}, {"192.168.1.2": {"friendly_name": f"Box Café{EVIL}X",
                                 "manufacturer": "TP-Link"}})
        assert_clean(self, device["hostname"])
        self.assertTrue(device["hostname"].startswith("Box Café"))
        self.assertEqual(device["vendor"], "TP-Link")

    def test_describe_http_title_cleaned(self):
        device = self._scan_one({}, {}, title=f"Admin Café{EVIL}X")
        assert_clean(self, device["hostname"])
        self.assertTrue(device["hostname"].startswith("Admin Café"))

    def test_scan_changes_detail_cleaned(self):
        previous = {"devices": [{"ip": "192.168.1.10",
                                 "mac": "aa:aa:aa:aa:aa:aa",
                                 "hostname": f"Vieux{EVIL}X", "vendor": ""}]}
        current = {"devices": [{"ip": "192.168.1.77",
                                "mac": "bb:bb:bb:bb:bb:bb",
                                "hostname": f"Nouveau{EVIL}Y", "vendor": ""}]}
        events = scan_changes(previous, current)
        self.assertEqual(len(events), 2)
        for event in events:
            assert_clean(self, event["detail"])


class PresenceCleanTests(unittest.TestCase):
    def test_reverse_cleaned_and_legit_name_survives(self):
        with mock.patch.object(presence.socket, "gethostbyaddr",
                               return_value=(f"pc-café{EVIL}X.local", [], [])):
            name = presence._reverse("8.8.8.8")
        assert_clean(self, name)
        self.assertTrue(name.startswith("pc-café"))


class ReportCleanTests(unittest.TestCase):
    def test_esc_strips_control_and_bidi(self):
        assert_clean(self, _esc(f"PC{EVIL}Maison"))
        self.assertIn("&lt;script&gt;", _esc("<script>"))

    def test_report_hostname_bidi_and_controls_stripped(self):
        snapshot = {
            "hostname": f"PC-Café{EVIL}Maison",
            "os": {"system": "Linux", "release": "6.0"},
            "generated_at": "2027-01-01T00:00:00+01:00",
            "cpu": {"percent": 10.0, "count": 4},
            "memory": {"used": 1, "total": 2, "percent": 50.0},
            "disks": [], "ports": [], "network": {}, "firewall": {},
        }
        audit_result = {
            "score": 90, "label": "OK",
            "alerts": [{"severity": "warning", "title": f"Alerte{EVIL}X",
                        "detail": "détail", "recommendation": "agir"}],
            "recommendations": [],
        }
        html = render_report(snapshot, audit_result)
        # Template newlines are legitimate; injected controls/bidi are not.
        for char in "\x1b\x07\x9b\r":
            self.assertNotIn(char, html)
        self.assertFalse(BIDI & set(html))
        self.assertIn("PC-Café", html)


class CleanTextTests(unittest.TestCase):
    def test_arabic_letter_mark_and_bom_stripped(self):
        self.assertEqual(clean_text("a\u061cb\ufeffc"), "abc")

    def test_legit_accents_spaces_hyphens_survive(self):
        self.assertEqual(clean_text("Imprimante Café - Bureau", 80),
                         "Imprimante Café - Bureau")


if __name__ == "__main__":
    unittest.main()
