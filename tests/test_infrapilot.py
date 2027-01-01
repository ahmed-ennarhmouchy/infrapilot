import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot.audit import _disk_days_left, audit
from infrapilot.changes import detect_changes
from infrapilot.discovery import parse_ssdp_response, parse_upnp_description
from infrapilot.netdiag import diagnose, parse_netsh_wlan
from infrapilot.collector import clean_local_ips
from infrapilot.collector import (
    _dedupe_disks,
    _dedupe_ports,
    collect,
    parse_arp,
    parse_ipconfig_dns,
    parse_neigh,
    parse_netstat,
    parse_resolv_conf,
    parse_ss,
)
from infrapilot import auth
from infrapilot.identify import extract_title, identify, os_guess, parse_ttl
from infrapilot.scan import choose_network, classify, is_randomized_mac, parse_ip_addr, parse_ipconfig_masks, parse_nbtstat, scan_changes, vendor_of
from infrapilot.snmp import build_get_request, parse_response
from infrapilot.updates import parse_apt_upgradable, parse_dnf_check_update
from infrapilot.report import render_report
from infrapilot.presence import (
    parse_established_netstat,
    parse_established_ss,
    relative_fr,
)
from infrapilot.storage import Storage


def healthy_snapshot() -> dict:
    return {
        "generated_at": "2026-12-30T20:00:00+01:00",
        "hostname": "SRV-TEST",
        "os": {"system": "Linux", "release": "6.0", "version": "", "machine": "x86_64",
               "python": "3.12"},
        "uptime_seconds": 3600,
        "cpu": {"count": 4, "percent": 20.0, "load_1m": 0.5},
        "memory": {"total": 8 * 1024**3, "used": 3 * 1024**3, "percent": 37.5},
        "disks": [{"mount": "/", "total": 100 * 1024**3, "used": 40 * 1024**3,
                   "free": 60 * 1024**3, "percent": 40.0}],
        "network": {"interfaces": [], "local_ips": ["192.168.1.50"],
                    "gateway": "192.168.1.1", "dns_servers": ["192.168.1.1"],
                    "dns": {"ok": True, "ms": 5}, "internet": {"ok": True, "ms": 20},
                    "public_ip": {"address": "41.0.0.1", "ok": True},
                    "devices": [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}]},
        "ports": [{"protocol": "tcp", "address": "127.0.0.1", "port": 8765}],
        "firewall": {"status": "active", "detail": "ufw actif"},
        "targets": [{"name": "Web", "host": "192.168.1.10", "port": 80, "ok": True, "ms": 3}],
    }


class AuditTests(unittest.TestCase):
    def test_healthy_machine_scores_100(self):
        result = audit(healthy_snapshot())
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["alerts"], [])

    def test_full_disk_and_telnet_are_penalised(self):
        snapshot = healthy_snapshot()
        snapshot["disks"][0]["percent"] = 97.0
        snapshot["ports"].append({"protocol": "tcp", "address": "0.0.0.0", "port": 23})
        result = audit(snapshot)
        self.assertEqual(result["score"], 100 - 25 - 20)
        titles = " ".join(a["title"] for a in result["alerts"])
        self.assertIn("Telnet", titles)

    def test_localhost_rdp_is_not_flagged_as_exposed(self):
        snapshot = healthy_snapshot()
        snapshot["ports"].append({"protocol": "tcp", "address": "127.0.0.1", "port": 3389})
        self.assertEqual(audit(snapshot)["score"], 100)

    def test_down_target_and_dns_failure(self):
        snapshot = healthy_snapshot()
        snapshot["network"]["dns"] = {"ok": False, "ms": None}
        snapshot["targets"][0]["ok"] = False
        result = audit(snapshot)
        self.assertEqual(result["score"], 100 - 15 - 8)
        self.assertEqual(result["alerts"][0]["severity"], "critical")


class ParserTests(unittest.TestCase):
    def test_parse_ss(self):
        output = (
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n"
            "LISTEN 0 4096 [::]:80 [::]:*\n"
        )
        ports = parse_ss(output)
        self.assertEqual([(p["address"], p["port"]) for p in ports],
                         [("0.0.0.0", 22), ("::", 80)])

    def test_parse_netstat(self):
        output = (
            "  TCP    0.0.0.0:3389     0.0.0.0:0      LISTENING       1234\n"
            "  TCP    192.168.1.5:50000  93.184.216.34:443  ESTABLISHED  5678\n"
        )
        ports = parse_netstat(output)
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]["port"], 3389)


class DedupeTests(unittest.TestCase):
    def test_same_volume_keeps_shortest_mount(self):
        disks = [
            {"mount": "C:\\Users\\hp", "total": 100, "used": 85},
            {"mount": "C:\\", "total": 100, "used": 85},
            {"mount": "D:\\", "total": 200, "used": 50},
        ]
        result = _dedupe_disks(disks)
        self.assertEqual([d["mount"] for d in result], ["C:\\", "D:\\"])

    def test_ports_get_service_names(self):
        ports = _dedupe_ports([
            {"protocol": "tcp", "address": "0.0.0.0", "port": 445},
            {"protocol": "tcp", "address": "0.0.0.0", "port": 445},
        ])
        self.assertEqual(len(ports), 1)
        self.assertEqual(ports[0]["service"], "SMB")


class StorageAndReportTests(unittest.TestCase):
    def test_history_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "test.db")
            snapshot = healthy_snapshot()
            storage.save(snapshot, audit(snapshot))
            history = storage.history()
            storage.close()
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["score"], 100)

    def test_report_contains_score_and_hostname(self):
        snapshot = healthy_snapshot()
        html = render_report(snapshot, audit(snapshot))
        self.assertIn("SRV-TEST", html)
        self.assertIn("100/100", html)


class CollectorSmokeTests(unittest.TestCase):
    def test_collect_returns_expected_shape(self):
        snapshot = collect(targets=[], public_ip=False)
        for key in ("hostname", "os", "cpu", "memory", "disks", "network", "ports"):
            self.assertIn(key, snapshot)
        result = audit(snapshot)
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)


if __name__ == "__main__":
    unittest.main()


class NetworkParserTests(unittest.TestCase):
    def test_parse_resolv_conf(self):
        output = "nameserver 192.168.1.1\nnameserver 8.8.8.8\nsearch local\n"
        self.assertEqual(parse_resolv_conf(output), ["192.168.1.1", "8.8.8.8"])

    def test_parse_ipconfig_dns(self):
        output = (
            "   Serveurs DNS . . . . . . . . . . : 192.168.1.1\n"
            "                                       8.8.8.8\n"
            "   Bail obtenu . . . . . . . . . . . : mercredi\n"
        )
        self.assertEqual(parse_ipconfig_dns(output), ["192.168.1.1", "8.8.8.8"])

    def test_parse_arp_windows(self):
        output = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamique\n"
        self.assertEqual(
            parse_arp(output), [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}]
        )

    def test_parse_neigh_linux(self):
        output = "192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n"
        self.assertEqual(
            parse_neigh(output), [{"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}]
        )


class ChangeTests(unittest.TestCase):
    def test_new_device_port_and_public_ip(self):
        previous = healthy_snapshot()
        current = healthy_snapshot()
        current["network"]["devices"].append(
            {"ip": "192.168.1.77", "mac": "11:22:33:44:55:66"}
        )
        current["network"]["public_ip"] = {"address": "41.0.0.2", "ok": True}
        current["ports"].append({"protocol": "tcp", "address": "0.0.0.0", "port": 8080})
        kinds = [e["kind"] for e in detect_changes(previous, current)]
        self.assertIn("nouvel_appareil", kinds)
        self.assertIn("ip_publique", kinds)
        self.assertIn("port_ouvert", kinds)

    def test_no_change_no_event(self):
        self.assertEqual(detect_changes(healthy_snapshot(), healthy_snapshot()), [])


class UpdateAndPredictionTests(unittest.TestCase):
    def test_parse_apt(self):
        output = (
            "Listing... Done\n"
            "openssl/jammy-security 3.0 amd64 [upgradable from: 2.0]\n"
            "curl/jammy 7.0 amd64 [upgradable from: 6.0]\n"
        )
        self.assertEqual(parse_apt_upgradable(output), {"count": 2, "security_count": 1})

    def test_parse_dnf(self):
        output = "kernel.x86_64  6.1  updates\ncurl.x86_64  7.0  updates\n"
        self.assertEqual(parse_dnf_check_update(output)["count"], 2)

    def test_disk_prediction(self):
        history = [
            {"created_at": f"2026-12-{20 + i}T20:00:00+01:00",
             "disk_max_percent": 70.0 + i}
            for i in range(6)
        ]
        days = _disk_days_left(history)
        self.assertIsNotNone(days)
        self.assertAlmostEqual(days, 20.0, delta=1.0)

    def test_security_updates_alert(self):
        snapshot = healthy_snapshot()
        snapshot["updates"] = {
            "os_updates": {"status": "ok", "count": 5, "security_count": 2},
            "reboot_pending": True,
            "defender": {"real_time_protection": True, "signature_age_days": 10},
        }
        result = audit(snapshot)
        self.assertEqual(result["score"], 100 - 12 - 5 - 10)


class AuthTests(unittest.TestCase):
    def test_password_hash_roundtrip(self):
        stored = auth.hash_password("motdepasse123")
        self.assertTrue(auth.verify_password("motdepasse123", stored))
        self.assertFalse(auth.verify_password("autre", stored))
        self.assertNotIn("motdepasse123", stored)

    def test_roles(self):
        admin = {"username": "a", "role": "admin"}
        user = {"username": "u", "role": "user"}
        self.assertTrue(auth.can(admin, "scan"))
        self.assertTrue(auth.can(user, "view"))
        self.assertFalse(auth.can(user, "scan"))
        self.assertFalse(auth.can(None, "view"))


class ScanParserTests(unittest.TestCase):
    def test_parse_ip_addr(self):
        output = "2: eth0    inet 192.168.1.50/24 brd 192.168.1.255 scope global eth0\n"
        self.assertEqual(parse_ip_addr(output), [("192.168.1.50", 24)])

    def test_parse_ipconfig_masks(self):
        output = (
            "   Adresse IPv4. . . . . . . . . . . : 192.168.1.50\n"
            "   Masque de sous-réseau. . . . . . : 255.255.255.0\n"
        )
        self.assertEqual(parse_ipconfig_masks(output), [("192.168.1.50", 24)])

    def test_vendor(self):
        self.assertEqual(vendor_of("b8:27:eb:11:22:33"), "Raspberry Pi")
        self.assertEqual(vendor_of("00:11:22:33:44:55"), "")

    def test_scan_changes(self):
        previous = {"devices": [{"ip": "192.168.1.10", "mac": "aa:aa:aa:aa:aa:aa",
                                 "hostname": "pc1", "vendor": ""}]}
        current = {"devices": [{"ip": "192.168.1.77", "mac": "bb:bb:bb:bb:bb:bb",
                                "hostname": "", "vendor": "Apple"}]}
        kinds = [e["kind"] for e in scan_changes(previous, current)]
        self.assertEqual(sorted(kinds), ["appareil_disparu", "nouvel_appareil"])


class IdentifyTests(unittest.TestCase):
    def test_parse_nbtstat(self):
        output = "    DESKTOP-AHMED  <00>  UNIQUE      Registered\n"
        self.assertEqual(parse_nbtstat(output), "DESKTOP-AHMED")

    def test_parse_ttl_and_os(self):
        self.assertEqual(parse_ttl("Reply from 192.168.1.10: bytes=32 TTL=128"), 128)
        self.assertIn("Windows", os_guess(128, []))
        self.assertIn("Linux", os_guess(64, []))

    def test_extract_title(self):
        self.assertEqual(extract_title("<title> Routeur  Maison </title>"), "Routeur Maison")

    def test_public_ip_refused(self):
        self.assertIn("error", identify("8.8.8.8"))
        self.assertIn("error", identify("pas-une-ip"))


class EnterpriseTests(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(classify([{"port": 9100}]), "Imprimante")
        self.assertEqual(classify([{"port": 554}]), "Caméra IP")
        self.assertEqual(classify([{"port": 5060}]), "Téléphonie VoIP")
        self.assertEqual(
            classify([{"port": 88}, {"port": 389}]), "Serveur Active Directory"
        )
        self.assertEqual(
            classify([], gateway="192.168.1.1", ip="192.168.1.1"),
            "Routeur / passerelle",
        )

    def test_snmp_request_shape(self):
        packet = build_get_request("public", [(1, 3, 6, 1, 2, 1, 1, 5, 0)], 42)
        self.assertEqual(packet[0], 0x30)
        self.assertIn(b"public", packet)
        self.assertEqual(parse_response(b"garbage"), {})

    def test_machines_storage(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "test.db")
            snapshot = healthy_snapshot()
            storage.save_machine(snapshot, audit(snapshot))
            machines = storage.machines()
            storage.close()
        self.assertEqual(len(machines), 1)
        self.assertEqual(machines[0]["hostname"], "SRV-TEST")


class CleanNetworkTests(unittest.TestCase):
    def test_clean_local_ips(self):
        ips = ["169.254.43.238", "192.168.56.1", "192.168.1.236", "192.168.10.1"]
        self.assertEqual(
            clean_local_ips(ips, "192.168.1.1"),
            ["192.168.1.236", "192.168.10.1", "192.168.56.1"],
        )

    def test_randomized_mac_mobile(self):
        self.assertTrue(is_randomized_mac("02:11:22:33:44:55"))
        self.assertFalse(is_randomized_mac("3c:15:c2:11:22:33"))
        self.assertEqual(
            classify([], mac="02:11:22:33:44:55"),
            "Mobile probable (MAC aléatoire)",
        )

    def test_ephemeral_ports_ignored_in_changes(self):
        previous = healthy_snapshot()
        current = healthy_snapshot()
        previous["ports"] = [{"protocol": "udp", "address": "0.0.0.0", "port": 62492}]
        current["ports"] = []
        self.assertEqual(detect_changes(previous, current), [])


class ChooseNetworkTests(unittest.TestCase):
    def test_gateway_subnet_wins_over_vmware(self):
        candidates = [("192.168.56.1", 24), ("192.168.10.1", 24), ("192.168.1.236", 24)]
        network, own = choose_network(candidates, "192.168.1.1")
        self.assertEqual(str(network), "192.168.1.0/24")
        self.assertEqual(own, "192.168.1.236")


class DiscoveryTests(unittest.TestCase):
    def test_parse_ssdp(self):
        data = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/root.xml\r\nSERVER: Linux UPnP\r\n\r\n"
        entry = parse_ssdp_response(data, "192.168.1.1")
        self.assertEqual(entry["location"], "http://192.168.1.1:1900/root.xml")

    def test_parse_upnp(self):
        xml = "<root><device><friendlyName>Routeur Maison</friendlyName><manufacturer>TP-Link</manufacturer><modelName>Archer</modelName></device></root>"
        info = parse_upnp_description(xml)
        self.assertEqual(info["friendly_name"], "Routeur Maison")
        self.assertEqual(info["manufacturer"], "TP-Link")


class NetdiagTests(unittest.TestCase):
    def test_parse_netsh(self):
        output = """
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Maison
    Radio type             : 802.11ac
    Channel                : 36
    Receive rate (Mbps)    : 433.3
    Transmit rate (Mbps)   : 433.3
    Signal                 : 82%
"""
        wifi = parse_netsh_wlan(output)
        self.assertTrue(wifi["connected"])
        self.assertEqual(wifi["ssid"], "Maison")
        self.assertEqual(wifi["signal_percent"], 82)
        self.assertEqual(wifi["channel"], 36)

    def test_diagnose_weak_signal_and_loss(self):
        problems = diagnose(
            {"connected": True, "signal_percent": 30},
            {"loss_percent": 20, "avg_ms": 80},
            {"loss_percent": 0, "avg_ms": 20},
            50.0, 10.0,
        )
        titles = [p["title"] for p in problems]
        self.assertTrue(any("Signal" in title for title in titles))
        self.assertTrue(any(p["fix"] == "restart_adapter" for p in problems))

    def test_diagnose_healthy(self):
        problems = diagnose(
            {"connected": True, "signal_percent": 90},
            {"loss_percent": 0, "avg_ms": 2},
            {"loss_percent": 0, "avg_ms": 15},
            100.0, 20.0,
        )
        self.assertEqual(problems[0]["level"], "ok")


class RegressionTests(unittest.TestCase):
    def test_parse_ss_udp(self):
        output = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port\n"
            "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"
            "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*\n"
        )
        ports = parse_ss(output)
        self.assertEqual([(p["protocol"], p["port"]) for p in ports],
                         [("udp", 53), ("tcp", 22)])

    def test_choose_network_invalid_candidates(self):
        self.assertIsNone(choose_network([("pas-une-ip", 24), ("192.168.1.5", 99)]))

    def test_machines_corrupt_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "test.db")
            storage._conn.execute(
                "INSERT INTO machines (hostname, last_seen, score, payload)"
                " VALUES ('X', '2026-12-31', 50, 'pas du json')"
            )
            storage._conn.commit()
            machines = storage.machines()
            storage.close()
        self.assertEqual(machines[0]["alerts"], 0)

    def test_create_first_user_only_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "test.db")
            self.assertTrue(storage.create_first_user("a", "hash", "2026-12-31"))
            self.assertFalse(storage.create_first_user("b", "hash", "2026-12-31"))
            storage.close()


class PresenceTests(unittest.TestCase):
    def _storage(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        storage = Storage(Path(tmp.name) / "test.db")
        self.addCleanup(storage.close)
        return storage

    def test_presence_upsert_and_offline_transition(self):
        storage = self._storage()
        phone = {"ip": "192.168.1.50", "mac": "aa:bb:cc:dd:ee:01",
                 "hostname": "phone", "vendor": "Samsung",
                 "type": "Mobile / tablette"}
        pc = {"ip": "192.168.1.51", "mac": None, "hostname": "pc",
              "vendor": "", "type": "Poste / serveur Windows"}
        storage.update_presence([phone, pc], "2026-12-31T10:00:00+01:00")
        rows = {row["key"]: row for row in storage.presence()}
        self.assertTrue(rows["aa:bb:cc:dd:ee:01"]["online"])
        self.assertTrue(rows["192.168.1.51"]["online"])
        self.assertEqual(rows["aa:bb:cc:dd:ee:01"]["seen_count"], 1)

        moved = dict(phone, ip="192.168.1.60", hostname="")
        storage.update_presence([moved], "2026-12-31T11:00:00+01:00")
        rows = {row["key"]: row for row in storage.presence()}
        self.assertEqual(rows["aa:bb:cc:dd:ee:01"]["ip"], "192.168.1.60")
        self.assertEqual(rows["aa:bb:cc:dd:ee:01"]["hostname"], "phone")
        self.assertEqual(rows["aa:bb:cc:dd:ee:01"]["seen_count"], 2)
        self.assertEqual(rows["aa:bb:cc:dd:ee:01"]["first_seen"],
                         "2026-12-31T10:00:00+01:00")
        self.assertFalse(rows["192.168.1.51"]["online"])
        self.assertEqual(rows["192.168.1.51"]["last_seen"],
                         "2026-12-31T10:00:00+01:00")

    def test_touch_presence_flips_state(self):
        storage = self._storage()
        storage.update_presence(
            [{"ip": "192.168.1.50", "mac": "aa:bb:cc:dd:ee:02",
              "hostname": "", "vendor": "", "type": ""}],
            "2026-12-31T10:00:00+01:00",
        )
        storage.touch_presence({"aa:bb:cc:dd:ee:02": False},
                               "2026-12-31T10:05:00+01:00")
        row = storage.presence()[0]
        self.assertFalse(row["online"])
        self.assertEqual(row["last_seen"], "2026-12-31T10:00:00+01:00")
        storage.touch_presence({"aa:bb:cc:dd:ee:02": True},
                               "2026-12-31T10:06:00+01:00")
        row = storage.presence()[0]
        self.assertTrue(row["online"])
        self.assertEqual(row["last_seen"], "2026-12-31T10:06:00+01:00")
        self.assertEqual(row["last_online_at"], "2026-12-31T10:06:00+01:00")

    def test_relative_fr(self):
        from datetime import datetime, timezone

        now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(relative_fr("2026-12-31T11:59:40+00:00", now),
                         "à l'instant")
        self.assertEqual(relative_fr("2026-12-31T11:45:00+00:00", now),
                         "il y a 15 min")
        self.assertEqual(relative_fr("2026-12-31T09:30:00+00:00", now),
                         "il y a 2 h 30")
        self.assertEqual(relative_fr("2026-12-29T12:00:00+00:00", now),
                         "il y a 2 j")
        self.assertEqual(relative_fr(None, now), "—")
        self.assertEqual(relative_fr("nimporte", now), "—")

    def test_parse_established_public_only(self):
        ss = (
            "ESTAB 0 0 192.168.1.5:51000 142.250.74.14:443\n"
            "ESTAB 0 0 192.168.1.5:51001 192.168.1.1:80\n"
            "LISTEN 0 4096 0.0.0.0:8765 0.0.0.0:*\n"
        )
        self.assertEqual(parse_established_ss(ss),
                         [{"ip": "142.250.74.14", "port": 443}])
        netstat = (
            "  TCP    192.168.1.5:51000    142.250.74.14:443    ESTABLISHED    1234\n"
            "  TCP    192.168.1.5:51001    192.168.1.1:80       ESTABLISHED    1234\n"
            "  TCP    0.0.0.0:8765           0.0.0.0:0            LISTENING      1234\n"
        )
        self.assertEqual(parse_established_netstat(netstat),
                         [{"ip": "142.250.74.14", "port": 443}])


class SecurityTests(unittest.TestCase):
    def test_sql_injection_literal(self):
        import tempfile
        from pathlib import Path as P
        with tempfile.TemporaryDirectory() as tmp:
            store = Storage(P(tmp) / "t.db")
            payload = "' OR 1=1 --"
            self.assertTrue(store.create_first_user(payload, "hash", "2026-01-01"))
            self.assertIsNone(store.get_user("' OR 1=1 --' AND '1'='2"))
            self.assertIsNotNone(store.get_user(payload))
            store.create_user('"; DROP TABLE users;--', "hash", "user", "2026-01-01")
            self.assertEqual(store.user_count(), 2)
            self.assertEqual(len(store.list_users()), 2)
            store.close()

    def test_xss_escaped_in_report_and_presence_cleaned(self):
        from infrapilot.security import clean_text
        snapshot = healthy_snapshot()
        snapshot["hostname"] = "<script>alert(1)</script>"
        result = audit(snapshot)
        html = render_report(snapshot, result)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertEqual(clean_text("a\nb\x00c" + "x" * 200, 10), "abcxxxxxxx")

    def test_validation(self):
        from infrapilot.security import valid_password, valid_username
        self.assertTrue(valid_username("ahmed-1"))
        self.assertFalse(valid_username("' OR 1=1 --"))
        self.assertFalse(valid_username("<script>"))
        self.assertFalse(valid_username("a"))
        self.assertTrue(valid_password("12345678"))
        self.assertFalse(valid_password("short"))
        self.assertFalse(valid_password("x" * 129))

    def test_agent_sanitize(self):
        from infrapilot.security import sanitize_agent
        cleaned = sanitize_agent(
            {"hostname": "<img onerror=alert(1)>\nPC", "generated_at": "2026-01-01T00:00:00",
             "cpu": {"percent": "<script>"}, "memory": {"percent": 999},
             "network": {"local_ips": ["192.168.1.4"] * 20}},
            {"score": "90<script>", "alerts": [{"severity": "x", "title": "y" * 500}] * 100},
        )
        self.assertIsNotNone(cleaned)
        snapshot, result = cleaned
        self.assertNotIn("\n", snapshot["hostname"])
        self.assertIsNone(snapshot["cpu"]["percent"])
        self.assertEqual(snapshot["memory"]["percent"], 100)
        self.assertEqual(len(snapshot["network"]["local_ips"]), 8)
        self.assertEqual(result["score"], 0)
        self.assertEqual(len(result["alerts"]), 50)
        self.assertIsNone(sanitize_agent({"hostname": "x"}, {}))
        self.assertIsNone(sanitize_agent("x", {}))

    def test_malware_indicators(self):
        from infrapilot.security import parse_hosts, suspicious_listening, suspicious_process
        self.assertIsNotNone(suspicious_process("xmrig.exe", "C:\\x\\xmrig.exe"))
        self.assertIsNotNone(suspicious_process("svchost.exe", "C:\\Users\\a\\AppData\\Local\\Temp\\svchost.exe", 90))
        self.assertIsNone(suspicious_process("chrome.exe", "C:\\Program Files\\Google\\chrome.exe", 10))
        findings = suspicious_listening([{"port": 4444}, {"port": 443}])
        self.assertEqual(len(findings), 1)
        hosts = parse_hosts("1.2.3.4 www.google.com\n127.0.0.1 localhost\n")
        self.assertEqual(len(hosts), 1)
        self.assertEqual(parse_hosts("127.0.0.1 localhost\n"), [])


class SecurityRound2Tests(unittest.TestCase):
    def test_lan_ip_rfc1918_only(self):
        from infrapilot.security import is_lan_ip
        for ip in ("10.0.0.1", "172.16.5.4", "172.31.255.1", "192.168.1.1"):
            self.assertTrue(is_lan_ip(ip), ip)
        for ip in ("169.254.169.254", "240.0.0.1", "8.8.8.8", "127.0.0.1",
                   "172.32.0.1", "100.64.0.1", "evil.example", "", None):
            self.assertFalse(is_lan_ip(ip), ip)
        self.assertIsNotNone(identify("169.254.169.254")["error"])
        self.assertIsNotNone(identify("8.8.8.8")["error"])

    def test_redirect_not_followed(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from infrapilot.security import fetch_limited

        class Redirect(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(Exception):
                fetch_limited(f"http://127.0.0.1:{server.server_address[1]}/", 1024, 2)
        finally:
            server.shutdown()

    def test_password_iterations_and_dummy(self):
        self.assertGreaterEqual(auth.ITERATIONS, 600_000)
        stored = auth.hash_password("password123")
        self.assertIn("$600000$", stored)
        self.assertTrue(auth.verify_password("password123", stored))
        self.assertFalse(auth.verify_password("wrong", auth.DUMMY_HASH))
        self.assertFalse(auth.verify_password("x", "pbkdf2$999999999$00$00"))
        old = "pbkdf2$200000$" + "11" * 16 + "$" + "22" * 32
        self.assertFalse(auth.verify_password("password123", old))

    def test_live_server_hardening(self):
        import json
        import threading
        import time
        import urllib.error
        import urllib.request
        from infrapilot.server import InfraPilotServer

        with tempfile.TemporaryDirectory() as tmp:
            store = Storage(Path(tmp) / "t.db")
            server = InfraPilotServer(("127.0.0.1", 0), [], store,
                                      public_ip=False,
                                      agent_token="a" * 32)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{server.server_address[1]}"

            def req(path, method="GET", data=None, headers=None, raw=None):
                head = {"X-InfraPilot": "1", **(headers or {})}
                body = raw
                if data is not None:
                    body = json.dumps(data).encode()
                    head["Content-Type"] = "application/json"
                request = urllib.request.Request(base + path, data=body,
                                                 method=method, headers=head)
                try:
                    with urllib.request.urlopen(request, timeout=10) as resp:
                        return resp.status, dict(resp.headers), resp.read().decode()
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code, dict(exc.headers), exc.read().decode()

            try:
                status, headers, body = req("/")
                self.assertEqual(status, 200)
                self.assertNotIn("Server", headers)
                self.assertNotIn("Date", headers)
                csp = headers["Content-Security-Policy"]
                self.assertIn("script-src 'nonce-", csp)
                self.assertNotIn("unsafe-inline'; img-src", csp.split("style-src")[0])
                nonce = csp.split("nonce-")[1].split("'")[0]
                self.assertIn(f'nonce="{nonce}"', body)
                self.assertEqual(req("/../config.json")[0], 404)
                self.assertEqual(req("/", method="TRACE")[0], 405)
                self.assertEqual(req("/api/setup", "POST",
                                     {"username": "admin1",
                                      "password": "password123"},
                                     {"X-InfraPilot": "0"})[0], 403)
                self.assertEqual(req("/api/setup", "POST",
                                     {"username": "admin1",
                                      "password": "password123"},
                                     {"X-InfraPilot": "1"})[0], 200)
                start = time.monotonic()
                self.assertEqual(req("/api/login", "POST",
                                     {"username": "nosuch",
                                      "password": "wrongpass"})[0], 401)
                unknown = time.monotonic() - start
                start = time.monotonic()
                self.assertEqual(req("/api/login", "POST",
                                     {"username": "admin1",
                                      "password": "wrongpass"})[0], 401)
                known = time.monotonic() - start
                self.assertGreater(unknown, known * 0.25)
                codes = [req("/api/agent/report", "POST", {},
                             {"Authorization": f"Bearer wrong{i}"})[0]
                         for i in range(12)]
                self.assertEqual(codes[-1], 429)
                self.assertEqual(req("/api/login", "POST", raw=b"x" * 20000,
                                     headers={"Content-Type": "application/json"})[0],
                                 413)
                status, headers, _ = req("/api/login", "POST",
                                         {"username": "admin1",
                                          "password": "password123"})
                cookie = headers["Set-Cookie"].split(";")[0]
                self.assertIn("HttpOnly", headers["Set-Cookie"])
                self.assertIn("SameSite=Lax", headers["Set-Cookie"])
                server.heavy_lock.acquire()
                try:
                    self.assertEqual(req("/api/scan", "POST", {},
                                         {"Cookie": cookie,
                                          "X-InfraPilot": "1"})[0], 409)
                finally:
                    server.heavy_lock.release()
                self.assertEqual(req("/api/logout", "POST", {},
                                     {"Cookie": cookie,
                                      "X-InfraPilot": "1"})[0], 200)
                self.assertIn('"user": null',
                              req("/api/me", headers={"Cookie": cookie})[2])
            finally:
                server.shutdown()
                store.close()
