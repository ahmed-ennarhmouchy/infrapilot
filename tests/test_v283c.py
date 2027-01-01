import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import agent, cli, identify, netdiag
from infrapilot.cli import _agent_token, _print_scan, _print_summary, load_config
from infrapilot.netdiag import (
    _powershell_exe,
    _valid_adapter_name,
    _valid_connection_name,
    parse_netsh_wlan,
)

ROOT = Path(__file__).resolve().parents[1]


class AdapterConnectionValidationTests(unittest.TestCase):
    def test_adapter_names(self):
        for good in ("Wi-Fi", "Ethernet 2", "Connexion réseau sans fil",
                     "Local Area Connection* 1", "Wi-Fi_5G"):
            self.assertTrue(_valid_adapter_name(good), good)
        for bad in ("Wi-Fi; evil", "Wi-Fi$evil", "Wi-Fi`evil", "Wi-Fi'evil",
                    'Wi-Fi"evil', "Wi-Fi\nevil", "Wi-Fi|evil", "", " Wi-Fi",
                    "Wi-Fi ", "-Wi-Fi", "a" * 65, None, 42):
            self.assertFalse(_valid_adapter_name(bad), repr(bad))

    def test_connection_names(self):
        for good in ("Wired connection 1", "Maison 5G", "Freebox-1234",
                     "Café WiFi", "Livebox+5G"):
            self.assertTrue(_valid_connection_name(good), good)
        for bad in ("Maison; evil", "Maison$evil", "Maison`evil",
                    "Maison'evil", "Maison\nevil", "Maison|evil", "",
                    "a" * 129, None):
            self.assertFalse(_valid_connection_name(bad), repr(bad))

    def test_windows_restart_rejects_bad_adapter(self):
        with mock.patch.object(netdiag.platform, "system",
                               return_value="Windows"), \
                mock.patch.object(netdiag, "wifi_info",
                                  return_value={"adapter": "Wi-Fi; evil"}), \
                mock.patch.object(netdiag, "_run") as run:
            result = netdiag.apply_fix("restart_adapter")
        self.assertFalse(result["ok"])
        run.assert_not_called()

    def test_linux_renew_invalid_name_never_elevates(self):
        outputs = [
            (0, "Maison;evil:802-11-wireless\n"),
            (1, "permission denied"),
        ]
        with mock.patch.object(netdiag.shutil, "which",
                               return_value="/usr/bin/nmcli"), \
                mock.patch.object(netdiag, "_run", side_effect=outputs), \
                mock.patch.object(netdiag, "_linux_pkexec") as pkexec:
            result = netdiag._linux_renew_ip("renew_ip")
        self.assertFalse(result["ok"])
        pkexec.assert_not_called()

    def test_linux_restart_two_separate_pkexec_no_shell(self):
        runs = [(1, "permission denied"), (1, "permission denied")]
        elevated = []
        with mock.patch.object(netdiag.shutil, "which",
                               return_value="/usr/bin/nmcli"), \
                mock.patch.object(netdiag, "_run", side_effect=runs), \
                mock.patch.object(
                    netdiag, "_linux_pkexec",
                    side_effect=lambda cmd: elevated.append(cmd) or (0, "")), \
                mock.patch.object(netdiag.time, "sleep"):
            result = netdiag._linux_restart_adapter("restart_adapter")
        self.assertTrue(result["ok"])
        self.assertEqual(elevated, [
            ["nmcli", "radio", "wifi", "off"],
            ["nmcli", "radio", "wifi", "on"],
        ])
        self.assertNotIn("sh", [part for cmd in elevated for part in cmd])

    def test_windows_elevates_only_on_permission_denied(self):
        with mock.patch.object(netdiag, "_run",
                               return_value=(1, "adapter not found")), \
                mock.patch.object(netdiag, "_is_elevated",
                                  return_value=False), \
                mock.patch.object(netdiag,
                                  "_run_elevated_windows") as elevate:
            result = netdiag._windows_fix("renew_ip", ["ipconfig"], "x")
        self.assertFalse(result["ok"])
        elevate.assert_not_called()
        with mock.patch.object(netdiag, "_run",
                               return_value=(1, "Access is denied")), \
                mock.patch.object(netdiag, "_is_elevated",
                                  return_value=False), \
                mock.patch.object(netdiag, "_run_elevated_windows",
                                  return_value=(0, "")) as elevate:
            result = netdiag._windows_fix("renew_ip", ["ipconfig"], "x")
        self.assertTrue(result["ok"])
        elevate.assert_called_once()

    def test_elevated_helper_absolute_powershell(self):
        captured = {}
        with mock.patch.dict(os.environ, {"SystemRoot": r"D:\Windows"}), \
                mock.patch.object(
                    netdiag, "_run",
                    side_effect=lambda cmd, timeout=15:
                    captured.update(cmd=cmd) or (0, "")):
            netdiag._run_elevated_windows("ipconfig /renew")
        exe = r"D:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        self.assertEqual(captured["cmd"][0], exe)
        self.assertIn("Start-Process '" + exe + "'", captured["cmd"][3])
        with mock.patch.dict(os.environ, {"SystemRoot": "evil;path"}):
            self.assertTrue(_powershell_exe().startswith("C:\\Windows\\"))

    def test_wifi_ssid_adapter_cleaned(self):
        wifi = parse_netsh_wlan(
            "Name : Wi-Fi\x1b[31m\nState : connected\n"
            "SSID : Maison\x07'5G\n")
        self.assertNotIn("\x1b", wifi["adapter"])
        self.assertNotIn("\x07", wifi["ssid"])
        self.assertNotIn("'", wifi["ssid"])


class IdentifyHardeningTests(unittest.TestCase):
    def test_cim_env_minimal(self):
        env = {"SystemRoot": r"C:\Windows", "PATH": "p",
               "SECRET_TOKEN_X": "nope", "AWS_SECRET": "nope"}
        with mock.patch.dict(os.environ, env, clear=True):
            built = identify._cim_env("admin", "pw")
        self.assertEqual(built["SystemRoot"], r"C:\Windows")
        self.assertEqual(built["INFRAPILOT_PASS"], "pw")
        self.assertNotIn("SECRET_TOKEN_X", built)
        self.assertNotIn("AWS_SECRET", built)

    def test_ssh_isolation_options_keep_accept_new(self):
        done = mock.Mock(returncode=0, stdout="user1\n")
        with mock.patch.object(identify.shutil, "which",
                               return_value="/usr/bin/ssh"), \
                mock.patch.object(identify.subprocess, "run",
                                  return_value=done) as run:
            result = identify._ssh_logged_user("192.168.1.5", "admin")
        args = run.call_args[0][0]
        self.assertIn("StrictHostKeyChecking=accept-new", args)
        self.assertIn("ProxyCommand=none", args)
        self.assertIn("ProxyJump=none", args)
        self.assertIn("ForwardAgent=no", args)
        self.assertEqual(result["user"], "user1")

    def test_title_banner_server_cleaned(self):
        self.assertNotIn("\x1b", identify.extract_title(
            "<title>Box\x1b[31m admin</title>"))
        with mock.patch.object(
                identify, "fetch_limited",
                return_value=(b"<title>Box\x07</title>",
                              {"Server": "nginx\x1b[31m"})):
            info = identify._http_info("192.168.1.1", [{"port": 80}])
        self.assertNotIn("\x1b", info["server"])
        self.assertNotIn("\x07", info["title"])


class ConfigAndAgentTokenTests(unittest.TestCase):
    def _config(self, tmp, data, mode=0o600):
        path = Path(tmp) / "config.json"
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(json.dumps(data), encoding="utf-8")
        os.chmod(path, mode)
        return path

    def test_config_host_and_name_cleaning(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {"targets": [
                {"name": "Routeur\x1b[31m 'maison'",
                 "host": "192.168.1.1", "port": 80},
                {"name": "NAS", "host": "nas.local", "port": 443},
                {"name": "V6", "host": "::1", "port": 22},
            ]})
            targets, _, _ = load_config(str(path))
        self.assertNotIn("\x1b", targets[0]["name"])
        self.assertNotIn("'", targets[0]["name"])
        self.assertEqual([t["host"] for t in targets],
                         ["192.168.1.1", "nas.local", "::1"])

    def test_config_bad_hosts_rejected(self):
        for host in ("bad host", "a;b", "-evil.com", "http://x.example",
                     "a/b", "a@b", "999.999.999.999", "", "a..b",
                     "host_name!.local"):
            with tempfile.TemporaryDirectory() as tmp:
                path = self._config(
                    tmp, {"targets": [{"host": host, "port": 80}]})
                with self.assertRaises(ValueError, msg=host):
                    load_config(str(path))

    def test_config_recursion_and_decode_graceful(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, b"[" * 10000 + b"]" * 10000)
            with self.assertRaises(ValueError):
                load_config(str(path))
            path = self._config(tmp, b"\xff\xfe{}")
            with self.assertRaises(ValueError):
                load_config(str(path))

    def test_config_warnings_no_token_echo(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(
                tmp, {"agent_token": "s3cr3t-value"}, mode=0o644)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                load_config(str(path))
        text = err.getvalue()
        self.assertIn("agent_token", text)
        self.assertNotIn("s3cr3t-value", text)
        if os.name != "nt":
            self.assertIn("chmod 600", text)

    def test_agent_token_env_and_cli_precedence(self):
        env = {"INFRAPILOT_AGENT_TOKEN": "from-env"}
        self.assertEqual(_agent_token("", env), "from-env")
        self.assertEqual(_agent_token("from-cli", env), "from-cli")
        self.assertEqual(_agent_token("", {}), "")

    def test_agent_main_uses_env_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._config(tmp, {})
            with mock.patch.dict(
                    os.environ, {"INFRAPILOT_AGENT_TOKEN": "env-token"}), \
                    mock.patch.object(cli, "run_agent") as run:
                code = cli.main(["--config", str(path), "agent",
                                 "--server", "http://127.0.0.1:8765"])
        self.assertEqual(code, 0)
        self.assertEqual(run.call_args[0][1], "env-token")

    def test_agent_http_warning(self):
        self.assertTrue(agent._http_warning("http://192.168.1.10:8765"))
        self.assertTrue(agent._http_warning("http://example.com"))
        self.assertEqual(agent._http_warning("https://example.com"), "")
        self.assertEqual(agent._http_warning("http://127.0.0.1:8765"), "")
        self.assertEqual(agent._http_warning("http://localhost:8765"), "")
        self.assertEqual(agent._http_warning("http://[::1]:8765"), "")


class CleanPrintTests(unittest.TestCase):
    def test_summary_cleans_hostname_target_alert(self):
        snapshot = {
            "hostname": "pc\x1b[31m\nFAKE",
            "os": {"system": "Linux", "release": "6"},
            "cpu": {"percent": 10}, "memory": {"percent": 20},
            "network": {"local_ips": ["192.168.1.2"], "public_ip": {},
                        "dns_servers": [], "dns": {"ok": True},
                        "gateway": "192.168.1.1", "devices": []},
            "targets": [{"name": "NAS\x07\nFAKE", "host": "nas.local",
                         "port": 443, "ok": False}],
        }
        result = {"score": 50, "label": "x", "alerts": [
            {"severity": "critical", "title": "Down\x1b[31m",
             "detail": "nas.local", "recommendation": "check"}],
            "recommendations": ["ok"]}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _print_summary(snapshot, result)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertIn("nas.local:443", text)

    def test_scan_print_cleans_hostname_vendor(self):
        payload = {"network": "192.168.1.0/24", "devices": [
            {"ip": "192.168.1.5", "type": "mobile",
             "vendor": "Acme\x1b[31m", "hostname": "phone\nFAKE",
             "ports": [{"port": 22}]}]}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            _print_scan(payload)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertEqual(len(text.strip().splitlines()), 2)

    def test_agent_prints_clean(self):
        out = io.StringIO()
        with mock.patch.object(
                agent, "send_report",
                return_value={"hostname": "pc\x1b[31m", "score": 90}), \
                mock.patch.object(agent.time, "sleep",
                                  side_effect=KeyboardInterrupt), \
                contextlib.redirect_stdout(out):
            with self.assertRaises(KeyboardInterrupt):
                agent.run_agent("http://192.168.1.10:8765", "t", [],
                                allow_http=True)
        text = out.getvalue()
        self.assertNotIn("\x1b", text)
        self.assertIn("http non local", text)


class ScriptHardeningTests(unittest.TestCase):
    def _read(self, name):
        return (ROOT / name).read_bytes().decode("utf-8", "ignore")

    def test_bat_quoted_cd_and_env_elevation(self):
        for name in ("run.bat", "run-https.bat", "make-cert.bat",
                     "install-domain.bat", "remove-domain.bat",
                     "install-autostart.bat"):
            text = self._read(name)
            self.assertIn('cd /d "%~dp0"', text, name)
            self.assertNotIn("cd /d %~dp0", text, name)
        for name in ("install-domain.bat", "remove-domain.bat"):
            text = self._read(name)
            self.assertIn("INFRAPILOT_SELF=%~f0", text)
            self.assertIn("Start-Process $env:INFRAPILOT_SELF", text)
            self.assertNotIn("Start-Process '%~f0'", text)
            self.assertIn(r"System32\WindowsPowerShell\v1.0\powershell.exe",
                          text)

    def test_remove_domain_exact_token(self):
        self.assertIn("-contains 'infrapilot.local'",
                      self._read("remove-domain.bat"))
        self.assertIn('tolower(q[i]) == "infrapilot.local"',
                      self._read("remove-domain.sh"))
        self.assertNotIn("sed -i", self._read("remove-domain.sh"))

    def test_make_cert_refuses_overwrite(self):
        self.assertIn("if exist data\\key.pem goto exists",
                      self._read("make-cert.bat"))
        self.assertIn("fsutil reparsepoint query data",
                      self._read("make-cert.bat"))
        self.assertIn("refus d'ecraser", self._read("make-cert.sh"))

    def test_autostart_sh_rejects_and_quotes(self):
        text = self._read("install-autostart.sh")
        self.assertIn("*%*", text)
        self.assertIn('ExecStart="$DIR/run.sh"', text)


if __name__ == "__main__":
    unittest.main()
