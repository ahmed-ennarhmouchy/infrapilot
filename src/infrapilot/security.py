from __future__ import annotations

import ipaddress
import math
import time
import json
import os
import platform
import ssl
import subprocess
import urllib.parse
import urllib.request
import re
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,32}$")
CONTROL_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
KNOWN_BAD_NAMES = {
    "xmrig", "xmrig.exe", "minerd", "cpuminer", "kdevtmpfsi", "kinsing",
    "mimikatz", "mimikatz.exe", "cobaltstrike", "beacon.exe", "njrat",
    "darkcomet", "quasar", "asyncrat", "remcos", "agenttesla", "formbook",
    "redline", "lumma", "vidar", "raccoon", "crypter", "keylogger",
}
SUSPICIOUS_PORTS = {
    4444: "Metasploit", 5555: "backdoor", 6666: "IRC/backdoor",
    6667: "IRC", 12345: "NetBus", 27374: "SubSeven", 31337: "Back Orifice",
    1234: "backdoor", 9999: "backdoor", 1080: "proxy SOCKS",
    9050: "Tor SOCKS", 3333: "minage", 7777: "backdoor", 8888: "backdoor",
}
SUSPICIOUS_PATH_MARKERS = (
    "\\temp\\", "/tmp/", "\\appdata\\local\\temp", "\\downloads\\",
    "/dev/shm/", "\\users\\public\\", "\\programdata\\",
)
SCRIPT_EXTENSIONS = (".bat", ".cmd", ".vbs", ".js", ".jse", ".ps1", ".scr", ".hta", ".wsf")
PROTECTED_DOMAINS = (
    "google.", "microsoft.", "windowsupdate.", "apple.", "amazon.",
    "facebook.", "paypal.", "bank", "banque", "office.com", "live.com",
)


def clean_text(value: object, limit: int = 120) -> str:
    if limit < 0:
        limit = 0
    raw = value if isinstance(value, str) else str(value or "")
    text = CONTROL_RE.sub("", raw[:10000])
    for char in '<>"\'`':
        text = text.replace(char, "")
    return re.sub(r"\s+", " ", text).strip()[:limit]


def valid_username(value: object) -> bool:
    return bool(USERNAME_RE.match(str(value or "")))


LAN_NETWORKS = tuple(ipaddress.IPv4Network(net) for net in
                     ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def is_lan_ip(value: object) -> bool:
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except ValueError:
        return False
    return any(address in net for net in LAN_NETWORKS)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_limited(url: str, limit: int = 65536, timeout: float = 2,
                  context: ssl.SSLContext | None = None) -> tuple[bytes, object]:
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("scheme")
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.HTTPSHandler(context=context)
    ) if context else urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "InfraPilot"})
    deadline = time.monotonic() + timeout
    with opener.open(request, timeout=timeout) as response:
        chunks = []
        total = 0
        while total < limit:
            if time.monotonic() > deadline:
                raise TimeoutError("delai depasse")
            chunk = response.read1(min(8192, limit - total)) \
                if hasattr(response, "read1") else \
                response.read(min(8192, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), response.headers


def valid_password(value: object) -> bool:
    return isinstance(value, str) and 8 <= len(value) <= 128


def _number(value: object, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return max(low, min(high, number))


def sanitize_agent(snapshot: object, audit_result: object) -> tuple[dict, dict] | None:
    if not isinstance(snapshot, dict) or not isinstance(audit_result, dict):
        return None
    hostname = clean_text(snapshot.get("hostname"), 64)
    generated = clean_text(snapshot.get("generated_at"), 40)
    if not hostname or not generated:
        return None
    try:
        datetime.fromisoformat(generated)
    except ValueError:
        return None
    os_info = snapshot.get("os") if isinstance(snapshot.get("os"), dict) else {}
    cpu = snapshot.get("cpu") if isinstance(snapshot.get("cpu"), dict) else {}
    memory = snapshot.get("memory") if isinstance(snapshot.get("memory"), dict) else {}
    network = snapshot.get("network") if isinstance(snapshot.get("network"), dict) else {}
    ips = network.get("local_ips") if isinstance(network.get("local_ips"), list) else []
    alerts = audit_result.get("alerts") if isinstance(audit_result.get("alerts"), list) else []
    clean_snapshot = {
        "hostname": hostname,
        "generated_at": generated,
        "os": {
            "system": clean_text(os_info.get("system"), 40),
            "release": clean_text(os_info.get("release"), 40),
        },
        "cpu": {"percent": _number(cpu.get("percent"), 0, 100)},
        "memory": {"percent": _number(memory.get("percent"), 0, 100)},
        "network": {
            "local_ips": [clean_text(ip, 45) for ip in ips[:8]
                          if is_lan_ip(ip)],
        },
    }
    clean_audit = {
        "score": int(_number(audit_result.get("score"), 0, 100) or 0),
        "alerts": [
            {
                "severity": clean_text(a.get("severity"), 16),
                "title": clean_text(a.get("title"), 160),
            }
            for a in alerts[:50] if isinstance(a, dict)
        ],
    }
    return clean_snapshot, clean_audit


def suspicious_process(name: str, exe: str, cpu_percent: float | None = None) -> str | None:
    lowered = clean_text(name, 80).lower()
    path = clean_text(exe, 260).lower()
    if lowered in KNOWN_BAD_NAMES or lowered.removesuffix(".exe") in KNOWN_BAD_NAMES:
        return "nom connu malveillant"
    if any(marker in path for marker in SUSPICIOUS_PATH_MARKERS):
        if lowered.endswith(SCRIPT_EXTENSIONS):
            return "script en zone temporaire"
        if cpu_percent is not None and cpu_percent >= 50:
            return "zone temporaire + CPU élevé"
        return "exécutable en zone temporaire"
    if lowered.endswith(SCRIPT_EXTENSIONS) and "appdata" in path:
        return "script AppData"
    return None


def suspicious_listening(ports: list[dict]) -> list[dict]:
    findings = []
    for entry in ports or []:
        port = entry.get("port")
        if port in SUSPICIOUS_PORTS:
            findings.append({
                "level": "warning",
                "title": f"Port {port} en écoute",
                "detail": SUSPICIOUS_PORTS[port],
            })
    return findings


def parse_hosts(text: str) -> list[dict]:
    findings = []
    for line in (text or "").splitlines():
        stripped = line.split("#", 1)[0].strip()
        parts = stripped.split()
        if len(parts) < 2:
            continue
        address, names = parts[0], parts[1:]
        if address in ("127.0.0.1", "::1", "0.0.0.0", "255.255.255.255"):
            continue
        for name in names:
            lowered = name.lower()
            if any(marker in lowered for marker in PROTECTED_DOMAINS):
                findings.append({
                    "level": "critical",
                    "title": "Fichier hosts modifié",
                    "detail": f"{clean_text(name, 80)} → {clean_text(address, 45)}",
                })
    return findings


def autorun_finding(name: object, value: object) -> dict | None:
    if isinstance(value, (list, tuple)):
        text = " ".join(str(item) for item in value)
    elif isinstance(value, bytes):
        text = value.decode("utf-8", "ignore")
    else:
        text = "" if value is None else str(value)
    if not text.strip():
        return None
    expanded = os.path.expandvars(text)
    lowered = expanded.lower()
    markers = SUSPICIOUS_PATH_MARKERS + (
        "%temp%", "%programdata%", "%public%", "\\tmp\\", "\\dev\\shm\\",
    )
    script_pattern = r"\.(?:" + "|".join(
        extension.lstrip(".") for extension in SCRIPT_EXTENSIONS
    ) + r")(?=[\"'\s]|$)"
    if any(marker in lowered for marker in markers) or re.search(
        script_pattern, lowered
    ):
        return {
            "level": "warning",
            "title": "Démarrage automatique suspect",
            "detail": f"{clean_text(name, 60)} : {clean_text(expanded, 160)}",
        }
    return None


def _startup_suspicious_path(raw: str) -> bool:
    normalized = raw.lower().replace("/", "\\")
    startup_marker = "\\start menu\\programs\\startup"
    markers = SUSPICIOUS_PATH_MARKERS + ("\\tmp\\", "\\dev\\shm\\")
    if startup_marker in normalized:
        before, after = normalized.split(startup_marker, 1)
        after = after.strip("\\")
        after_dir = after.rsplit("\\", 1)[0] if "\\" in after else ""
        if after_dir and any(
            marker in f"\\{after_dir}\\" for marker in markers
        ):
            return True
        return any(
            marker in before
            for marker in markers
            if marker != "\\programdata\\"
        )
    return any(marker in normalized for marker in markers)


def startup_findings(paths) -> list[dict]:
    if isinstance(paths, (str, Path)):
        paths = [paths]
    findings = []
    for entry in paths or []:
        raw = str(entry)
        path = PureWindowsPath(raw) if "\\" in raw else Path(raw)
        name = path.name
        suffix = path.suffix.lower()
        if suffix in SCRIPT_EXTENSIONS:
            findings.append({
                "level": "warning",
                "title": "Script au démarrage",
                "detail": clean_text(name, 80),
            })
        elif suffix in (".exe", ".dll") and (
            _startup_suspicious_path(raw)
            or re.search(
                r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt|zip)\.(?:exe|dll)$",
                name.lower(),
            )
        ):
            findings.append({
                "level": "warning",
                "title": "Exécutable au démarrage suspect",
                "detail": clean_text(name, 80),
            })
    return findings


def parse_cim_processes(json_text: str) -> list[dict]:
    try:
        data = json.loads(json_text)
    except (TypeError, ValueError):
        return []
    items = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    processes = []
    for item in items:
        if not isinstance(item, dict):
            continue
        lowered = {str(key).lower(): value for key, value in item.items()}
        name = lowered.get("name") or ""
        exe = lowered.get("executablepath") or lowered.get("exe") or ""
        if not name and not exe:
            continue
        processes.append({
            "name": str(name),
            "exe": str(exe),
            "cpu_percent": None,
        })
    return processes


def _processes_windows_cim() -> list[dict]:
    try:
        result = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_Process | Select-Object "
                "Name,ExecutablePath | ConvertTo-Json -Compress",
            ],
            capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    raw = result.stdout or b""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", "ignore")
    return parse_cim_processes(text)


def _processes() -> list[dict]:
    processes = []
    try:
        import psutil
    except ImportError:
        psutil = None
    if psutil is not None:
        for proc in psutil.process_iter(["name", "exe", "cpu_percent"]):
            try:
                info = proc.info
                processes.append({
                    "name": info.get("name") or "",
                    "exe": info.get("exe") or "",
                    "cpu_percent": info.get("cpu_percent"),
                })
            except Exception:
                continue
        return processes
    if platform.system() == "Windows":
        return _processes_windows_cim()
    proc_root = Path("/proc")
    if proc_root.exists():
        for entry in proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            try:
                name = (entry / "comm").read_text(errors="ignore").strip()
                exe = os.readlink(entry / "exe")
            except OSError:
                continue
            processes.append({"name": name, "exe": exe, "cpu_percent": None})
    return processes


def _autoruns_windows() -> list[dict]:
    findings = []
    try:
        import winreg
    except ImportError:
        winreg = None
    if winreg is not None:
        keys = []
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for prefix in (
                r"Software\Microsoft\Windows\CurrentVersion",
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion",
            ):
                for name in ("Run", "RunOnce"):
                    keys.append((hive, prefix + "\\" + name))
        for hive, subkey in keys:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    index = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, index)
                        except OSError:
                            break
                        index += 1
                        finding = autorun_finding(name, value)
                        if finding:
                            findings.append(finding)
            except OSError:
                continue
    startup_paths = []
    for variable in ("APPDATA", "PROGRAMDATA"):
        base = os.environ.get(variable, "")
        if not base:
            continue
        startup = Path(base) / "Microsoft/Windows/Start Menu/Programs/Startup"
        try:
            if startup.exists():
                startup_paths.extend(startup.iterdir())
        except OSError:
            continue
    findings.extend(startup_findings(startup_paths))
    return findings


def _autoruns_linux() -> list[dict]:
    findings = []
    if Path("/etc/ld.so.preload").exists():
        content = ""
        try:
            content = Path("/etc/ld.so.preload").read_text(errors="ignore").strip()
        except OSError:
            pass
        if content:
            findings.append({
                "level": "critical",
                "title": "ld.so.preload présent",
                "detail": clean_text(content, 160),
            })
    home = Path.home()
    for folder in (home / ".config/systemd/user", home / ".config/autostart"):
        if not folder.exists():
            continue
        for entry in folder.iterdir():
            try:
                text = entry.read_text(errors="ignore").lower()
            except OSError:
                continue
            if any(m in text for m in ("/tmp/", "/dev/shm/", "curl ", "wget ")):
                findings.append({
                    "level": "warning",
                    "title": "Démarrage automatique suspect",
                    "detail": clean_text(entry.name, 80),
                })
    for cron in (Path("/etc/crontab"), home / ".crontab"):
        try:
            text = cron.read_text(errors="ignore").lower()
        except OSError:
            continue
        if any(m in text for m in ("/tmp/", "/dev/shm/", "curl ", "wget ", "xmrig")):
            findings.append({
                "level": "warning",
                "title": "Cron suspect",
                "detail": str(cron),
            })
    return findings


def hosts_path() -> Path:
    if platform.system() == "Windows":
        root = (
            os.environ.get("SystemRoot")
            or os.environ.get("WINDIR")
            or r"C:\Windows"
        )
        return Path(root) / "System32/drivers/etc/hosts"
    return Path("/etc/hosts")


def security_scan(ports: list[dict] | None = None) -> dict:
    findings: list[dict] = []
    for proc in _processes():
        reason = suspicious_process(proc["name"], proc["exe"], proc.get("cpu_percent"))
        if reason:
            findings.append({
                "level": "critical" if "connu" in reason else "warning",
                "title": clean_text(proc["name"], 80) or "Processus",
                "detail": f"{reason} · {clean_text(proc['exe'], 160)}",
            })
    findings.extend(suspicious_listening(ports or []))
    if platform.system() == "Windows":
        findings.extend(_autoruns_windows())
    else:
        findings.extend(_autoruns_linux())
    hosts = hosts_path()
    try:
        findings.extend(parse_hosts(hosts.read_text(errors="ignore")))
    except OSError:
        pass
    critical = sum(1 for f in findings if f["level"] == "critical")
    warning = sum(1 for f in findings if f["level"] == "warning")
    score = max(0, 100 - critical * 25 - warning * 8)
    return {
        "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "score": score,
        "label": "Indicateurs, pas un antivirus",
        "critical": critical,
        "warning": warning,
        "findings": findings[:100],
    }
