from __future__ import annotations

import getpass
import ipaddress
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import uuid

from .collector import _devices, _interfaces, _local_ips, _run
from .security import clean_text, fetch_limited, is_lan_ip
from .scan import _hostname, _mdns_name, _netbios_name, _open_ports, _ping, vendor_of


def parse_ttl(output: str) -> int | None:
    match = re.search(r"ttl[= ]([0-9]{1,3})", output, re.IGNORECASE)
    return int(match.group(1)) if match else None


def os_guess(ttl: int | None, ports: list[dict]) -> str:
    numbers = {p["port"] for p in ports}
    if 3389 in numbers or (445 in numbers and ttl and ttl > 100):
        return "Windows (probable)"
    if ttl is None:
        return "Non déterminé"
    if ttl <= 64:
        return "Linux / Android / macOS (probable)"
    if ttl <= 128:
        return "Windows (probable)"
    return "Équipement réseau (probable)"


def extract_title(html: str) -> str:
    match = re.search(r"<title[^>]*>([^<]{0,200})</title>", html, re.IGNORECASE)
    return clean_text(match.group(1), 120) if match else ""


def parse_ping_name(output: str, ip: str) -> str:
    match = re.search(
        r"(?:Envoi d'une requête 'ping' sur|Pinging)\s+(\S+)\s+\[" + re.escape(ip) + r"\]",
        output,
    )
    return clean_text(match.group(1), 80) if match else ""


def _own_mac() -> str:
    node = uuid.getnode()
    return ":".join(f"{(node >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))


def _banner(ip: str, port: int) -> str:
    try:
        with socket.create_connection((ip, port), timeout=1.5) as sock:
            sock.settimeout(1.5)
            return clean_text(sock.recv(200).decode(errors="ignore"), 120)
    except OSError:
        return ""


def _http_info(ip: str, ports: list[dict]) -> dict:
    numbers = {p["port"] for p in ports}
    for port, scheme in ((80, "http"), (8080, "http"), (443, "https"), (8443, "https")):
        if port not in numbers:
            continue
        try:
            context = ssl._create_unverified_context() if scheme == "https" else None
            raw, headers = fetch_limited(f"{scheme}://{ip}:{port}/", 8192, 2, context)
            return {
                "url": f"{scheme}://{ip}:{port}/",
                "server": clean_text(headers.get("Server", ""), 120),
                "title": extract_title(raw.decode(errors="ignore")),
            }
        except Exception:
            continue
    return {}


_CIM_ENV_KEYS = (
    "SystemRoot", "WINDIR", "PATH", "PATHEXT", "COMSPEC", "TEMP", "TMP",
    "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData",
    "ProgramFiles", "ProgramFiles(x86)", "CommonProgramFiles",
    "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "OS",
)


def _cim_env(username: str, password: str) -> dict:
    source = {key.upper(): value for key, value in os.environ.items()}
    env = {
        key: source[key.upper()]
        for key in _CIM_ENV_KEYS if key.upper() in source
    }
    env["INFRAPILOT_USER"] = username
    env["INFRAPILOT_PASS"] = password
    return env


def _windows_logged_user(ip: str, username: str, password: str) -> dict:
    script = (
        "$pass = ConvertTo-SecureString $env:INFRAPILOT_PASS -AsPlainText -Force; "
        "$cred = New-Object System.Management.Automation.PSCredential"
        "($env:INFRAPILOT_USER, $pass); "
        f"(Get-CimInstance Win32_ComputerSystem -ComputerName {ip} "
        "-Credential $cred).UserName"
    )
    env = _cim_env(username, password)
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, text=True, timeout=20, check=False, env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return {"user": None, "detail": "Requête CIM impossible"}
    value = clean_text(result.stdout, 120)
    if result.returncode == 0 and value:
        return {"user": value, "detail": "Via CIM/WinRM avec identifiants fournis"}
    return {
        "user": None,
        "detail": "CIM refusé : identifiants, WinRM/DCOM ou pare-feu de la cible",
    }


def _ssh_logged_user(ip: str, username: str) -> dict:
    if not shutil.which("ssh"):
        return {"user": None, "detail": "Client SSH absent"}
    try:
        result = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=4",
             "-o", "StrictHostKeyChecking=accept-new",
             "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
             "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes",
             f"{username}@{ip}", "whoami; who"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return {"user": None, "detail": "Connexion SSH impossible"}
    lines = [clean_text(line, 120) for line in (result.stdout or "").splitlines() if line.strip()]
    if result.returncode == 0 and lines:
        return {"user": lines[0], "detail": clean_text("Via SSH (clé) : " + " | ".join(lines), 240)}
    return {"user": None, "detail": "SSH refusé : clé non autorisée sur la cible"}


def identify(ip: str, username: str = "", password: str = "") -> dict:
    try:
        address = ipaddress.IPv4Address(ip.strip())
    except ValueError:
        return {"error": "Adresse IP invalide"}
    if not is_lan_ip(ip):
        return {"error": "Adresse privée du réseau local requise"}
    ip = str(address)

    is_self = ip in _local_ips(_interfaces())
    reachable = _ping(ip)
    if platform.system() == "Windows":
        ping_output = _run(["ping", "-a", "-n", "1", "-w", "600", ip])
    else:
        ping_output = _run(["ping", "-c", "1", "-W", "1", ip])
    ttl = parse_ttl(ping_output)

    arp = {device["ip"]: device["mac"] for device in _devices()}
    mac = arp.get(ip) or (_own_mac() if is_self else None)
    ports = _open_ports(ip)
    hostname = (
        socket.gethostname() if is_self
        else _hostname(ip) or parse_ping_name(ping_output, ip)
        or _netbios_name(ip) or _mdns_name(ip)
    )

    logged = {"user": None, "detail": "Non exposé sans identifiants administrateur de la cible"}
    if is_self:
        logged = {"user": clean_text(getpass.getuser(), 120), "detail": "Cette machine (session locale)"}
    elif username and password and platform.system() == "Windows":
        logged = _windows_logged_user(ip, username, password)
    elif username and re.fullmatch(r"[A-Za-z0-9._][A-Za-z0-9._\\-]{0,63}", username) \
            and 22 in {p["port"] for p in ports}:
        logged = _ssh_logged_user(ip, username)
    elif username and password:
        logged = {
            "user": None,
            "detail": "Requête CIM disponible uniquement depuis Windows",
        }

    reachable = reachable or bool(ports) or bool(mac) or is_self
    return {
        "ip": ip,
        "self": is_self,
        "reachable": reachable,
        "reachable_detail": (
            "Cette machine" if is_self
            else "Répond sur le réseau" if reachable
            else "Aucune réponse : adresse libre, appareil éteint ou pare-feu qui bloque tout"
        ),
        "hostname": clean_text(hostname, 80),
        "mac": clean_text(mac, 17) or None,
        "vendor": clean_text(vendor_of(mac), 60),
        "os_guess": (
            clean_text(
                f"{platform.system()} {platform.release()} (cette machine)", 80
            )
            if is_self else os_guess(ttl, ports)
        ),
        "ttl": ttl,
        "ports": ports,
        "ssh_banner": _banner(ip, 22) if 22 in {p["port"] for p in ports} else "",
        "http": _http_info(ip, ports),
        "logged_user": clean_text(logged["user"], 120) or None,
        "logged_user_detail": clean_text(logged["detail"], 240),
        "error": None,
    }
