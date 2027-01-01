from __future__ import annotations

import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .security import clean_text

try:
    import psutil
except ImportError:
    psutil = None

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP",
    135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
    143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS",
    993: "IMAPS", 995: "POP3S", 1433: "SQL Server", 3306: "MySQL",
    88: "Kerberos", 554: "RTSP", 631: "IPP", 9100: "Impression",
    3389: "RDP", 5000: "NAS", 5001: "NAS", 5060: "SIP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
}


def _run(command: list[str], timeout: float = 3.0) -> str:
    try:
        result = subprocess.run(
            command, capture_output=True, timeout=timeout, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    raw = result.stdout or b""
    for encoding in ("utf-8", "cp850", "cp1252"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "ignore")


def _cpu_percent() -> float | None:
    if psutil is not None:
        return round(psutil.cpu_percent(interval=0.1), 1)
    stat = Path("/proc/stat")
    if stat.exists():
        def sample() -> tuple[int, int]:
            fields = [int(v) for v in stat.read_text().splitlines()[0].split()[1:]]
            idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
            return sum(fields), idle

        total1, idle1 = sample()
        time.sleep(0.1)
        total2, idle2 = sample()
        delta_total, delta_idle = total2 - total1, idle2 - idle1
        if delta_total > 0:
            return round(100.0 * (1 - delta_idle / delta_total), 1)
    if platform.system() == "Windows":
        import ctypes

        class FileTime(ctypes.Structure):
            _fields_ = [("low", ctypes.c_ulong), ("high", ctypes.c_ulong)]

            def value(self) -> int:
                return (self.high << 32) | self.low

        def sample() -> tuple[int, int]:
            idle, kernel, user = FileTime(), FileTime(), FileTime()
            ctypes.windll.kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
            return kernel.value() + user.value(), idle.value()

        total1, idle1 = sample()
        time.sleep(0.1)
        total2, idle2 = sample()
        delta_total, delta_idle = total2 - total1, idle2 - idle1
        if delta_total > 0:
            return round(100.0 * (1 - delta_idle / delta_total), 1)
    return None


def _memory() -> dict:
    if psutil is not None:
        vm = psutil.virtual_memory()
        return {"total": vm.total, "used": vm.used, "percent": round(vm.percent, 1)}
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        values = {}
        for line in meminfo.read_text().splitlines():
            key, _, rest = line.partition(":")
            parts = rest.split()
            if parts and re.fullmatch(r'[0-9]{1,10}', parts[0]):
                values[key.strip()] = int(parts[0]) * 1024
        total = values.get("MemTotal", 0)
        available = values.get("MemAvailable", values.get("MemFree", 0))
        used = max(total - available, 0)
        percent = round(100.0 * used / total, 1) if total else 0.0
        return {"total": total, "used": used, "percent": percent}
    if platform.system() == "Windows":
        import ctypes

        class MemoryStatus(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        status = MemoryStatus()
        status.dwLength = ctypes.sizeof(MemoryStatus)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            total = int(status.ullTotalPhys)
            used = total - int(status.ullAvailPhys)
            return {
                "total": total,
                "used": used,
                "percent": float(status.dwMemoryLoad),
            }
    return {"total": 0, "used": 0, "percent": 0.0}


def _uptime_seconds() -> float | None:
    if psutil is not None:
        return max(time.time() - psutil.boot_time(), 0)
    uptime = Path("/proc/uptime")
    if uptime.exists():
        try:
            return float(uptime.read_text().split()[0])
        except (ValueError, IndexError):
            return None
    if platform.system() == "Windows":
        import ctypes

        return ctypes.windll.kernel32.GetTickCount64() / 1000.0
    return None


def _disks() -> list[dict]:
    disks: list[dict] = []
    seen: set[str] = set()
    mounts: list[str] = []
    if psutil is not None:
        for part in psutil.disk_partitions(all=False):
            mounts.append(part.mountpoint)
    else:
        mounts = [os.path.abspath(os.sep), str(Path.home())]
        if platform.system() == "Windows":
            mounts += [
                f"{letter}:\\"
                for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                if Path(f"{letter}:\\").exists()
            ]
    for mount in mounts:
        if mount in seen:
            continue
        seen.add(mount)
        try:
            usage = shutil.disk_usage(mount)
        except OSError:
            continue
        if usage.total == 0:
            continue
        disks.append(
            {
                "mount": mount,
                "total": usage.total,
                "used": usage.used,
                "free": usage.free,
                "percent": round(100.0 * usage.used / usage.total, 1),
            }
        )
    return _dedupe_disks(disks)


def _dedupe_disks(disks: list[dict]) -> list[dict]:
    by_volume: dict[tuple[int, int], dict] = {}
    for disk in disks:
        key = (disk["total"], disk["used"])
        current = by_volume.get(key)
        if current is None or len(disk["mount"]) < len(current["mount"]):
            by_volume[key] = disk
    return sorted(by_volume.values(), key=lambda d: d["mount"])


def _interfaces() -> list[dict]:
    interfaces: list[dict] = []
    if psutil is not None:
        for name, addresses in psutil.net_if_addrs().items():
            ips = [
                addr.address
                for addr in addresses
                if addr.family in (socket.AF_INET, socket.AF_INET6)
            ]
            if ips:
                interfaces.append({"name": clean_text(name, 64), "addresses": ips})
        return interfaces
    hostname = socket.gethostname()
    try:
        ips = sorted({info[4][0] for info in socket.getaddrinfo(hostname, None)})
    except socket.gaierror:
        ips = []
    if ips:
        interfaces.append({"name": clean_text(hostname, 64), "addresses": ips})
    return interfaces


def _gateway() -> str | None:
    route = Path("/proc/net/route")
    if route.exists():
        for line in route.read_text().splitlines()[1:]:
            fields = line.split()
            if len(fields) > 2 and fields[1] == "00000000" and fields[2] != "00000000":
                raw = bytes.fromhex(fields[2])
                return socket.inet_ntoa(raw[::-1])
        return None
    if platform.system() == "Windows":
        output = _run(["ipconfig"])
        for line in output.splitlines():
            if "passerelle" in line.lower() or "gateway" in line.lower():
                match = re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", line)
                if match:
                    return match.group(1)
    return None


def _tcp_check(host: str, port: int, timeout: float = 2.0) -> dict:
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"ok": True, "ms": round((time.perf_counter() - start) * 1000, 1)}
    except OSError as exc:
        return {"ok": False, "ms": None, "error": clean_text(exc, 160)}


def _dns_check() -> dict:
    start = time.perf_counter()
    try:
        socket.gethostbyname("example.com")
        return {"ok": True, "ms": round((time.perf_counter() - start) * 1000, 1)}
    except OSError as exc:
        return {"ok": False, "ms": None, "error": clean_text(exc, 160)}


def parse_ss(output: str) -> list[dict]:
    ports = []
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 5 and fields[0] in ("tcp", "udp"):
            protocol, local = fields[0], fields[4]
        elif len(fields) >= 4:
            protocol, local = "tcp", fields[3]
        else:
            continue
        address, _, port = local.rpartition(":")
        if re.fullmatch(r'[0-9]{1,5}', port) and int(port) <= 65535:
            ports.append(
                {"protocol": protocol, "address": address.strip("[]"), "port": int(port)}
            )
    return ports


def parse_netstat(output: str) -> list[dict]:
    ports = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].upper() not in ("TCP", "UDP"):
            continue
        if fields[0].upper() == "TCP" and "LISTENING" not in line.upper():
            continue
        address, _, port = fields[1].rpartition(":")
        if re.fullmatch(r'[0-9]{1,5}', port) and int(port) <= 65535:
            ports.append(
                {
                    "protocol": fields[0].lower(),
                    "address": address.strip("[]"),
                    "port": int(port),
                }
            )
    return ports


def _listening_ports() -> list[dict]:
    if psutil is not None:
        ports = []
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []
        for conn in connections:
            listening = conn.status == psutil.CONN_LISTEN or (
                conn.type == socket.SOCK_DGRAM and not conn.raddr
            )
            if listening and conn.laddr:
                ports.append(
                    {
                        "protocol": "tcp" if conn.type == socket.SOCK_STREAM else "udp",
                        "address": conn.laddr.ip,
                        "port": conn.laddr.port,
                    }
                )
        if ports:
            return _dedupe_ports(ports)
    if platform.system() == "Windows":
        return _dedupe_ports(parse_netstat(_run(["netstat", "-ano"])))
    output = _run(["ss", "-tuln"])
    if output:
        return _dedupe_ports(parse_ss(output))
    return _dedupe_ports(parse_netstat(_run(["netstat", "-tln"])))


def _dedupe_ports(ports: list[dict]) -> list[dict]:
    unique = {(p["protocol"], p["address"], p["port"]): p for p in ports}
    result = sorted(unique.values(), key=lambda p: (p["port"], p["address"]))
    for port in result:
        port["service"] = SERVICE_NAMES.get(port["port"], "")
    return result


def _firewall() -> dict:
    system = platform.system()
    if system == "Windows":
        output = _run(["netsh", "advfirewall", "show", "allprofiles", "state"])
        upper = output.upper()
        if re.search(r"\bOFF\b", upper) or "DÉSACTIVÉ" in upper or "DESACTIVE" in upper:
            return {"status": "inactive", "detail": "Pare-feu Windows désactivé sur un profil"}
        if re.search(r"\bON\b", upper) or "ACTIVÉ" in upper or "ACTIVE" in upper:
            return {"status": "active", "detail": "Pare-feu Windows actif"}
        return {"status": "unknown", "detail": "État du pare-feu Windows non déterminé"}
    if system == "Linux":
        state = _run(["firewall-cmd", "--state"]).strip()
        if state == "running":
            return {"status": "active", "detail": "firewalld actif"}
        ufw = _run(["ufw", "status"]).lower()
        if "status: active" in ufw:
            return {"status": "active", "detail": "ufw actif"}
        if "status: inactive" in ufw:
            return {"status": "inactive", "detail": "ufw inactif"}
        return {"status": "unknown", "detail": "Pare-feu non déterminé (droits ou outil absent)"}
    return {"status": "unknown", "detail": "Pare-feu non vérifié sur ce système"}


def clean_local_ips(ips: list[str], gateway: str | None = None) -> list[str]:
    usable = [
        ip for ip in dict.fromkeys(ips)
        if ":" not in ip and not ip.startswith(("127.", "169.254."))
    ]
    if gateway:
        prefix = gateway.rsplit(".", 1)[0] + "."
        usable.sort(key=lambda ip: (not ip.startswith(prefix), ip))
    return usable


def _local_ips(interfaces: list[dict], gateway: str | None = None) -> list[str]:
    ips = []
    for interface in interfaces:
        for address in interface["addresses"]:
            if ":" not in address and not address.startswith("127."):
                ips.append(address)
    cleaned = clean_local_ips(ips, gateway)
    if not cleaned:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(("8.8.8.8", 80))
                cleaned = [sock.getsockname()[0]]
        except OSError:
            pass
    return cleaned


def parse_resolv_conf(output: str) -> list[str]:
    servers = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            servers.append(fields[1])
    return servers


def parse_ipconfig_dns(output: str) -> list[str]:
    servers: list[str] = []
    collecting = False
    for line in output.splitlines():
        lower = line.lower()
        if "serveurs dns" in lower or "dns servers" in lower:
            collecting = True
            servers += re.findall(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", line.split(":", 1)[-1])
            continue
        if collecting:
            stripped = line.strip()
            if re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", stripped):
                servers.append(stripped)
            elif stripped:
                collecting = False
    return list(dict.fromkeys(servers))


def _dns_servers() -> list[str]:
    if platform.system() == "Windows":
        return parse_ipconfig_dns(_run(["ipconfig", "/all"]))
    resolv = Path("/etc/resolv.conf")
    if resolv.exists():
        return parse_resolv_conf(resolv.read_text(errors="ignore"))
    return []


_public_ip_cache: tuple[float, dict] = (0.0, {"address": None, "ok": False})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _public_ip() -> dict:
    global _public_ip_cache
    cached_at, cached = _public_ip_cache
    if time.time() - cached_at < 600 and cached["ok"]:
        return cached
    result = {"address": None, "ok": False}
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "InfraPilot"})
            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(request, timeout=3) as response:
                address = response.read(64).decode().strip()
            if not ipaddress.IPv4Address(address).is_global:
                continue
            result = {"address": address, "ok": True}
            break
        except (OSError, ValueError):
            continue
    _public_ip_cache = (time.time(), result)
    return result


def parse_arp(output: str) -> list[dict]:
    devices = []
    for line in output.splitlines():
        match = re.search(
            r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})",
            line,
        )
        if match and not match.group(1).endswith(".255") and all(
                int(part) <= 255 for part in match.group(1).split(".")):
            devices.append(
                {"ip": match.group(1), "mac": match.group(2).replace("-", ":").lower()}
            )
    return _dedupe_devices(devices)


def parse_neigh(output: str) -> list[dict]:
    devices = []
    for line in output.splitlines():
        fields = line.split()
        if "lladdr" in fields:
            index = fields.index("lladdr")
            if index + 1 < len(fields) and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}", fields[0]) \
                    and all(int(part) <= 255 for part in fields[0].split(".")):
                devices.append({"ip": fields[0], "mac": fields[index + 1].lower()})
    return _dedupe_devices(devices)


def _dedupe_devices(devices: list[dict]) -> list[dict]:
    unique = {device["mac"]: device for device in devices}
    return sorted(unique.values(), key=lambda d: int(ipaddress.IPv4Address(d["ip"])))


def _devices() -> list[dict]:
    if platform.system() == "Windows":
        return parse_arp(_run(["arp", "-a"]))
    output = _run(["ip", "neigh", "show"])
    if output:
        return parse_neigh(output)
    return parse_arp(_run(["arp", "-n"]))


def collect(targets: list[dict] | None = None, public_ip: bool = True) -> dict:
    gateway = _gateway()
    checked_targets = []
    for target in targets or []:
        result = _tcp_check(str(target["host"]), int(target["port"]))
        checked_targets.append(
            {
                "name": clean_text(
                    target.get("name") or target["host"], 80
                ),
                "host": clean_text(target["host"], 253),
                "port": int(target["port"]),
                **result,
            }
        )
    interfaces = _interfaces()
    load = None
    if hasattr(os, "getloadavg"):
        try:
            load = round(os.getloadavg()[0], 2)
        except OSError:
            load = None
    return {
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "hostname": clean_text(socket.gethostname(), 64),
        "os": {
            "system": clean_text(platform.system(), 40),
            "release": clean_text(platform.release(), 40),
            "version": clean_text(platform.version(), 80),
            "machine": clean_text(platform.machine(), 40),
            "python": platform.python_version(),
        },
        "uptime_seconds": _uptime_seconds(),
        "cpu": {"count": os.cpu_count() or 0, "percent": _cpu_percent(), "load_1m": load},
        "memory": _memory(),
        "disks": _disks(),
        "network": {
            "interfaces": interfaces,
            "local_ips": _local_ips(interfaces, gateway),
            "gateway": gateway,
            "dns_servers": _dns_servers(),
            "dns": _dns_check(),
            "internet": _tcp_check("1.1.1.1", 443),
            "public_ip": _public_ip() if public_ip else {"address": None, "ok": False},
            "devices": _devices(),
        },
        "ports": _listening_ports(),
        "firewall": _firewall(),
        "targets": checked_targets,
    }
