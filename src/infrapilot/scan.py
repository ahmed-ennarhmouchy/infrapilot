from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from .collector import SERVICE_NAMES, _devices, _interfaces, _local_ips, _run
from .discovery import http_title, ssdp_discover
from .security import clean_text, is_lan_ip
from .snmp import snmp_get

COMMON_PORTS = [22, 53, 80, 88, 139, 389, 443, 445, 554, 631, 636,
                1433, 3306, 3389, 5000, 5001, 5060, 5432, 8080, 8443, 9100]

VENDORS = {
    "00:0c:29": "VMware", "00:1c:42": "Parallels", "00:50:56": "VMware",
    "08:00:27": "VirtualBox", "52:54:00": "QEMU/KVM",
    "3c:15:c2": "Apple", "a4:83:e7": "Apple", "f0:18:98": "Apple",
    "5c:3c:27": "Samsung", "8c:77:12": "Samsung", "ac:5f:3e": "Samsung",
    "00:e0:fc": "Huawei", "28:31:52": "Huawei", "48:db:50": "Huawei",
    "64:09:80": "Xiaomi", "78:11:dc": "Xiaomi", "8c:be:be": "Xiaomi",
    "50:c7:bf": "TP-Link", "a4:2b:b0": "TP-Link", "ec:08:6b": "TP-Link",
    "00:1b:0d": "Cisco", "00:23:04": "Cisco", "f4:cf:e2": "Cisco",
    "3c:d9:2b": "HP", "9c:b6:54": "HP", "b4:b5:2f": "HP",
    "18:db:f2": "Dell", "b8:ca:3a": "Dell", "f8:b1:56": "Dell",
    "54:ee:75": "Lenovo", "8c:16:45": "Lenovo",
    "00:1e:67": "Intel", "3c:97:0e": "Intel", "8c:8d:28": "Intel",
    "00:15:5d": "Microsoft", "28:18:78": "Microsoft",
    "3c:5a:b4": "Google", "f4:f5:d8": "Google",
    "40:b4:cd": "Amazon", "fc:a1:83": "Amazon",
    "24:0a:c4": "Espressif", "30:ae:a4": "Espressif", "84:cc:a8": "Espressif",
    "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi", "e4:5f:01": "Raspberry Pi",
    "a0:9b:bd": "Oppo", "d4:63:c6": "Oppo", "ec:2e:98": "Vivo",
    "20:82:c0": "Realme", "94:65:2d": "OnePlus", "c0:ee:fb": "OnePlus",
    "00:09:0f": "Fortinet", "00:1c:7f": "Check Point",
    "b4:fb:e4": "Ubiquiti", "f0:9f:c2": "Ubiquiti", "24:a4:3c": "Ubiquiti",
    "00:17:c8": "Kyocera", "00:21:b7": "Lexmark", "00:80:77": "Brother",
}


def is_randomized_mac(mac: str | None) -> bool:
    if not mac:
        return False
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return False
    return bool(first & 0x02) and not first & 0x01


def classify(ports: list[dict], vendor: str = "", hostname: str = "",
             snmp: dict | None = None, gateway: str | None = None,
             ip: str = "", mac: str | None = None) -> str:
    numbers = {p["port"] for p in ports}
    text = f"{vendor} {hostname} {(snmp or {}).get('sys_descr', '')}".lower()
    if ip and gateway and ip == gateway:
        return "Routeur / passerelle"
    if 9100 in numbers or 631 in numbers or "printer" in text or "imprimante" in text:
        return "Imprimante"
    if 554 in numbers or "camera" in text:
        return "Caméra IP"
    if 5060 in numbers:
        return "Téléphonie VoIP"
    if 88 in numbers and 389 in numbers:
        return "Serveur Active Directory"
    if 5000 in numbers or 5001 in numbers or "synology" in text or "qnap" in text:
        return "NAS / stockage"
    if numbers & {1433, 3306, 5432}:
        return "Serveur base de données"
    if "switch" in text:
        return "Switch"
    if hostname.lower().startswith(("tl-", "repeater", "extender")) or "wa855" in text or "range extender" in text:
        return "Répéteur Wi-Fi"
    if hostname.lower().startswith(("galaxy", "honor", "iphone", "redmi", "pixel", "oppo", "vivo", "realme")):
        return "Mobile / tablette"
    if snmp:
        return "Équipement réseau"
    if vendor in ("Apple", "Samsung", "Huawei", "Xiaomi", "Google",
                  "Oppo", "Vivo", "Realme", "OnePlus"):
        return "Mobile / tablette"
    if is_randomized_mac(mac) and not numbers:
        return "Mobile probable (MAC aléatoire)"
    if 3389 in numbers or 445 in numbers:
        return "Poste / serveur Windows"
    if 22 in numbers:
        return "Machine Linux"
    if numbers & {80, 443, 8080, 8443}:
        return "Service web"
    return "Appareil inconnu"


def vendor_of(mac: str | None) -> str:
    if not mac:
        return ""
    return clean_text(VENDORS.get(mac.lower()[:8], ""), 60)


def parse_ip_addr(output: str) -> list[tuple[str, int]]:
    found = []
    for match in re.finditer(r"inet ([0-9]{1,3}(?:\.[0-9]{1,3}){3})/([0-9]{1,2})", output):
        if not match.group(1).startswith("127."):
            found.append((match.group(1), int(match.group(2))))
    return found


def parse_ipconfig_masks(output: str) -> list[tuple[str, int]]:
    found = []
    current_ip = None
    for line in output.splitlines():
        lower = line.lower()
        if "adresse ipv4" in lower or "ipv4 address" in lower:
            match = re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", line)
            current_ip = match.group(1) if match else None
        elif ("masque" in lower or "subnet mask" in lower) and current_ip:
            match = re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})", line)
            if match:
                try:
                    prefix = bin(int(ipaddress.IPv4Address(
                        match.group(1)))).count("1")
                except ValueError:
                    prefix = None
                if prefix is not None:
                    found.append((current_ip, prefix))
            current_ip = None
    return found


def choose_network(
    candidates: list[tuple[str, int]], gateway: str | None = None
) -> tuple[ipaddress.IPv4Network, str] | None:
    usable = []
    for ip, prefix in candidates:
        try:
            address = ipaddress.IPv4Address(ip)
            prefix = int(prefix)
        except ValueError:
            continue
        if not 0 <= prefix <= 32:
            continue
        if is_lan_ip(ip):
            network = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
            if network.num_addresses > 256:
                network = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            usable.append((network, ip))
    if not usable:
        return None
    if gateway:
        try:
            gateway_address = ipaddress.IPv4Address(gateway)
        except ValueError:
            gateway_address = None
        if gateway_address:
            for network, ip in usable:
                if gateway_address in network:
                    return network, ip
    return usable[0]


def local_network() -> tuple[ipaddress.IPv4Network, str] | None:
    candidates: list[tuple[str, int]] = []
    if platform.system() == "Windows":
        candidates = parse_ipconfig_masks(_run(["ipconfig"]))
    else:
        candidates = parse_ip_addr(_run(["ip", "-o", "-f", "inet", "addr", "show"]))
    if not candidates:
        ips = _local_ips(_interfaces())
        candidates = [(ips[0], 24)] if ips else []
    from .collector import _gateway

    return choose_network(candidates, _gateway())


def _ping(ip: str) -> bool:
    try:
        ip = str(ipaddress.IPv4Address(str(ip).strip()))
    except ValueError:
        return False
    if platform.system() == "Windows":
        command = ["ping", "-n", "1", "-w", "400", ip]
    else:
        command = ["ping", "-c", "1", "-W", "1", ip]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=3, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    output = (result.stdout or "").lower()
    return result.returncode == 0 and ("ttl=" in output or "bytes from" in output)


def _open_ports(ip: str) -> list[dict]:
    def probe(port: int) -> dict | None:
        try:
            with socket.create_connection((ip, port), timeout=0.4):
                return {"port": port, "service": SERVICE_NAMES.get(port, "")}
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=len(COMMON_PORTS)) as pool:
        return [p for p in pool.map(probe, COMMON_PORTS) if p]


def parse_nbtstat(output: str) -> str:
    for line in output.splitlines():
        match = re.match(r"\s*(\S+)\s+<00>\s+UNIQUE", line, re.IGNORECASE)
        if match:
            return clean_text(match.group(1), 80)
    return ""


def _netbios_name(ip: str) -> str:
    if platform.system() == "Windows":
        return parse_nbtstat(_run(["nbtstat", "-A", ip], timeout=4))
    if shutil.which("nmblookup"):
        output = _run(["nmblookup", "-A", ip], timeout=4)
        match = re.search(r"^\s*(\S+)\s+<00>", output, re.MULTILINE)
        return clean_text(match.group(1), 80) if match else ""
    return ""


def _mdns_name(ip: str) -> str:
    if shutil.which("avahi-resolve"):
        output = _run(["avahi-resolve", "-a", ip], timeout=4).strip()
        fields = output.split()
        return clean_text(fields[1], 80) if len(fields) >= 2 else ""
    return ""


def device_name(ip: str, snmp: dict | None = None) -> str:
    return clean_text(
        _hostname(ip)
        or clean_text((snmp or {}).get("sys_name", ""), 80)
        or _netbios_name(ip)
        or _mdns_name(ip),
        80,
    )


def _hostname(ip: str) -> str:
    try:
        return clean_text(socket.gethostbyaddr(ip)[0], 80)
    except (OSError, socket.herror):
        return ""


def scan_network() -> dict:
    found = local_network()
    scanned_at = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    if not found:
        return {"scanned_at": scanned_at, "network": None, "devices": [],
                "error": "Réseau local privé non détecté"}
    network, own_ip = found
    hosts = [str(host) for host in network.hosts()]

    with ThreadPoolExecutor(max_workers=64) as pool:
        alive = {ip for ip, ok in zip(hosts, pool.map(_ping, hosts)) if ok}

    arp = {device["ip"]: device["mac"] for device in _devices()}
    alive |= {ip for ip in arp if ipaddress.IPv4Address(ip) in network}
    alive.add(own_ip)

    from .collector import _gateway

    gateway = _gateway()
    upnp = ssdp_discover()

    def describe(ip: str) -> dict:
        mac = arp.get(ip)
        if ip == own_ip and not mac:
            import uuid

            raw = uuid.getnode()
            if not raw & (1 << 40):
                mac = ":".join(f"{(raw >> shift) & 0xFF:02x}" for shift in range(40, -1, -8))
        ports = _open_ports(ip)
        try:
            snmp = snmp_get(ip, timeout=0.6) if ip in (gateway, own_ip) \
                else snmp_get(ip, community="public", timeout=0.6)
        except Exception:
            snmp = {}
        if isinstance(snmp, dict):
            snmp = {
                key: clean_text(value, 200 if key == "sys_descr" else 80)
                if isinstance(value, str) else value
                for key, value in snmp.items()
            }
        else:
            snmp = {}
        hostname = device_name(ip, snmp)
        vendor = vendor_of(mac)
        info = upnp.get(ip, {})
        if not hostname:
            hostname = clean_text(info.get("friendly_name", ""), 80)
        if not vendor:
            vendor = clean_text(info.get("manufacturer", ""), 60)
        if not hostname and any(p["port"] == 80 for p in ports):
            hostname = clean_text(http_title(ip), 80)
        hostname = clean_text(hostname, 80)
        vendor = clean_text(vendor, 60)
        return {
            "ip": ip,
            "mac": mac,
            "hostname": hostname,
            "vendor": vendor,
            "type": classify(ports, vendor, hostname, snmp, gateway, ip, mac),
            "snmp": snmp,
            "ports": ports,
            "self": ip == own_ip,
        }

    ordered = sorted(alive, key=lambda ip: int(ipaddress.IPv4Address(ip)))
    with ThreadPoolExecutor(max_workers=32) as pool:
        devices = list(pool.map(describe, ordered))

    return {
        "scanned_at": scanned_at,
        "network": str(network),
        "devices": devices,
        "error": None,
    }


def scan_changes(previous: dict | None, current: dict) -> list[dict]:
    if not previous:
        return []
    old = {(d.get("mac") or d.get("ip")): d for d in previous.get("devices", [])}
    new = {(d.get("mac") or d.get("ip")): d for d in current.get("devices", [])}
    events = []
    for key, device in new.items():
        if key not in old:
            label = clean_text(
                device.get("hostname") or device.get("vendor")
                or device.get("ip"), 80)
            events.append({
                "kind": "nouvel_appareil",
                "detail": f"Appareil inconnu détecté au scan : {label} "
                          f"({clean_text(device.get('ip'), 45)})",
            })
    for key, device in old.items():
        if key not in new:
            label = clean_text(
                device.get("hostname") or device.get("vendor")
                or device.get("ip"), 80)
            events.append({
                "kind": "appareil_disparu",
                "detail": f"Appareil absent au scan : {label} "
                          f"({clean_text(device.get('ip'), 45)})",
            })
    return events
