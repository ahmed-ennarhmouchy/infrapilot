from __future__ import annotations

import re

import ipaddress
import platform
import socket
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone

from .collector import SERVICE_NAMES, _run
from .security import clean_text

try:
    import psutil
except ImportError:
    psutil = None


def relative_fr(moment: str | None, now: datetime | None = None) -> str:
    if not moment:
        return "—"
    try:
        parsed = datetime.fromisoformat(moment)
    except ValueError:
        return "—"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    seconds = max(0, int((current - parsed).total_seconds()))
    if seconds < 60:
        return "à l'instant"
    minutes = seconds // 60
    if minutes < 60:
        return f"il y a {minutes} min"
    hours = minutes // 60
    if hours < 24:
        rest = minutes % 60
        return f"il y a {hours} h {rest:02d}" if rest else f"il y a {hours} h"
    days = hours // 24
    return f"il y a {days} j" if days == 1 else f"il y a {days} j"


def _is_public(ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return address.is_global


def parse_established_ss(output: str) -> list[dict]:
    result = []
    for line in output.splitlines():
        fields = line.split()
        if "ESTAB" not in fields:
            continue
        peer = fields[-1]
        address, _, port = peer.rpartition(":")
        address = address.strip("[]")
        if re.fullmatch(r'[0-9]{1,5}', port) and int(port) <= 65535 and _is_public(address):
            result.append({"ip": address, "port": int(port)})
    return result


def parse_established_netstat(output: str) -> list[dict]:
    result = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].upper() != "TCP":
            continue
        if "ESTABLISHED" not in line.upper():
            continue
        address, _, port = fields[2].rpartition(":")
        address = address.strip("[]")
        if re.fullmatch(r'[0-9]{1,5}', port) and int(port) <= 65535 and _is_public(address):
            result.append({"ip": address, "port": int(port)})
    return result


def _raw_connections() -> list[dict]:
    if psutil is not None:
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError):
            connections = []
        found = [
            {"ip": conn.raddr.ip, "port": conn.raddr.port}
            for conn in connections
            if conn.status == psutil.CONN_ESTABLISHED and conn.raddr
            and _is_public(conn.raddr.ip)
        ]
        if found:
            return found
    if platform.system() == "Windows":
        return parse_established_netstat(_run(["netstat", "-ano"]))
    output = _run(["ss", "-tn"])
    if output:
        return parse_established_ss(output)
    return parse_established_netstat(_run(["netstat", "-tn"]))


def _reverse(ip: str) -> str:
    try:
        name = clean_text(socket.gethostbyaddr(ip)[0], 120)
    except (OSError, socket.herror):
        return ""
    return name if name != ip else ""


def outbound_connections(limit: int = 12) -> dict:
    unique: dict[tuple[str, int], dict] = {}
    for item in _raw_connections():
        unique.setdefault((item["ip"], item["port"]), item)
    destinations = sorted(unique.values(), key=lambda d: (d["ip"], d["port"]))[:limit]
    names: dict[str, str] = {}
    ips = sorted({d["ip"] for d in destinations})
    if ips:
        pool = ThreadPoolExecutor(max_workers=min(8, len(ips)))
        futures = {pool.submit(_reverse, ip): ip for ip in ips}
        done, _ = wait(futures, timeout=1.5)
        for future in done:
            try:
                names[futures[future]] = future.result()
            except Exception:
                names[futures[future]] = ""
        pool.shutdown(wait=False)
    for destination in destinations:
        destination["hostname"] = names.get(destination["ip"], "")
        destination["service"] = SERVICE_NAMES.get(destination["port"], "")
    return {"count": len(unique), "destinations": destinations}
