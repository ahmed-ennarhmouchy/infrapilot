from __future__ import annotations

import re
import socket
import time
import urllib.parse

from .security import clean_text, fetch_limited, is_lan_ip


def parse_ssdp_response(data: bytes, source_ip: str) -> dict:
    text = data.decode("utf-8", errors="ignore")
    location = ""
    server = ""
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "location":
            location = value
        elif key == "server":
            server = clean_text(value, 120)
    return {"ip": source_ip, "location": location, "server": server}


def parse_upnp_description(xml: str) -> dict:
    def field(tag: str, limit: int) -> str:
        match = re.search(rf"<{tag}>([^<]{{0,200}})</{tag}>", xml, re.IGNORECASE)
        return clean_text(match.group(1), limit) if match else ""

    return {
        "friendly_name": field("friendlyName", 80),
        "manufacturer": field("manufacturer", 60),
        "model": field("modelName", 80),
    }


def ssdp_discover(timeout: float = 2.0) -> dict[str, dict]:
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: upnp:rootdevice\r\n\r\n"
    ).encode()
    found: dict[str, dict] = {}
    deadline = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(max(0.05, deadline - time.monotonic()))
            sock.sendto(message, ("239.255.255.250", 1900))
            while True:
                if time.monotonic() > deadline:
                    break
                sock.settimeout(max(0.05, deadline - time.monotonic()))
                try:
                    data, address = sock.recvfrom(8192)
                except socket.timeout:
                    break
                entry = parse_ssdp_response(data, address[0])
                if entry["location"] and len(found) < 64:
                    found[address[0]] = entry
    except OSError:
        return {}
    for entry in found.values():
        parsed = urllib.parse.urlparse(entry["location"])
        try:
            port = parsed.port or 80
        except ValueError:
            continue
        if parsed.scheme != "http" or parsed.hostname != entry["ip"] \
                or not is_lan_ip(entry["ip"]) or parsed.username \
                or parsed.password or parsed.query or parsed.fragment \
                or port in (22, 23, 445, 3389, 8765) \
                or len(parsed.path) > 200 \
                or not re.fullmatch(r"[A-Za-z0-9/._~-]*", parsed.path):
            continue
        try:
            body, _ = fetch_limited(
                f"http://{entry['ip']}:{port}{parsed.path or '/'}",
                65536, 2)
            entry.update(parse_upnp_description(body.decode("utf-8", errors="ignore")))
        except Exception:
            pass
    return found


def http_title(ip: str, port: int = 80) -> str:
    if not is_lan_ip(ip) or not 1 <= int(port) <= 65535:
        return ""
    try:
        raw, _ = fetch_limited(f"http://{ip}:{port}/", 32768, 2)
        body = raw.decode("utf-8", errors="ignore")
    except Exception:
        return ""
    match = re.search(r"<title[^>]*>([^<]{0,200})</title>", body, re.IGNORECASE)
    if not match:
        return ""
    return clean_text(match.group(1), 80)
