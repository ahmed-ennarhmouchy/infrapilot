from __future__ import annotations

import os
import secrets
import socket

from .security import clean_text

OIDS = {
    "sys_name": (1, 3, 6, 1, 2, 1, 1, 5, 0),
    "sys_descr": (1, 3, 6, 1, 2, 1, 1, 1, 0),
    "sys_uptime": (1, 3, 6, 1, 2, 1, 1, 3, 0),
}


def _length(value: int) -> bytes:
    if value < 128:
        return bytes([value])
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _integer(value: int) -> bytes:
    raw = value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, raw)


def _oid(oid: tuple[int, ...]) -> bytes:
    body = bytes([oid[0] * 40 + oid[1]])
    for part in oid[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def build_get_request(community: str, oids: list[tuple[int, ...]],
                      request_id: int) -> bytes:
    varbinds = b"".join(_tlv(0x30, _oid(oid) + b"\x05\x00") for oid in oids)
    pdu = _tlv(0xA0, _integer(request_id) + _integer(0) + _integer(0)
               + _tlv(0x30, varbinds))
    return _tlv(0x30, _integer(1) + _tlv(0x04, community.encode()) + pdu)


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise IndexError("tlv tronqué")
    tag = data[offset]
    offset += 1
    length = data[offset]
    offset += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise IndexError("longueur invalide")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if length > len(data) - offset:
        raise IndexError("tlv tronque")
    return tag, data[offset:offset + length], offset + length


def _decode_oid(raw: bytes) -> tuple[int, ...]:
    if not raw:
        raise ValueError("oid vide")
    parts = [raw[0] // 40, raw[0] % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return tuple(parts)


def parse_response(data: bytes, community: str = "",
                   request_id: int | None = None) -> dict[tuple[int, ...], object]:
    values: dict[tuple[int, ...], object] = {}
    try:
        tag, message, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return {}
        offset = 0
        tag, version_raw, offset = _read_tlv(message, offset)
        if tag != 0x02 or int.from_bytes(version_raw, "big", signed=True) != 1:
            return {}
        tag, community_raw, offset = _read_tlv(message, offset)
        if tag != 0x04 or (community and community_raw.decode(
                errors="ignore") != community):
            return {}
        tag, pdu, _ = _read_tlv(message, offset)
        if tag != 0xA2:
            return {}
        offset = 0
        tag, rid_raw, offset = _read_tlv(pdu, offset)
        if tag != 0x02 or len(rid_raw) > 8:
            return {}
        if request_id is not None and int.from_bytes(
                rid_raw, "big", signed=True) != request_id:
            return {}
        tag, error_raw, offset = _read_tlv(pdu, offset)
        if tag != 0x02 or int.from_bytes(error_raw, "big", signed=True) != 0:
            return {}
        _, _, offset = _read_tlv(pdu, offset)
        _, varbinds, _ = _read_tlv(pdu, offset)
        offset = 0
        while offset < len(varbinds):
            _, varbind, offset = _read_tlv(varbinds, offset)
            _, oid_raw, inner = _read_tlv(varbind, 0)
            tag, value_raw, _ = _read_tlv(varbind, inner)
            oid = _decode_oid(oid_raw)
            if tag == 0x04 and len(value_raw) <= 255:
                values[oid] = clean_text(
                    value_raw.decode(errors="ignore"), 200)
            elif tag in (0x02, 0x41, 0x42, 0x43) and len(value_raw) <= 8:
                values[oid] = int.from_bytes(value_raw, "big", signed=(tag == 0x02))
    except (IndexError, ValueError, OverflowError):
        return {}
    return values


def snmp_get(ip: str, community: str = "", timeout: float = 1.5) -> dict:
    community = community or os.environ.get("INFRAPILOT_SNMP_COMMUNITY", "public")
    request_id = secrets.randbelow(2_000_000_000)
    packet = build_get_request(community, list(OIDS.values()), request_id)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (ip, 161))
            data, address = sock.recvfrom(8192)
            if address[0] != ip:
                return {}
    except OSError:
        return {}
    values = parse_response(data, community, request_id)
    result = {}
    for name, oid in OIDS.items():
        if oid in values:
            result[name] = values[oid]
    if isinstance(result.get("sys_uptime"), int):
        result["sys_uptime_days"] = round(result.pop("sys_uptime") / 8640000, 1)
    else:
        result.pop("sys_uptime", None)
    return result
