from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
P256_A = P256_P - 3
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_RSA_SHA256_PREFIX = bytes.fromhex(
    "3031300d060960864801650304020105000420"
)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or len(text) > 200000:
        raise ValueError("base64url")
    cleaned = text.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]*={0,2}", cleaned):
        raise ValueError("base64url")
    return base64.urlsafe_b64decode(cleaned + "=" * (-len(cleaned) % 4))


class _Cbor:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.items = 0

    def read(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise ValueError("cbor")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def argument(self, info: int) -> int | None:
        if info < 24:
            return info
        if info == 24:
            return self.read(1)[0]
        if info == 25:
            return struct.unpack(">H", self.read(2))[0]
        if info == 26:
            return struct.unpack(">I", self.read(4))[0]
        if info == 27:
            return struct.unpack(">Q", self.read(8))[0]
        if info == 31:
            return None
        raise ValueError("cbor")

    def item(self, depth: int = 0):
        self.items += 1
        if self.items > 10000 or depth > 16:
            raise ValueError("cbor")
        first = self.read(1)[0]
        major, info = first >> 5, first & 31
        if major == 0:
            value = self.argument(info)
            if value is None:
                raise ValueError("cbor")
            return value
        if major == 1:
            value = self.argument(info)
            if value is None:
                raise ValueError("cbor")
            return -1 - value
        if major in (2, 3):
            length = self.argument(info)
            if length is None:
                chunks = []
                while True:
                    if self.pos < len(self.data) and self.data[self.pos] == 0xFF:
                        self.pos += 1
                        break
                    chunk = self.item(depth + 1)
                    if not isinstance(chunk, bytes if major == 2 else str):
                        raise ValueError("cbor")
                    chunks.append(chunk)
                return (b"".join(chunks) if major == 2
                        else "".join(chunks))
            raw = self.read(length)
            return raw if major == 2 else raw.decode()
        if major == 4:
            length = self.argument(info)
            if length is None:
                items = []
                while not (self.pos < len(self.data)
                           and self.data[self.pos] == 0xFF):
                    items.append(self.item(depth + 1))
                self.pos += 1
                return items
            if length > 10000:
                raise ValueError("cbor")
            return [self.item(depth + 1) for _ in range(length)]
        if major == 5:
            length = self.argument(info)
            result = {}
            if length is None:
                while not (self.pos < len(self.data)
                           and self.data[self.pos] == 0xFF):
                    key = self.item(depth + 1)
                    if not isinstance(key, (int, str, bytes)) or key in result:
                        raise ValueError("cbor")
                    result[key] = self.item(depth + 1)
                self.pos += 1
                return result
            if length > 10000:
                raise ValueError("cbor")
            for _ in range(length):
                key = self.item(depth + 1)
                if not isinstance(key, (int, str, bytes)) or key in result:
                    raise ValueError("cbor")
                result[key] = self.item(depth + 1)
            return result
        if major == 6:
            self.argument(info)
            return self.item(depth + 1)
        if info == 20:
            return False
        if info == 21:
            return True
        if info == 22:
            return None
        if info == 25:
            return struct.unpack(">e", self.read(2))[0]
        if info == 26:
            return struct.unpack(">f", self.read(4))[0]
        if info == 27:
            return struct.unpack(">d", self.read(8))[0]
        raise ValueError("cbor")


def cbor_decode(data: bytes):
    parser = _Cbor(data)
    value = parser.item()
    if parser.pos != len(data):
        raise ValueError("cbor")
    return value


def _point_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P256_P == 0:
        return None
    if p == q:
        slope = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (slope * slope - x1 - x2) % P256_P
    y3 = (slope * (x1 - x3) - y1) % P256_P
    return x3, y3


def _point_mul(scalar: int, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _der_int(data: bytes, pos: int) -> tuple[int, int]:
    if pos + 2 > len(data) or data[pos] != 0x02:
        raise ValueError("der")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 2 or pos + count > len(data):
            raise ValueError("der")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if length == 0 or pos + length > len(data):
        raise ValueError("der")
    return int.from_bytes(data[pos:pos + length], "big"), pos + length


def ecdsa_verify(public: dict, message: bytes, signature: bytes) -> bool:
    try:
        x = int.from_bytes(b64url_decode(public["x"]), "big")
        y = int.from_bytes(b64url_decode(public["y"]), "big")
        if not (0 < x < P256_P and 0 < y < P256_P):
            return False
        if (y * y - (x * x * x + P256_A * x + P256_B)) % P256_P != 0:
            return False
        if len(signature) < 8 or signature[0] != 0x30:
            return False
        total = signature[1]
        pos = 2
        if total & 0x80:
            count = total & 0x7F
            if count == 0 or count > 2:
                return False
            total = int.from_bytes(signature[2:2 + count], "big")
            pos = 2 + count
        if pos + total != len(signature):
            return False
        r, pos = _der_int(signature, pos)
        s, pos = _der_int(signature, pos)
        if pos != len(signature) or not (1 <= r < P256_N and 1 <= s < P256_N):
            return False
        digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, P256_N)
        point = _point_add(
            _point_mul(digest * w % P256_N, (P256_GX, P256_GY)),
            _point_mul(r * w % P256_N, (x, y)),
        )
        return point is not None and point[0] % P256_N == r
    except (ValueError, KeyError, TypeError):
        return False


def rsa_verify(public: dict, message: bytes, signature: bytes) -> bool:
    try:
        n = int.from_bytes(b64url_decode(public["n"]), "big")
        e = int.from_bytes(b64url_decode(public["e"]), "big")
        size = (n.bit_length() + 7) // 8
        if size < 256 or e < 3 or e % 2 == 0 or len(signature) != size \
                or int.from_bytes(signature, "big") >= n:
            return False
        value = pow(int.from_bytes(signature, "big"), e, n)
        encoded = value.to_bytes(size, "big")
        digest = hashlib.sha256(message).digest()
        expected_tail = _RSA_SHA256_PREFIX + digest
        if not encoded.startswith(b"\x00\x01"):
            return False
        separator = encoded.find(b"\x00", 2)
        if separator < 10:
            return False
        if any(byte != 0xFF for byte in encoded[2:separator]):
            return False
        return hmac.compare_digest(encoded[separator + 1:], expected_tail)
    except (ValueError, KeyError, TypeError):
        return False


def verify_signature(public: dict, message: bytes, signature: bytes) -> bool:
    alg = public.get("alg")
    if alg == -7:
        return ecdsa_verify(public, message, signature)
    if alg == -257:
        return rsa_verify(public, message, signature)
    return False


def parse_client_data(raw: bytes, expected_type: str, challenge: bytes,
                      origin: str) -> bool:
    try:
        data = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        return False
    if not isinstance(data, dict):
        return False
    if data.get("type") != expected_type:
        return False
    if data.get("origin") != origin or data.get("crossOrigin"):
        return False
    try:
        provided = b64url_decode(str(data.get("challenge", "")))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(provided, challenge)


def parse_auth_data(raw: bytes, rp_id: str) -> dict:
    if len(raw) < 37:
        raise ValueError("authData")
    if not hmac.compare_digest(
        raw[:32], hashlib.sha256(rp_id.encode()).digest()
    ):
        raise ValueError("rpIdHash")
    flags = raw[32]
    if not flags & 0x01:
        raise ValueError("userPresence")
    result = {
        "flags": flags,
        "user_verified": bool(flags & 0x04),
        "sign_count": struct.unpack(">I", raw[33:37])[0],
        "credential_id": None,
        "public_key": None,
    }
    if flags & 0x40:
        if len(raw) < 55:
            raise ValueError("authData")
        cred_len = struct.unpack(">H", raw[53:55])[0]
        start = 55
        end = start + cred_len
        if cred_len == 0 or cred_len > 1024 or end > len(raw):
            raise ValueError("authData")
        result["credential_id"] = raw[start:end]
        parser = _Cbor(raw[end:])
        cose = parser.item()
        if not flags & 0x80 and end + parser.pos != len(raw):
            raise ValueError("authData")
        result["public_key"] = cose_to_public(cose)
    elif not flags & 0x80 and len(raw) != 37:
        raise ValueError("authData")
    return result


def cose_to_public(cose) -> dict:
    if not isinstance(cose, dict):
        raise ValueError("cose")
    kty = cose.get(1)
    alg = cose.get(3)
    if kty == 2 and alg == -7 and cose.get(-1) == 1:
        x, y = cose.get(-2), cose.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes):
            raise ValueError("cose")
        if len(x) != 32 or len(y) != 32:
            raise ValueError("cose")
        public = {
            "kty": 2, "alg": -7,
            "x": b64url_encode(x), "y": b64url_encode(y),
        }
        xi = int.from_bytes(x, "big")
        yi = int.from_bytes(y, "big")
        if not (0 < xi < P256_P and 0 < yi < P256_P):
            raise ValueError("cose")
        if (yi * yi - (xi ** 3 + P256_A * xi + P256_B)) % P256_P != 0:
            raise ValueError("cose")
        return public
    if kty == 3 and alg == -257:
        n, e = cose.get(-1), cose.get(-2)
        if not isinstance(n, bytes) or not isinstance(e, bytes):
            raise ValueError("cose")
        if not 256 <= len(n) <= 512 or not 1 <= len(e) <= 8:
            raise ValueError("cose")
        n_int, e_int = int.from_bytes(n, "big"), int.from_bytes(e, "big")
        if n[0] == 0 or not n_int % 2 or e_int < 3 or not e_int % 2 \
                or e_int >= n_int:
            raise ValueError("cose")
        return {
            "kty": 3, "alg": -257,
            "n": b64url_encode(n), "e": b64url_encode(e),
        }
    raise ValueError("cose")


def verify_registration(credential: dict, challenge: bytes, origin: str,
                        rp_id: str,
                        require_user_verification: bool = True) -> dict:
    response = credential.get("response")
    if not isinstance(response, dict):
        raise ValueError("response")
    client_raw = b64url_decode(str(response.get("clientDataJSON", "")))
    if not parse_client_data(client_raw, "webauthn.create", challenge, origin):
        raise ValueError("clientData")
    attestation = cbor_decode(
        b64url_decode(str(response.get("attestationObject", "")))
    )
    if not isinstance(attestation, dict):
        raise ValueError("attestation")
    fmt = attestation.get("fmt")
    auth_data = attestation.get("authData")
    if not isinstance(auth_data, bytes):
        raise ValueError("attestation")
    parsed = parse_auth_data(auth_data, rp_id)
    if require_user_verification and not parsed["user_verified"]:
        raise ValueError("userVerification")
    if not parsed["credential_id"] or not parsed["public_key"]:
        raise ValueError("attestation")
    raw_id = credential.get("rawId") or credential.get("id") or ""
    if b64url_decode(str(raw_id)) != parsed["credential_id"]:
        raise ValueError("credentialId")
    statement = attestation.get("attStmt") or {}
    if fmt == "none":
        if statement:
            raise ValueError("attestation")
    elif fmt == "packed" and isinstance(statement, dict) \
            and "x5c" not in statement:
        signature = statement.get("sig")
        if not isinstance(signature, bytes) or statement.get("alg") != \
                parsed["public_key"]["alg"]:
            raise ValueError("attestation")
        signed = auth_data + hashlib.sha256(client_raw).digest()
        if not verify_signature(parsed["public_key"], signed, signature):
            raise ValueError("attestation")
    else:
        raise ValueError("attestation")
    return {
        "credential_id": b64url_encode(parsed["credential_id"]),
        "public_key": parsed["public_key"],
        "sign_count": parsed["sign_count"],
        "user_verified": parsed["user_verified"],
    }


def verify_authentication(credential: dict, challenge: bytes, origin: str,
                          rp_id: str, stored: dict,
                          require_user_verification: bool = True) -> dict:
    response = credential.get("response")
    if not isinstance(response, dict):
        raise ValueError("response")
    client_raw = b64url_decode(str(response.get("clientDataJSON", "")))
    if not parse_client_data(client_raw, "webauthn.get", challenge, origin):
        raise ValueError("clientData")
    auth_data = b64url_decode(str(response.get("authenticatorData", "")))
    parsed = parse_auth_data(auth_data, rp_id)
    if require_user_verification and not parsed["user_verified"]:
        raise ValueError("userVerification")
    signature = b64url_decode(str(response.get("signature", "")))
    signed = auth_data + hashlib.sha256(client_raw).digest()
    if not verify_signature(stored["public_key"], signed, signature):
        raise ValueError("signature")
    previous = int(stored.get("sign_count") or 0)
    current = parsed["sign_count"]
    if previous > 0 and current <= previous:
        raise ValueError("signCount")
    raw_id = credential.get("rawId") or credential.get("id") or ""
    if stored.get("credential_id") and b64url_decode(str(raw_id)) != \
            b64url_decode(str(stored["credential_id"])):
        raise ValueError("credentialId")
    return {
        "sign_count": max(previous, current),
        "user_verified": parsed["user_verified"],
        "clone_warning": False,
    }
