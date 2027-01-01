from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

ITERATIONS = 600_000
SESSION_DAYS = 7
ROLES = ("admin", "user")
DUMMY_HASH = "pbkdf2$600000$" + "00" * 16 + "$" + "00" * 32


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return f"pbkdf2${ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iterations, salt_hex, digest_hex = stored.split("$")
        if scheme != "pbkdf2" or not 100_000 <= int(iterations) <= 2_000_000:
            return False
        if len(bytes.fromhex(salt_hex)) < 8 or len(bytes.fromhex(digest_hex)) != 32:
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iterations)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex().encode(), str(digest_hex).encode())


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def session_expiry() -> str:
    return (datetime.now(timezone.utc) + timedelta(days=SESSION_DAYS)).isoformat(
        timespec="seconds"
    )


def is_expired(expires_at: str) -> bool:
    try:
        expiry = datetime.fromisoformat(expires_at)
    except ValueError:
        return True
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) >= expiry


def can(user: dict | None, action: str) -> bool:
    if not user:
        return False
    if action == "view":
        return user.get("role") in ROLES
    return user.get("role") == "admin"


def pending_expiry(minutes: int = 5) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(
        timespec="seconds"
    )


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_key(secret: str) -> bytes:
    cleaned = "".join(str(secret).split()).replace("-", "").upper()
    return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))


def totp_code(secret: str, at=None, digits: int = 6, period: int = 30) -> str:
    if at is None:
        moment = time.time()
    elif isinstance(at, datetime):
        moment = at.timestamp()
    else:
        moment = float(at)
    counter = int(moment // period)
    digest = hmac.new(
        _totp_key(secret), struct.pack(">Q", counter), hashlib.sha1
    ).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def verify_totp(secret: str, code: str, at=None, window: int = 1) -> bool:
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return False
    if at is None:
        moment = time.time()
    elif isinstance(at, datetime):
        moment = at.timestamp()
    else:
        moment = float(at)
    matched = False
    for step in range(-window, window + 1):
        try:
            candidate = totp_code(secret, at=moment + step * 30)
        except (ValueError, TypeError):
            return False
        matched = hmac.compare_digest(candidate, code) or matched
    return matched


def totp_counter(secret: str, code: str, at=None, window: int = 1) -> int | None:
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    if at is None:
        moment = time.time()
    elif isinstance(at, datetime):
        moment = at.timestamp()
    else:
        moment = float(at)
    matched = None
    for step in range(-window, window + 1):
        try:
            candidate = totp_code(secret, at=moment + step * 30)
        except (ValueError, TypeError):
            return None
        if hmac.compare_digest(candidate, code):
            matched = int(moment // 30) + step
    return matched


def otpauth_uri(secret: str, username: str, issuer: str = "InfraPilot") -> str:
    label = quote(issuer, safe="") + ":" + quote(username, safe="")
    return f"otpauth://totp/{label}?secret={quote(str(secret), safe='')}"


RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def new_recovery_codes(n: int = 8) -> list[str]:
    codes = []
    while len(codes) < n:
        code = "-".join(
            "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(4))
            for _ in range(4)
        )
        if code not in codes:
            codes.append(code)
    return codes


def _normalize_recovery(code: str) -> str:
    normalized = str(code).upper().replace("-", "").replace(" ", "")
    return "".join(normalized.split())


def hash_recovery_code(code: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.sha256(
        b"infrapilot-recovery-v2:" + salt
        + _normalize_recovery(code).encode()).hexdigest()
    return f"rc2${salt.hex()}${digest}"


def recovery_code_matches(code: str, stored_hash: str) -> bool:
    stored = str(stored_hash)
    normalized = _normalize_recovery(code)
    if stored.startswith("rc2$"):
        parts = stored.split("$")
        if len(parts) != 3:
            return False
        try:
            salt = bytes.fromhex(parts[1])
        except ValueError:
            return False
        if len(salt) != 16 or len(parts[2]) != 64:
            return False
        digest = hashlib.sha256(
            b"infrapilot-recovery-v2:" + salt
            + normalized.encode()).hexdigest()
        return hmac.compare_digest(digest, parts[2])
    legacy = hashlib.sha256(normalized.encode()).hexdigest()
    return hmac.compare_digest(legacy, stored)


SECRET_PREFIX = "enc:v1:"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _secret_keys(key: bytes) -> tuple[bytes, bytes]:
    if len(key) < 32:
        raise ValueError("cle de chiffrement trop courte")
    return (
        hmac.new(key, b"infrapilot-totp-enc-v1", hashlib.sha256).digest(),
        hmac.new(key, b"infrapilot-totp-mac-v1", hashlib.sha256).digest(),
    )


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    produced = 0
    while produced < length:
        block = hmac.new(
            enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256
        ).digest()
        blocks.append(block)
        produced += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret(plaintext: str, key: bytes) -> str:
    enc_key, mac_key = _secret_keys(key)
    nonce = secrets.token_bytes(16)
    raw = str(plaintext).encode()
    stream = _keystream(enc_key, nonce, len(raw))
    cipher = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(
        mac_key, SECRET_PREFIX.encode() + nonce + cipher, hashlib.sha256
    ).digest()
    return SECRET_PREFIX + ":".join(
        (_b64url(nonce), _b64url(cipher), _b64url(tag))
    )


def is_encrypted_secret(value) -> bool:
    return isinstance(value, str) and value.startswith(SECRET_PREFIX)


def decrypt_secret(value: str, key: bytes) -> str:
    if not is_encrypted_secret(value):
        raise ValueError("secret non chiffre")
    parts = value[len(SECRET_PREFIX):].split(":")
    if len(parts) != 3:
        raise ValueError("secret chiffre invalide")
    try:
        nonce, cipher, tag = (_unb64url(part) for part in parts)
    except (ValueError, TypeError):
        raise ValueError("secret chiffre invalide") from None
    enc_key, mac_key = _secret_keys(key)
    expected = hmac.new(
        mac_key, SECRET_PREFIX.encode() + nonce + cipher, hashlib.sha256
    ).digest()
    if len(nonce) != 16 or not hmac.compare_digest(expected, tag):
        raise ValueError("secret chiffre altere ou cle incorrecte")
    stream = _keystream(enc_key, nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode()
