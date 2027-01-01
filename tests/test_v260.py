import hashlib
import http.cookiejar
import json
import secrets
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from infrapilot import webauthn
from infrapilot.qrcode import _ecc, _format_bits, _version_bits, qr_matrix, qr_svg
from infrapilot.server import InfraPilotServer
from infrapilot.storage import Storage


def cbor(value) -> bytes:
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, bytes):
        return _cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return _cbor_head(4, len(value)) + b"".join(cbor(v) for v in value)
    if isinstance(value, dict):
        return _cbor_head(5, len(value)) + b"".join(
            cbor(k) + cbor(v) for k, v in value.items()
        )
    raise TypeError(value)


def _cbor_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    if value < 65536:
        return bytes([(major << 5) | 25]) + struct.pack(">H", value)
    return bytes([(major << 5) | 26]) + struct.pack(">I", value)


def der_int(value: int) -> bytes:
    raw = value.to_bytes((value.bit_length() + 8) // 8, "big")
    return b"\x02" + bytes([len(raw)]) + raw


class QrTests(unittest.TestCase):
    def test_format_and_version_bits(self):
        self.assertEqual(_format_bits(0), 0x5412)
        self.assertEqual(_version_bits(7), 0x07C94)

    def test_matrix_structure_and_svg(self):
        uri = (
            "otpauth://totp/InfraPilot:ahmed?secret="
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=InfraPilot"
            "&algorithm=SHA1&digits=6&period=30"
        )
        matrix = qr_matrix(uri)
        self.assertEqual(len(matrix), 49)
        self.assertTrue(all(matrix[0][x] for x in range(7)))
        self.assertTrue(matrix[3][3])
        self.assertFalse(matrix[1][1])
        svg = qr_svg(uri)
        self.assertIn('fill="#ffffff"', svg)
        self.assertIn('fill="#000000"', svg)

    def test_reed_solomon_syndrome_zero(self):
        data = list(b"InfraPilot QR test payload 12345")
        ecc = _ecc(data, 18)
        self.assertEqual(_ecc(data + ecc, 18), [0] * 18)

    def test_capacity_versions(self):
        self.assertEqual(len(qr_matrix("A" * 14)), 21)
        self.assertEqual(len(qr_matrix("A" * 15)), 25)
        self.assertEqual(len(qr_matrix("A" * 213)), 57)
        with self.assertRaises(ValueError):
            qr_matrix("A" * 214)


class CborTests(unittest.TestCase):
    def test_round_trip(self):
        value = {"fmt": "none", "attStmt": {}, 1: [b"\x00\xff", -7, "x"]}
        self.assertEqual(webauthn.cbor_decode(cbor(value)), value)

    def test_rejects_trailing_and_truncated(self):
        with self.assertRaises(ValueError):
            webauthn.cbor_decode(cbor(1) + b"\x00")
        with self.assertRaises(ValueError):
            webauthn.cbor_decode(b"\x5a\x00\x00")


class EcKey:
    def __init__(self):
        self.d = int.from_bytes(
            hashlib.sha256(b"infrapilot-test-key").digest(), "big"
        ) % (webauthn.P256_N - 1) + 1
        x, y = webauthn._point_mul(
            self.d, (webauthn.P256_GX, webauthn.P256_GY)
        )
        self.x = x.to_bytes(32, "big")
        self.y = y.to_bytes(32, "big")
        self.public = {
            "kty": 2, "alg": -7,
            "x": webauthn.b64url_encode(self.x),
            "y": webauthn.b64url_encode(self.y),
        }

    def sign(self, message: bytes) -> bytes:
        digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
        k = int.from_bytes(
            hashlib.sha256(b"k" + message).digest(), "big"
        ) % (webauthn.P256_N - 1) + 1
        r = webauthn._point_mul(
            k, (webauthn.P256_GX, webauthn.P256_GY)
        )[0] % webauthn.P256_N
        s = pow(k, -1, webauthn.P256_N) * (
            digest + r * self.d
        ) % webauthn.P256_N
        body = der_int(r) + der_int(s)
        return b"\x30" + bytes([len(body)]) + body


def client_data(kind: str, challenge: bytes, origin: str) -> bytes:
    return json.dumps({
        "type": kind,
        "challenge": webauthn.b64url_encode(challenge),
        "origin": origin,
        "crossOrigin": False,
    }).encode()


def registration(key: EcKey, challenge: bytes, origin: str, rp: str,
                 cred_id: bytes = b"test-credential-id-01") -> dict:
    cose = cbor({1: 2, 3: -7, -1: 1, -2: key.x, -3: key.y})
    auth_data = (
        hashlib.sha256(rp.encode()).digest()
        + bytes([0x45]) + struct.pack(">I", 0)
        + b"\x00" * 16 + struct.pack(">H", len(cred_id)) + cred_id + cose
    )
    attestation = cbor(
        {"fmt": "none", "attStmt": {}, "authData": auth_data}
    )
    return {
        "id": webauthn.b64url_encode(cred_id),
        "rawId": webauthn.b64url_encode(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": webauthn.b64url_encode(
                client_data("webauthn.create", challenge, origin)
            ),
            "attestationObject": webauthn.b64url_encode(attestation),
        },
    }


def assertion(key: EcKey, challenge: bytes, origin: str, rp: str,
              count: int = 1,
              cred_id: bytes = b"test-credential-id-01") -> dict:
    auth_data = (
        hashlib.sha256(rp.encode()).digest()
        + bytes([0x05]) + struct.pack(">I", count)
    )
    raw_client = client_data("webauthn.get", challenge, origin)
    signature = key.sign(auth_data + hashlib.sha256(raw_client).digest())
    return {
        "id": webauthn.b64url_encode(cred_id),
        "rawId": webauthn.b64url_encode(cred_id),
        "type": "public-key",
        "response": {
            "clientDataJSON": webauthn.b64url_encode(raw_client),
            "authenticatorData": webauthn.b64url_encode(auth_data),
            "signature": webauthn.b64url_encode(signature),
        },
    }


class WebAuthnTests(unittest.TestCase):
    def setUp(self):
        self.key = EcKey()
        self.challenge = b"C" * 32
        self.origin = "http://127.0.0.1:8765"
        self.rp = "127.0.0.1"

    def test_ecdsa_verify_and_reject(self):
        signature = self.key.sign(b"message")
        self.assertTrue(
            webauthn.ecdsa_verify(self.key.public, b"message", signature)
        )
        self.assertFalse(
            webauthn.ecdsa_verify(self.key.public, b"other", signature)
        )

    def test_registration_and_authentication(self):
        verified = webauthn.verify_registration(
            registration(self.key, self.challenge, self.origin, self.rp),
            self.challenge, self.origin, self.rp,
        )
        stored = {
            "public_key": verified["public_key"], "sign_count": 0,
        }
        result = webauthn.verify_authentication(
            assertion(self.key, self.challenge, self.origin, self.rp),
            self.challenge, self.origin, self.rp, stored,
        )
        self.assertEqual(result["sign_count"], 1)
        self.assertTrue(result["user_verified"])

    def test_rejections(self):
        cred = registration(self.key, self.challenge, self.origin, self.rp)
        with self.assertRaises(ValueError):
            webauthn.verify_registration(
                cred, b"D" * 32, self.origin, self.rp
            )
        with self.assertRaises(ValueError):
            webauthn.verify_registration(
                cred, self.challenge, "http://evil.example", self.rp
            )
        with self.assertRaises(ValueError):
            webauthn.verify_registration(
                cred, self.challenge, self.origin, "localhost"
            )
        stored = {"public_key": self.key.public, "sign_count": 5}
        with self.assertRaises(ValueError):
            webauthn.verify_authentication(
                assertion(self.key, self.challenge, self.origin,
                          self.rp, count=5),
                self.challenge, self.origin, self.rp, stored,
            )

    def test_rsa_verify(self):
        prime = self._prime()
        other = self._prime()
        n = prime * other
        e = 65537
        d = pow(e, -1, (prime - 1) * (other - 1))
        size = (n.bit_length() + 7) // 8
        digest = hashlib.sha256(b"message").digest()
        tail = bytes.fromhex(
            "3031300d060960864801650304020105000420"
        ) + digest
        encoded = (
            b"\x00\x01" + b"\xff" * (size - len(tail) - 3)
            + b"\x00" + tail
        )
        signature = pow(
            int.from_bytes(encoded, "big"), d, n
        ).to_bytes(size, "big")
        public = {
            "kty": 3, "alg": -257,
            "n": webauthn.b64url_encode(n.to_bytes(size, "big")),
            "e": webauthn.b64url_encode(e.to_bytes(3, "big")),
        }
        self.assertTrue(webauthn.rsa_verify(public, b"message", signature))
        self.assertFalse(webauthn.rsa_verify(public, b"other", signature))

    @staticmethod
    def _prime() -> int:
        while True:
            candidate = secrets.randbits(1024) | (1 << 1023) | 1
            if all(
                pow(base, candidate - 1, candidate) == 1
                for base in (2, 3, 5, 7, 11, 13)
            ):
                return candidate


class EndpointTests(unittest.TestCase):
    def test_passkey_ceremony_over_http(self):
        with tempfile.TemporaryDirectory() as tmp:
            storage = Storage(Path(tmp) / "data" / "test.db")
            server = InfraPilotServer(
                ("127.0.0.1", 0), [], storage, public_ip=False
            )
            thread = threading.Thread(
                target=server.serve_forever, daemon=True
            )
            thread.start()
            port = server.server_address[1]
            origin = f"http://127.0.0.1:{port}"
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPCookieProcessor(jar)
            )

            def call(path, body=None, method="POST", host=None):
                request = urllib.request.Request(
                    origin + path,
                    data=json.dumps(body or {}).encode()
                    if method == "POST" else None,
                    headers={
                        "Content-Type": "application/json",
                        "X-InfraPilot": "1",
                        **({"Host": host} if host else {}),
                    },
                    method=method,
                )
                try:
                    with opener.open(request, timeout=10) as response:
                        return response.status, json.loads(response.read())
                except urllib.error.HTTPError as exc:
                    with exc:
                        return exc.code, json.loads(exc.read() or b"{}")

            try:
                status, _ = call("/api/passkey/register/options")
                self.assertEqual(status, 401)
                status, _ = call("/api/setup", {
                    "username": "ahmed", "password": "password123",
                })
                self.assertEqual(status, 200)
                status, setup = call("/api/totp/setup", {"password": "password123"})
                self.assertEqual(status, 200)
                self.assertIn("<svg", setup["qr_svg"])
                status, options = call("/api/passkey/register/options", {"password": "password123"})
                self.assertEqual(status, 200)
                self.assertEqual(options["rp"]["id"], "127.0.0.1")
                status, data = call(
                    "/api/passkey/register/options",
                    {"password": "password123"},
                    host=f"192.168.1.5:{port}",
                )
                self.assertEqual(status, 400)
                key = EcKey()
                challenge = webauthn.b64url_decode(options["challenge"])
                body = registration(key, challenge, origin, "127.0.0.1")
                body["password"] = "password123"
                status, data = call("/api/passkey/register", body)
                self.assertEqual(status, 200, data)
                status, data = call("/api/totp", method="GET")
                self.assertEqual(len(data["passkeys"]), 1)
                call("/api/logout")
                status, data = call("/api/login", {
                    "username": "ahmed", "password": "password123",
                })
                self.assertEqual(status, 200)
                self.assertTrue(data["passkey_available"])
                self.assertFalse(data["totp_available"])
                status, options = call("/api/login/passkey/options")
                self.assertEqual(status, 200)
                challenge = webauthn.b64url_decode(options["challenge"])
                status, data = call(
                    "/api/login/passkey",
                    assertion(key, challenge, origin, "127.0.0.1"),
                )
                self.assertEqual(status, 200, data)
                status, data = call("/api/me", method="GET")
                self.assertEqual(data["user"]["username"], "ahmed")
                cred_id = webauthn.b64url_encode(b"test-credential-id-01")
                request = urllib.request.Request(
                    origin + "/api/passkey/" + cred_id,
                    data=json.dumps({"password": "password123"}).encode(),
                    headers={"Content-Type": "application/json",
                             "X-InfraPilot": "1"}, method="DELETE")
                try:
                    with opener.open(request, timeout=10) as response:
                        status = response.status
                        data = json.loads(response.read())
                except urllib.error.HTTPError as exc:
                    with exc:
                        status, data = exc.code, json.loads(exc.read() or b"{}")
                self.assertEqual(status, 200)
                status, data = call("/api/totp", method="GET")
                self.assertEqual(data["passkeys"], [])
            finally:
                server.shutdown()
                server.server_close()
                storage.close()


if __name__ == "__main__":
    unittest.main()
