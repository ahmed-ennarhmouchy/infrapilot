from __future__ import annotations

import hmac
import sys
import ipaddress
import json
import re
import secrets
import socket
import ssl
import time
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import auth, webauthn
from .qrcode import qr_svg
from .audit import audit
from .changes import detect_changes
from .collector import collect
from .identify import identify
from .collector import _devices
from .netdiag import apply_fix, run_diagnostic
from .presence import outbound_connections, relative_fr
from .report import render_report
from .security import clean_text, is_lan_ip, sanitize_agent, security_scan, valid_password, valid_username
from .scan import _ping, scan_changes, scan_network
from .storage import Storage
from .updates import check_updates

DASHBOARD_PATH = Path(__file__).with_name("dashboard.html")
DASHBOARD = b"" if DASHBOARD_PATH.is_symlink() else DASHBOARD_PATH.read_bytes()
WEEK = timedelta(days=7)
COOKIE = "infrapilot_session"
SECURE_COOKIE = "__Host-infrapilot_session"
IDLE_TIMEOUT = 24 * 3600
MAX_USERS = 200


def is_loopback_host(host: str) -> bool:
    name = str(host or "").strip().lower().strip("[]")
    if name in ("localhost", ""):
        return name == "localhost"
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def subnet_key(ip: str) -> str:
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return ""
    if address.is_loopback:
        return "loopback"
    bits = 24 if address.version == 4 else 64
    return str(ipaddress.ip_network(
        f"{address}/{bits}", strict=False).network_address) + f"/{bits}"


class InfraPilotServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128
    max_connections_per_ip = 16
    tls_handshake_timeout = 10

    def __init__(self, address, targets: list[dict], storage: Storage,
                 public_ip: bool = True, agent_token: str = "",
                 allow_http_lan: bool = False,
                 session_binding: str = "strict",
                 allow_uv_preferred: bool = False):
        super().__init__(address, Handler)
        self.targets = targets
        self.storage = storage
        self.public_ip = public_ip
        self.agent_token = agent_token if len(agent_token) >= 16 \
            and agent_token != "changez-ce-token-secret" else ""
        self.lock = threading.Lock()
        self.latest: tuple[dict, dict] | None = None
        self.secure = False
        self.tls_cert = ""
        self.bind_host = str(address[0])
        self.allow_http_lan = bool(allow_http_lan)
        self.session_binding = session_binding \
            if session_binding in ("strict", "off") else "strict"
        self.allow_uv_preferred = bool(allow_uv_preferred)
        self.login_attempts: dict[str, list[float]] = {}
        self.user_attempts: dict[str, list[float]] = {}
        self.global_attempts: dict[str, list[float]] = {}
        self.agent_attempts: dict[str, list[float]] = {}
        self.heavy_lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(64)
        self._outbound_cache: tuple[float, dict] | None = None
        self._security_cache: dict | None = None
        self.webauthn_challenges: dict[str, tuple[bytes, str, str, float]] = {}
        self.enroll_attempts: dict[str, list[float]] = {}
        self.rate_lock = threading.Lock()
        self.challenge_lock = threading.Lock()
        self.admin_attempts: dict[str, list[float]] = {}
        self.passkey_attempts: dict[str, list[float]] = {}
        self._ip_counts: dict[str, int] = {}
        self._ip_lock = threading.Lock()
        self._last_check_manual: float | None = None
        self._last_weekly_manual: float | None = None
        self._cooldown_lock = threading.Lock()

    def process_request(self, request, client_address):
        ip = client_address[0] if client_address else ""
        with self._ip_lock:
            if self._ip_counts.get(ip, 0) >= self.max_connections_per_ip:
                request.close()
                return
            self._ip_counts[ip] = self._ip_counts.get(ip, 0) + 1
        if not self._slots.acquire(blocking=False):
            self._release_ip(ip)
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            self._release_ip(ip)
            raise

    def _release_ip(self, ip: str) -> None:
        with self._ip_lock:
            remaining = self._ip_counts.get(ip, 0) - 1
            if remaining > 0:
                self._ip_counts[ip] = remaining
            else:
                self._ip_counts.pop(ip, None)

    def process_request_thread(self, request, client_address):
        try:
            if isinstance(request, ssl.SSLSocket):
                request.settimeout(self.tls_handshake_timeout)
                try:
                    request.do_handshake()
                except (OSError, ssl.SSLError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
            self._release_ip(client_address[0] if client_address else "")

    def handle_error(self, request, client_address):
        pass

    def run_check(self, force_save: bool = False) -> tuple[dict, dict]:
        with self.lock:
            if self.latest and not force_save:
                try:
                    age = (datetime.now(timezone.utc) - datetime.fromisoformat(
                        self.latest[0]["generated_at"])).total_seconds()
                except (KeyError, ValueError):
                    age = 999
                if age < 10:
                    return self.latest
            snapshot = collect(self.targets, public_ip=self.public_ip)
            weekly = self.storage.last_weekly()
            if weekly:
                snapshot["updates"] = weekly
            result = audit(snapshot, history=self.storage.history())
            self.latest = (snapshot, result)
            if force_save or self._save_due(snapshot):
                previous = self.storage.previous_snapshot()
                if previous:
                    events = detect_changes(previous, snapshot)
                    if events:
                        self.storage.save_events(snapshot["generated_at"], events)
                self.storage.save(snapshot, result)
            return snapshot, result

    def _save_due(self, snapshot: dict) -> bool:
        last = self.storage.last_saved_at()
        if not last:
            return True
        try:
            delta = datetime.fromisoformat(snapshot["generated_at"]) - datetime.fromisoformat(last)
            return delta.total_seconds() >= 60
        except ValueError:
            return True

    def weekly_due(self) -> bool:
        weekly = self.storage.last_weekly()
        if not weekly:
            return True
        try:
            checked = datetime.fromisoformat(weekly["checked_at"])
        except (KeyError, ValueError):
            return True
        return datetime.now(checked.tzinfo) - checked >= WEEK

    def run_weekly(self) -> dict:
        if not self.heavy_lock.acquire(blocking=False):
            raise RuntimeError("busy")
        try:
            payload = check_updates()
            with self.lock:
                self.storage.save_weekly(payload)
            return payload
        finally:
            self.heavy_lock.release()

    def run_scan(self) -> dict:
        if not self.heavy_lock.acquire(blocking=False):
            raise RuntimeError("busy")
        try:
            return self._run_scan_locked()
        finally:
            self.heavy_lock.release()

    def _run_scan_locked(self) -> dict:
        payload = scan_network()
        with self.lock:
            previous = self.storage.last_scan()
            events = scan_changes(previous, payload)
            if events:
                self.storage.save_events(payload["scanned_at"], events)
            self.storage.save_scan(payload)
            if not payload.get("error"):
                self.storage.update_presence(payload.get("devices", []),
                                             payload["scanned_at"])
        return payload

    def presence_payload(self) -> dict:
        devices = self.storage.presence()
        for device in devices:
            device["last_seen_label"] = relative_fr(device["last_seen"])
            device["first_seen_label"] = relative_fr(device["first_seen"])
        now = time.monotonic()
        if self._outbound_cache and now - self._outbound_cache[0] < 30:
            outbound = self._outbound_cache[1]
        else:
            outbound = outbound_connections()
            self._outbound_cache = (now, outbound)
        return {
            "devices": devices,
            "online": sum(1 for d in devices if d["online"]),
            "total": len(devices),
            "self_connections": outbound,
        }

    def presence_loop(self) -> None:
        while True:
            threading.Event().wait(60)
            try:
                self.check_presence()
            except Exception as exc:
                print(f"InfraPilot: {exc}", file=sys.stderr)

    def check_presence(self) -> None:
        known = self.storage.presence()[:64]
        targets = []
        for device in known:
            try:
                address = ipaddress.IPv4Address(device["ip"])
            except ValueError:
                continue
            if is_lan_ip(device["ip"]):
                targets.append(device)
        if not targets:
            return
        arp_ips = {d["ip"] for d in _devices()}
        with ThreadPoolExecutor(max_workers=32) as pool:
            pings = list(pool.map(_ping, [d["ip"] for d in targets]))
        results = {
            device["key"]: bool(ok or device["ip"] in arp_ips)
            for device, ok in zip(targets, pings)
        }
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self.lock:
            self.storage.touch_presence(results, now)

    def scan_loop(self) -> None:
        threading.Event().wait(10)
        while True:
            try:
                self.run_scan()
            except Exception as exc:
                print(f"InfraPilot: {exc}", file=sys.stderr)
            threading.Event().wait(900)

    def weekly_loop(self) -> None:
        while True:
            try:
                if self.weekly_due():
                    self.run_weekly()
            except Exception as exc:
                print(f"InfraPilot: {exc}", file=sys.stderr)
            threading.Event().wait(3600)


class Handler(BaseHTTPRequestHandler):
    server: InfraPilotServer
    server_version = "InfraPilot"
    sys_version = ""
    timeout = 15
    request_deadline = 30
    max_headers = 64
    max_header_bytes = 16384

    def setup(self) -> None:
        super().setup()
        self._deadline = time.monotonic() + self.request_deadline
        self._deadline_timer = threading.Timer(
            self.request_deadline, self._expire_connection)
        self._deadline_timer.daemon = True
        self._deadline_timer.start()

    def _expire_connection(self) -> None:
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.connection.close()
        except OSError:
            pass

    def finish(self) -> None:
        timer = getattr(self, "_deadline_timer", None)
        if timer:
            timer.cancel()
        try:
            super().finish()
        except (OSError, ValueError):
            pass

    def parse_request(self) -> bool:
        if not super().parse_request():
            return False
        items = self.headers.items()
        total = sum(len(name) + len(value) + 4 for name, value in items)
        if len(items) > self.max_headers or total > self.max_header_bytes:
            self._json({"error": "en_tetes_trop_grands"}, status=431)
            return False
        timer = getattr(self, "_deadline_timer", None)
        if timer:
            timer.cancel()
        return True

    def log_message(self, format: str, *args) -> None:
        pass

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        host = hosts[0].strip().lower()
        if host.startswith("[") and "]" in host:
            hostname, _, rest = host[1:].partition("]")
            port = rest[1:] if rest.startswith(":") else ""
            if rest and not port.isdigit():
                return False
        elif host.count(":") == 1:
            hostname, port = host.rsplit(":", 1)
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                return False
        elif ":" in host:
            return False
        else:
            hostname = host
        if hostname in ("localhost", "127.0.0.1", "::1",
                        "infrapilot.local"):
            return True
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return bool(re.fullmatch(
                r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", hostname)) \
                and self.server.server_address[0] not in (
                    "127.0.0.1", "::1", "localhost")
        return address.is_private or address.is_loopback

    def _framing_ok(self) -> bool:
        for name in ("Host", "Cookie", "Authorization"):
            if len(self.headers.get_all(name) or []) > 1:
                return False
        return self._host_ok()

    def send_response(self, code, message=None):
        self.log_request(code)
        self.send_response_only(code, message)

    def _rate_limited(self, store: dict, limit: int,
                      key: str | None = None) -> bool:
        now = time.monotonic()
        bucket = self.client_address[0] if key is None else key
        with self.server.rate_lock:
            if len(store) > 4096:
                for name in list(store):
                    store[name] = [t for t in store[name]
                                   if now - t < 300]
                    if not store[name]:
                        del store[name]
            attempts = [t for t in store.get(bucket, [])
                        if now - t < 300]
            if len(attempts) >= limit:
                store[bucket] = attempts
                return True
            attempts.append(now)
            store[bucket] = attempts
            reserved = getattr(self, "_reserved", None)
            if reserved is None:
                reserved = self._reserved = []
            reserved.append((store, bucket, now))
            return False

    def _auth_rate_limited(self, username: str = "") -> bool:
        if self._rate_limited(self.server.login_attempts, 20):
            return True
        name = str(username or "").strip().lower()[:64]
        if name and self._rate_limited(
                self.server.user_attempts, 5, key=name):
            return True
        return self._rate_limited(
            self.server.global_attempts, 100, key="global")

    def _record_failure(self, store: dict) -> None:
        pass

    def _release_attempts(self, store: dict) -> None:
        stores = [store]
        if store is self.server.login_attempts:
            stores += [self.server.user_attempts,
                       self.server.global_attempts]
        with self.server.rate_lock:
            kept = []
            for item_store, bucket, stamp in getattr(
                    self, "_reserved", []):
                if any(item_store is item for item in stores):
                    attempts = item_store.get(bucket, [])
                    if stamp in attempts:
                        attempts.remove(stamp)
                else:
                    kept.append((item_store, bucket, stamp))
            self._reserved = kept

    def _heavy(self, action) -> None:
        if not self.server.heavy_lock.acquire(blocking=False):
            self._json({"error": "operation_en_cours"}, status=409)
            return
        try:
            self._json(action())
        except Exception as exc:
            print(f"InfraPilot: {exc}", file=sys.stderr)
            self._json({"error": "erreur_interne"}, status=500)
        finally:
            self.server.heavy_lock.release()

    def _send(self, body: bytes, content_type: str, status: int = 200,
              filename: str | None = None, cookie: str | None = None,
              nonce: str = "") -> None:
        self.send_response(status)
        script_src = f"'nonce-{nonce}'" if nonce else "'self'"
        self.send_header("Content-Security-Policy",
                         f"default-src 'self'; script-src {script_src}; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; form-action 'self'; object-src 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.server.secure:
            self.send_header(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains")
        self.send_header(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), "
            "usb=(), publickey-credentials-get=(self), "
            "publickey-credentials-create=(self)")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            safe = re.sub(r"[^A-Za-z0-9._-]", "-", filename)[:120]
            self.send_header("Content-Disposition", f'attachment; filename="{safe}"')
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _json(self, payload: dict, status: int = 200, cookie: str | None = None) -> None:
        self._send(json.dumps(payload).encode(), "application/json; charset=utf-8",
                   status=status, cookie=cookie)

    def _body(self, limit: int = 16384) -> dict | None:
        lengths = self.headers.get_all("Content-Length") or []
        if len(lengths) > 1 or self.headers.get("Transfer-Encoding"):
            return None
        raw_length = (lengths[0] if lengths else "0").strip()
        if not re.fullmatch(r"[0-9]+", raw_length):
            return None
        length = int(raw_length)
        if length < 0 or length > limit:
            return None
        if length == 0:
            return {}
        content_type = (self.headers.get("Content-Type") or "")
        if content_type.split(";")[0].strip().lower() != "application/json":
            return None
        chunks = []
        remaining = length
        deadline = getattr(self, "_deadline",
                           time.monotonic() + self.request_deadline)
        try:
            while remaining > 0:
                left = deadline - time.monotonic()
                if left <= 0:
                    return None
                self.connection.settimeout(min(15, left))
                chunk = self.rfile.read1(min(8192, remaining))
                if not chunk:
                    return None
                chunks.append(chunk)
                remaining -= len(chunk)
            data = json.loads(b"".join(chunks))
        except (ValueError, OSError, RecursionError):
            return None
        finally:
            try:
                self.connection.settimeout(15)
            except OSError:
                pass
        return data if isinstance(data, dict) else None

    def _cookie_name(self) -> str:
        return SECURE_COOKIE if self.server.secure else COOKIE

    def _session(self) -> tuple[str, str, dict] | None:
        cookie = SimpleCookie(self.headers.get("Cookie") or "")
        morsel = cookie.get(self._cookie_name())
        if not morsel:
            return None
        hashed = auth.token_hash(morsel.value)
        session = self.server.storage.session_user(hashed)
        if not session:
            return None
        if auth.is_expired(session["expires_at"]):
            self.server.storage.delete_session(hashed)
            return None
        if session.get("disabled"):
            self.server.storage.delete_session(hashed)
            return None
        last_seen = session.get("last_seen_at") or session.get(
            "created_at") or ""
        try:
            idle = (
                datetime.now(timezone.utc)
                - datetime.fromisoformat(last_seen)
            ).total_seconds()
        except (ValueError, TypeError):
            idle = None
        if idle is not None and idle > IDLE_TIMEOUT:
            self.server.storage.delete_session(hashed)
            return None
        if not session.get("pending") \
                and self.server.session_binding == "strict":
            stored_subnet = subnet_key(session.get("ip") or "")
            current_subnet = subnet_key(self.client_address[0])
            stored_ua = session.get("user_agent") or ""
            current_ua = clean_text(
                self.headers.get("User-Agent") or "", 160)
            if (stored_subnet and current_subnet
                    and stored_subnet != current_subnet) \
                    or (stored_ua and stored_ua != current_ua):
                self.server.storage.delete_session(hashed)
                self._audit(session["username"],
                            "session_binding_mismatch",
                            session["username"],
                            "subnet" if stored_subnet != current_subnet
                            else "user_agent")
                return None
        if idle is None or idle > 60:
            self.server.storage.touch_session(hashed, self._now())
        return morsel.value, hashed, session

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def _audit(self, actor: str, action: str, target: str = "",
               detail: str = "") -> None:
        try:
            self.server.storage.audit(
                self._now(), actor, action, target, detail,
                self.client_address[0],
            )
        except Exception as exc:
            print(f"InfraPilot audit: {exc}", file=sys.stderr)

    def _policy_2fa(self) -> bool:
        return self.server.storage.get_setting("require_2fa") == "1"

    def _has_factor(self, info: dict) -> bool:
        return bool(info.get("totp_enabled") or info.get("passkey_count"))

    def _current_user(self) -> dict | None:
        found = self._session()
        if not found:
            return None
        if int(found[2].get("pending") or 0) == 3 \
                and not self._policy_2fa() \
                and not found[2].get("must_change_password"):
            self.server.storage.set_session_pending(
                found[1], 0, auth.session_expiry())
            found[2]["pending"] = 0
        if found[2].get("pending"):
            return None
        session = found[2]
        if session.get("disabled") or session.get("must_change_password"):
            return None
        if self._policy_2fa() and not self._has_factor(session):
            return None
        user = self.server.storage.get_user(session["username"])
        return {
            "username": session["username"], "role": session["role"],
            "totp_enabled": bool(user and user.get("totp_enabled")),
            "passkey_count": int(user.get("passkey_count", 0)) if user else 0,
            "policy_2fa": self._policy_2fa(),
        }

    def _pending_session(self, kinds: tuple = (1, 2, 3)) -> tuple[str, str, dict] | None:
        found = self._session()
        if not found or int(found[2].get("pending") or 0) not in kinds:
            return None
        if found[2].get("disabled"):
            self.server.storage.delete_session(found[1])
            return None
        return found

    def _enroll_user(self) -> dict | None:
        found = self._pending_session((3,))
        if found and not found[2].get("must_change_password"):
            session = found[2]
            return {
                "username": session["username"], "role": session["role"],
                "totp_enabled": bool(session.get("totp_enabled")),
                "passkey_count": int(session.get("passkey_count", 0)),
                "policy_2fa": self._policy_2fa(), "enrollment": True,
            }
        return self._current_user()

    def _finish_pending(self, found, detail: str = "") -> None:
        token, hashed, session = found
        storage = self.server.storage
        user = storage.get_user(session["username"])
        if not user or user.get("disabled"):
            storage.delete_session(hashed)
            self._json({"error": "Identifiants incorrects"}, status=401)
            return
        if user.get("must_change_password"):
            storage.set_session_pending(hashed, 2, auth.pending_expiry(15))
            self._json(
                {"must_change_password": True,
                 "username": user["username"], "role": user["role"]},
                cookie=self._cookie(token, 900),
            )
            return
        if self._policy_2fa() and not self._has_factor(user):
            storage.set_session_pending(hashed, 3, auth.pending_expiry(15))
            self._json(
                {"enrollment_required": True, "policy_2fa": True,
                 "username": user["username"], "role": user["role"]},
                cookie=self._cookie(token, 900),
            )
            return
        token = self._rotate_session(found, user["username"])
        if not token:
            self._json({"error": "Session expirée"}, status=401)
            return
        storage.set_last_login(user["username"], self._now())
        self._release_attempts(self.server.login_attempts)
        self._audit(user["username"], "login_success", user["username"],
                    detail)
        self._json(
            {"username": user["username"], "role": user["role"]},
            cookie=self._cookie(token, auth.SESSION_DAYS * 86400),
        )

    def _rotate_session(self, found, username: str) -> str:
        token = auth.new_session_token()
        if not self.server.storage.rotate_session(
                found[1], auth.token_hash(token), username,
                auth.session_expiry(), self._now(),
                ip=self.client_address[0],
                user_agent=self.headers.get("User-Agent") or ""):
            return ""
        return token

    def _rp_origin(self) -> tuple[str, str] | None:
        host = (self.headers.get("Host") or "").strip()
        if not host or len(host) > 255 or any(c in host for c in " /\\@#?"):
            return None
        if host.startswith("[") and "]" in host:
            hostname, _, port = host[1:].partition("]")
            port = port[1:] if port.startswith(":") else ""
            if port and not port.isdigit():
                return None
            hostname = hostname.lower()
        elif host.count(":") == 1:
            hostname, port = host.rsplit(":", 1)
            hostname = hostname.lower()
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                return None
        elif ":" in host:
            return None
        else:
            hostname = host.lower()
        if not hostname or not re.fullmatch(
                r"[a-z0-9.-]+|::1", hostname):
            return None
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if not self.server.secure and hostname not in (
                "localhost", "127.0.0.1", "::1"):
            return None
        if address is not None and not address.is_loopback \
                and not self.server.secure:
            return None
        scheme = "https" if self.server.secure else "http"
        return hostname, f"{scheme}://{host}"

    def _new_challenge(self, session_hash: str, purpose: str,
                       username: str) -> bytes:
        challenge = secrets.token_bytes(32)
        now = time.monotonic()
        with self.server.challenge_lock:
            self.server.webauthn_challenges = {
                key: value for key, value in
                self.server.webauthn_challenges.items() if value[3] > now
            }
            self.server.webauthn_challenges[session_hash] = (
                challenge, purpose, username, now + 300,
            )
        return challenge

    def _take_challenge(self, session_hash: str, purpose: str,
                        username: str) -> bytes | None:
        with self.server.challenge_lock:
            entry = self.server.webauthn_challenges.pop(session_hash, None)
        if not entry or entry[1] != purpose or entry[2] != username \
                or entry[3] <= time.monotonic():
            return None
        return entry[0]

    def _verify_second_factor(self, username: str, code: str) -> bool:
        try:
            secret = self.server.storage.totp_secret(username)
        except RuntimeError as exc:
            print(f"InfraPilot: {exc}", file=sys.stderr)
            return False
        if secret:
            counter = auth.totp_counter(secret, code)
            if counter is not None and self.server.storage.claim_totp_counter(
                    username, counter):
                return True
        return self.server.storage.use_recovery_code_value(
            username, code)

    def _cookie(self, token: str, max_age: int) -> str:
        return (
            f"{self._cookie_name()}={token}; Path=/; HttpOnly; "
            f"SameSite=Lax; Max-Age={max_age}"
            + ("; Secure" if self.server.secure else "")
        )

    def _step_up(self, user: dict, data: dict) -> bool:
        if user.get("enrollment"):
            return True
        password = data.get("password")
        if not isinstance(password, str) or not password:
            password = data.get("current_password")
        if not isinstance(password, str) or not password \
                or len(password) > 128:
            self._json({"error": "Mot de passe actuel requis"}, status=401)
            return False
        stored_user = self.server.storage.get_user(user["username"])
        stored = stored_user["password_hash"] if stored_user \
            else auth.DUMMY_HASH
        if not auth.verify_password(password, stored):
            self._record_failure(self.server.login_attempts)
            self._audit(user["username"], "step_up_failure",
                        user["username"])
            self._json({"error": "Mot de passe incorrect"}, status=401)
            return False
        return True

    def _rotate_full_session(self, username: str) -> str | None:
        found = self._session()
        if not found or found[2].get("pending"):
            return None
        token = auth.new_session_token()
        if not self.server.storage.rotate_session(
                found[1], auth.token_hash(token), username,
                auth.session_expiry(), self._now(),
                ip=self.client_address[0],
                user_agent=self.headers.get("User-Agent") or "",
                allow_full=True):
            return None
        return self._cookie(token, auth.SESSION_DAYS * 86400)

    def _require(self, action: str) -> dict | None:
        user = self._current_user()
        if not user:
            self._json({"error": "login_required"}, status=401)
            return None
        if not auth.can(user, action):
            self._json({"error": "admin_required"}, status=403)
            return None
        return user

    def _start_session(self, username: str, role: str,
                       pending: int = 0,
                       extra: dict | None = None) -> None:
        self._release_attempts(self.server.login_attempts)
        token = auth.new_session_token()
        minutes = 5 if pending == 1 else 15
        created = self.server.storage.create_session(
            auth.token_hash(token), username,
            auth.pending_expiry(minutes) if pending
            else auth.session_expiry(),
            pending=pending, created_at=self._now(),
            ip=self.client_address[0],
            user_agent=self.headers.get("User-Agent") or "",
        )
        if not created:
            self._json({"error": "Identifiants incorrects"}, status=401)
            return
        cookie = self._cookie(
            token, minutes * 60 if pending else auth.SESSION_DAYS * 86400
        )
        if not pending:
            self.server.storage.set_last_login(username, self._now())
            self._audit(username, "login_success", username)
        payload = (
            {"totp_required": pending == 1,
             "must_change_password": pending == 2,
             "enrollment_required": pending == 3,
             "username": username, "role": role, **(extra or {})}
            if pending else {"username": username, "role": role}
        )
        self._json(payload, cookie=cookie)

    def do_GET(self) -> None:
        if not self._framing_ok():
            self._json({"error": "requete_invalide"}, status=400)
            return
        path = urlparse(self.path).path
        storage = self.server.storage
        if path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(16)
            body = DASHBOARD.replace(
                b"__INFRAPILOT_NONCE__", nonce.encode())
            self._send(body, "text/html; charset=utf-8", nonce=nonce)
        elif path == "/api/me":
            user = self._current_user()
            pending = None
            if not user:
                found = self._pending_session()
                if found:
                    session = found[2]
                    kinds = {1: "second_factor", 2: "must_change_password",
                             3: "enrollment"}
                    pending = {
                        "state": kinds.get(int(session["pending"]), ""),
                        "username": session["username"],
                        "role": session["role"],
                        "totp_available": bool(session.get("totp_enabled")),
                        "passkey_available": bool(
                            session.get("passkey_count")),
                        "policy_2fa": self._policy_2fa(),
                    }
            self._json({
                "setup_required": storage.user_count() == 0,
                "user": user, "pending": pending,
                "policy_2fa": self._policy_2fa(),
            })
        elif path == "/api/status":
            if not self._require("view"):
                return
            snapshot, result = self.server.run_check()
            self._json({
                "snapshot": snapshot,
                "audit": result,
                "history": storage.history(),
                "events": storage.events(),
                "weekly": storage.last_weekly(),
                "scan": storage.last_scan(),
                "machines": storage.machines(),
                "presence": self.server.presence_payload(),
                "security": self.server._security_cache,
                "user": self._current_user(),
            })
        elif path == "/api/users":
            actor = self._require("admin")
            if not actor:
                return
            self._json({"users": storage.list_users(),
                        "policy_2fa": self._policy_2fa()})
        elif path == "/api/audit":
            if not self._require("admin"):
                return
            self._json({"audit": storage.audit_log(100)})
        elif path == "/api/sessions":
            user = self._require("view")
            if not user:
                return
            found = self._session()
            current_id = found[1][:16] if found else ""
            rows = storage.list_sessions(
                None if user["role"] == "admin" else user["username"]
            )
            self._json({"sessions": [
                {key: value for key, value in row.items()
                 if key != "token_hash"} | {
                     "current": row["id"] == current_id}
                for row in rows
                if not auth.is_expired(row["expires_at"])
            ]})
        elif path == "/api/totp":
            user = self._enroll_user()
            if not user:
                self._json({"error": "login_required"}, status=401)
                return
            self._json({
                "enabled": user["totp_enabled"],
                "policy_2fa": self._policy_2fa(),
                "enrollment": bool(user.get("enrollment")),
                "recovery_remaining": storage.recovery_remaining(
                    user["username"]
                ),
                "passkeys": [
                    {
                        "credential_id": item["credential_id"],
                        "created_at": item["created_at"],
                        "alg": item["public_key"].get("alg"),
                    }
                    for item in storage.passkeys(user["username"])
                ],
            })
        elif path == "/report":
            if not self._require("view"):
                return
            snapshot, result = self.server.run_check()
            body = render_report(snapshot, result).encode()
            self._send(body, "text/html; charset=utf-8",
                       filename="rapport-infrapilot-" + clean_text(snapshot["hostname"], 40).replace(" ", "-") + ".html")
        else:
            self._send(b"Introuvable", "text/plain; charset=utf-8", status=404)

    def do_POST(self) -> None:
        if not self._framing_ok():
            self._json({"error": "requete_invalide"}, status=400)
            return
        path = urlparse(self.path).path
        storage = self.server.storage
        if path != "/api/agent/report":
            if self.headers.get("X-InfraPilot") != "1":
                self._json({"error": "csrf"}, status=403)
                return
        if path == "/api/setup":
            if storage.user_count() > 0:
                self._json({"error": "already_configured"}, status=409)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username").strip() if isinstance(data.get("username"), str) else ""
            password = data.get("password") if isinstance(data.get("password"), str) else ""
            if not valid_username(username) or not valid_password(password):
                self._json({"error": "username (2-32, lettres/chiffres/._-) et mot de passe (8-128) requis"},
                           status=400)
                return
            if self._auth_rate_limited(username):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            created = datetime.now(timezone.utc).isoformat(timespec="seconds")
            if not storage.create_first_user(
                username, auth.hash_password(password), created
            ):
                self._json({"error": "already_configured"}, status=409)
                return
            self._audit(username, "account_created", username, "admin")
            self._start_session(username, "admin")
        elif path == "/api/login":
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username") if isinstance(data.get("username"), str) else ""
            username = username.strip()[:64]
            if self._auth_rate_limited(username):
                self._json({"error": "Trop de tentatives, réessayez dans 5 minutes"},
                           status=429)
                return
            password = data.get("password") if isinstance(data.get("password"), str) else ""
            user = storage.get_user(username)
            stored = user["password_hash"] if user else auth.DUMMY_HASH
            ok = auth.verify_password(password[:128], stored)
            if not user or not ok or len(password) > 128 \
                    or user.get("disabled"):
                self._record_failure(self.server.login_attempts)
                self._audit(username or "-", "login_failure",
                            username or "-",
                            "disabled" if user and user.get("disabled")
                            else "")
                self._json({"error": "Identifiants incorrects"}, status=401)
                return
            fresh = storage.get_user(username)
            if not fresh or fresh.get("disabled") \
                    or fresh["password_hash"] != user["password_hash"]:
                self._record_failure(self.server.login_attempts)
                self._audit(username, "login_failure", username, "stale")
                self._json({"error": "Identifiants incorrects"}, status=401)
                return
            user = fresh
            passkeys = storage.passkeys(username)
            if user.get("totp_enabled") or passkeys:
                self._start_session(
                    username, user["role"], pending=1,
                    extra={
                        "totp_available": bool(user.get("totp_enabled")),
                        "passkey_available": bool(passkeys),
                    },
                )
                return
            if user.get("must_change_password"):
                self._start_session(username, user["role"], pending=2)
                return
            if self._policy_2fa():
                self._start_session(
                    username, user["role"], pending=3,
                    extra={"policy_2fa": True},
                )
                return
            self._release_attempts(self.server.login_attempts)
            self._start_session(username, user["role"])
        elif path == "/api/login/totp":
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            found = self._pending_session((1,))
            if not found:
                self._json({"error": "Session expirée"}, status=401)
                return
            token, hashed, session = found
            if self._auth_rate_limited(session["username"]):
                self._json({"error": "Trop de tentatives, réessayez dans 5 minutes"},
                           status=429)
                return
            code = data.get("code").strip() if isinstance(data.get("code"), str) else ""
            if not code or not self._verify_second_factor(
                session["username"], code[:64]
            ):
                self._record_failure(self.server.login_attempts)
                self._audit(session["username"], "2fa_failure",
                            session["username"])
                self._json({"error": "Code incorrect"}, status=401)
                return
            self._audit(session["username"], "2fa_success",
                        session["username"])
            self._finish_pending(found, "2fa")
        elif path == "/api/passkey/register/options":
            if self._rate_limited(self.server.enroll_attempts, 20) \
                    or self._rate_limited(self.server.passkey_attempts, 20):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            self._record_failure(self.server.enroll_attempts)
            user = self._enroll_user()
            if not user:
                self._json({"error": "login_required"}, status=401)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not self._step_up(user, data):
                return
            found = self._session()
            rp = self._rp_origin()
            if not found or not rp:
                self._json(
                    {"error": "Passkey : localhost ou HTTPS requis"},
                    status=400,
                )
                return
            challenge = self._new_challenge(
                found[1], "register", user["username"]
            )
            self._json({
                "challenge": webauthn.b64url_encode(challenge),
                "rp": {"id": rp[0], "name": "InfraPilot"},
                "user": {
                    "id": webauthn.b64url_encode(
                        user["username"].encode()
                    ),
                    "name": user["username"],
                    "displayName": user["username"],
                },
                "pubKeyCredParams": [
                    {"type": "public-key", "alg": -7},
                    {"type": "public-key", "alg": -257},
                ],
                "timeout": 120000,
                "attestation": "none",
                "authenticatorSelection": {
                    "userVerification": "preferred" if self.server.allow_uv_preferred else "required",
                    "residentKey": "preferred",
                },
                "excludeCredentials": [
                    {"type": "public-key", "id": item["credential_id"]}
                    for item in storage.passkeys(user["username"])
                ],
            })
        elif path == "/api/passkey/register":
            user = self._enroll_user()
            if not user:
                self._json({"error": "login_required"}, status=401)
                return
            if self._rate_limited(self.server.passkey_attempts, 20):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            data = self._body(65536)
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not self._step_up(user, data):
                return
            found = self._session()
            rp = self._rp_origin()
            challenge = (
                self._take_challenge(found[1], "register", user["username"])
                if found else None
            )
            if not rp or not challenge:
                self._json({"error": "Passkey : session expirée"},
                           status=401)
                return
            try:
                verified = webauthn.verify_registration(
                    data, challenge, rp[1], rp[0],
                    require_user_verification=(
                        not self.server.allow_uv_preferred))
            except (ValueError, TypeError, KeyError):
                self._json({"error": "Passkey invalide"}, status=401)
                return
            created = datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            )
            if not storage.add_passkey(
                user["username"], verified["credential_id"],
                verified["public_key"], verified["sign_count"], created,
            ):
                self._json({"error": "Passkey déjà enregistrée"},
                           status=409)
                return
            self._audit(user["username"], "2fa_enrolled",
                        user["username"], "passkey")
            found = self._pending_session((3,))
            if found:
                self._finish_pending(found, "passkey_enrollment")
                return
            self._json({"ok": True,
                        "credential_id": verified["credential_id"]})
        elif path == "/api/login/passkey/options":
            if self._rate_limited(self.server.passkey_attempts, 20):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            found = self._pending_session((1,))
            if not found:
                self._json({"error": "Session expirée"}, status=401)
                return
            rp = self._rp_origin()
            if not rp:
                self._json(
                    {"error": "Passkey : localhost ou HTTPS requis"},
                    status=400,
                )
                return
            username = found[2]["username"]
            challenge = self._new_challenge(found[1], "login", username)
            self._json({
                "challenge": webauthn.b64url_encode(challenge),
                "rpId": rp[0],
                "timeout": 120000,
                "userVerification": "preferred" if self.server.allow_uv_preferred else "required",
                "allowCredentials": [
                    {"type": "public-key", "id": item["credential_id"]}
                    for item in storage.passkeys(username)
                ],
            })
        elif path == "/api/login/passkey":
            data = self._body(65536)
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            found = self._pending_session((1,))
            if not found:
                self._json({"error": "Session expirée"}, status=401)
                return
            token, hashed, session = found
            if self._auth_rate_limited(session["username"]):
                self._json(
                    {"error": "Trop de tentatives, réessayez dans 5 minutes"},
                    status=429,
                )
                return
            rp = self._rp_origin()
            challenge = self._take_challenge(
                hashed, "login", session["username"]
            )
            credential_id = data.get("id") if isinstance(
                data.get("id"), str
            ) else ""
            stored = storage.passkey(session["username"], credential_id)
            if not rp or not challenge or not stored:
                self._record_failure(self.server.login_attempts)
                self._audit(session["username"], "2fa_failure",
                            session["username"], "passkey")
                self._json({"error": "Passkey invalide"}, status=401)
                return
            try:
                verified = webauthn.verify_authentication(
                    data, challenge, rp[1], rp[0], stored,
                    require_user_verification=(
                        not self.server.allow_uv_preferred))
            except (ValueError, TypeError, KeyError):
                self._record_failure(self.server.login_attempts)
                self._audit(session["username"], "2fa_failure",
                            session["username"], "passkey")
                self._json({"error": "Passkey invalide"}, status=401)
                return
            storage.update_passkey_sign_count(
                credential_id, verified["sign_count"]
            )
            self._audit(session["username"], "2fa_success",
                        session["username"], "passkey")
            self._finish_pending(found, "passkey")
        elif path == "/api/totp/setup":
            if self._rate_limited(self.server.enroll_attempts, 20):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            self._record_failure(self.server.enroll_attempts)
            user = self._enroll_user()
            if not user:
                self._json({"error": "login_required"}, status=401)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not self._step_up(user, data):
                return
            if user["totp_enabled"]:
                self._json({"error": "2FA déjà activée"}, status=409)
                return
            secret = auth.new_totp_secret()
            if not storage.set_totp_pending(user["username"], secret):
                self._json({"error": "2FA déjà activée"}, status=409)
                return
            uri = auth.otpauth_uri(secret, user["username"])
            self._json({
                "secret": secret,
                "otpauth_uri": uri,
                "qr_svg": qr_svg(uri),
            })
        elif path == "/api/totp/enable":
            user = self._enroll_user()
            if not user:
                self._json({"error": "login_required"}, status=401)
                return
            if self._auth_rate_limited(user["username"]):
                self._json({"error": "Trop de tentatives, réessayez dans 5 minutes"},
                           status=429)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not self._step_up(user, data):
                return
            try:
                pending_secret = storage.totp_pending_secret(
                    user["username"])
            except RuntimeError as exc:
                print(f"InfraPilot: {exc}", file=sys.stderr)
                self._json({"error": "2FA indisponible"}, status=500)
                return
            if not pending_secret:
                self._json({"error": "Aucune activation en cours"}, status=400)
                return
            code = data.get("code").strip() if isinstance(data.get("code"), str) else ""
            counter = auth.totp_counter(pending_secret, code)
            if counter is None:
                self._record_failure(self.server.login_attempts)
                self._audit(user["username"], "2fa_failure",
                            user["username"], "enrollment")
                self._json({"error": "Code incorrect"}, status=401)
                return
            recovery_codes = auth.new_recovery_codes(8)
            if not storage.enable_totp(
                user["username"], pending_secret,
                [auth.hash_recovery_code(code) for code in recovery_codes],
                counter=counter,
            ):
                self._json({"error": "Code incorrect"}, status=409)
                return
            self._audit(user["username"], "2fa_enrolled",
                        user["username"], "totp")
            found = self._pending_session((3,))
            if found:
                token = self._rotate_session(found, user["username"])
                if not token:
                    self._json({"error": "Session expirée"}, status=401)
                    return
                storage.set_last_login(user["username"], self._now())
                self._release_attempts(self.server.login_attempts)
                self._audit(user["username"], "login_success",
                            user["username"], "enrollment")
                self._json({
                    "ok": True, "enabled": True, "enrolled": True,
                    "username": user["username"], "role": user["role"],
                    "recovery_codes": recovery_codes,
                    "recovery_remaining": len(recovery_codes),
                }, cookie=self._cookie(
                    token, auth.SESSION_DAYS * 86400))
                return
            self._release_attempts(self.server.login_attempts)
            self._json({
                "ok": True, "enabled": True,
                "recovery_codes": recovery_codes,
                "recovery_remaining": len(recovery_codes),
            })
        elif path == "/api/totp/disable":
            user = self._require("view")
            if not user:
                return
            if self._auth_rate_limited(user["username"]):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not user["totp_enabled"]:
                self._json({"error": "2FA désactivée"}, status=400)
                return
            password = data.get("password") if isinstance(data.get("password"), str) else ""
            code = data.get("code").strip() if isinstance(data.get("code"), str) else ""
            stored_user = storage.get_user(user["username"])
            stored = stored_user["password_hash"] if stored_user else auth.DUMMY_HASH
            if not auth.verify_password(password[:128], stored) or len(password) > 128:
                self._record_failure(self.server.login_attempts)
                self._json({"error": "Mot de passe incorrect"}, status=401)
                return
            if self._policy_2fa() and not storage.passkeys(
                    user["username"]):
                self._json({"error": "2FA obligatoire"}, status=403)
                return
            if not code or not self._verify_second_factor(
                user["username"], code[:64]
            ):
                self._record_failure(self.server.login_attempts)
                self._json({"error": "Code incorrect"}, status=401)
                return
            if not storage.disable_totp(
                    user["username"], keep_factor=self._policy_2fa()):
                self._json({"error": "2FA obligatoire"}, status=403)
                return
            self._release_attempts(self.server.login_attempts)
            found = self._session()
            storage.delete_user_sessions(
                user["username"], found[1] if found else "")
            self._audit(user["username"], "2fa_disabled",
                        user["username"], "totp")
            self._json({"ok": True, "enabled": False,
                        "recovery_remaining": 0},
                       cookie=self._rotate_full_session(user["username"]))
        elif path == "/api/change-password":
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            new_password = data.get("new_password") if isinstance(
                data.get("new_password"), str) else ""
            if not valid_password(new_password):
                self._json({"error": "Mot de passe (8-128) requis"},
                           status=400)
                return
            found = self._pending_session((2,))
            user = self._current_user()
            rate_name = (found[2]["username"] if found
                         else user["username"] if user else "")
            if rate_name and self._auth_rate_limited(rate_name):
                self._json({"error": "Trop de tentatives, réessayez dans 5 minutes"},
                           status=429)
                return
            if found:
                username = found[2]["username"]
            elif user:
                username = user["username"]
                current = data.get("current_password") if isinstance(
                    data.get("current_password"), str) else ""
                stored_user = storage.get_user(username)
                stored = (stored_user["password_hash"] if stored_user
                          else auth.DUMMY_HASH)
                if not auth.verify_password(current[:128], stored) \
                        or len(current) > 128:
                    self._record_failure(self.server.login_attempts)
                    self._audit(username, "password_change_failure",
                                username)
                    self._json({"error": "Mot de passe incorrect"},
                               status=401)
                    return
            else:
                self._json({"error": "Session expirée"}, status=401)
                return
            stored_user = storage.get_user(username)
            if stored_user and auth.verify_password(
                    new_password, stored_user["password_hash"]):
                self._json(
                    {"error": "Nouveau mot de passe identique"},
                    status=400)
                return
            current = self._session()
            storage.change_password(
                username, auth.hash_password(new_password),
                keep_token_hash=current[1] if current else "")
            self._audit(username, "password_changed", username)
            if found:
                self._finish_pending(found, "password_change")
                return
            self._release_attempts(self.server.login_attempts)
            self._json({"ok": True},
                       cookie=self._rotate_full_session(username))
        elif path == "/api/policy/2fa":
            user = self._require("admin")
            if not user:
                return
            data = self._body()
            if data is None or not isinstance(data.get("enabled"), bool):
                self._json({"error": "requete_invalide"}, status=400)
                return
            enabled = data["enabled"]
            storage.set_setting("require_2fa", "1" if enabled else "0")
            revoked = storage.revoke_sessions_without_2fa() if enabled else 0
            promoted = 0 if enabled else \
                storage.promote_enrollment_sessions(auth.session_expiry())
            self._audit(user["username"], "policy_2fa_change", "",
                        "on" if enabled else "off")
            self._json({"ok": True, "policy_2fa": enabled,
                        "revoked_sessions": revoked,
                        "promoted_sessions": promoted,
                        "users": storage.list_users()})
        elif path == "/api/users/disable":
            user = self._require("admin")
            if not user:
                return
            data = self._body()
            if data is None or not isinstance(data.get("disabled"), bool):
                self._json({"error": "requete_invalide"}, status=400)
                return
            username = data.get("username").strip() if isinstance(
                data.get("username"), str) else ""
            target = storage.get_user(username)
            if not target:
                self._json({"error": "Utilisateur introuvable"}, status=404)
                return
            if data["disabled"] and username == user["username"]:
                self._json({"error": "Impossible de désactiver son propre compte"},
                           status=400)
                return
            if data["disabled"] and target["role"] == "admin":
                enabled_admins = [
                    item for item in storage.list_users()
                    if item["role"] == "admin" and not item["disabled"]
                ]
                if len(enabled_admins) <= 1:
                    self._json({"error": "Dernier administrateur actif"},
                               status=400)
                    return
            if not storage.set_disabled(username, data["disabled"]):
                self._json({"error": "Dernier administrateur actif"},
                           status=400)
                return
            self._audit(user["username"],
                        "account_disabled" if data["disabled"]
                        else "account_enabled", username)
            self._json({"ok": True, "users": storage.list_users()})
        elif path == "/api/users/reset-2fa":
            user = self._require("admin")
            if not user:
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username").strip() if isinstance(
                data.get("username"), str) else ""
            if not storage.get_user(username):
                self._json({"error": "Utilisateur introuvable"}, status=404)
                return
            storage.reset_2fa(username)
            self._audit(user["username"], "2fa_reset", username)
            self._json({"ok": True, "users": storage.list_users()})
        elif path == "/api/sessions/revoke":
            user = self._require("view")
            if not user:
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            session_id = data.get("id").strip() if isinstance(
                data.get("id"), str) else ""
            scope = None if user["role"] == "admin" else user["username"]
            if not re.fullmatch(r"[0-9a-f]{16}", session_id) \
                    or not storage.delete_session_by_id(session_id, scope):
                self._json({"error": "Session introuvable"}, status=404)
                return
            self._audit(user["username"], "session_revoked", session_id)
            self._json({"ok": True})
        elif path == "/api/sessions/revoke-all":
            user = self._require("view")
            if not user:
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username").strip() if isinstance(
                data.get("username"), str) else user["username"]
            if user["role"] != "admin" and username != user["username"]:
                self._json({"error": "admin_required"}, status=403)
                return
            if not storage.get_user(username):
                self._json({"error": "Utilisateur introuvable"}, status=404)
                return
            found = self._session()
            keep = found[1] if found and username == user["username"] else ""
            revoked = storage.delete_user_sessions(username, keep)
            self._audit(user["username"], "sessions_revoked", username,
                        str(revoked))
            self._json({"ok": True, "revoked": revoked})
        elif path == "/api/users/reset":
            user = self._require("admin")
            if not user:
                return
            if self._rate_limited(self.server.admin_attempts, 10):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username").strip() if isinstance(data.get("username"), str) else ""
            password = data.get("password") if isinstance(data.get("password"), str) else ""
            if not valid_password(password):
                self._json({"error": "Mot de passe (8-128) requis"}, status=400)
                return
            if username == user["username"]:
                self._json(
                    {"error": "Réinitialisation de son propre compte interdite"},
                    status=400,
                )
                return
            if not storage.get_user(username):
                self._json({"error": "Utilisateur introuvable"}, status=404)
                return
            storage.reset_password(username, auth.hash_password(password))
            self._audit(user["username"], "password_reset", username)
            self._json({"ok": True, "users": storage.list_users()})
        elif path == "/api/agent/test":
            if not self._require("admin"):
                return
            token = self.server.agent_token
            if not token or len(token) < 16:
                self._json(
                    {"ok": False,
                     "error": "agent_token absent ou trop court (config.json)"},
                    status=400,
                )
                return
            snapshot, result = self.server.run_check()
            scheme = "https" if self.server.secure else "http"
            port = self.server.server_address[1]
            request = urllib.request.Request(
                f"{scheme}://127.0.0.1:{port}/api/agent/report",
                data=json.dumps(
                    {"snapshot": snapshot, "audit": result}
                ).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {token}",
                },
                method="POST",
            )
            context = (
                ssl.create_default_context(
                    cafile=self.server.tls_cert)
                if self.server.secure and self.server.tls_cert else None
            )
            try:
                with urllib.request.urlopen(
                    request, timeout=15, context=context
                ) as response:
                    reply = json.loads(response.read(65536).decode())
            except (urllib.error.URLError, OSError, ValueError) as exc:
                self._json(
                    {"ok": False, "error": f"Agent injoignable : {exc}"},
                    status=502,
                )
                return
            self._json({
                "ok": True, "hostname": reply.get("hostname"),
                "score": reply.get("score"),
            })
        elif path == "/api/logout":
            found = self._session()
            if found:
                self._audit(found[2]["username"], "logout",
                            found[2]["username"])
                storage.delete_session(found[1])
            self._json({"ok": True},
                       cookie=f"{self._cookie_name()}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + ("; Secure" if self.server.secure else ""))
        elif path == "/api/users":
            actor = self._require("admin")
            if not actor:
                return
            if self._rate_limited(self.server.admin_attempts, 10):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            if storage.user_count() >= MAX_USERS:
                self._json({"error": "Limite d'utilisateurs atteinte"},
                           status=409)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            username = data.get("username").strip() if isinstance(data.get("username"), str) else ""
            password = data.get("password") if isinstance(data.get("password"), str) else ""
            role = data.get("role") if isinstance(data.get("role"), str) else ""
            if not valid_username(username) or not valid_password(password) or role not in auth.ROLES:
                self._json({"error": "username, mot de passe (8+) et rôle valides requis"},
                           status=400)
                return
            created = datetime.now(timezone.utc).isoformat(timespec="seconds")
            if not storage.create_user(
                username, auth.hash_password(password), role, created,
                must_change=True,
            ):
                self._json({"error": "Utilisateur déjà existant"}, status=409)
                return
            self._audit(actor["username"], "account_created", username, role)
            self._json({"users": storage.list_users(),
                        "policy_2fa": self._policy_2fa()})
        elif path == "/api/check":
            if not self._require("admin"):
                return
            with self.server._cooldown_lock:
                now = time.monotonic()
                last = self.server._last_check_manual
                cooling = last is not None and now - last < 5
                if not cooling:
                    self.server._last_check_manual = now
            if cooling:
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            snapshot, result = self.server.run_check(force_save=True)
            self._json({"snapshot": snapshot, "audit": result})
        elif path == "/api/weekly":
            if not self._require("admin"):
                return
            with self.server._cooldown_lock:
                now = time.monotonic()
                last = self.server._last_weekly_manual
                cooling = last is not None and now - last < 60
                if not cooling:
                    self.server._last_weekly_manual = now
            if cooling:
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            try:
                self._json(self.server.run_weekly())
            except RuntimeError:
                self._json({"error": "operation_en_cours"}, status=409)
        elif path == "/api/agent/report":
            token = self.server.agent_token
            provided = (self.headers.get("Authorization") or "").removeprefix("Bearer ")
            if self._rate_limited(self.server.agent_attempts, 10):
                self._json({"error": "trop_de_tentatives"}, status=429)
                return
            if not token or len(provided) > 512 or not hmac.compare_digest(
                    provided.encode("latin-1", "ignore"),
                    token.encode()):
                self._record_failure(self.server.agent_attempts)
                self._json({"error": "agent_token invalide"}, status=401)
                return
            self._release_attempts(self.server.agent_attempts)
            data = self._body(262144)
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            cleaned = sanitize_agent(data.get("snapshot"), data.get("audit"))
            if cleaned is None:
                self._json({"error": "rapport invalide"}, status=400)
                return
            snapshot, result = cleaned
            with self.server.lock:
                self.server.storage.save_machine(snapshot, result)
            self._json({"hostname": snapshot["hostname"], "score": result.get("score")})
        elif path == "/api/identify":
            actor = self._require("admin")
            if not actor:
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            cred_user = data.get("username") if isinstance(
                data.get("username"), str) else ""
            cred_pass = data.get("password") if isinstance(
                data.get("password"), str) else ""
            if cred_user.strip() or cred_pass:
                if not self.server.secure and not is_loopback_host(
                        self.server.bind_host):
                    self._json(
                        {"error": "Identification avec identifiants "
                                  "refusee en HTTP non local : "
                                  "utilisez HTTPS"},
                        status=403)
                    return
                if data.get("confirm_credentials") is not True:
                    self._json(
                        {"error": "Confirmation requise : les "
                                  "identifiants sont envoyes a "
                                  "l'appareil qui repond a cette IP "
                                  "(risque de relais NTLM)"},
                        status=400)
                    return
            self._audit(actor["username"], "identify_run",
                        "", "credentials" if cred_user.strip()
                        or cred_pass else "")
            if not self.server.heavy_lock.acquire(blocking=False):
                self._json({"error": "operation_en_cours"}, status=409)
                return
            try:
                result = identify(
                    data.get("ip") if isinstance(data.get("ip"), str) else "",
                    data.get("username") if isinstance(data.get("username"), str) else "",
                    data.get("password") if isinstance(data.get("password"), str) else "",
                )
            finally:
                self.server.heavy_lock.release()
            self._json(result, status=400 if result.get("error") else 200)
        elif path == "/api/security":
            actor = self._require("admin")
            if not actor:
                return
            self._audit(actor["username"], "security_analyser_run")
            snapshot, _ = self.server.run_check()
            def _scan():
                result = security_scan(snapshot.get("ports", []))
                self.server._security_cache = result
                return result
            self._heavy(_scan)
        elif path == "/api/scan":
            actor = self._require("admin")
            if not actor:
                return
            self._audit(actor["username"], "scan_run")
            try:
                self._json(self.server.run_scan())
            except RuntimeError:
                self._json({"error": "operation_en_cours"}, status=409)
        elif path == "/api/network/test":
            actor = self._require("admin")
            if not actor:
                return
            self._audit(actor["username"], "network_test_run")
            self._heavy(run_diagnostic)
        elif path == "/api/network/fix":
            actor = self._require("admin")
            if not actor:
                return
            self._audit(actor["username"], "network_fix_run")
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            action = data.get("action") if isinstance(data.get("action"), str) else ""
            self._heavy(lambda: apply_fix(action))
        else:
            self._send(b"Introuvable", "text/plain; charset=utf-8", status=404)

    def send_error(self, code, message=None, explain=None) -> None:
        self._json({"error": "requete_invalide"}, status=code)

    def _method_not_allowed(self) -> None:
        self._json({"error": "methode_non_autorisee"}, status=405)

    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed
    do_TRACE = _method_not_allowed
    do_HEAD = _method_not_allowed

    def do_DELETE(self) -> None:
        if not self._framing_ok():
            self._json({"error": "requete_invalide"}, status=400)
            return
        path = urlparse(self.path).path
        if self.headers.get("X-InfraPilot") != "1":
            self._json({"error": "csrf"}, status=403)
            return
        if path.startswith("/api/passkey/"):
            user = self._require("view")
            if not user:
                return
            if self._auth_rate_limited(user["username"]):
                self._json({"error": "Trop de tentatives"}, status=429)
                return
            data = self._body()
            if data is None:
                self._json({"error": "requete_invalide"}, status=413)
                return
            if not self._step_up(user, data):
                return
            credential_id = unquote(path.removeprefix("/api/passkey/"))
            if self._policy_2fa() and not user["totp_enabled"] \
                    and len(self.server.storage.passkeys(
                        user["username"])) <= 1:
                self._json({"error": "2FA obligatoire"}, status=403)
                return
            if not self.server.storage.delete_passkey(
                user["username"], credential_id,
                keep_factor=self._policy_2fa()
            ):
                self._json({"error": "Passkey introuvable"}, status=404)
                return
            found = self._session()
            self.server.storage.delete_user_sessions(
                user["username"], found[1] if found else "")
            self._audit(user["username"], "passkey_deleted",
                        user["username"])
            self._release_attempts(self.server.login_attempts)
            self._json({"ok": True},
                       cookie=self._rotate_full_session(user["username"]))
        elif path.startswith("/api/users/"):
            user = self._require("admin")
            if not user:
                return
            username = unquote(path.removeprefix("/api/users/"))
            storage = self.server.storage
            target = storage.get_user(username)
            if not target:
                self._json({"error": "Utilisateur introuvable"}, status=404)
                return
            if username == user["username"]:
                self._json({"error": "Impossible de supprimer son propre compte"},
                           status=400)
                return
            if target["role"] == "admin" and storage.admin_count() <= 1:
                self._json({"error": "Dernier administrateur"}, status=400)
                return
            if not storage.delete_user(username):
                self._json({"error": "Dernier administrateur"}, status=400)
                return
            self._audit(user["username"], "account_deleted", username)
            self._json({"users": storage.list_users()})
        else:
            self._send(b"Introuvable", "text/plain; charset=utf-8", status=404)


def serve(host: str, port: int, targets: list[dict], db_path: str,
          public_ip: bool = True, agent_token: str = "",
          tls_cert: str = "", tls_key: str = "",
          allow_http_lan: bool = False, key_file: str | None = None,
          session_binding: str = "strict",
          allow_uv_preferred: bool = False) -> None:
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("--tls-cert et --tls-key requis ensemble")
    secure = bool(tls_cert and tls_key)
    if not secure and not is_loopback_host(host) and not allow_http_lan:
        raise ValueError(
            f"Refus de demarrer en HTTP non local sur {host} : "
            "mots de passe et sessions circuleraient en clair. "
            "Utilisez HTTPS (make-cert puis run-https, ou "
            "--tls-cert/--tls-key), restez sur 127.0.0.1, ou "
            "assumez le risque avec --allow-http-lan")
    storage = Storage(db_path, key_file=key_file)
    server = InfraPilotServer(
        (host, port), targets, storage, public_ip=public_ip,
        agent_token=agent_token, allow_http_lan=allow_http_lan,
        session_binding=session_binding,
        allow_uv_preferred=allow_uv_preferred)
    if secure:
        server.secure = True
        server.tls_cert = tls_cert
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(tls_cert, tls_key)
        server.socket = context.wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False)
    elif not is_loopback_host(host):
        print("AVERTISSEMENT InfraPilot : HTTP sans chiffrement sur "
              f"{host} (--allow-http-lan) - mots de passe et sessions "
              "circulent en clair sur le reseau local",
              file=sys.stderr)
    threading.Thread(target=server.weekly_loop, daemon=True).start()
    threading.Thread(target=server.scan_loop, daemon=True).start()
    threading.Thread(target=server.presence_loop, daemon=True).start()
    scheme = "https" if secure else "http"
    print(f"InfraPilot : {scheme}://{host}:{port}  (Ctrl+C pour arrêter)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt d'InfraPilot.")
    finally:
        storage.close()
