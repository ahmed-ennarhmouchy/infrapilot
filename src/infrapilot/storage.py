from __future__ import annotations

import functools
import json
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .auth import (decrypt_secret, encrypt_secret, is_encrypted_secret,
                   recovery_code_matches)
from .security import clean_text

MAX_USERS = 200
FULL_SESSION_CAP = 20
PENDING_SESSION_CAP = 5
WEEKLY_RETENTION = 104


def _locked(method):
    @functools.wraps(method)
    def wrapper(self, *args, **kwargs):
        with self._lock:
            return method(self, *args, **kwargs)
    return wrapper


class Storage:
    def __init__(self, db_path: str | Path,
                 key_file: str | Path | None = None):
        self.db_path = Path(db_path)
        if self.db_path.is_symlink() or self.db_path.parent.is_symlink():
            raise ValueError("db_path symlink refuse")
        parent_existed = self.db_path.parent.exists()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if not parent_existed or self.db_path.parent.name == "data":
            try:
                os.chmod(self.db_path.parent, 0o700)
            except OSError:
                pass
        self._lock = threading.RLock()
        if not self.db_path.exists():
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                os.close(os.open(self.db_path, flags, 0o600))
            except FileExistsError:
                pass
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False,
                                     timeout=10)
        self._conn.execute("PRAGMA busy_timeout = 10000")
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA secure_delete = ON")
        self._conn.execute("PRAGMA auto_vacuum = INCREMENTAL")
        configured_key = key_file or os.environ.get(
            "INFRAPILOT_KEY_FILE") or ""
        self._key_path = Path(configured_key) if configured_key \
            else self.db_path.parent / ".infrapilot-key"
        if self._key_path.resolve() == self.db_path.resolve():
            raise ValueError("key_file doit differer de la base")
        self._key_cache: bytes | None = None
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                score INTEGER NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                disk_max_percent REAL,
                payload TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,"
            " kind TEXT NOT NULL, detail TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS weekly_audits ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,"
            " payload TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "username TEXT PRIMARY KEY, password_hash TEXT NOT NULL,"
            " role TEXT NOT NULL, created_at TEXT NOT NULL,"
            " totp_secret TEXT, totp_pending_secret TEXT)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions ("
            "token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,"
            " expires_at TEXT NOT NULL, pending INTEGER DEFAULT 0)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS recovery_codes ("
            "username TEXT NOT NULL, code_hash TEXT NOT NULL,"
            " used INTEGER DEFAULT 0, PRIMARY KEY(username, code_hash))"
        )
        for table, column, kind in (
            ("users", "totp_secret", "TEXT"),
            ("users", "totp_pending_secret", "TEXT"),
            ("users", "must_change_password", "INTEGER DEFAULT 0"),
            ("users", "disabled", "INTEGER DEFAULT 0"),
            ("users", "last_login_at", "TEXT"),
            ("users", "totp_last_counter", "INTEGER DEFAULT 0"),
            ("users", "totp_pending_at", "TEXT"),
            ("sessions", "pending", "INTEGER DEFAULT 0"),
            ("sessions", "created_at", "TEXT"),
            ("sessions", "last_seen_at", "TEXT"),
            ("sessions", "ip", "TEXT"),
            ("sessions", "user_agent", "TEXT"),
        ):
            columns = {
                row[1]
                for row in self._conn.execute(f"PRAGMA table_info({table})")
            }
            if column not in columns:
                self._conn.execute(
                    f"ALTER TABLE {table} ADD COLUMN {column} {kind}"
                )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS passkeys ("
            "credential_id TEXT PRIMARY KEY, username TEXT NOT NULL,"
            " public_key TEXT NOT NULL, sign_count INTEGER NOT NULL DEFAULT 0,"
            " created_at TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS settings ("
            "key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_log ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,"
            " actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,"
            " detail TEXT NOT NULL, ip TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS scans ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,"
            " payload TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS machines ("
            "hostname TEXT PRIMARY KEY, last_seen TEXT NOT NULL,"
            " score INTEGER, payload TEXT NOT NULL)"
        )
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS device_presence ("
            "key TEXT PRIMARY KEY, ip TEXT NOT NULL, mac TEXT,"
            " hostname TEXT NOT NULL DEFAULT '', vendor TEXT NOT NULL DEFAULT '',"
            " type TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL,"
            " last_seen TEXT NOT NULL, last_online_at TEXT,"
            " online INTEGER NOT NULL DEFAULT 0, seen_count INTEGER NOT NULL DEFAULT 0)"
        )
        for table in ("sessions", "passkeys", "recovery_codes"):
            self._conn.execute(
                f"DELETE FROM {table} WHERE username NOT IN"
                " (SELECT username FROM users)")
        self._conn.commit()
        try:
            self._check_encrypted_secrets()
        except Exception:
            self._conn.close()
            raise

    def _load_key(self, create: bool = False) -> bytes:
        if self._key_cache is not None:
            return self._key_cache
        if self._key_path.is_symlink() or self._key_path.parent.is_symlink():
            raise RuntimeError("fichier cle refuse (symlink)")
        if self._key_path.exists() and os.name != "nt":
            try:
                mode = self._key_path.stat().st_mode
            except OSError as exc:
                raise RuntimeError("fichier cle illisible") from exc
            if mode & 0o077:
                raise RuntimeError(
                    "fichier cle trop permissif : chmod 600 requis")
        if not self._key_path.exists():
            if not create:
                raise RuntimeError(
                    "cle absente alors que des secrets "
                    "2FA chiffres existent : restauration de la cle requise")
            parent_existed = self._key_path.parent.exists()
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            if not parent_existed:
                try:
                    os.chmod(self._key_path.parent, 0o700)
                except OSError:
                    pass
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                fd = os.open(self._key_path, flags, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, "w") as handle:
                    handle.write(secrets.token_bytes(32).hex() + "\n")
                try:
                    os.chmod(self._key_path, 0o600)
                except OSError:
                    pass
        raw = self._key_path.read_bytes().strip()
        try:
            key = bytes.fromhex(raw.decode()) if len(raw) == 64 else raw
        except (ValueError, UnicodeDecodeError):
            key = raw
        if len(key) < 32:
            raise RuntimeError("cle invalide (trop courte)")
        self._key_cache = key
        return key

    def _check_encrypted_secrets(self) -> None:
        rows = self._conn.execute(
            "SELECT totp_secret, totp_pending_secret FROM users").fetchall()
        encrypted = [value for row in rows for value in row
                     if is_encrypted_secret(value)]
        if not encrypted:
            return
        key = self._load_key(create=False)
        for value in encrypted:
            try:
                decrypt_secret(value, key)
            except ValueError as exc:
                raise RuntimeError(
                    "secret 2FA chiffre illisible (cle incorrecte ou "
                    "donnees alterees) : acces refuse") from exc

    def _encrypt(self, value: str | None) -> str | None:
        if not value or is_encrypted_secret(value):
            return value
        return encrypt_secret(value, self._load_key(create=True))

    def _decrypt(self, value: str | None) -> str | None:
        if not value or not is_encrypted_secret(value):
            return value
        try:
            return decrypt_secret(value, self._load_key(create=False))
        except ValueError as exc:
            raise RuntimeError(
                "secret 2FA chiffre illisible (cle incorrecte ou "
                "donnees alterees) : acces refuse") from exc

    def _migrate_secret(self, username: str, column: str,
                        value: str | None) -> str | None:
        if value and not is_encrypted_secret(value):
            self._conn.execute(
                f"UPDATE users SET {column} = ? WHERE username = ?"
                f" AND {column} = ?",
                (self._encrypt(value), username, value))
            self._conn.commit()
        return self._decrypt(value)

    @_locked
    def save(self, snapshot: dict, audit_result: dict) -> int:
        disks = snapshot.get("disks", [])
        cursor = self._conn.execute(
            "INSERT INTO snapshots (created_at, score, cpu_percent, memory_percent,"
            " disk_max_percent, payload) VALUES (?, ?, ?, ?, ?, ?)",
            (
                snapshot["generated_at"],
                audit_result["score"],
                snapshot.get("cpu", {}).get("percent"),
                snapshot.get("memory", {}).get("percent"),
                max((d["percent"] for d in disks), default=None),
                json.dumps({"snapshot": snapshot, "audit": audit_result}),
            ),
        )
        self._conn.execute(
            "DELETE FROM snapshots WHERE id NOT IN"
            " (SELECT id FROM snapshots ORDER BY id DESC LIMIT 10000)")
        self._conn.commit()
        return int(cursor.lastrowid)

    @_locked
    def history(self, limit: int = 60) -> list[dict]:
        rows = self._conn.execute(
            "SELECT created_at, score, cpu_percent, memory_percent, disk_max_percent"
            " FROM snapshots ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
        return [
            {
                "created_at": row[0],
                "score": row[1],
                "cpu_percent": row[2],
                "memory_percent": row[3],
                "disk_max_percent": row[4],
            }
            for row in reversed(rows)
        ]

    @_locked
    def last_saved_at(self) -> str | None:
        row = self._conn.execute(
            "SELECT created_at FROM snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else None

    @_locked
    def previous_snapshot(self) -> dict | None:
        row = self._conn.execute(
            "SELECT payload FROM snapshots ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        try:
            data = json.loads(row[0])
        except json.JSONDecodeError:
            return None
        return data.get("snapshot") if isinstance(data, dict) else None

    @_locked
    def save_events(self, created_at: str, events: list[dict]) -> None:
        self._conn.executemany(
            "INSERT INTO events (created_at, kind, detail) VALUES (?, ?, ?)",
            [(created_at, e["kind"], e["detail"]) for e in events],
        )
        self._conn.execute(
            "DELETE FROM events WHERE id NOT IN"
            " (SELECT id FROM events ORDER BY id DESC LIMIT 500)")
        self._conn.commit()

    @_locked
    def events(self, limit: int = 20) -> list[dict]:
        rows = self._conn.execute(
            "SELECT created_at, kind, detail FROM events ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
        return [
            {"created_at": row[0], "kind": row[1], "detail": row[2]} for row in rows
        ]

    @_locked
    def save_weekly(self, payload: dict) -> None:
        self._conn.execute(
            "INSERT INTO weekly_audits (created_at, payload) VALUES (?, ?)",
            (payload["checked_at"], json.dumps(payload)),
        )
        self._conn.execute(
            "DELETE FROM weekly_audits WHERE id NOT IN"
            " (SELECT id FROM weekly_audits ORDER BY id DESC LIMIT ?)",
            (WEEKLY_RETENTION,))
        self._conn.commit()

    @_locked
    def last_weekly(self) -> dict | None:
        row = self._conn.execute(
            "SELECT payload FROM weekly_audits ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    @_locked
    def user_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    @_locked
    def create_user(self, username: str, password_hash: str, role: str,
                    created_at: str, must_change: bool = False) -> bool:
        try:
            cursor = self._conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at,"
                " must_change_password) SELECT ?, ?, ?, ?, ?"
                " WHERE (SELECT COUNT(*) FROM users) < ?",
                (username, password_hash, role, created_at,
                 1 if must_change else 0, MAX_USERS),
            )
            self._conn.commit()
            return cursor.rowcount > 0
        except sqlite3.IntegrityError:
            self._conn.rollback()
            return False

    @_locked
    def create_first_user(self, username: str, password_hash: str,
                          created_at: str) -> bool:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            cursor = self._conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at,"
                " must_change_password) SELECT ?, ?, 'admin', ?, 0"
                " WHERE NOT EXISTS (SELECT 1 FROM users)",
                (username, password_hash, created_at),
            )
            self._conn.commit()
            return cursor.rowcount > 0
        except sqlite3.IntegrityError:
            self._conn.rollback()
            return False

    @_locked
    def get_user(self, username: str) -> dict | None:
        row = self._conn.execute(
            "SELECT username, password_hash, role, totp_secret,"
            " must_change_password, disabled, last_login_at, created_at"
            " FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row:
            return None
        return {
            "username": row[0], "password_hash": row[1], "role": row[2],
            "totp_enabled": bool(row[3]),
            "must_change_password": bool(row[4]),
            "disabled": bool(row[5]), "last_login_at": row[6],
            "created_at": row[7],
            "passkey_count": self._conn.execute(
                "SELECT COUNT(*) FROM passkeys WHERE username = ?",
                (username,),
            ).fetchone()[0],
        }

    @_locked
    def list_users(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT u.username, u.role, u.created_at, u.totp_secret,"
            " u.must_change_password, u.disabled, u.last_login_at,"
            " (SELECT COUNT(*) FROM passkeys p"
            "  WHERE p.username = u.username)"
            " FROM users u ORDER BY u.username"
        ).fetchall()
        return [
            {
                "username": row[0], "role": row[1], "created_at": row[2],
                "totp_enabled": bool(row[3]),
                "must_change_password": bool(row[4]),
                "disabled": bool(row[5]), "last_login_at": row[6],
                "passkey_count": row[7],
            }
            for row in rows
        ]

    @_locked
    def delete_user(self, username: str) -> bool:
        cursor = self._conn.execute(
            "DELETE FROM users WHERE username = ? AND (role != 'admin'"
            " OR (SELECT COUNT(*) FROM users WHERE role = 'admin'"
            "     AND COALESCE(disabled, 0) = 0) > 1"
            " OR COALESCE(disabled, 0) != 0)",
            (username,),
        )
        if cursor.rowcount == 0:
            self._conn.rollback()
            return False
        self._conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        self._conn.execute(
            "DELETE FROM recovery_codes WHERE username = ?", (username,)
        )
        self._conn.execute(
            "DELETE FROM passkeys WHERE username = ?", (username,)
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def add_passkey(self, username: str, credential_id: str,
                    public_key: dict, sign_count: int,
                    created_at: str) -> bool:
        try:
            cursor = self._conn.execute(
                "INSERT INTO passkeys (credential_id, username, public_key,"
                " sign_count, created_at) SELECT ?, ?, ?, ?, ?"
                " WHERE EXISTS (SELECT 1 FROM users WHERE username = ?"
                "               AND COALESCE(disabled, 0) = 0)"
                " AND (SELECT COUNT(*) FROM passkeys WHERE username = ?) < 10",
                (credential_id, username, json.dumps(public_key),
                 int(sign_count), created_at, username, username),
            )
            self._conn.commit()
            return cursor.rowcount > 0
        except sqlite3.IntegrityError:
            self._conn.rollback()
            return False

    @_locked
    def passkeys(self, username: str) -> list[dict]:
        rows = self._conn.execute(
            "SELECT credential_id, public_key, sign_count, created_at"
            " FROM passkeys WHERE username = ? ORDER BY created_at",
            (username,),
        ).fetchall()
        result = []
        for row in rows:
            try:
                public_key = json.loads(row[1])
            except json.JSONDecodeError:
                continue
            if isinstance(public_key, dict):
                result.append({
                    "credential_id": row[0], "public_key": public_key,
                    "sign_count": row[2], "created_at": row[3],
                })
        return result

    @_locked
    def passkey(self, username: str, credential_id: str) -> dict | None:
        for item in self.passkeys(username):
            if item["credential_id"] == credential_id:
                return item
        return None

    @_locked
    def delete_passkey(self, username: str, credential_id: str,
                       keep_factor: bool = False) -> bool:
        cursor = self._conn.execute(
            "DELETE FROM passkeys WHERE username = ? AND credential_id = ?"
            " AND (? = 0 OR EXISTS (SELECT 1 FROM users WHERE username = ?"
            "        AND totp_secret IS NOT NULL)"
            "      OR (SELECT COUNT(*) FROM passkeys WHERE username = ?) > 1)",
            (username, credential_id, 1 if keep_factor else 0,
             username, username),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def update_passkey_sign_count(self, credential_id: str,
                                  sign_count: int) -> None:
        self._conn.execute(
            "UPDATE passkeys SET sign_count = ? WHERE credential_id = ?"
            " AND sign_count < ?",
            (int(sign_count), credential_id, int(sign_count)),
        )
        self._conn.commit()

    @_locked
    def set_totp_pending(self, username: str, secret: str) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET totp_pending_secret = ?, totp_pending_at = ?"
            " WHERE username = ? AND totp_secret IS NULL",
            (self._encrypt(secret),
             datetime.now(timezone.utc).isoformat(timespec="seconds"),
             username),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def enable_totp(self, username: str, secret: str,
                    recovery_hashes: list[str], counter: int = 0) -> bool:
        row = self._conn.execute(
            "SELECT totp_pending_secret FROM users WHERE username = ?"
            " AND totp_secret IS NULL", (username,)).fetchone()
        if not row or self._decrypt(row[0]) != secret:
            return False
        cursor = self._conn.execute(
            "UPDATE users SET totp_secret = ?, totp_pending_secret = NULL,"
            " totp_last_counter = ? WHERE username = ?"
            " AND totp_secret IS NULL AND totp_pending_secret = ?",
            (self._encrypt(secret), int(counter), username, row[0]),
        )
        if cursor.rowcount == 0:
            self._conn.rollback()
            return False
        self._conn.execute(
            "DELETE FROM recovery_codes WHERE username = ?", (username,)
        )
        self._conn.executemany(
            "INSERT INTO recovery_codes (username, code_hash, used)"
            " VALUES (?, ?, 0)",
            [(username, code_hash) for code_hash in recovery_hashes],
        )
        self._conn.commit()
        return True

    @_locked
    def disable_totp(self, username: str,
                     keep_factor: bool = False) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL,"
            " totp_last_counter = 0"
            " WHERE username = ? AND (? = 0 OR EXISTS"
            " (SELECT 1 FROM passkeys WHERE username = ?))",
            (username, 1 if keep_factor else 0, username),
        )
        if cursor.rowcount:
            self._conn.execute(
                "DELETE FROM recovery_codes WHERE username = ?", (username,)
            )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def claim_totp_counter(self, username: str, counter: int) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET totp_last_counter = ?"
            " WHERE username = ? AND totp_secret IS NOT NULL"
            " AND COALESCE(totp_last_counter, 0) < ?",
            (int(counter), username, int(counter)),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def totp_secret(self, username: str) -> str | None:
        row = self._conn.execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
        if not row:
            return None
        return self._migrate_secret(username, "totp_secret", row[0])

    @_locked
    def totp_pending_secret(self, username: str) -> str | None:
        row = self._conn.execute(
            "SELECT totp_pending_secret, totp_pending_at FROM users"
            " WHERE username = ?",
            (username,),
        ).fetchone()
        if not row or not row[0]:
            return None
        if not row[1]:
            return None
        if row[1]:
            try:
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(
                    row[1]).replace(tzinfo=timezone.utc)).total_seconds()
            except ValueError:
                age = 9999
            if age > 600:
                return None
        return self._migrate_secret(
            username, "totp_pending_secret", row[0])

    @_locked
    def use_recovery_code(self, username: str, code_hash: str) -> bool:
        cursor = self._conn.execute(
            "UPDATE recovery_codes SET used = 1"
            " WHERE username = ? AND code_hash = ? AND used = 0",
            (username, code_hash),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def use_recovery_code_value(self, username: str, code: str) -> bool:
        rows = self._conn.execute(
            "SELECT code_hash FROM recovery_codes"
            " WHERE username = ? AND used = 0", (username,)).fetchall()
        matched = None
        for (stored,) in rows:
            if recovery_code_matches(code, stored):
                matched = stored
        if matched is None:
            return False
        cursor = self._conn.execute(
            "UPDATE recovery_codes SET used = 1"
            " WHERE username = ? AND code_hash = ? AND used = 0",
            (username, matched))
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def recovery_remaining(self, username: str) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM recovery_codes"
            " WHERE username = ? AND used = 0",
            (username,),
        ).fetchone()[0]

    @_locked
    def reset_password(self, username: str, password_hash: str,
                       must_change: bool = True) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = ?"
            " WHERE username = ?",
            (password_hash, 1 if must_change else 0, username),
        )
        self._conn.execute("DELETE FROM sessions WHERE username = ?", (username,))
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def admin_count(self) -> int:
        return self._conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]

    def _evict_sessions(self, username: str, pending: int) -> None:
        pending_class = 1 if pending else 0
        limit = PENDING_SESSION_CAP if pending else FULL_SESSION_CAP
        condition = ("CASE WHEN COALESCE(pending, 0) = 0 THEN 0 ELSE 1 END")
        self._conn.execute(
            "DELETE FROM sessions WHERE username = ?"
            f" AND ({condition}) = ? AND token_hash NOT IN"
            " (SELECT token_hash FROM sessions WHERE username = ?"
            f"  AND ({condition}) = ?"
            "  ORDER BY created_at DESC, rowid DESC LIMIT ?)",
            (username, pending_class, username, pending_class, limit),
        )

    @_locked
    def create_session(self, token_hash: str, username: str, expires_at: str,
                       pending: int = 0, created_at: str = "",
                       ip: str = "", user_agent: str = "") -> bool:
        self._conn.execute(
            "DELETE FROM sessions WHERE expires_at <= datetime('now')"
        )
        cursor = self._conn.execute(
            "INSERT INTO sessions (token_hash, username, expires_at, pending,"
            " created_at, last_seen_at, ip, user_agent)"
            " SELECT ?, ?, ?, ?, ?, ?, ?, ?"
            " WHERE EXISTS (SELECT 1 FROM users WHERE username = ?"
            "               AND COALESCE(disabled, 0) = 0)",
            (token_hash, username, expires_at, int(pending), created_at,
             created_at, clean_text(ip, 45), clean_text(user_agent, 160),
             username),
        )
        if cursor.rowcount > 0:
            self._evict_sessions(username, int(pending))
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def session_user(self, token_hash: str) -> dict | None:
        row = self._conn.execute(
            "SELECT s.username, s.expires_at, u.role, s.pending,"
            " s.created_at, s.last_seen_at, s.ip, s.user_agent,"
            " u.disabled, u.must_change_password, u.totp_secret"
            " FROM sessions s"
            " JOIN users u ON u.username = s.username WHERE s.token_hash = ?",
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        return {
            "username": row[0], "expires_at": row[1], "role": row[2],
            "pending": int(row[3] or 0), "created_at": row[4],
            "last_seen_at": row[5], "ip": row[6], "user_agent": row[7],
            "disabled": bool(row[8]),
            "must_change_password": bool(row[9]),
            "totp_enabled": bool(row[10]),
            "passkey_count": self._conn.execute(
                "SELECT COUNT(*) FROM passkeys WHERE username = ?",
                (row[0],),
            ).fetchone()[0],
        }

    @_locked
    def rotate_session(self, old_hash: str, new_hash: str, username: str,
                       expires_at: str, created_at: str, ip: str = "",
                       user_agent: str = "",
                       allow_full: bool = False) -> bool:
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT pending FROM sessions WHERE token_hash = ?"
                " AND username = ?",
                (old_hash, username),
            ).fetchone()
            if not row or (not row[0] and not allow_full):
                self._conn.rollback()
                return False
            cursor = self._conn.execute(
                "INSERT INTO sessions (token_hash, username, expires_at,"
                " pending, created_at, last_seen_at, ip, user_agent)"
                " SELECT ?, ?, ?, 0, ?, ?, ?, ?"
                " WHERE EXISTS (SELECT 1 FROM users WHERE username = ?"
                "               AND COALESCE(disabled, 0) = 0)",
                (new_hash, username, expires_at, created_at, created_at,
                 clean_text(ip, 45), clean_text(user_agent, 160), username),
            )
            if cursor.rowcount == 0:
                self._conn.rollback()
                return False
            self._conn.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (old_hash,))
            self._evict_sessions(username, 0)
            self._conn.commit()
            return True
        except sqlite3.IntegrityError:
            self._conn.rollback()
            return False

    @_locked
    def set_session_pending(self, token_hash: str, pending: int,
                            expires_at: str) -> bool:
        cursor = self._conn.execute(
            "UPDATE sessions SET pending = ?, expires_at = ?"
            " WHERE token_hash = ?",
            (int(pending), expires_at, token_hash),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def promote_enrollment_sessions(self, expires_at: str) -> int:
        usernames = [row[0] for row in self._conn.execute(
            "SELECT DISTINCT s.username FROM sessions s"
            " JOIN users u ON u.username = s.username"
            " WHERE s.pending = 3"
            " AND COALESCE(u.must_change_password, 0) = 0"
            " AND COALESCE(u.disabled, 0) = 0").fetchall()]
        cursor = self._conn.execute(
            "UPDATE sessions SET pending = 0, expires_at = ?"
            " WHERE pending = 3 AND username IN"
            " (SELECT username FROM users"
            "  WHERE COALESCE(must_change_password, 0) = 0"
            "  AND COALESCE(disabled, 0) = 0)",
            (expires_at,))
        for username in usernames:
            self._evict_sessions(username, 0)
        self._conn.commit()
        return cursor.rowcount

    @_locked
    def touch_session(self, token_hash: str, seen_at: str) -> None:
        self._conn.execute(
            "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
            (seen_at, token_hash),
        )
        self._conn.commit()

    @_locked
    def list_sessions(self, username: str | None = None) -> list[dict]:
        query = (
            "SELECT s.token_hash, s.username, u.role, s.pending,"
            " s.created_at, s.last_seen_at, s.expires_at, s.ip, s.user_agent"
            " FROM sessions s JOIN users u ON u.username = s.username"
        )
        params: tuple = ()
        if username is not None:
            query += " WHERE s.username = ?"
            params = (username,)
        query += " ORDER BY s.created_at DESC"
        rows = self._conn.execute(query, params).fetchall()
        return [
            {
                "id": row[0][:16],
                "username": row[1], "role": row[2],
                "pending": int(row[3] or 0), "created_at": row[4],
                "last_seen_at": row[5], "expires_at": row[6],
                "ip": row[7], "user_agent": row[8],
            }
            for row in rows
        ]

    @_locked
    def delete_session_by_id(self, session_id: str,
                             username: str | None = None) -> bool:
        rows = self._conn.execute(
            "SELECT token_hash, username FROM sessions"
        ).fetchall()
        matches = [
            row[0] for row in rows
            if row[0][:16] == session_id
            and (username is None or row[1] == username)
        ]
        if len(matches) != 1:
            return False
        self._conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?", (matches[0],)
        )
        self._conn.commit()
        return True

    @_locked
    def delete_user_sessions(self, username: str,
                             keep_token_hash: str = "") -> int:
        cursor = self._conn.execute(
            "DELETE FROM sessions WHERE username = ? AND token_hash != ?",
            (username, keep_token_hash),
        )
        self._conn.commit()
        return cursor.rowcount

    @_locked
    def get_setting(self, key: str, default: str = "") -> str:
        row = self._conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
        return row[0] if row else default

    @_locked
    def set_setting(self, key: str, value: str) -> None:
        self._conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        self._conn.commit()

    @_locked
    def audit(self, created_at: str, actor: str, action: str,
              target: str = "", detail: str = "", ip: str = "") -> None:
        self._conn.execute(
            "INSERT INTO audit_log"
            " (created_at, actor, action, target, detail, ip)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (created_at, clean_text(actor, 64), clean_text(action, 64),
             clean_text(target, 64), clean_text(detail, 160),
             clean_text(ip, 45)),
        )
        self._conn.execute(
            "DELETE FROM audit_log WHERE id NOT IN"
            " (SELECT id FROM audit_log ORDER BY id DESC LIMIT 5000)"
        )
        self._conn.commit()

    @_locked
    def audit_log(self, limit: int = 100) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, created_at, actor, action, target, detail, ip"
            " FROM audit_log ORDER BY id DESC LIMIT ?",
            (max(1, min(int(limit), 5000)),),
        ).fetchall()
        return [
            {
                "id": row[0], "created_at": row[1], "actor": row[2],
                "action": row[3], "target": row[4], "detail": row[5],
                "ip": row[6],
            }
            for row in rows
        ]

    @_locked
    def set_disabled(self, username: str, disabled: bool) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET disabled = ? WHERE username = ?"
            " AND (? = 0 OR role != 'admin'"
            "      OR (SELECT COUNT(*) FROM users WHERE role = 'admin'"
            "          AND COALESCE(disabled, 0) = 0) > 1)",
            (1 if disabled else 0, username, 1 if disabled else 0),
        )
        if cursor.rowcount == 0:
            self._conn.rollback()
            return False
        if disabled:
            self._conn.execute(
                "DELETE FROM sessions WHERE username = ?", (username,)
            )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def set_last_login(self, username: str, at: str) -> None:
        self._conn.execute(
            "UPDATE users SET last_login_at = ? WHERE username = ?",
            (at, username),
        )
        self._conn.commit()

    @_locked
    def change_password(self, username: str, password_hash: str,
                        keep_token_hash: str = "") -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0"
            " WHERE username = ?",
            (password_hash, username),
        )
        self._conn.execute(
            "DELETE FROM sessions WHERE username = ? AND token_hash != ?",
            (username, keep_token_hash),
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def reset_2fa(self, username: str) -> bool:
        cursor = self._conn.execute(
            "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL,"
            " totp_last_counter = 0"
            " WHERE username = ?",
            (username,),
        )
        self._conn.execute(
            "DELETE FROM recovery_codes WHERE username = ?", (username,)
        )
        self._conn.execute(
            "DELETE FROM passkeys WHERE username = ?", (username,)
        )
        self._conn.execute(
            "DELETE FROM sessions WHERE username = ?", (username,)
        )
        self._conn.commit()
        return cursor.rowcount > 0

    @_locked
    def revoke_sessions_without_2fa(self) -> int:
        cursor = self._conn.execute(
            "DELETE FROM sessions WHERE username IN"
            " (SELECT u.username FROM users u WHERE u.totp_secret IS NULL"
            "  AND NOT EXISTS (SELECT 1 FROM passkeys p"
            "                  WHERE p.username = u.username))"
        )
        self._conn.commit()
        return cursor.rowcount

    @_locked
    def delete_session(self, token_hash: str) -> None:
        self._conn.execute(
            "DELETE FROM sessions WHERE token_hash = ?", (token_hash,)
        )
        self._conn.commit()

    @_locked
    def save_scan(self, payload: dict) -> None:
        self._conn.execute(
            "INSERT INTO scans (created_at, payload) VALUES (?, ?)",
            (payload["scanned_at"], json.dumps(payload)),
        )
        self._conn.execute(
            "DELETE FROM scans WHERE id NOT IN"
            " (SELECT id FROM scans ORDER BY id DESC LIMIT 50)")
        self._conn.commit()

    @_locked
    def last_scan(self) -> dict | None:
        row = self._conn.execute(
            "SELECT payload FROM scans ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except json.JSONDecodeError:
            return None

    @_locked
    def save_machine(self, snapshot: dict, audit_result: dict) -> None:
        self._conn.execute(
            "INSERT INTO machines (hostname, last_seen, score, payload)"
            " VALUES (?, ?, ?, ?)"
            " ON CONFLICT(hostname) DO UPDATE SET last_seen = excluded.last_seen,"
            " score = excluded.score, payload = excluded.payload",
            (
                snapshot["hostname"],
                snapshot["generated_at"],
                audit_result.get("score"),
                json.dumps({"snapshot": snapshot, "audit": audit_result}),
            ),
        )
        self._conn.execute(
            "DELETE FROM machines WHERE hostname NOT IN"
            " (SELECT hostname FROM machines ORDER BY last_seen DESC"
            "  LIMIT 256)")
        self._conn.commit()

    @_locked
    def machines(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT hostname, last_seen, score, payload FROM machines"
            " ORDER BY hostname"
        ).fetchall()
        result = []
        for hostname, last_seen, score, payload in rows:
            data = {}
            try:
                parsed = json.loads(payload)
                if isinstance(parsed, dict):
                    data = parsed
            except json.JSONDecodeError:
                pass
            snapshot = data.get("snapshot", {}) if isinstance(data.get("snapshot"), dict) else {}
            network = snapshot.get("network", {})
            result.append({
                "hostname": hostname,
                "last_seen": last_seen,
                "score": score,
                "os": snapshot.get("os", {}),
                "cpu_percent": snapshot.get("cpu", {}).get("percent"),
                "memory_percent": snapshot.get("memory", {}).get("percent"),
                "local_ips": network.get("local_ips", []),
                "alerts": len((data.get("audit") or {}).get("alerts", []))
                if isinstance(data.get("audit"), dict) else 0,
            })
        return result

    @_locked
    def update_presence(self, devices: list[dict], now: str) -> None:
        seen_keys = []
        for device in devices:
            ip = str(device.get("ip") or "")
            if not ip:
                continue
            mac = (device.get("mac") or None)
            key = mac or ip
            seen_keys.append(key)
            self._conn.execute(
                "INSERT INTO device_presence (key, ip, mac, hostname, vendor, type,"
                " first_seen, last_seen, last_online_at, online, seen_count)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1)"
                " ON CONFLICT(key) DO UPDATE SET ip = excluded.ip,"
                " mac = COALESCE(excluded.mac, device_presence.mac),"
                " hostname = CASE WHEN excluded.hostname != ''"
                " THEN excluded.hostname ELSE device_presence.hostname END,"
                " vendor = CASE WHEN excluded.vendor != ''"
                " THEN excluded.vendor ELSE device_presence.vendor END,"
                " type = CASE WHEN excluded.type != ''"
                " THEN excluded.type ELSE device_presence.type END,"
                " last_seen = excluded.last_seen,"
                " last_online_at = excluded.last_online_at, online = 1,"
                " seen_count = device_presence.seen_count + 1",
                (
                    key, clean_text(ip, 45), clean_text(mac, 17) or None,
                    clean_text(device.get("hostname"), 80),
                    clean_text(device.get("vendor"), 60),
                    clean_text(device.get("type"), 60),
                    now, now, now,
                ),
            )
        self._conn.execute("UPDATE device_presence SET online = 0")
        self._conn.executemany(
            "UPDATE device_presence SET online = 1 WHERE key = ?",
            [(key,) for key in seen_keys],
        )
        self._conn.execute(
            "DELETE FROM device_presence WHERE online = 0"
            " AND last_seen < datetime('now', '-90 days')")
        self._conn.execute(
            "DELETE FROM device_presence WHERE key NOT IN"
            " (SELECT key FROM device_presence"
            "  ORDER BY online DESC, last_seen DESC LIMIT 512)")
        self._conn.commit()

    @_locked
    def touch_presence(self, results: dict[str, bool], now: str) -> None:
        for key, online in results.items():
            if online:
                self._conn.execute(
                    "UPDATE device_presence SET online = 1, last_seen = ?,"
                    " last_online_at = ?, seen_count = seen_count + 1 WHERE key = ?",
                    (now, now, key),
                )
            else:
                self._conn.execute(
                    "UPDATE device_presence SET online = 0 WHERE key = ?", (key,)
                )
        self._conn.commit()

    @_locked
    def presence(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT key, ip, mac, hostname, vendor, type, first_seen, last_seen,"
            " last_online_at, online, seen_count FROM device_presence"
            " ORDER BY online DESC, last_seen DESC"
        ).fetchall()
        return [
            {
                "key": row[0], "ip": row[1], "mac": row[2], "hostname": row[3],
                "vendor": row[4], "type": row[5], "first_seen": row[6],
                "last_seen": row[7], "last_online_at": row[8],
                "online": bool(row[9]), "seen_count": row[10],
            }
            for row in rows
        ]

    @_locked
    def close(self) -> None:
        self._conn.close()
