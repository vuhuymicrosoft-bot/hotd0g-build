#!/usr/bin/env python3
"""Small demo license server for hotd0g.

The demo protocol is deliberately simple. The app sends a key and device ID
to /api/activate. The server returns a token, payload key, and expiry.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
DB_PATH = ROOT / "license.db"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DEFAULT_PAYLOAD_KEY = "810385985e6fb4a62dcb50e21e2b9fc70fbb74fff62014c7228b4e741e2b9189"
CONFIG: dict[str, str | int] = {}
APP_SIGNING_KEY = bytes([0xA3,0x7F,0x12,0xE8,0x5B,0xC4,0x91,0x0D,0xF6,0x2A,0x48,0xBB,0x73,0xD5,0x1E,0x60])


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config() -> dict:
    if CONFIG_PATH.exists():
        return json.loads(CONFIG_PATH.read_text())
    config = {
        "admin_token": secrets.token_urlsafe(24),
        "hmac_secret": secrets.token_hex(32),
        "payload_key": DEFAULT_PAYLOAD_KEY,
        "max_devices": 3,
    }
    CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n")
    CONFIG_PATH.chmod(0o600)
    return config


def database() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    connection = database()
    try:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS keys (
                key TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                max_devices INTEGER NOT NULL DEFAULT 3
            );
            CREATE TABLE IF NOT EXISTS activations (
                key TEXT NOT NULL,
                device TEXT NOT NULL,
                token TEXT NOT NULL UNIQUE,
                activated_at TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                app_version TEXT,
                PRIMARY KEY (key, device)
            );
            """
        )
        connection.commit()
    finally:
        connection.close()


def canonical_key(raw: str) -> str | None:
    value = "".join(char for char in raw.upper() if char.isascii() and char.isalnum())
    if value.startswith("HOTD0G"):
        value = value[6:]
    value = value.replace("O", "0").replace("I", "1").replace("L", "1").replace("U", "V")
    if len(value) != 16 or any(char not in ALPHABET for char in value):
        return None
    return f"HOTD0G-{value[:8]}-{value[8:]}"


def make_key() -> str:
    serial = "".join(secrets.choice(ALPHABET) for _ in range(8))
    digest = hmac.new(
        str(CONFIG["hmac_secret"]).encode(),
        b"hotd0g|" + serial.encode(),
        hashlib.sha256,
    ).digest()
    check = ""
    number = int.from_bytes(digest[:5], "big")
    for _ in range(8):
        check = ALPHABET[number & 31] + check
        number >>= 5
    return f"HOTD0G-{serial}-{check}"


RATE_LIMIT: dict[str, list[float]] = {}
RATE_WINDOW = 60
RATE_MAX = 10


def rate_ok(ip: str) -> bool:
    now = time.time()
    hits = RATE_LIMIT.get(ip, [])
    hits = [t for t in hits if now - t < RATE_WINDOW]
    if len(hits) >= RATE_MAX:
        RATE_LIMIT[ip] = hits
        return False
    hits.append(now)
    RATE_LIMIT[ip] = hits
    return True


def sign_response(payload: dict) -> str:
    signed = {key: payload[key] for key in ("dk", "exp", "key", "ok", "token")
              if key in payload}
    raw = json.dumps(signed, sort_keys=True, separators=(",", ":"))
    return hmac.new(APP_SIGNING_KEY, raw.encode(), hashlib.sha256).hexdigest()[:16]


def verify_request_sig(body: dict, sig: str) -> bool:
    raw = json.dumps(
        {k: v for k, v in sorted(body.items()) if k != "sig"},
        sort_keys=True, separators=(",", ":"),
    )
    expected = hmac.new(APP_SIGNING_KEY, raw.encode(), hashlib.sha256).hexdigest()[:16]
    return hmac.compare_digest(expected, sig)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        print(f"{now_iso()} {self.address_string()} {format % args}", flush=True)

    def reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict | None:
        try:
            size = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(size))
        except (ValueError, json.JSONDecodeError):
            self.reply(400, {"ok": False, "error": "invalid JSON"})
            return None
        if not isinstance(body, dict):
            self.reply(400, {"ok": False, "error": "JSON object required"})
            return None
        return body

    def admin_ok(self) -> bool:
        supplied = self.headers.get("X-Admin-Token", "")
        if hmac.compare_digest(supplied, str(CONFIG["admin_token"])):
            return True
        self.reply(401, {"ok": False, "error": "admin token required"})
        return False

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/health":
            self.reply(200, {"ok": True, "service": "hotd0g-license", "time": now_iso()})
            return
        if path in ("/admin", "/admin/"):
            self.serve_admin()
            return
        if path == "/api/admin/keys":
            if self.admin_ok():
                self.list_keys()
            return
        self.reply(404, {"ok": False, "error": "not found"})

    def serve_admin(self) -> None:
        admin_file = ROOT / "admin.html"
        if not admin_file.exists():
            self.reply(404, {"ok": False, "error": "admin.html not found"})
            return
        body = admin_file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        body = self.read_json()
        if body is None:
            return
        if path == "/api/activate":
            self.activate(body)
            return
        if path == "/api/admin/keys":
            if self.admin_ok():
                self.create_keys(body)
            return
        if path == "/api/deactivate":
            self.deactivate_device(body)
            return
        if path == "/api/admin/revoke":
            if self.admin_ok():
                self.revoke(body)
            return
        self.reply(404, {"ok": False, "error": "not found"})

    def activate(self, body: dict) -> None:
        ip = self.client_address[0]
        if not rate_ok(ip):
            self.reply(429, {"ok": False, "error": "rate limit"})
            return

        key = canonical_key(str(body.get("key", "")))
        device = str(body.get("device", "")).strip()
        try:
            ts = int(body.get("ts", 0))
        except (TypeError, ValueError):
            self.reply(400, {"ok": False, "error": "invalid timestamp"})
            return
        sig = str(body.get("sig", ""))
        if key is None:
            self.reply(400, {"ok": False, "error": "invalid key"})
            return
        if not device or len(device) > 128:
            self.reply(400, {"ok": False, "error": "device is required"})
            return
        if abs(time.time() - ts) > 300:
            self.reply(400, {"ok": False, "error": "clock skew"})
            return
        if not sig or not verify_request_sig(body, sig):
            self.reply(403, {"ok": False, "error": "bad signature"})
            return

        connection = database()
        try:
            row = connection.execute("SELECT * FROM keys WHERE key = ?", (key,)).fetchone()
            if row is None:
                self.reply(404, {"ok": False, "error": "key not found"})
                return
            if row["revoked"]:
                self.reply(403, {"ok": False, "error": "key revoked"})
                return

            active = connection.execute(
                "SELECT * FROM activations WHERE key = ? AND device = ?", (key, device)
            ).fetchone()
            if active is None:
                used = connection.execute(
                    "SELECT COUNT(*) FROM activations WHERE key = ?", (key,)
                ).fetchone()[0]
                if used >= row["max_devices"]:
                    self.reply(409, {"ok": False, "error": "device limit reached"})
                    return
                token = secrets.token_hex(16)
                now = now_iso()
                connection.execute(
                    "INSERT INTO activations VALUES (?, ?, ?, ?, ?, ?)",
                    (key, device, token, now, now, str(body.get("app", ""))[:32]),
                )
                connection.commit()
                activated_at = now
            else:
                token = active["token"]
                activated_at = active["activated_at"]
                connection.execute(
                    "UPDATE activations SET last_seen = ? WHERE token = ?",
                    (now_iso(), token),
                )
                connection.commit()

            dk_raw = bytes.fromhex(str(CONFIG["payload_key"]))
            session_key = hmac.new(
                APP_SIGNING_KEY, (token + device).encode(), hashlib.sha256
            ).digest()
            dk_enc = bytes(a ^ b for a, b in zip(dk_raw, session_key[:32])).hex()

            expiry = int(time.time()) + 7 * 24 * 60 * 60
            resp = {
                "ok": True,
                "key": key,
                "token": token,
                "dk": dk_enc,
                "exp": expiry,
                "activated_at": activated_at,
            }
            resp["rsig"] = sign_response(resp)
            self.reply(200, resp)
        finally:
            connection.close()

    def deactivate_device(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        device = str(body.get("device", "")).strip()
        try:
            ts = int(body.get("ts", 0))
        except (TypeError, ValueError):
            self.reply(400, {"ok": False, "error": "invalid timestamp"})
            return
        sig = str(body.get("sig", ""))
        token = str(body.get("token", "")).strip()
        if key is None or not device or len(device) > 128 or not token:
            self.reply(400, {"ok": False, "error": "key, device, and token are required"})
            return
        if abs(time.time() - ts) > 300:
            self.reply(400, {"ok": False, "error": "clock skew"})
            return
        if not sig or not verify_request_sig(body, sig):
            self.reply(403, {"ok": False, "error": "bad signature"})
            return
        connection = database()
        try:
            deleted = connection.execute(
                "DELETE FROM activations WHERE token = ? AND key = ? AND device = ?",
                (token, key, device),
            ).rowcount
            connection.commit()
        finally:
            connection.close()
        self.reply(200, {"ok": bool(deleted)})

    def list_keys(self) -> None:
        connection = database()
        try:
            rows = connection.execute("SELECT * FROM keys ORDER BY created_at DESC").fetchall()
            result = []
            for row in rows:
                devices = connection.execute(
                    "SELECT device, token, activated_at, last_seen FROM activations WHERE key = ?",
                    (row["key"],),
                ).fetchall()
                result.append({**dict(row), "devices": [dict(device) for device in devices]})
            self.reply(200, {"ok": True, "keys": result})
        finally:
            connection.close()

    def create_keys(self, body: dict) -> None:
        count = max(1, min(100, int(body.get("count", 1))))
        max_devices = max(1, min(20, int(body.get("max_devices", CONFIG["max_devices"]))))
        connection = database()
        created = []
        try:
            for _ in range(count):
                key = make_key()
                connection.execute(
                    "INSERT INTO keys VALUES (?, ?, 0, ?)",
                    (key, now_iso(), max_devices),
                )
                created.append(key)
            connection.commit()
        finally:
            connection.close()
        self.reply(200, {"ok": True, "keys": created})

    def revoke(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if key is None:
            self.reply(400, {"ok": False, "error": "invalid key"})
            return
        connection = database()
        try:
            changed = connection.execute(
                "UPDATE keys SET revoked = ? WHERE key = ?",
                (1 if body.get("revoked", True) else 0, key),
            ).rowcount
            connection.commit()
        finally:
            connection.close()
        self.reply(200 if changed else 404, {"ok": bool(changed), "key": key})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    global CONFIG
    CONFIG = load_config()
    initialize_database()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"license server listening at http://{args.host}:{args.port}", flush=True)
    print(f"admin token loaded from config.json (not shown)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
