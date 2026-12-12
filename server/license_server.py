#!/usr/bin/env python3
"""hotd0g license server — stdlib only, no dependencies.

Run on the Mac, expose it with a trycloudflare quick tunnel:

    python3 -I server/license_server.py --port 8765
    server/.bin/cloudflared tunnel --url http://127.0.0.1:8765

Endpoints
    GET  /health                 liveness for the app's "Test server"
    GET  /admin                  admin page (token entered in the page)
    POST /api/activate           {"key","device","app"} -> {"ok","token",...}
    POST /api/validate           {"key","device","token"}
    POST /api/deactivate         {"key","token"}
    GET  /api/admin/keys         list keys (X-Admin-Token)
    POST /api/admin/keys         {"count","max_devices"} mint keys
    POST /api/admin/revoke       {"key","revoked"}
    POST /api/admin/delete       {"key"}

State lives in server/config.json (admin token, HMAC secret) and
server/license.db (SQLite). Both are created on first run and are gitignored.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    HAS_ED25519 = True
except ImportError:
    HAS_ED25519 = False

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
DB_PATH = ROOT / "license.db"
ADMIN_HTML = ROOT / "admin.html"

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DEFAULT_SECRET = "hotd0g-license-v1:6d1f0c2f4a8b47e9b3d5a7c9e1f2a4b6"
DEFAULT_PAYLOAD_KEY = "810385985e6fb4a62dcb50e21e2b9fc70fbb74fff62014c7228b4e741e2b9189"
DEFAULT_MAX_DEVICES = 3
THROTTLE_PER_MINUTE = 60
LICENSE_EXPIRY_SECONDS = 7 * 24 * 3600  # 7 days

CONFIG: dict = {}


# ---------------------------------------------------------------- helpers

def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate_ed25519_keys() -> tuple[str, str]:
    if HAS_ED25519:
        sk = Ed25519PrivateKey.generate()
        priv = sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption()).hex()
        pub = sk.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw).hex()
        return priv, pub
    return "", ""


def load_config() -> dict:
    if CONFIG_PATH.exists():
        cfg = json.loads(CONFIG_PATH.read_text())
        if "ed25519_private" not in cfg and HAS_ED25519:
            priv, pub = _generate_ed25519_keys()
            cfg["ed25519_private"] = priv
            cfg["ed25519_public"] = pub
            CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + "\n")
        return cfg
    priv, pub = _generate_ed25519_keys()
    cfg = {
        "admin_token": secrets.token_urlsafe(24),
        "hmac_secret": DEFAULT_SECRET,
        "payload_key": DEFAULT_PAYLOAD_KEY,
        "max_devices": DEFAULT_MAX_DEVICES,
        "ed25519_private": priv,
        "ed25519_public": pub,
    }
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2) + "\n")
    try:
        os.chmod(CONFIG_PATH, 0o600)
    except OSError:
        pass
    return cfg


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db() -> None:
    conn = db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS keys (
                key         TEXT PRIMARY KEY,
                created_at  TEXT NOT NULL,
                revoked     INTEGER NOT NULL DEFAULT 0,
                max_devices INTEGER NOT NULL DEFAULT 3
            );
            CREATE TABLE IF NOT EXISTS activations (
                key          TEXT NOT NULL,
                device       TEXT NOT NULL,
                token        TEXT NOT NULL UNIQUE,
                activated_at TEXT NOT NULL,
                last_seen    TEXT NOT NULL,
                app_version  TEXT,
                PRIMARY KEY (key, device)
            );
            CREATE INDEX IF NOT EXISTS activations_key ON activations(key);
            """
        )
        conn.commit()
    finally:
        conn.close()


def base32(data: bytes, count: int) -> str:
    bits = value = 0
    out = []
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(ALPHABET[(value >> bits) & 31])
            if len(out) == count:
                return "".join(out)
    return "".join(out)


def new_key() -> str:
    serial = "".join(secrets.choice(ALPHABET) for _ in range(8))
    digest = hmac.new(
        CONFIG["hmac_secret"].encode(), b"hotd0g|" + serial.encode(), hashlib.sha256
    ).digest()
    return f"HOTD0G-{serial}-{base32(digest[:5], 8)}"


def canonical_key(raw: str) -> str | None:
    """Mirror of LicenseManager.canonical() in the app."""
    s = "".join(ch for ch in raw.upper() if ch.isascii() and ch.isalnum())
    if s.startswith("HOTD0G"):
        s = s[6:]
    s = s.replace("O", "0").replace("I", "1").replace("L", "1").replace("U", "V")
    if len(s) != 16 or any(ch not in ALPHABET for ch in s):
        return None
    return f"HOTD0G-{s[:8]}-{s[8:]}"


throttle: dict[str, list[float]] = {}
throttle_lock = threading.Lock()


def throttled(ip: str) -> bool:
    now = time.monotonic()
    with throttle_lock:
        q = throttle.setdefault(ip, [])
        while q and now - q[0] > 60:
            q.pop(0)
        if len(q) >= THROTTLE_PER_MINUTE:
            return True
        q.append(now)
        return False


# ---------------------------------------------------------------- HTTP

def _signed_dk(token: str) -> str:
    """Return payload_key hex (app uses as AES key)."""
    return CONFIG.get("payload_key", DEFAULT_PAYLOAD_KEY)


def _sign_license(token: str, dk: str, exp: int) -> str | None:
    """Ed25519 sign: token|dk|exp -> base64 signature."""
    priv_hex = CONFIG.get("ed25519_private", "")
    if not priv_hex or not HAS_ED25519:
        return None
    sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
    msg = f"{token}|{dk}|{exp}".encode()
    return base64.b64encode(sk.sign(msg)).decode()


class Handler(BaseHTTPRequestHandler):
    server_version = "hotd0g-license/1.0"
    protocol_version = "HTTP/1.1"

    # -- plumbing

    def log_message(self, fmt: str, *args) -> None:
        if self.path.startswith("/health"):
            return
        print(f"{now_iso()} {self.address_string()} {fmt % args}", flush=True)

    def json(self, code: int, payload: dict) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def raw(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, location: str) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def body_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > 1_000_000:
            self.json(400, {"ok": False, "error": "empty or oversized body"})
            return None
        try:
            data = json.loads(self.rfile.read(length))
        except Exception:
            self.json(400, {"ok": False, "error": "body is not JSON"})
            return None
        if not isinstance(data, dict):
            self.json(400, {"ok": False, "error": "body must be an object"})
            return None
        return data

    def admin_authorized(self) -> bool:
        supplied = self.headers.get("X-Admin-Token") or ""
        if hmac.compare_digest(supplied.encode(), str(CONFIG["admin_token"]).encode()):
            return True
        self.json(401, {"ok": False, "error": "admin token required"})
        return False

    # -- routes

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            return self.redirect("/admin")
        if path == "/admin":
            try:
                return self.raw(200, ADMIN_HTML.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                return self.json(500, {"ok": False, "error": "admin.html missing"})
        if path == "/health":
            return self.json(200, {"ok": True, "service": "hotd0g-license", "time": now_iso()})
        if path == "/api/admin/keys":
            if not self.admin_authorized():
                return
            return self.admin_list_keys()
        return self.json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path.startswith("/api/") and throttled(self.client_address[0]):
            self.close_connection = True
            return self.json(429, {"ok": False, "error": "too many requests"})
        body = self.body_json()
        if body is None:
            return
        if path == "/api/activate":
            return self.api_activate(body)
        if path == "/api/validate":
            return self.api_validate(body)
        if path == "/api/deactivate":
            return self.api_deactivate(body)
        if path == "/api/admin/keys":
            if not self.admin_authorized():
                return
            return self.admin_create_keys(body)
        if path == "/api/admin/revoke":
            if not self.admin_authorized():
                return
            return self.admin_revoke(body)
        if path == "/api/admin/delete":
            if not self.admin_authorized():
                return
            return self.admin_delete(body)
        return self.json(404, {"ok": False, "error": "not found"})

    # -- public API

    def api_activate(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if not key:
            return self.json(400, {"ok": False, "error": "invalid key format"})
        device = str(body.get("device", "")).strip()
        if not device or len(device) > 128:
            return self.json(400, {"ok": False, "error": "device id required"})
        app_version = str(body.get("app", ""))[:32]
        now = now_iso()

        conn = db()
        try:
            row = conn.execute("SELECT * FROM keys WHERE key = ?", (key,)).fetchone()
            if row is None:
                return self.json(404, {"ok": False, "error": "this key was not issued here"})
            if row["revoked"]:
                return self.json(403, {"ok": False, "error": "this key has been revoked"})

            active = conn.execute(
                "SELECT * FROM activations WHERE key = ? AND device = ?", (key, device)
            ).fetchone()
            if active:
                conn.execute(
                    "UPDATE activations SET last_seen = ?, app_version = ? WHERE token = ?",
                    (now, app_version, active["token"]),
                )
                conn.commit()
                dk = _signed_dk(active["token"])
                exp = int(time.time()) + LICENSE_EXPIRY_SECONDS
                sig = _sign_license(active["token"], dk, exp)
                resp = {
                    "ok": True,
                    "key": key,
                    "token": active["token"],
                    "dk": dk,
                    "exp": exp,
                    "activated_at": active["activated_at"],
                }
                if sig:
                    resp["sig"] = sig
                    resp["pub"] = CONFIG.get("ed25519_public", "")
                return self.json(200, resp)

            used = conn.execute(
                "SELECT COUNT(*) AS n FROM activations WHERE key = ?", (key,)
            ).fetchone()["n"]
            if used >= row["max_devices"]:
                return self.json(409, {
                    "ok": False,
                    "error": f"key already active on {used} of {row['max_devices']} devices",
                })

            token = secrets.token_hex(16)
            conn.execute(
                "INSERT INTO activations (key, device, token, activated_at, last_seen, app_version)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (key, device, token, now, now, app_version),
            )
            conn.commit()
            print(f"{now} activated {key} device={device[:8]}… app={app_version}", flush=True)
            dk = _signed_dk(token)
            exp = int(time.time()) + LICENSE_EXPIRY_SECONDS
            sig = _sign_license(token, dk, exp)
            resp = {
                "ok": True,
                "key": key,
                "token": token,
                "dk": dk,
                "exp": exp,
                "activated_at": now,
            }
            if sig:
                resp["sig"] = sig
                resp["pub"] = CONFIG.get("ed25519_public", "")
            return self.json(200, resp)
        finally:
            conn.close()

    def api_validate(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        token = str(body.get("token", "")).strip()
        device = str(body.get("device", "")).strip()
        if not key or not token or not device:
            return self.json(400, {"ok": False, "error": "key, device and token required"})

        conn = db()
        try:
            row = conn.execute(
                "SELECT a.token, k.revoked FROM activations a JOIN keys k ON k.key = a.key"
                " WHERE a.key = ? AND a.token = ? AND a.device = ?",
                (key, token, device),
            ).fetchone()
            if row is None:
                return self.json(404, {"ok": False, "error": "activation not found"})
            if row["revoked"]:
                return self.json(403, {"ok": False, "error": "this key has been revoked"})
            conn.execute("UPDATE activations SET last_seen = ? WHERE token = ?", (now_iso(), token))
            conn.commit()
            return self.json(200, {"ok": True})
        finally:
            conn.close()

    def api_deactivate(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        token = str(body.get("token", "")).strip()
        if not key or not token:
            return self.json(400, {"ok": False, "error": "key and token required"})
        conn = db()
        try:
            conn.execute("DELETE FROM activations WHERE key = ? AND token = ?", (key, token))
            conn.commit()
            return self.json(200, {"ok": True})
        finally:
            conn.close()

    # -- admin API

    def admin_list_keys(self) -> None:
        conn = db()
        try:
            keys = [dict(r) for r in conn.execute("SELECT * FROM keys ORDER BY created_at DESC")]
            acts = [dict(r) for r in conn.execute("SELECT * FROM activations ORDER BY activated_at")]
        finally:
            conn.close()
        by_key: dict[str, list[dict]] = {}
        for a in acts:
            by_key.setdefault(a["key"], []).append({
                "device": a["device"],
                "token": a["token"],
                "activated_at": a["activated_at"],
                "last_seen": a["last_seen"],
                "app_version": a["app_version"],
            })
        for k in keys:
            k["revoked"] = bool(k["revoked"])
            k["devices"] = by_key.get(k["key"], [])
        return self.json(200, {"ok": True, "keys": keys})

    def admin_create_keys(self, body: dict) -> None:
        try:
            count = max(1, min(100, int(body.get("count", 1))))
            max_devices = max(1, min(20, int(body.get("max_devices", CONFIG.get("max_devices", 3)))))
        except (TypeError, ValueError):
            return self.json(400, {"ok": False, "error": "count and max_devices must be integers"})

        created = []
        conn = db()
        try:
            for _ in range(count):
                key = new_key()
                conn.execute(
                    "INSERT OR IGNORE INTO keys (key, created_at, revoked, max_devices)"
                    " VALUES (?, ?, 0, ?)",
                    (key, now_iso(), max_devices),
                )
                created.append(key)
            conn.commit()
        finally:
            conn.close()
        for k in created:
            print(f"{now_iso()} minted {k} max_devices={max_devices}", flush=True)
        return self.json(200, {"ok": True, "keys": created})

    def admin_revoke(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if not key:
            return self.json(400, {"ok": False, "error": "invalid key"})
        revoked = 1 if body.get("revoked", True) else 0
        conn = db()
        try:
            cur = conn.execute("UPDATE keys SET revoked = ? WHERE key = ?", (revoked, key))
            conn.commit()
        finally:
            conn.close()
        if cur.rowcount == 0:
            return self.json(404, {"ok": False, "error": "unknown key"})
        return self.json(200, {"ok": True, "key": key, "revoked": bool(revoked)})

    def admin_delete(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if not key:
            return self.json(400, {"ok": False, "error": "invalid key"})
        conn = db()
        try:
            conn.execute("DELETE FROM activations WHERE key = ?", (key,))
            cur = conn.execute("DELETE FROM keys WHERE key = ?", (key,))
            conn.commit()
        finally:
            conn.close()
        if cur.rowcount == 0:
            return self.json(404, {"ok": False, "error": "unknown key"})
        return self.json(200, {"ok": True, "key": key})


class Server(ThreadingHTTPServer):
    daemon_threads = True


def encode_link(url: str) -> str:
    """Encode a trycloudflare URL into the hd: format the app accepts."""
    import base64 as _b64
    import re as _re
    m = _re.match(r"https?://([^./]+)\.trycloudflare\.com/?$", url.strip())
    if not m:
        return url
    sub = m.group(1).encode()
    xor_key = 0x7B
    enc = bytes(b ^ xor_key for b in sub)
    return "hd:" + _b64.urlsafe_b64encode(enc).rstrip(b"=").decode()


def main() -> None:
    parser = argparse.ArgumentParser(description="hotd0g license server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--tunnel", metavar="URL",
                        help="trycloudflare URL — prints its hd: link")
    args = parser.parse_args()

    global CONFIG
    CONFIG = load_config()
    init_db()

    server = Server((args.host, args.port), Handler)
    print("hotd0g license server", flush=True)
    print(f"  listen:  http://{args.host}:{args.port}", flush=True)
    print(f"  admin:   http://{args.host}:{args.port}/admin", flush=True)
    print(f"  token:   {CONFIG['admin_token']}", flush=True)
    if args.tunnel:
        hd = encode_link(args.tunnel)
        print(f"  tunnel:  {args.tunnel}", flush=True)
        print(f"  hd link: {hd}", flush=True)
    print(f"  config:  {CONFIG_PATH}", flush=True)
    print(f"  db:      {DB_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        print("stopped", flush=True)


if __name__ == "__main__":
    main()
