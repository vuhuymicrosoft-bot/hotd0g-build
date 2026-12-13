#!/usr/bin/env python3
"""hotd0g license service; compatible with the current iOS client."""
from __future__ import annotations
import argparse, base64, hashlib, hmac, json, secrets, sqlite3, threading, time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
DB_PATH = ROOT / "license.db"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
DEFAULT_PAYLOAD_KEY = "810385985e6fb4a62dcb50e21e2b9fc70fbb74fff62014c7228b4e741e2b9189"
APP_SIGNING_KEY = bytes([0xA3,0x7F,0x12,0xE8,0x5B,0xC4,0x91,0x0D,0xF6,0x2A,0x48,0xBB,0x73,0xD5,0x1E,0x60])
CONFIG: dict[str, str | int] = {}
PUBLIC_ONLY = False
RATE_WINDOW, RATE_MAX, MAX_BODY, CLOCK_SKEW, LICENSE_DAYS = 60.0, 10, 64 * 1024, 300, 7
PAYLOAD_PATH = ROOT / "payload" / "Accounts3.dat"
RATE_LIMIT: dict[str, list[float]] = {}
RATE_LOCK = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config() -> dict[str, str | int]:
    if CONFIG_PATH.exists():
        config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    else:
        config = {"admin_token": secrets.token_urlsafe(32), "hmac_secret": secrets.token_hex(32),
                  "payload_key": DEFAULT_PAYLOAD_KEY, "max_devices": 3}
        CONFIG_PATH.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        CONFIG_PATH.chmod(0o600)
    for field in ("admin_token", "hmac_secret", "payload_key", "max_devices"):
        if field not in config:
            raise RuntimeError(f"missing config field: {field}")
    try:
        payload_key = bytes.fromhex(str(config["payload_key"]))
    except ValueError as exc:
        raise RuntimeError("payload_key must be hexadecimal") from exc
    if len(payload_key) != 32:
        raise RuntimeError("payload_key must be exactly 32 bytes")
    return config


def database() -> sqlite3.Connection:
    db = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA busy_timeout=15000")
    db.execute("PRAGMA foreign_keys=ON")
    return db


def initialize_database() -> None:
    db = database()
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS keys (
                key TEXT PRIMARY KEY, created_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0, max_devices INTEGER NOT NULL DEFAULT 3
            );
            CREATE TABLE IF NOT EXISTS activations (
                key TEXT NOT NULL, device TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
                activated_at TEXT NOT NULL, last_seen TEXT NOT NULL, app_version TEXT,
                PRIMARY KEY (key, device), FOREIGN KEY (key) REFERENCES keys(key) ON DELETE CASCADE
            );
        """)
    finally:
        db.close()


def canonical_key(raw: str) -> str | None:
    value = "".join(c for c in raw.upper() if c.isascii() and c.isalnum())
    if value.startswith("HOTD0G"):
        value = value[6:]
    value = value.replace("O", "0").replace("I", "1").replace("L", "1").replace("U", "V")
    if len(value) != 16 or any(c not in ALPHABET for c in value):
        return None
    return f"HOTD0G-{value[:8]}-{value[8:]}"


def make_key() -> str:
    serial = "".join(secrets.choice(ALPHABET) for _ in range(8))
    digest = hmac.new(str(CONFIG["hmac_secret"]).encode(), b"hotd0g|" + serial.encode(), hashlib.sha256).digest()
    number = int.from_bytes(digest[:5], "big")
    check = "".join(ALPHABET[(number >> (5 * i)) & 31] for i in range(8))[::-1]
    return f"HOTD0G-{serial}-{check}"


def rate_ok(ip: str) -> bool:
    now = time.time()
    with RATE_LOCK:
        hits = [t for t in RATE_LIMIT.get(ip, []) if now - t < RATE_WINDOW]
        if len(hits) >= RATE_MAX:
            RATE_LIMIT[ip] = hits
            return False
        RATE_LIMIT[ip] = hits + [now]
        return True


def signed_json(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def request_signature(body: dict) -> str:
    unsigned = {k: v for k, v in body.items() if k != "sig"}
    return hmac.new(APP_SIGNING_KEY, signed_json(unsigned), hashlib.sha256).hexdigest()[:16]


def verify_request_sig(body: dict) -> bool:
    supplied = str(body.get("sig", ""))
    return bool(supplied) and hmac.compare_digest(request_signature(body), supplied)


def response_signature(payload: dict) -> str:
    fields = {k: payload[k] for k in ("dk", "exp", "key", "ok", "payload", "token") if k in payload}
    return hmac.new(APP_SIGNING_KEY, signed_json(fields), hashlib.sha256).hexdigest()[:16]


def parse_timestamp(body: dict) -> int | None:
    try:
        return int(body.get("ts", 0))
    except (TypeError, ValueError):
        return None


def valid_device(value: object) -> str:
    device = str(value or "").strip()
    return device if device and len(device) <= 128 and not any(ord(c) < 0x20 for c in device) else ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{now_iso()} {self.client_address[0]} {fmt % args}", flush=True)

    def reply(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self.reply(400, {"ok": False, "error": "invalid content length"}); return None
        if length < 0 or length > MAX_BODY:
            self.reply(413, {"ok": False, "error": "request too large"}); return None
        try:
            value = json.loads(self.rfile.read(length))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            self.reply(400, {"ok": False, "error": "invalid JSON"}); return None
        if not isinstance(value, dict):
            self.reply(400, {"ok": False, "error": "JSON object required"}); return None
        return value

    def admin_ok(self) -> bool:
        if hmac.compare_digest(self.headers.get("X-Admin-Token", ""), str(CONFIG["admin_token"])):
            return True
        self.reply(401, {"ok": False, "error": "admin token required"}); return False

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if PUBLIC_ONLY and path not in ("/health",):
            self.reply(404, {"ok": False, "error": "not found"}); return
        if path == "/health":
            self.reply(200, {"ok": True, "service": "hotd0g-license", "time": now_iso()})
        elif path in ("/admin", "/admin/"):
            self.serve_admin()
        elif path == "/api/admin/keys" and self.admin_ok():
            self.list_keys()
        else:
            self.reply(404, {"ok": False, "error": "not found"})

    def serve_admin(self) -> None:
        file = ROOT / "admin.html"
        if not file.is_file():
            self.reply(404, {"ok": False, "error": "admin.html not found"}); return
        body = file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers(); self.wfile.write(body)

    def do_POST(self) -> None:
        body = self.read_json()
        if body is None: return
        path = urlparse(self.path).path
        if PUBLIC_ONLY and path not in ("/api/activate", "/api/payload", "/api/deactivate"):
            self.not_found(body); return
        if path == "/api/activate": self.activate(body)
        elif path == "/api/payload": self.payload(body)
        elif path == "/api/deactivate": self.deactivate_device(body)
        elif path.startswith("/api/admin/") and self.admin_ok():
            handlers = {"/api/admin/keys": self.create_keys, "/api/admin/revoke": self.revoke,
                        "/api/admin/delete": self.delete_key}
            handlers.get(path, self.not_found)(body)
        else: self.not_found(body)

    def not_found(self, _: dict) -> None:
        self.reply(404, {"ok": False, "error": "not found"})

    def activate(self, body: dict) -> None:
        if not rate_ok(self.client_address[0]):
            self.reply(429, {"ok": False, "error": "rate limit"}); return
        key, device, ts = canonical_key(str(body.get("key", ""))), valid_device(body.get("device")), parse_timestamp(body)
        if key is None: self.reply(400, {"ok": False, "error": "invalid key"}); return
        if not device: self.reply(400, {"ok": False, "error": "device is required"}); return
        if ts is None: self.reply(400, {"ok": False, "error": "invalid timestamp"}); return
        if abs(time.time() - ts) > CLOCK_SKEW: self.reply(400, {"ok": False, "error": "clock skew"}); return
        if not verify_request_sig(body): self.reply(403, {"ok": False, "error": "bad signature"}); return

        db = database()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM keys WHERE key = ?", (key,)).fetchone()
            if row is None: db.rollback(); self.reply(404, {"ok": False, "error": "key not found"}); return
            if row["revoked"]: db.rollback(); self.reply(403, {"ok": False, "error": "key revoked"}); return
            active = db.execute("SELECT * FROM activations WHERE key = ? AND device = ?", (key, device)).fetchone()
            if active is None:
                used = db.execute("SELECT COUNT(*) FROM activations WHERE key = ?", (key,)).fetchone()[0]
                if used >= row["max_devices"]:
                    db.rollback(); self.reply(409, {"ok": False, "error": "device limit reached"}); return
                token, activated_at = secrets.token_hex(32), now_iso()
                db.execute("INSERT INTO activations VALUES (?, ?, ?, ?, ?, ?)",
                           (key, device, token, activated_at, activated_at, str(body.get("app", ""))[:32]))
            else:
                token, activated_at = active["token"], active["activated_at"]
                db.execute("UPDATE activations SET last_seen = ? WHERE token = ?", (now_iso(), token))
            db.commit()
        except sqlite3.Error:
            db.rollback(); self.reply(503, {"ok": False, "error": "database unavailable"}); return
        finally: db.close()

        payload_key = bytes.fromhex(str(CONFIG["payload_key"]))
        stream = hmac.new(APP_SIGNING_KEY, (token + device).encode(), hashlib.sha256).digest()
        encrypted_key = bytes(a ^ b for a, b in zip(payload_key, stream[:32])).hex()
        response = {"ok": True, "key": key, "token": token, "dk": encrypted_key,
                    "exp": int(time.time()) + LICENSE_DAYS * 86400, "activated_at": activated_at}
        response["rsig"] = response_signature(response)
        self.reply(200, response)

    def deactivate_device(self, body: dict) -> None:
        key, device, token, ts = canonical_key(str(body.get("key", ""))), valid_device(body.get("device")), str(body.get("token", "")).strip(), parse_timestamp(body)
        if key is None or not device or not token: self.reply(400, {"ok": False, "error": "key, device, and token are required"}); return
        if ts is None: self.reply(400, {"ok": False, "error": "invalid timestamp"}); return
        if abs(time.time() - ts) > CLOCK_SKEW: self.reply(400, {"ok": False, "error": "clock skew"}); return
        if not verify_request_sig(body): self.reply(403, {"ok": False, "error": "bad signature"}); return
        db = database()
        try:
            db.execute("BEGIN IMMEDIATE")
            deleted = db.execute("DELETE FROM activations WHERE token = ? AND key = ? AND device = ?", (token, key, device)).rowcount
            db.commit()
        finally: db.close()
        self.reply(200, {"ok": bool(deleted)})

    def payload(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        device = valid_device(body.get("device"))
        token = str(body.get("token", "")).strip()
        ts = parse_timestamp(body)
        if key is None or not device or not token:
            self.reply(400, {"ok": False, "error": "key, device, and token are required"}); return
        if ts is None or abs(time.time() - ts) > CLOCK_SKEW:
            self.reply(400, {"ok": False, "error": "invalid or expired timestamp"}); return
        if not verify_request_sig(body):
            self.reply(403, {"ok": False, "error": "bad signature"}); return
        if not PAYLOAD_PATH.is_file():
            self.reply(503, {"ok": False, "error": "payload unavailable"}); return
        db = database()
        try:
            row = db.execute(
                "SELECT a.token, k.revoked FROM activations a JOIN keys k ON k.key = a.key "
                "WHERE a.key = ? AND a.device = ? AND a.token = ?",
                (key, device, token),
            ).fetchone()
            if row is None:
                self.reply(403, {"ok": False, "error": "activation not found"}); return
            if row["revoked"]:
                self.reply(403, {"ok": False, "error": "key revoked"}); return
            db.execute("UPDATE activations SET last_seen = ? WHERE token = ?", (now_iso(), token))
        finally:
            db.close()
        encrypted = base64.b64encode(PAYLOAD_PATH.read_bytes()).decode("ascii")
        response = {"ok": True, "token": token, "exp": int(time.time()) + LICENSE_DAYS * 86400,
                    "payload": encrypted}
        response["rsig"] = response_signature(response)
        self.reply(200, response)

    def list_keys(self) -> None:
        db = database()
        try:
            rows = db.execute("SELECT * FROM keys ORDER BY created_at DESC").fetchall()
            result = []
            for row in rows:
                devices = db.execute("SELECT device, activated_at, last_seen, app_version FROM activations WHERE key = ?", (row["key"],)).fetchall()
                result.append({**dict(row), "devices": [dict(d) for d in devices]})
            self.reply(200, {"ok": True, "keys": result})
        finally: db.close()

    def create_keys(self, body: dict) -> None:
        try: count, max_devices = max(1, min(100, int(body.get("count", 1)))), max(1, min(20, int(body.get("max_devices", CONFIG["max_devices"]))))
        except (TypeError, ValueError): self.reply(400, {"ok": False, "error": "invalid count or max_devices"}); return
        db, created = database(), []
        try:
            db.execute("BEGIN IMMEDIATE")
            for _ in range(count):
                key = make_key(); db.execute("INSERT INTO keys VALUES (?, ?, 0, ?)", (key, now_iso(), max_devices)); created.append(key)
            db.commit()
        finally: db.close()
        self.reply(200, {"ok": True, "keys": created})

    def revoke(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if key is None: self.reply(400, {"ok": False, "error": "invalid key"}); return
        db = database()
        try: changed = db.execute("UPDATE keys SET revoked = ? WHERE key = ?", (1 if body.get("revoked", True) else 0, key)).rowcount
        finally: db.close()
        self.reply(200 if changed else 404, {"ok": bool(changed), "key": key})

    def delete_key(self, body: dict) -> None:
        key = canonical_key(str(body.get("key", "")))
        if key is None: self.reply(400, {"ok": False, "error": "invalid key"}); return
        db = database()
        try:
            db.execute("BEGIN IMMEDIATE"); deleted = db.execute("DELETE FROM keys WHERE key = ?", (key,)).rowcount; db.commit()
        finally: db.close()
        self.reply(200 if deleted else 404, {"ok": bool(deleted), "key": key})


def main() -> None:
    parser = argparse.ArgumentParser(); parser.add_argument("--host", default="127.0.0.1"); parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--public", action="store_true", help="expose only public license endpoints")
    args = parser.parse_args(); global CONFIG; CONFIG = load_config(); initialize_database()
    global PUBLIC_ONLY; PUBLIC_ONLY = args.public
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"license server listening at http://{args.host}:{args.port}", flush=True)
    print("admin token loaded from config.json (not shown)", flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


if __name__ == "__main__": main()
