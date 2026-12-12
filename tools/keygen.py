#!/usr/bin/env python3
"""Generate hotd0g activation keys.

The scheme matches poc/hotd0g/LicenseManager.swift exactly:

    HOTD0G-<serial>-<mac>

serial: 8 Crockford base32 characters (40 random bits)
mac:    first 40 bits of HMAC-SHA256(secret, "hotd0g|" + serial), 8 base32 chars

Usage:
    python3 tools/keygen.py          # one key
    python3 tools/keygen.py 10       # ten keys

Keys validate offline in the app; the secret below is embedded in both the app
and this script. This is a product key, not a cryptographic proof of ownership:
anyone who reads the binary can extract the secret and mint keys.
"""

import hashlib
import hmac
import secrets
import sys

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SECRET = b"hotd0g-license-v1:6d1f0c2f4a8b47e9b3d5a7c9e1f2a4b6"


def base32(data: bytes, count: int) -> str:
    bits = 0
    value = 0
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


def mac(serial: str) -> str:
    digest = hmac.new(SECRET, b"hotd0g|" + serial.encode(), hashlib.sha256).digest()
    result = base32(digest[:5], 8)
    assert len(result) == 8
    return result


def make_key() -> str:
    serial = "".join(secrets.choice(ALPHABET) for _ in range(8))
    return f"HOTD0G-{serial}-{mac(serial)}"


def main() -> None:
    count = 1
    if len(sys.argv) > 1:
        count = int(sys.argv[1])
    for _ in range(count):
        print(make_key())


if __name__ == "__main__":
    main()
