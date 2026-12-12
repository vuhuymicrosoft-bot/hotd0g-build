#!/usr/bin/env python3
"""Encode a trycloudflare URL into the hd: format the app accepts.

Usage:  python3 tools/encode_link.py https://random-words.trycloudflare.com
        -> hd:…base64…
"""
import base64, re, sys

XOR_KEY = 0x7B

def encode(url: str) -> str:
    m = re.match(r"https?://([^./]+)\.trycloudflare\.com/?$", url.strip())
    if not m:
        sys.exit(f"not a trycloudflare URL: {url}")
    sub = m.group(1).encode()
    enc = bytes(b ^ XOR_KEY for b in sub)
    return "hd:" + base64.urlsafe_b64encode(enc).rstrip(b"=").decode()

def decode(link: str) -> str:
    if not link.startswith("hd:"):
        sys.exit(f"not an hd: link: {link}")
    payload = link[3:]
    pad = 4 - len(payload) % 4 if len(payload) % 4 else 0
    data = base64.urlsafe_b64decode(payload + "=" * pad)
    sub = bytes(b ^ XOR_KEY for b in data).decode()
    return f"https://{sub}.trycloudflare.com"

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <url-or-hd-link>")
        sys.exit(1)
    arg = sys.argv[1].strip()
    if arg.startswith("hd:"):
        print(decode(arg))
    else:
        print(encode(arg))
