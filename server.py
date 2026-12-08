"""x402check web — public page and JSON API, standard library only.

    python server.py            # http://127.0.0.1:8080

Two routes:
    GET  /                the page
    GET  /api/check?url=  one report as JSON
    GET  /api/self        our own routes, to show a known-good example

Guard rails, because this fetches URLs a stranger typed:
  * only http and https
  * the hostname is resolved and every address is checked; private,
    loopback, link-local and metadata ranges are refused (SSRF)
  * redirects are followed by the checker, so the guard runs again there
  * ten checks per address per hour, in memory
  * results cached for ten minutes, so one URL is not hammered
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, quote

import requests

from x402check.checker import check
from x402check.catalog import self_targets

PORT = int(os.environ.get("PORT", "8080"))
RATE_LIMIT = int(os.environ.get("RATE_LIMIT", "10"))
RATE_WINDOW = 3600
CACHE_TTL = 600

_cache: dict[str, tuple[float, dict]] = {}
_hits: dict[str, list[float]] = {}
_lock = threading.Lock()

class UnsafeURL(Exception):
    pass

def resolve_public(host: str) -> None:
    """Refuse a hostname that points anywhere private.

    A DNS name can resolve to several addresses, so every one is checked.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise UnsafeURL(f"cannot resolve {host}: {e}") from e
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
            raise UnsafeURL(f"{host} resolves to a private address")

def guard(url: str) -> str:
    p = urlparse(url)
    if p.scheme not in ("http", "https"):
        raise UnsafeURL("only http and https are accepted")
    if not p.hostname:
        raise UnsafeURL("no host in that URL")
    if p.hostname in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        raise UnsafeURL("local addresses are not checked")
    resolve_public(p.hostname)
    return url

def rate_ok(key: str) -> bool:
    now = time.time()
    with _lock:
        hits = [t for t in _hits.get(key, []) if now - t < RATE_WINDOW]
        if len(hits) >= RATE_LIMIT:
            _hits[key] = hits
            return False
        hits.append(now)
        _hits[key] = hits
    return True

def cached(url: str) -> dict | None:
    with _lock:
        got = _cache.get(url)
    if got and time.time() - got[0] < CACHE_TTL:
        return got[1]
    return None

def remember(url: str, rep: dict) -> None:
    with _lock:
        _cache[url] = (time.time(), rep)
        if len(_cache) > 5000:
            oldest = sorted(_cache.items(), key=lambda kv: kv[1][0])[:1000]
            for k, _ in oldest:
                _cache.pop(k, None)

PAGE = (os.path.join(os.path.dirname(os.path.abspath(__file__)), "page.html"))

class Handler(BaseHTTPRequestHandler):
    server_version = "x402check"

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict) -> None:
        self._send(code, json.dumps(obj, indent=2).encode(), "application/json")

    def do_GET(self):
        parts = urlparse(self.path)

        if parts.path in ("/", "/index.html"):
            body = open(PAGE, "rb").read()
            self._send(200, body, "text/html; charset=utf-8")
            return

        if parts.path == "/healthz":
            self._json(200, {"ok": True})
            return

        if parts.path == "/api/self":
            self._json(200, {"targets": self_targets()})
            return

        if parts.path == "/api/check":
            qs = parse_qs(parts.query)
            url = (qs.get("url") or [""])[0].strip()
            if not url:
                self._json(400, {"error": "add ?url="})
                return

            ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
            if not rate_ok(ip):
                self._json(429, {"error": f"limit reached: {RATE_LIMIT} checks an hour"})
                return

            hit = cached(url)
            if hit:
                hit["cached"] = True
                self._json(200, hit)
                return

            try:
                guard(url)
            except UnsafeURL as e:
                self._json(400, {"error": str(e)})
                return

            try:
                rep = check(url, timeout=15.0).to_dict()
            except Exception as e:  # never leak a stack trace to a stranger
                self._json(502, {"error": f"could not check that endpoint ({type(e).__name__})"})
                return

            remember(url, rep)
            self._json(200, rep)
            return

        self._json(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print(f"{self.address_string()} {fmt % args}", flush=True)

if __name__ == "__main__":
    print(f"x402check web on http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
