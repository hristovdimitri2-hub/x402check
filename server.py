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


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>x402check — is your endpoint payable?</title>
<style>
:root{--bg:#fafafa;--surface:#fff;--text:#0a0a0a;--muted:#636363;--line:#e5e5e5;
--bad:#e7000b;--warn:#b45309;--ok:#009689}
@media(prefers-color-scheme:dark){:root{--bg:#0a0a0a;--surface:#171717;--text:#fafafa;
--muted:#a1a1a1;--line:rgba(255,255,255,.1);--bad:#ff6467;--warn:#fbbf24;--ok:#00bba7}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.55 Figtree,ui-sans-serif,system-ui,-apple-system,sans-serif}
main{max-width:760px;margin:0 auto;padding:40px 16px 80px}
h1{font-size:26px;line-height:1.2;margin:0 0 8px;font-weight:600;letter-spacing:-.01em}
.sub{color:var(--muted);margin:0 0 28px;font-size:15px}
form{display:flex;gap:8px;flex-wrap:wrap}
input[type=url]{flex:1 1 320px;min-width:0;padding:12px 14px;border-radius:10px;
border:1px solid var(--line);background:var(--surface);color:var(--text);font-size:15px}
input[type=url]:focus{outline:2px solid var(--text);outline-offset:1px}
button{padding:12px 20px;border-radius:10px;border:1px solid var(--text);
background:var(--text);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
button:hover{opacity:.88}
button:disabled{opacity:.45;cursor:progress}
button.ghost{background:transparent;color:var(--text);border-color:var(--line);font-weight:500}
button:focus-visible{outline:2px solid var(--text);outline-offset:2px}
.hint{color:var(--muted);font-size:13px;margin:10px 0 0}
.card{margin-top:24px;border:1px solid var(--line);border-radius:10px;
background:var(--surface);padding:16px}
.vrow{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
.verdict{font-size:20px;font-weight:600}
.badge{font-size:12px;padding:3px 9px;border-radius:999px;border:1px solid var(--line);
color:var(--muted);font-weight:500}
.OK{color:var(--ok)}.PROTOCOL,.DEAD{color:var(--bad)}.DELIVERY,.MISMATCH,.SLOW{color:var(--warn)}
.meta{color:var(--muted);font-size:13px;margin-top:6px;
font-variant-numeric:tabular-nums}
ul.findings{list-style:none;padding:0;margin:16px 0 0}
ul.findings li{padding:10px 0;border-top:1px solid var(--line);display:flex;gap:10px}
.sev{flex:none;font-size:11px;text-transform:uppercase;letter-spacing:.04em;
color:var(--muted);padding-top:3px;width:62px;font-weight:600}
.code{font-size:13px;font-weight:600;display:block;margin-bottom:2px}
.msg{color:var(--muted);font-size:13px}
.err{color:var(--bad);margin-top:16px}
.foot{margin-top:40px;padding-top:20px;border-top:1px solid var(--line);
color:var(--muted);font-size:13px}
a{color:inherit}
</style></head><body><main>
<h1>Is your x402 endpoint actually payable?</h1>
<p class="sub">Give it an address. It asks for the 402 challenge and tells you what a
buyer hits. It never signs and never pays.</p>
<form id="f"><input id="u" type="url" required
 placeholder="https://your-service.com/api/endpoint"
 aria-label="Endpoint URL" autocomplete="off">
<button id="b" type="submit">Check</button>
<button id="s" type="button" class="ghost">Try one</button></form>
<p class="hint">Read-only. Ten checks an hour per address.</p>
<div id="out" aria-live="polite"></div>
<p class="foot">Measured on 400 endpoints from the Coinbase Bazaar, 04.12.2026:
<strong>24.5% could not be paid as listed</strong>. The checker is open source.</p>
</main>
<script>
const f=document.getElementById('f'),u=document.getElementById('u'),
b=document.getElementById('b'),out=document.getElementById('out');
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function render(d){
  if(d.error){out.innerHTML='<p class="err">'+esc(d.error)+'</p>';return}
  const c=d.challenge||{},p=c.price_usd;
  let h='<div class="card"><div class="vrow"><span class="verdict '+d.verdict+'">'+esc(d.verdict)+
   '</span><span class="badge">'+esc(d.url)+'</span></div>';
  h+='<div class="meta">'+(p!=null?'$'+p:'no price')+
     (c.network?' · '+esc(c.network):'')+
     (d.http_status?' · HTTP '+d.http_status:'')+
     (d.latency_ms!=null?' · '+Math.round(d.latency_ms)+' ms':'')+'</div>';
  const fs=(d.findings||[]).filter(x=>x.severity!=='INFO');
  if(fs.length){h+='<ul class="findings">'+fs.map(x=>
    acc(x.code)+'</span><span class="msg">'+esc(x.message)+'</span></span></li>').join('')+'</ul>'}
  else{h+='<p class="meta" style="margin-top:14px">Nothing to fix: this challenge is conformant and payable.</p>'}
  out.innerHTML=h+'</div>';
}
async function go(url){
  b.disabled=true;b.textContent='Checking…';out.innerHTML='';
  try{
    const r=await fetch('/api/check?url='+encodeURIComponent(url));
    render(await r.json());
  }catch(e){out.innerHTML='<p class="err">Could not reach the checker.</p>'}
  b.disabled=false;b.textContent='Check';
}
f.addEventListener('submit',ev=>{ev.preventDefault();go(u.value.trim())});
document.getElementById('s').addEventListener('click',()=>{
  u.value='https://kristo-intelligence-api.onrender.com/api/stats';go(u.value)});
</script></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "x402check"

    def _send(self, code: int, body: bytes, ctyp: str) -> None:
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
            self._send(200, PAGE.encode(), "text/html; charset=utf-8")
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
                self._json(502, {"error": f"could not check that endpoint ({type(e).__name__})"}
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
