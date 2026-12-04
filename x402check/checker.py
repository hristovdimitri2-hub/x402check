"""Core checker: ask an endpoint for its 402 and see whether it can be paid.

Never signs anything, never sends an X-PAYMENT header, never spends money.
It stops at the challenge.
"""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field, asdict
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests

DEFAULT_HEADERS = {
    "User-Agent": "x402check/0.1 (+https://x402check.dev)",
    "Accept": "application/json",
}

# How much an x402 v2 accepts[] entry must carry to be payable.
REQUIRED_ACCEPT_FIELDS = ("scheme", "network", "amount", "payTo", "asset")
REQUIRED_EXTRA_FIELDS = ("name", "version")

# USDC has 6 decimals on every chain x402 currently settles on.
USDC_DECIMALS = 6

SEVERITY = {
    "INFO": 0,
    "DEAD": 5,      # nobody can pay at all
    "PROTOCOL": 4,  # 402 is malformed: a conformant client refuses
    "MISMATCH": 3,  # listing and live price disagree
    "DELIVERY": 2,  # payable, but the buyer may get nothing
    "SLOW": 1,      # works, but too slow to be called in a loop
    "OK": 0,
}


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    field: str | None = None
    expected: Any = None
    actual: Any = None

    def to_dict(self) -> dict:
        d = {"code": self.code, "severity": self.severity, "message": self.message}
        if self.field:
            d["field"] = self.field
        if self.expected is not None:
            d["expected"] = self.expected
        if self.actual is not None:
            d["actual"] = self.actual
        return d


@dataclass
class Report:
    url: str
    verdict: str = "OK"
    http_status: int | None = None
    latency_ms: float | None = None
    x402_version: Any = None
    price_usd: float | None = None
    pay_to: str | None = None
    network: str | None = None
    asset: str | None = None
    accepts_count: int = 0
    findings: list[Finding] = field(default_factory=list)
    checked_at: str = ""

    def add(self, code, severity, message, **kw):
        self.findings.append(Finding(code, severity, message, **kw))
        if SEVERITY[severity] > SEVERITY[self.verdict]:
            self.verdict = severity

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "verdict": self.verdict,
            "http_status": self.http_status,
            "latency_ms": self.latency_ms,
            "checked_at": self.checked_at,
            "challenge": {
                "x402Version": self.x402_version,
                "network": self.network,
                "asset": self.asset,
                "payTo": self.pay_to,
                "price_usd": self.price_usd,
                "accepts_count": self.accepts_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def _b64_json(raw: str) -> dict | None:
    """The PAYMENT-REQUIRED header carries base64-encoded JSON."""
    try:
        padded = raw + "=" * (-len(raw) % 4)
        return json.loads(base64.b64decode(padded))
    except Exception:
        return None


def _atomic_to_usd(amount: Any, decimals: int = USDC_DECIMALS) -> float | None:
    try:
        return round(int(amount) / (10 ** decimals), 8)
    except (TypeError, ValueError):
        return None


def _origin(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def check(url: str, timeout: float = 20.0, check_discovery: bool = True) -> Report:
    """Ask one endpoint for its 402 and report what a buyer would hit."""
    rep = Report(url=url, checked_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))

    started = time.monotonic()
    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout, allow_redirects=True)
    except requests.exceptions.SSLError as e:
        rep.latency_ms = round((time.monotonic() - started) * 1000, 1)
        rep.add("TLS_INVALID", "DEAD", f"TLS handshake failed: {e}")
        return rep
    except requests.exceptions.Timeout:
        rep.latency_ms = round((time.monotonic() - started) * 1000, 1)
        rep.add("TIMEOUT", "SLOW", f"No response within {timeout}s")
        return rep
    except requests.exceptions.RequestException as e:
        rep.latency_ms = round((time.monotonic() - started) * 1000, 1)
        name = e.__class__.__name__
        if "Proxy" in name or name == "ConnectionError":
            # Our egress, not their server. Never reported as their failure.
            rep.add("UNCHECKABLE", "INFO",
                    f"Could not reach from this network ({name}); not a finding")
        else:
            rep.add("UNREACHABLE", "DEAD", f"Could not connect: {name}")
        return rep

    rep.latency_ms = round((time.monotonic() - started) * 1000, 1)
    rep.http_status = resp.status_code

    # --- reachability -------------------------------------------------
    if resp.status_code >= 500:
        rep.add("SERVER_ERROR", "DEAD", f"Endpoint returned {resp.status_code}")
        return rep
    if resp.status_code == 404:
        rep.add("NOT_FOUND", "DEAD", "404 - the route is listed but does not exist")
        return rep
    if resp.status_code == 200:
        rep.add(
            "FREE_OR_UNPAID",
            "DEAD",
            "Returns 200 without payment: nothing to charge for, or the paywall is off",
        )
        return rep

    # The route may be POST-only or need a body. Retry before judging it.
    if resp.status_code in (405, 404, 400):
        try:
            alt = requests.post(url, headers=DEFAULT_HEADERS, timeout=timeout,
                                json={}, allow_redirects=True)
            if alt.status_code == 402:
                resp = alt
                rep.http_status = 402
        except requests.exceptions.RequestException:
            pass

    if resp.status_code != 402:
        rep.add(
            "UNEXPECTED_STATUS",
            "PROTOCOL",
            f"Neither GET nor POST given the route returned 402 (got {resp.status_code})",
        )
        return rep

    # --- the challenge ------------------------------------------------
    challenge: dict | None = None
    source = None

    header_raw = resp.headers.get("PAYMENT-REQUIRED")
    if header_raw:
        parsed = _b64_json(header_raw)
        if parsed is None:
            rep.add("HEADER_UNPARSEABLE", "PROTOCOL", "PAYMENT-REQUIRED header is not base64 JSON")
        else:
            challenge, source = parsed, "header"

    body: dict | None = None
    if resp.content:
        try:
            body = resp.json()
        except ValueError:
            rep.add("BODY_NOT_JSON", "PROTOCOL", "402 body is not JSON")

    if challenge is None and isinstance(body, dict):
        if "x402Version" in body or "accepts" in body:
            challenge, source = body, "body"

    if challenge is None:
        rep.add("NO_CHALLENGE", "PROTOCOL", "402 returned but carries no x402 challenge")
        return rep

    # Header and body must state the same payment terms.
    if isinstance(body, dict) and source == "header":
        diffs = []
        # Only the payment terms matter. `error` is prose ("Payment required"
        # vs "payment_required" is not a defect), and a body may add
        # human-readable extras. A field only counts if it is in BOTH.
        for k in ("x402Version", "accepts"):
            if k not in challenge or k not in body:
                continue
            if _normalise({k: challenge[k]})[k] != _normalise({k: body[k]})[k]:
                diffs.append(k)
        if diffs:
            rep.add(
                "HEADER_BODY_DIFFER",
                "PROTOCOL",
                "PAYMENT-REQUIRED header and body disagree: " + "; ".join(diffs),
            )

    rep.x402_version = challenge.get("x402Version")
    if rep.x402_version is None:
        rep.add("NO_VERSION", "PROTOCOL", "Challenge has no x402Version", field="x402Version")
    elif str(rep.x402_version) not in ("1", "2"):
        rep.add("BAD_VERSION", "PROTOCOL", f"Unknown x402Version {rep.x402_version!r}",
                field="x402Version", actual=rep.x402_version)

    accepts = challenge.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        rep.add("NO_ACCEPTS", "PROTOCOL", "Challenge has no accepts[] array", field="accepts")
        return rep

    rep.accepts_count = len(accepts)
    v2 = str(rep.x402_version) == "2"

    seen_prices = {}   # (network, asset) -> (index, usd)
    for i, acc in enumerate(accepts):
        if not isinstance(acc, dict):
            rep.add("ACCEPT_NOT_OBJECT", "PROTOCOL", f"accepts[{i}] is not an object")
            continue

        where = f"accepts[{i}]"
        for f in REQUIRED_ACCEPT_FIELDS:
            if f not in acc or acc[f] in (None, ""):
                rep.add(
                    "MISSING_FIELD", "PROTOCOL",
                    f"{where} has no {f}: a conformant client cannot build a payment",
                    field=f"{where}.{f}",
                )

        price = _atomic_to_usd(acc.get("amount"))
        if i == 0:
            rep.price_usd = price
            rep.pay_to = acc.get("payTo")
            rep.network = acc.get("network")
            rep.asset = acc.get("asset")
        if price is not None:
            # 2000 units of USDC is not comparable with 4000 sats of BTC,
            # so prices are only compared within one network and asset.
            key = (str(acc.get("network")), str(acc.get("asset")).lower())
            if key not in seen_prices:
                seen_prices[key] = (i, price)
            else:
                j, first = seen_prices[key]
                if abs(price - first) > 1e-9:
                    rep.add(
                        "INCONSISTENT_PRICES", "MISMATCH",
                        f"{where} charges ${price} but accepts[{j}] charges ${first} "
                        "for the same network and asset",
                        field=f"{where}.amount",
                    )

        # v2 requires the EIP-3009 token domain - but only on EVM chains.
        # A Solana entry carries feePayer in extra instead, and is correct
        # without name/version. Requiring them there is a false positive.
        network = str(acc.get("network") or "")
        is_evm = network.startswith("eip155:")
        if v2 and is_evm:
            extra = acc.get("extra")
            if not isinstance(extra, dict):
                rep.add(
                    "NO_EXTRA", "PROTOCOL",
                    f"{where} has no extra object: EIP-3009 signatures need the token domain",
                    field=f"{where}.extra",
                )
            else:
                for f in REQUIRED_EXTRA_FIELDS:
                    if not extra.get(f):
                        rep.add(
                            "MISSING_EXTRA_FIELD", "PROTOCOL",
                            f"{where}.extra.{f} is required by x402 v2; the token rejects a "
                            "signature built without it",
                            field=f"{where}.extra.{f}",
                        )
            if not acc.get("assetTransferMethod"):
                rep.add(
                    "NO_TRANSFER_METHOD", "INFO",
                    f"{where} has no assetTransferMethod; clients that do not infer "
                    "eip-3009 from the USDC contract will refuse",
                    field=f"{where}.assetTransferMethod",
                )

        scheme = acc.get("scheme")
        if scheme and scheme != "exact":
            rep.add(
                "SCHEME_NOT_EXACT", "DELIVERY",
                f"{where} uses scheme {scheme!r}; most clients only implement 'exact'",
                field=f"{where}.scheme",
            )

    # --- pricing sanity ----------------------------------------------
    if rep.price_usd is not None:
        if rep.price_usd <= 0:
            rep.add("ZERO_PRICE", "PROTOCOL", "Price is zero: the paywall charges nothing")
        elif rep.price_usd < 0.0001:
            rep.add(
                "DUST_PRICE", "DELIVERY",
                f"Price ${rep.price_usd} is below the cost of the settlement itself",
            )
        elif rep.price_usd > 1.0:
            rep.add(
                "OVER_CLIENT_CAP", "DELIVERY",
                f"Price ${rep.price_usd} exceeds the usual $1.00 per-call client default; "
                "buyers must raise a limit before they can pay",
            )

    if rep.pay_to and not _looks_like_evm_address(rep.pay_to):
        rep.add("PAYTO_NOT_EVM", "PROTOCOL",
                f"payTo {rep.pay_to!r} is not an EVM address", field="payTo")

    if rep.latency_ms and rep.latency_ms > 3000:
        rep.add("SLOW_CHALLENGE", "SLOW",
                f"The 402 alone took {rep.latency_ms/1000:.1f}s, before any payment")

    # --- discovery agreement -----------------------------------------
    if check_discovery:
        _check_discovery(rep, timeout)

    return rep


def _looks_like_evm_address(s: str) -> bool:
    if not isinstance(s, str) or not s.startswith("0x") or len(s) != 42:
        return False
    try:
        int(s[2:], 16)
        return True
    except ValueError:
        return False


def _normalise(d: dict) -> dict:
    """Drop keys that legitimately differ between header and body."""
    out = dict(d)
    out.pop("resource", None)
    return json.loads(json.dumps(out, sort_keys=True, default=str))


def _check_discovery(rep: Report, timeout: float) -> None:
    """The discovery document is what crawlers read; it must match the live price."""
    doc_url = _origin(rep.url) + "/.well-known/x402"
    try:
        resp = requests.get(doc_url, headers=DEFAULT_HEADERS, timeout=timeout)
    except requests.exceptions.RequestException:
        return  # nothing published is not a defect at the endpoint level
    if resp.status_code != 200:
        return
    try:
        doc = resp.json()
    except ValueError:
        rep.add("DISCOVERY_NOT_JSON", "MISMATCH",
                f"{doc_url} is published but is not JSON")
        return

    entries = None
    for key in ("resources", "endpoints", "services"):
        if isinstance(doc.get(key), list):
            entries = doc[key]
            break
    if entries is None:
        return

    target_path = urlparse(rep.url).path or "/"
    mine = None
    for e in entries:
        if not isinstance(e, dict):
            continue
        if e.get("path") == target_path or e.get("url", "").endswith(target_path):
            mine = e
            break
    if mine is None:
        rep.add(
            "NOT_IN_DISCOVERY", "INFO",
            f"The endpoint is not listed in {doc_url}: crawlers will not find it",
            field="discovery",
        )
        return

    listed = None
    # the shape our own document uses: {"url": ..., "accepts": [{"amount": ...}]}
    for acc in (mine.get("accepts") or []):
        if isinstance(acc, dict) and acc.get("amount") is not None:
            listed = acc["amount"]
            break
    if listed is None:
        for key in ("amount", "price", "price_usd"):
            if mine.get(key) is not None:
                listed = mine[key]
                break
    if listed is None:
        return

    listed_usd = _atomic_to_usd(listed)
    if listed_usd is None:
        try:
            listed_usd = float(str(listed).lstrip("$"))
        except ValueError:
            return
    if rep.price_usd is not None and abs(listed_usd - rep.price_usd) > 1e-9:
        rep.add(
            "DISCOVERY_PRICE_MISMATCH", "MISMATCH",
            f"Discovery lists ${listed_usd} but the live 402 asks ${rep.price_usd}",
            field="discovery.amount",
            expected=listed_usd,
            actual=rep.price_usd,
        )
