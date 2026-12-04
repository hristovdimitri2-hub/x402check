"""Prove x402check detects each defect class, using crafted 402s.

Each test starts a local HTTP server that answers with one specific defect
and asserts the checker names it. A checker that cannot fail is worthless,
so every defect class below is a test that must go red if detection breaks.
"""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from x402check.checker import check

PAY_TO = "0xB4FcF8ef52b5DC275924AeD2baE94FE6cb7fC844"
USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def good_accept(amount="5000", **over):
    a = {
        "scheme": "exact",
        "network": "eip155:8453",
        "amount": amount,
        "payTo": PAY_TO,
        "asset": USDC,
        "maxTimeoutSeconds": 60,
        "extra": {"name": "USD Coin", "version": "2"},
    }
    a.update(over)
    return a


def challenge(accepts=None, version=2):
    return {"x402Version": version, "error": "payment_required",
            "accepts": accepts if accepts is not None else [good_accept()]}


class Handler(BaseHTTPRequestHandler):
    spec = {}

    def do_GET(self):
        s = self.spec
        if self.path.endswith("/.well-known/x402"):
            body = json.dumps(s.get("discovery", {"endpoints": []})).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        status = s.get("status", 402)
        body_obj = s.get("body")
        payload_obj = body_obj if body_obj is not None else challenge()
        payload = json.dumps(payload_obj).encode()

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if s.get("send_header", True) and status == 402:
            hdr_obj = s.get("header_obj", payload_obj)
            self.send_header(
                "PAYMENT-REQUIRED",
                base64.b64encode(json.dumps(hdr_obj).encode()).decode(),
            )
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


@pytest.fixture
def serve():
    made = []

    def _serve(spec):
        h = type("H", (Handler,), {"spec": spec})
        srv = HTTPServer(("127.0.0.1", 0), h)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        made.append(srv)
        return f"http://127.0.0.1:{srv.server_port}/api/x"

    yield _serve
    for srv in made:
        srv.shutdown()


def codes(rep):
    return {f.code for f in rep.findings}


def test_a_correct_challenge_is_ok(serve):
    rep = check(serve({}), check_discovery=False)
    assert rep.verdict == "OK", [f.to_dict() for f in rep.findings]
    assert rep.price_usd == 0.005
    assert rep.pay_to == PAY_TO
    assert rep.x402_version == 2


def test_missing_extra_is_a_protocol_failure(serve):
    """The defect found on 03.12: no token domain, so the signature is rejected."""
    bad = good_accept()
    bad.pop("extra")
    rep = check(serve({"body": challenge([bad])}), check_discovery=False)
    assert "NO_EXTRA" in codes(rep)
    assert rep.verdict == "PROTOCOL"


def test_extra_without_name_is_caught(serve):
    bad = good_accept(extra={"version": "2"})
    rep = check(serve({"body": challenge([bad])}), check_discovery=False)
    assert "MISSING_EXTRA_FIELD" in codes(rep)
    assert rep.verdict == "PROTOCOL"


def test_404_is_dead(serve):
    rep = check(serve({"status": 404, "body": {"error": "no"}}), check_discovery=False)
    assert rep.verdict == "DEAD"
    assert "NOT_FOUND" in codes(rep)


def test_200_without_payment_is_dead(serve):
    rep = check(serve({"status": 200, "body": {"data": 1}}), check_discovery=False)
    assert rep.verdict == "DEAD"
    assert "FREE_OR_UNPAID" in codes(rep)


def test_500_is_dead(serve):
    rep = check(serve({"status": 500, "body": {"e": 1}}), check_discovery=False)
    assert rep.verdict == "DEAD"


def test_missing_pay_to_is_protocol(serve):
    bad = good_accept()
    bad.pop("payTo")
    rep = check(serve({"body": challenge([bad])}), check_discovery=False)
    assert "MISSING_FIELD" in codes(rep)
    assert rep.verdict == "PROTOCOL"


def test_price_over_a_dollar_warns(serve):
    rep = check(serve({"body": challenge([good_accept(amount="2000000")])}),
                check_discovery=False)
    assert "OVER_CLIENT_CAP" in codes(rep)
    assert rep.verdict == "DELIVERY"


def test_header_body_agreement_passes(serve):
    rep = check(serve({}), check_discovery=False)
    assert "HEADER_BODY_DIFFER" not in codes(rep)


def test_header_body_disagreement_is_caught(serve):
    body = challenge([good_accept(amount="5000")])
    hdr = challenge([good_accept(amount="9999")])
    rep = check(serve({"body": body, "header_obj": hdr}), check_discovery=False)
    assert "HEADER_BODY_DIFFER" in codes(rep)
    assert rep.verdict == "PROTOCOL"


def test_discovery_price_mismatch_is_caught(serve):
    disc = {"endpoints": [{"url": "/api/x", "accepts": [good_accept(amount="1000")]}]}
    rep = check(serve({"discovery": disc}), check_discovery=True)
    assert "DISCOVERY_PRICE_MISMATCH" in codes(rep)
    assert rep.verdict == "MISMATCH"


def test_endpoint_missing_from_discovery_is_caught(serve):
    disc = {"endpoints": [{"url": "/api/other", "accepts": [good_accept()]}]}
    rep = check(serve({"discovery": disc}), check_discovery=True)
    assert "NOT_IN_DISCOVERY" in codes(rep)
    # informational: the endpoint is still reachable through a catalogue
    assert rep.verdict == "OK"


def test_v1_challenge_is_judged_by_v1_rules(serve):
    """v1 has no extra requirement, so it must not be failed for lacking one."""
    acc = good_accept()
    acc.pop("extra")
    rep = check(serve({"body": challenge([acc], version=1)}), check_discovery=False)
    assert "MISSING_EXTRA_FIELD" not in codes(rep)
    assert rep.verdict == "OK"


def test_solana_entry_does_not_need_evm_token_domain(serve):
    """A Solana accepts[] carries feePayer, not name/version. Not a defect."""
    sol = good_accept(network="solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                      extra={"feePayer": "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM"})
    rep = check(serve({"body": challenge([sol])}), check_discovery=False)
    assert "MISSING_EXTRA_FIELD" not in codes(rep)
    assert rep.verdict == "OK"


def test_no_challenge_at_all_is_protocol(serve):
    rep = check(serve({"body": {"hello": 1}, "send_header": False}), check_discovery=False)
    assert "NO_CHALLENGE" in codes(rep)
    assert rep.verdict == "PROTOCOL"
