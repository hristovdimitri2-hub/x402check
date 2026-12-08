"""The web layer: guards must hold before any network call is made.

These are the properties a public "check any URL" page has to have.
They are tested against the functions, not by starting a server.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from server import guard, rate_ok, cached, remember


class TestGuard:
    """A stranger types the URL, so it must not reach our own network."""

    @pytest.mark.parametrize("url", [
        "http://169.254.169.254/latest/meta-data",   # cloud metadata
        "http://127.0.0.1/",                          # loopback
        "http://localhost/",
        "http://10.0.0.1/",                           # private
        "http://192.168.1.1/",
        "http://[::1]/",
    ])
    def test_private_and_metadata_are_refused(self, url):
        with pytest.raises(Exception):
            guard(url)

    def test_non_http_scheme_is_refused(self):
        for url in ("file:///etc/passwd", "ftp://example.com/x", "gopher://x/"):
            with pytest.raises(Exception):
                guard(url)

    def test_public_https_passes(self):
        # no network call: guard only resolves the name
        assert guard("https://example.com/api") .startswith("https://")


class TestRateLimit:
    def test_allows_then_blocks(self):
        key = "test-rate-key-unique"
        allowed = [rate_ok(key) for _ in range(30)]
        assert allowed[0] is True
        assert False in allowed, "the limiter must eventually refuse"

    def test_separate_keys_do_not_share_a_bucket(self):
        assert rate_ok("key-a-xyz") is True
        assert rate_ok("key-b-xyz") is True


class TestCache:
    def test_remember_then_cached(self):
        url = "https://cache-test.example.com/x"
        assert cached(url) is None
        remember(url, {"url": url, "verdict": "OK"})
        got = cached(url)
        assert got is not None and got["verdict"] == "OK"
