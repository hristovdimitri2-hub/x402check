"""Target lists: our own routes first, then the public catalogues."""

from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

# Our own service — the one we can trust as a known-good baseline.
SELF_HOST = "https://kristo-intelligence-api.onrender.com"
SELF = [
    "/api/stats",
    "/api/sales",
    "/api/bot-status",
    "/api/arb/opportunities",
    "/api/v1/signal",
    "/api/v1/whaleflow",
    "/api/v1/verify-seller",
    "/api/v1/demand-census",
    "/api/v1/agents",
]


def self_targets() -> list[str]:
    return [SELF_HOST + p for p in SELF]


def load_targets(path: str | None = None) -> list[str]:
    """Read a list of URLs, one per line, ignoring blanks and # comments."""
    if path is None:
        p = HERE / "targets.txt"
    else:
        p = Path(path)
    if not p.exists():
        return []
    out = []
    for line in p.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out
