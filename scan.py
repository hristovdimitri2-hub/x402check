"""Scan a sample of the CDP Bazaar catalogue with x402check.

Read-only: it only asks for 402s, never pays.
"""

import json
import sys
from concurrent.futures import ThreadPoolExecutor

import requests

from x402check.checker import check

CDP = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources"
BASE = "eip155:8453"


def catalogue(limit_pages=3, per_page=100):
    out = []
    offset = 0
    for _ in range(limit_pages):
        r = requests.get(CDP, params={"limit": per_page, "offset": offset}, timeout=40)
        r.raise_for_status()
        d = r.json()
        out.extend(d.get("items", []))
        offset += per_page
        if offset >= d.get("pagination", {}).get("total", 0):
            break
    return out


def base_urls(items):
    seen = set()
    out = []
    for it in items:
        acc = next((a for a in it.get("accepts", []) if a.get("network") == BASE), None)
        if not acc:
            continue
        url = it.get("resource")
        if isinstance(url, dict):
            url = url.get("url")
        if not url or not str(url).startswith("http"):
            continue
        url = url.split("#")[0]
        if url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    items = catalogue()
    urls = base_urls(items)[:n]
    print(f"{len(items)} catalogue rows -> {len(urls)} unique Base endpoints\n")

    with ThreadPoolExecutor(max_workers=10) as pool:
        reports = list(pool.map(check, urls))

    counts = {}
    for rep in reports:
        counts[rep.verdict] = counts.get(rep.verdict, 0) + 1
    for rep in reports:
        if rep.verdict != "OK":
            print(f"{rep.verdict:9} {rep.url[:70]}")
            for f in rep.findings:
                if f.severity != "INFO":
                    print(f"          {f.code}: {f.message}")
    print("\n" + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))

    with open("scan_result.json", "w") as fh:
        json.dump([r.to_dict() for r in reports], fh, indent=2)
    print("written scan_result.json")


if __name__ == "__main__":
    main()
