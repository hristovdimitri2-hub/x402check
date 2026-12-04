"""Large scan over saved CDP Bazaar rows. Read-only: only asks for 402s.

    python scan_large.py 400

Expects /tmp/cdp_items.json: a saved copy of the catalogue pages. Fetch it with
scan.py or your own loop so a run can be repeated against the same sample.
"""

import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from x402check.checker import check

BASE = "eip155:8453"


def base_urls(items):
    seen, out = set(), []
    for it in items:
        acc = next((a for a in it.get("accepts", []) if a.get("network") == BASE), None)
        if not acc:
            continue
        url = it.get("resource")
        if isinstance(url, dict):
            url = url.get("url")
        if not url or not str(url).startswith("http"):
            continue
        url = str(url).split("#")[0]
        if url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 400
    items = json.load(open("/tmp/cdp_items.json"))
    urls = base_urls(items)[:n]
    print(f"{len(items)} rows -> {len(urls)} unique Base endpoints to check", flush=True)

    reports = []
    with ThreadPoolExecutor(max_workers=20) as pool:
        futs = {pool.submit(check, u, 12.0): u for u in urls}
        for i, fut in enumerate(as_completed(futs), 1):
            try:
                reports.append(fut.result())
            except Exception as e:
                print("ERR", futs[fut], type(e).__name__)
            if i % 50 == 0:
                print(f"  {i}/{len(urls)}", flush=True)

    json.dump([r.to_dict() for r in reports], open("scan_400.json", "w"), indent=1)

    import collections
    v = collections.Counter(r.verdict for r in reports)
    print("\nVERDICTS:", dict(v))
    bad = sum(c for k, c in v.items() if k != "OK")
    print(f"NOT PAYABLE AS LISTED: {bad}/{len(reports)} = {100*bad/len(reports):.1f}%")

    codes = collections.Counter()
    for r in reports:
        for f in r.findings:
            if f.severity != "INFO":
                codes[f.code] += 1
    print("\nFINDINGS:")
    for k, c in codes.most_common():
        print(f"  {c:4}  {k}")


if __name__ == "__main__":
    main()
