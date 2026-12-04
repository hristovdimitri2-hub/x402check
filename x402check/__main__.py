"""x402check — command line.

    python -m x402check <url> [<url> ...]
    python -m x402check --self
    python -m x402check --file targets.txt --json out.json
"""

from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from .checker import check
from .catalog import self_targets, load_targets

SYMBOL = {"OK": "OK  ", "SLOW": "SLOW", "DELIVERY": "WARN", "MISMATCH": "WARN",
          "PROTOCOL": "FAIL", "DEAD": "DEAD"}


def run_one(url: str, timeout: float = 20.0) -> dict:
    return check(url, timeout=timeout).to_dict()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="x402check", description=__doc__)
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--self", action="store_true", help="check our own routes")
    ap.add_argument("--file", help="file with one URL per line")
    ap.add_argument("--json", metavar="PATH", help="write full reports to this file")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args(argv)

    targets = list(args.urls)
    if args.self:
        targets += self_targets()
    if args.file:
        targets += load_targets(args.file)
    targets = list(dict.fromkeys(targets))

    if not targets:
        ap.print_help()
        return 2

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        reports = list(pool.map(lambda u: run_one(u, args.timeout), targets))

    worst = 0
    for r in reports:
        v = r["verdict"]
        price = r["challenge"]["price_usd"]
        price_s = f"${price:.6f}".rstrip("0").rstrip(".") if price else "-"
        print(f"{SYMBOL.get(v, v):5} {r['url']:70} {price_s:>10}  "
              f"{r['latency_ms'] or 0:7.0f} ms")
        for f in r["findings"]:
            print(f"        [{f['severity']}] {f['code']}: {f['message']}")
        worst = max(worst, {"OK": 0, "SLOW": 1, "DELIVERY": 2, "MISMATCH": 3,
                            "PROTOCOL": 4, "DEAD": 5}[v])

    print()
    counts = {}
    for r in reports:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print(f"{len(reports)} endpoints: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))

    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"checked_at": reports[0]["checked_at"], "reports": reports}, fh, indent=2)
        print(f"written to {args.json}")

    return 1 if worst >= 3 else 0


if __name__ == "__main__":
    sys.exit(main())
