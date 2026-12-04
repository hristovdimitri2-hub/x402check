# x402check

Checks whether an x402 endpoint can actually be paid, and says what is broken
for the buyer before the buyer finds out.

**Read-only.** It asks for the 402 challenge and stops. It never signs, never
sends `X-PAYMENT`, never spends anything.

## Why

The price of a call is public; whether the call is payable is not.

Measured on **400 unique Base endpoints** drawn from the first 1 200 rows of the
Coinbase Bazaar catalogue, 04.12.2026:

| verdict | count | meaning |
|---|---|---|
| OK | 302 | challenge is conformant and payable |
| PROTOCOL | 38 | 402 malformed: a conformant client refuses before signing |
| DEAD | 30 | listed but 404, 5xx, or free |
| DELIVERY | 27 | payable, but the buyer is likely to get nothing or be over a client cap |
| MISMATCH | 2 | listing and live challenge disagree |
| SLOW | 1 | the 402 alone takes over 3 seconds |

**24.5% cannot be paid as listed. 17.0% cannot be paid at all.**

Findings over that sample:

```
 33  SCHEME_NOT_EXACT        scheme other than 'exact' (most clients lack it)
 30  HEADER_BODY_DIFFER      header says x402Version 2, body says 1
 26  NOT_FOUND               the route is listed but does not exist
  5  OVER_CLIENT_CAP         price above the usual $1.00 per-call default
  4  UNEXPECTED_STATUS       neither GET nor POST returns 402
  4  PAYTO_NOT_EVM           payTo is not an EVM address
  3  FREE_OR_UNPAID          returns 200 without payment
  2  INCONSISTENT_PRICES     same network and asset, two different prices
  1  NO_CHALLENGE            402 with no x402 challenge in it
  1  SERVER_ERROR            5xx
  1  SLOW_CHALLENGE          the challenge alone is slow
  1  DISCOVERY_PRICE_MISMATCH
  1  DISCOVERY_NOT_JSON
```

Median listed price over the 363 endpoints that quoted one: **$0.005**.
Range $0.001 to $1 000.

The `HEADER_BODY_DIFFER` class is the one worth understanding: those endpoints
answer with `x402Version: 2` and `amount` in the header but `x402Version: 1` and
`maxAmountRequired` in the body. A client that reads the body builds a v1
payment against a v2 challenge.

## What it checks

**Protocol** — 402 present; `x402Version`; `accepts[]` well formed; required
fields (`scheme`, `network`, `amount`, `payTo`, `asset`); on EVM v2, the
EIP-3009 token domain (`extra.name`, `extra.version`); header and body agree on
the payment terms.

**Pricing** — price in USD from atomic units; zero and dust prices; prices above
the usual $1.00 client cap; two prices for the same network and asset.

**Discovery** — whether the endpoint appears in the origin's
`/.well-known/x402`, and whether the listed price matches the live one.

**Availability** — TLS, latency of the challenge alone, 404/5xx, 200 without
payment (paywall off).

## Rules it holds itself to

Every one of these came from a false positive it produced and had to correct.
They are written down so the same mistake is not made twice.

- **A failure from our own network is never reported as their failure.** Proxy
  and connection errors on our egress come back as `UNCHECKABLE`/INFO.
- **`extra.name`/`extra.version` is required only on `eip155:` networks.** A
  Solana entry carries `feePayer` instead and is correct without them.
- **Prose is not a defect.** A 402 body saying `"payment_required"` where the
  header says `"Payment required"` is not a disagreement. Only `x402Version`
  and `accepts` are compared.
- **Prices are only comparable within one network and one asset.** 2 000 units
  of USDC is not comparable with 4 000 sats of BTC. Comparing them produced 40
  fake "inconsistent price" findings before it was fixed.
- **A 405 to GET is not a defect.** The route may be POST-only; we retry.
- **A body that does not restate a field is not a disagreement.** Clients read
  the header.
- **Small findings stay small.** `NOT_IN_DISCOVERY` is INFO, because the
  endpoint is still findable through a catalogue.

## Use

```bash
python -m x402check https://example.com/api/thing
python -m x402check --self                       # our own routes
python -m x402check --file targets.txt --json out.json
python scan.py 60                                # sample the Bazaar, 3 pages
python scan_large.py 400                         # scan a saved catalogue sample
```

Exit code is 1 when any endpoint is PROTOCOL or worse, so it drops into CI.

## Tests

15 tests, each one a crafted 402 served locally that must produce a named
finding. A test that cannot fail is worthless, so every defect class is a test
that goes red if detection breaks.

```bash
python -m pytest tests/ -q      # 15 passed
```

## Known limits

- It checks the challenge, not delivery after payment. Confirming that the data
  arrives needs a real payment, which this tool deliberately does not make.
- It samples the first 1 200 catalogue rows, not all 93 526. A full sweep needs
  pacing and a stored history.
- `SCHEME_NOT_EXACT` counts `batch-settlement` as a risk because most clients
  implement only `exact`. That is a statement about clients, not a flaw in the
  seller's protocol.
