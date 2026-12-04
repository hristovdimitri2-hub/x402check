# x402check

Checks whether an x402 endpoint can actually be paid, and says what is broken
for the buyer before the buyer finds out.

**Read-only.** It asks for the 402 challenge and stops. It never signs, never
sends `X-PAYMENT`, never spends anything.

## Why

The price of a call is public; whether the call is payable is not. Measured on
60 endpoints listed in the Coinbase Bazaar (04.12.2026): **24 of 60 (40%) could
not be paid as listed.**

| verdict | count | meaning |
|---|---|---|
| OK | 36 | challenge is conformant and payable |
| PROTOCOL | 12 | 402 malformed: a conformant client refuses before signing |
| DEAD | 7 | listed but 404, 5xx, or free |
| DELIVERY | 4 | payable, but the buyer is likely to get nothing or be over a client cap |
| MISMATCH | 1 | listing and live challenge disagree |

Findings, by code, over that sample:

```
11  HEADER_BODY_DIFFER      the PAYMENT-REQUIRED header and the body disagree
 7  NOT_FOUND               the route is listed but does not exist
 3  INCONSISTENT_PRICES     accepts[] entries charge different amounts
 3  SCHEME_NOT_EXACT        scheme other than 'exact' (most clients lack it)
 1  OVER_CLIENT_CAP         price above the usual $1.00 per-call default
 1  UNEXPECTED_STATUS       neither GET nor POST returns 402
```

## What it checks

**Protocol** — 402 present; `x402Version`; `accepts[]` well formed; required
fields (`scheme`, `network`, `amount`, `payTo`, `asset`); on EVM v2, the
EIP-3009 token domain (`extra.name`, `extra.version`); header and body agree.

**Pricing** — price in USD from atomic units; zero and dust prices; prices above
the usual $1.00 client cap; `accepts[]` entries that disagree.

**Discovery** — whether the endpoint appears in the origin's
`/.well-known/x402`, and whether the listed price matches the live one.

**Availability** — TLS, latency of the challenge alone, 404/5xx, 200 without
payment (paywall off).

## Rules it holds itself to

- **A failure from our own network is never reported as their failure.** Proxy
  and connection errors on our egress come back as `UNCHECKABLE`/INFO.
- **`extra.name`/`extra.version` is required only on `eip155:` networks.** A
  Solana entry carries `feePayer` instead and is correct without them.
  Requiring EVM fields there is a false positive — this bit us once.
- **A body that does not restate a field is not a disagreement.** Clients read
  the header; only a field present in both and different counts.
- **A 405 to GET is not a defect.** The route may be POST-only; we retry.
- **Small findings stay small.** `NOT_IN_DISCOVERY` is INFO, because the
  endpoint is still findable through a catalogue.

## Use

```bash
python -m x402check https://example.com/api/thing
python -m x402check --self                       # our own routes
python -m x402check --file targets.txt --json out.json
python scan.py 60                                # sample the Bazaar
```

Exit code is 1 when any endpoint is PROTOCOL or worse, so it drops into CI.

## Tests

15 tests, each one a crafted 402 served locally that must produce a named
finding. A test that cannot fail is worthless, so every defect class is a test
that goes red if detection breaks.

```bash
python -m pytest tests/ -q
```

## Known limits

- It checks the challenge, not delivery after payment. Confirming that the data
  arrives needs a real payment, which this tool deliberately does not make.
- It samples the first N catalogue rows, not all 93 526. A full sweep needs
  pacing and a stored history.
- `HEADER_BODY_DIFFER` is the most common finding and the least understood:
  some of those bodies are human-readable mirrors that legitimately differ.
  Worth narrowing before it is used in a sales email.
