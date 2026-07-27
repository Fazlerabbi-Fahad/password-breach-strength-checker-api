# Password Breach & Strength Checker API

Checks a password's strength offline (entropy, character variety, common
patterns) and, optionally, whether it has appeared in a known data breach —
via the free [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords)
Pwned Passwords k-anonymity API.

**Privacy by design:** breach checking never sends your full password, or
even its full hash, over the network. The password is hashed with SHA-1
locally; only the first 5 hex characters of that hash (the "prefix") are
sent to the breach-check service, which returns every hash suffix sharing
that prefix. The match is done locally. The strength check never leaves
this server at all — it's pure local computation.

## Setup

```
npm install
npm test
npm start        # listens on PORT (default 3000)
```

## Endpoints

### `GET /health`
Liveness check.
```json
{ "status": "ok" }
```

### `POST /v1/password/strength`
Offline strength analysis only — no network calls, no breach data.

Request:
```json
{ "password": "Tr0ub4dor&3" }
```
Response:
```json
{
  "strength": {
    "score": 3,
    "label": "Strong",
    "entropyBits": 72.27,
    "estimatedCrackTime": "about 180 centuries",
    "length": 11,
    "characterVariety": { "lowercase": true, "uppercase": true, "digits": true, "symbols": true, "other": false },
    "weaknesses": { "isCommonPassword": false, "hasSequentialCharacters": false, "hasRepeatedCharacters": false, "hasKeyboardPattern": false },
    "feedback": ["Consider using 12 or more characters for stronger security."]
  }
}
```
`score` is 0-4 (Very Weak, Weak, Fair, Strong, Very Strong). `entropyBits` and
`estimatedCrackTime` assume a conservative offline fast-hash attack (10
billion guesses/second) after subtracting penalties for detected weaknesses.

### `POST /v1/password/check`
Strength analysis **plus** a breach check against the real-time HIBP corpus.
```json
{ "password": "password" }
```
```json
{
  "breach": { "breached": true, "breachCount": 52372427 },
  "strength": { "score": 0, "label": "Very Weak", "...": "..." }
}
```
If the breach-check service is unreachable, this returns `502` but still
includes the (fully offline) `strength` result in the body.

### `GET /v1/password/breach/:prefix`
Maximum-privacy mode for clients who want to hash the password themselves
and never send us the plaintext at all: SHA-1 the password client-side, take
the first 5 hex characters of the hash, and call this endpoint — you get
back every suffix:count pair sharing that prefix and check the match
locally, exactly as HIBP's own API works (this just proxies it).
```
GET /v1/password/breach/5BAA6
```
```json
{
  "prefix": "5BAA6",
  "matches": [
    { "suffix": "003D68EB55068C33ACE09247EE4C639306B", "count": 29 },
    { "suffix": "0018A45C4D1DEF81644B54AB7F969B88D65", "count": 12 }
  ]
}
```

**Errors:**

| Status | Cause |
|---|---|
| 400 | `password` missing, empty, non-string, or over 256 characters |
| 400 | malformed JSON request body |
| 400 | `prefix` is not exactly 5 hexadecimal characters |
| 502 | breach-check service (HIBP) unreachable or erroring |
| 404 | unknown route |

## Data sources

- **Common-password list:** [SecLists](https://github.com/danielmiessler/SecLists)
  `10k-most-common.txt` (public, MIT-licensed), bundled in `data/common-passwords.txt`.
- **Breach data:** [HIBP Pwned Passwords](https://haveibeenpwned.com/Passwords)
  range API, queried live per request (no local copy of breach data — it's
  updated continuously upstream).

## Tests

`npm test` runs 40 tests (`test/*.test.js`): offline strength-scoring unit
tests (common-password detection, sequential/repeated/keyboard-pattern
detection, entropy-based scoring buckets, crack-time formatting), HIBP
client tests with a mocked transport for deterministic coverage of
success/error paths, and full API integration tests via supertest —
including live, unmocked end-to-end calls against the real HIBP service
(both a known-breached password and a freshly generated random one).
