# JWTKit

A focused JWT security testing toolkit — a small version of the real
industry tool `jwt_tool`, built to actually understand how each attack
works rather than just run someone else's script.

```bash
python3 jwtkit.py demo     # no token needed — generates samples and verifies every attack itself
python3 jwtkit.py decode <token>
python3 jwtkit.py crack <token> [--wordlist file | --bruteforce]
python3 jwtkit.py none <token>
python3 jwtkit.py confusion <token> <public_key.pem> [--set claim=value ...]
python3 jwtkit.py kid <token> [--secret s] [--set claim=value ...]
python3 jwtkit.py expired <token> <secret>
```

## Try it in one command

```bash
pip install -r requirements.txt
python3 jwtkit.py demo
```

`demo` generates its own sample JWTs and RSA keys internally — no token
or live server required — runs every attack against them, and checks
the actual result of each one (not just "did it run without crashing"):
it reads back the forged token's claims, re-verifies signatures, and for
`confusion` specifically confirms a modern PyJWT verifier refuses the
forged token while a hand-rolled HMAC check accepts it. Prints PASS/FAIL
per attack and exits non-zero if anything regresses — e.g. after pulling
a change, or just to confirm the tool works at all before pointing it at
something real.

Every sample is randomized — a different username, a different secret
picked from the bundled wordlist, a different expiry window — so each
run is a genuinely new case, not the same fixed example re-proving
itself forever. Pass `--seed N` to pin a specific run's samples exactly
(same seed → identical output every time), which is useful for sharing
or debugging one particular run rather than "it worked a minute ago."
The seed used is always printed at the end so you can reproduce any run
after the fact:

```bash
python3 jwtkit.py demo               # fresh random samples each time
python3 jwtkit.py demo --seed 42     # reproduce one exact run
```

`--set claim=value` (on `confusion` and `kid`, repeatable) overrides a payload
claim before the forged token is signed — e.g. `--set is_admin=true`. Without
it, the forged token carries the exact same claims as the original, which is
useful for proving the signature-forging primitive works but proves nothing
about privilege escalation. `value` is parsed as JSON, so `true`, `1`, and
`"a string"` all come out as the right type.

## What each attack does, and what was actually proven

Every piece of this was tested against something real — either a live
NovaPay instance (a separate project of mine with known, previously
confirmed bugs) or a purpose-built demo server — not just written and
assumed to work.

### Weak secret cracking (`crack`)
Dictionary attack and real brute force (not simulated) against the
HS256 signature. **Validated against NovaPay:** correctly found NO match
against a generic 20-word list (true negative — NovaPay's secret isn't a
common dictionary word), then correctly cracked it instantly once the
actual leaked secret was added to the wordlist. Brute force mode was also
validated blind against a token with a genuinely unknown 4-character
secret (`ab12`) with zero prior knowledge of it, and found it.

### `alg=none` bypass (`none`)
Generates forged tokens with no signature across several case variants
(`none`/`None`/`NONE`) some implementations only blocklist
case-sensitively.

### Algorithm confusion — RS256 to HS256 (`confusion`)
The most interesting result in this whole project. This attack takes a
server's RSA **public** key (often openly available) and uses it as if it
were a shared HS256 secret, exploiting servers that let a token's own
header decide which algorithm to verify with.

Tested against two purpose-built demo servers (`docs/`):

- **`vulnerable_rs256_demo.py`** (uses PyJWT's `jwt.decode()` directly):
  the attack's forged token was **confirmed cryptographically valid** (its
  HMAC-SHA256 signature checks out correctly against the public key as the
  secret), but PyJWT 2.7.0 itself **rejected it** with: *"The specified key
  is an asymmetric key or x509 certificate and should not be used as an
  HMAC secret."* I traced this to PyJWT's own source
  (`jwt/algorithms.py`), which has a comment confirming it's deliberate:
  *"Defense against algorithm-confusion attacks."*
- **`vulnerable_rs256_demo_naive.py`** (a hand-rolled verifier without that
  specific protection — representing real code in the wild that doesn't
  happen to have it): a forged token built with
  `confusion <token> pub.pem --set is_admin=true` is accepted and returns
  data that requires admin privileges — confirmed end-to-end, using only
  the public key, never the private key. (Forging *without* `--set`, i.e.
  re-signing the original low-privilege claims, is correctly accepted too,
  but of course still only gets you back a low-privilege response — the
  escalation comes from `--set`, not from the signature forgery alone.)

The honest takeaway, worth stating plainly: this attack doesn't work
against a server using an up-to-date PyJWT the straightforward way — but
it's a real, live vulnerability class against anything that doesn't
happen to have that exact protection (other languages' JWT libraries,
older library versions, or custom verification code), which is common
enough that this remains a standard item on real API security checklists.

### `kid` header injection (`kid`)
Generates candidate tokens with path-traversal and SQL-injection payloads
in the `kid` field, for servers that use it unsafely to locate the
verification key.

### Expired token check (`expired`)
Builds a validly-signed token with `exp` set in the past, to test whether
a server actually enforces expiration rather than just storing the claim.

### Self-check (`demo`)
Not an attack against a target — generates its own randomized sample
tokens/keys and runs the five attacks above against them, asserting the
actual expected result of each (e.g. that `crack` really recovers the
secret it was given, that `confusion`'s forged signature really matches
what a naive HMAC check would compute). See "Try it in one command" above.

## Running it

```bash
pip install -r requirements.txt
python3 jwtkit.py decode eyJhbGc...
```

To reproduce the full validation story above yourself:

```bash
# weak secret cracking against NovaPay (needs NovaPay's webapp running — see that project's README)
python3 jwtkit.py crack <novapay-token> --wordlist wordlists/common_jwt_secrets.txt   # no match
echo "novapay_secret_2023" > /tmp/known.txt
python3 jwtkit.py crack <novapay-token> --wordlist /tmp/known.txt                     # cracks it

# the full algorithm confusion chain against the included demo servers
python3 docs/vulnerable_rs256_demo.py        # port 5050 — PyJWT, attack correctly blocked
python3 docs/vulnerable_rs256_demo_naive.py  # port 5051 — hand-rolled, attack succeeds

# against the naive demo (separate terminal, port 5051):
TOKEN=$(curl -s http://127.0.0.1:5051/issue-token | python3 -c "import sys,json;print(json.load(sys.stdin)['token'])")
curl -s http://127.0.0.1:5051/issue-token | python3 -c "import sys,json;print(json.load(sys.stdin)['public_key_pem'])" > pub.pem
FORGED=$(python3 jwtkit.py confusion "$TOKEN" pub.pem --set is_admin=true | sed -n '3p')
curl -s -H "Authorization: Bearer $FORGED" http://127.0.0.1:5051/admin-data   # -> secret_admin_data
```

## Tests

```bash
pip install pytest
pytest tests/
```

`tests/` covers the core encode/decode round-trip, each attack module in
isolation, and the CLI's error handling (malformed tokens, missing files,
bad `--set` syntax) — run it after `pip install -r requirements.txt` before
trusting any change to `core/` or `attacks/`.

## Project layout

```
jwtkit.py                          CLI entry point
demo.py                             backs `jwtkit.py demo` — self-generating, self-checking sanity check
core/
  decoder.py                        structural JWT parsing (no verification)
  encoder.py                        building/signing tokens, HS256 verification
attacks/
  weak_secret.py                    dictionary + brute force cracking
  none_alg.py                       alg=none bypass candidate generation
  alg_confusion.py                  RS256->HS256 confusion attack
  kid_injection.py                  kid header injection candidates
  expired_token.py                  expired-but-valid token builder
wordlists/common_jwt_secrets.txt   starter wordlist for crack
docs/
  vulnerable_rs256_demo.py          PyJWT-based demo (attack blocked)
  vulnerable_rs256_demo_naive.py    hand-rolled demo (attack succeeds)
tests/                              pytest suite (see "Tests" above)
```

## QA pass — what was rechecked after the initial build

Rather than taking the first working version as final, the packaged zip
was re-extracted fresh (clean virtual environment, dependencies
installed from `requirements.txt` only, no leftover state from
development) and re-tested:

- **A real bug was found and fixed:** passing a nonexistent file to
  `confusion` or `crack --wordlist` crashed with a raw Python traceback
  (`FileNotFoundError`) instead of a clean error message — inconsistent
  with how every other error case in the tool behaves. Fixed by widening
  the CLI's exception handling; verified the same commands now fail
  cleanly with a one-line message and exit code 1.
- **A packaging mistake was found and fixed:** the originally zipped
  project included stray `__pycache__` folders (from running the tool
  once after cleaning, which regenerated them) — cosmetic, but sloppy for
  something going on GitHub. Fixed by re-cleaning immediately before
  zipping with no commands run in between.
- Malformed/non-JWT input to `decode` (not 3 dot-separated parts, or
  invalid base64/JSON content) was confirmed to fail cleanly rather than
  crash.
- `crack --bruteforce` against a secret deliberately outside the search
  space was confirmed to terminate quickly with a clean "no match found"
  rather than hang.
- The full NovaPay weak-secret validation (fails against a generic
  wordlist, succeeds once the real secret is known) and the full
  algorithm-confusion attack chain (403 with a legit token, 200 with the
  forged one) were both re-run from scratch in the clean environment and
  reproduced identically to the original results.
- **A second real bug was found and fixed:** `confusion` and `kid` forged
  tokens using the original payload's claims verbatim, with no way to
  actually escalate privilege — meaning the "403 with a legit token, 200
  with the forged one" result above could not be reproduced by running
  the documented commands as written; it only worked because the payload
  had been hand-edited outside the CLI. Fixed by adding a repeatable
  `--set claim=value` flag to both commands (values parsed as JSON); the
  documented commands now reproduce the result exactly as written. Added
  `tests/` to lock this in going forward.
- **Added `jwtkit.py demo`:** generates its own sample tokens/RSA keys and
  runs + asserts on every attack automatically, so the tool can be
  sanity-checked with one command and no token or live target. Verified
  it actually catches regressions, not just always printing PASS, by
  deliberately breaking `core/encoder.py`'s signature comparison and
  confirming `demo` reported 3/6 failures with exit code 1, then restored
  the file and confirmed it went back to 6/6.
- **`demo`'s samples are now randomized** (username, wordlist secret,
  expiry window) instead of fixed, with a `--seed` flag to reproduce one
  exact run. Verified with 15 consecutive unseeded runs (all 6/6, all
  different samples) and a same-seed/same-output check.
- **Fixed `crack --wordlist`'s default path**, which was relative to
  whatever directory you happened to run `jwtkit.py` from rather than to
  the script itself — meaning `crack` with no `--wordlist` flag silently
  failed to find the bundled wordlist unless you'd `cd`'d into the repo
  first. Now resolved relative to `jwtkit.py`'s own location; confirmed
  working by running `crack` from the user's home directory.

## A note on correctness

Before building any attack on top of them, `core/decoder.py` and
`core/encoder.py` were cross-validated against the real, trusted PyJWT
library in both directions: tokens built by JWTKit were confirmed
decodable and signature-valid by PyJWT, and tokens built by PyJWT were
confirmed correctly accepted/rejected by JWTKit's own verifier. Building
attacks on unverified crypto primitives would make every result that
followed unreliable.
