# jwt-forge

An offensive **JWT vulnerability scanner** for real-world targets — the way
`sqlmap` is for SQLi and `dalfox` is for XSS. You point it at a real request that
carries a JWT; it locates the token, learns how the server responds to a valid
vs invalid session, then mints forged tokens (one per known JWT weakness) and
reports any the server *wrongly accepts*. No lab-specific "success string"
needed — the signal is **"server accepted a token it should have rejected."**

> Authorized testing only. Use on targets you own or are explicitly permitted to
> test (your bug-bounty scope, PortSwigger labs, DVWA, a local app).

## What it detects
| # | Technique | Severity |
|---|-----------|----------|
| A | Signature not verified | High |
| B | `alg=none` | High |
| C | Weak HMAC secret (cracked) | Critical |
| D | `jwk` header injection | High |
| E | `jku` header injection (+ OOB confirm) | High |
| F | `kid` path traversal / SQLi | High |
| G | Algorithm confusion (public key exposed) | Critical |
| H | Algorithm confusion (key recovered via sig2n) | Critical |
| + | empty-secret, signature-strip | High |

See `TECHNIQUES.md` for how each works and is detected.

## Install
```bash
pip install -r requirements.txt
# optional but recommended for algorithm-confusion-no-key (fast big-int math):
pip install gmpy2
```

## Quick start — autonomous (just give it a URL)

No Burp, no manual capture. It acquires a JWT itself (cookie on load, an
anonymous/guest token endpoint, or a credentialed login), auto-picks a protected
endpoint, then attacks:
```bash
python -m jwt_forge auto -u https://target.com --verbose --out report

# with credentials (auto-discovers or uses the given login endpoint):
python -m jwt_forge auto -u https://target.com \
    --username you@example.com --password 'secret' \
    --login-url https://target.com/api/login --verbose
```
What it does automatically: loads the app + reads its JS bundles for API
endpoints → grabs any cookie-JWT → probes common token/session endpoints →
optionally logs in → finds an endpoint that behaves differently for
authenticated vs anonymous users → runs the full attack pipeline.

> Boundary: if the app stores its token only in browser **localStorage** (some
> pure SPAs), plain HTTP can't read it — use `scan -r` with a captured request,
> or pass `--username/--password` so the tool performs the login itself.

## Manual input (sqlmap-style)

**From a saved request** (Burp → right-click → *Copy to file*, or any raw HTTP):
```bash
python -m jwt_forge scan -r request.txt --scheme https --verbose
```

**From a URL** (token in a cookie or header):
```bash
python -m jwt_forge scan -u https://target/api/me \
    -b "session=eyJhbGci...." --verbose

python -m jwt_forge scan -u https://target/api/me \
    -H "Authorization: Bearer eyJhbGci...." --out report
```

Output is a severity-sorted findings table; `--out report` also writes
`report.md` and `report.json` with the forged token + evidence + remediation.

### Algorithm-confusion with no exposed key (needs 2 tokens)
```bash
python -m jwt_forge scan -u https://target/me -b "session=<TOKEN1>" \
    --token2 "<TOKEN2>"   # a second token from the same signing key
```

### jku injection hosting
By default the tool hosts the malicious JWKS on a local port (works only if the
target can reach your host). For an in-scope, target-reachable URL (e.g. a
PortSwigger lab), pass an exploit server:
```bash
python -m jwt_forge scan -r req.txt --exploit-server https://exploit-xxxx.exploit-server.net
```

## Other commands
```bash
python -m jwt_forge decode <token>                 # pretty-print + flag weaknesses
python -m jwt_forge crack --token <t> --wordlist wordlists/jwt.secrets.list
python -m jwt_forge forge --attack alg-none --token <t> --claim sub=administrator
python -m jwt_forge serve-jwks --port 8000         # host a malicious JWKS + private key
```

Global flags: `--proxy http://127.0.0.1:8080` (route through Burp),
`--insecure` (skip TLS verify), `--verbose`.

## How detection avoids false positives
- **Differential oracle.** It first calibrates the accepted vs rejected response
  (status, body length, redirect target, auth markers). If those are
  indistinguishable on your chosen endpoint it says so and marks findings
  *tentative* — pick an endpoint that differs for authenticated vs anonymous
  users (an account/admin page).
- **Accept-all guard.** If the server accepts a token with a deliberately
  corrupted signature, the tool reports one clean "signature not verified"
  finding and **suppresses** the crypto-specific probes (which would all
  trivially pass and mislead).
- **No self-reported success.** A finding requires observed server behaviour;
  weak-secret additionally requires an actual offline crack.

## Validate the engine locally
A deliberately vulnerable app stands in for DVWA:
```bash
python run_all.py
# spins up the app in unverified / weak / confusion modes and asserts the right
# finding fires with no false positives (3/3 PASS).
```

## PortSwigger labs
The 8 JWT labs are the same techniques against per-account URLs. Each lab gets a
unique host, so plug yours in:
```bash
# capture your logged-in request in Burp, save to file, then:
python -m jwt_forge scan -r lab_request.txt --verbose --out lab
```
`profiles/portswigger/` also contains marker-based profiles usable with the
`scan-profile` command if you prefer the login-and-verify flow (set your lab URL
with `--base-url`).

## Project layout
```
jwt_forge/
  jwt_codec.py     raw JWS encode/decode/sign (full alg control)
  keys.py          RSA/EC keygen, JWK<->PEM, JWKS, PEM byte variants
  http_target.py   parse -r request / -u URL, auto-locate + swap the JWT
  differential.py  accepted-vs-rejected oracle (no target-specific marker)
  scanner.py       real-world engine + accept-all guard + findings
  exploit_server.py malicious JWKS host (+ OOB hit tracking) / exploit-server upload
  attacks/         a_unverified … h_algo_confusion_no_key + extras
  findings.py      severity/confidence model + md/json report
  runner.py        profile-based lab/DVWA validation harness
  cli.py           argparse CLI
tests/vuln_app.py  local deliberately-vulnerable app (DVWA stand-in)
run_all.py         local validation harness (3/3)
TECHNIQUES.md      per-technique reference + sources
```
