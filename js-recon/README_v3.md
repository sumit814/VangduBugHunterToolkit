# SecretCrawler v3 — JS-recon focused bug-bounty pipeline

Full-surface recon with a **deep JavaScript engine** (the highest-bounty phase):
webpack chunk enumeration, source-map unpacking, secret scanning with live
validation, endpoint mining, and DOM XSS source→sink analysis — all scored into
a professional HTML report.

## Files
| File | Role |
|---|---|
| `secretcrawler_v3.sh` | orchestrator (21 phases, checkpoint/resume, parallel) |
| `jsrecon_deep.py` | deep JS engine: chunks, inline/`.map` sourcemaps, secrets, endpoints, DOM |
| `report.py` | severity-scored HTML dashboard + `findings.json` |
| `install.sh` | one-command installer for all ~30 tools (idempotent) |

## Install
```bash
./install.sh           # install everything
./install.sh --check   # just show what's missing
```

## Run
```bash
./secretcrawler_v3.sh example.com
# tighten scope:      SCOPE='example\.com' ./secretcrawler_v3.sh example.com
# exclude hosts:      EXCLUDE='beta\.|staging\.' ./secretcrawler_v3.sh example.com
# blind XSS callback: BLIND_XSS='https://xss.ht/xxx' ./secretcrawler_v3.sh example.com
# sequential (debug): PARALLEL=0 ./secretcrawler_v3.sh 10.10.10.5:8080
```
Output lands in `example.com_recon/` — open **`report.html`**.

## Env knobs
`THREADS` `RATELIMIT` (rps) `CRAWL_DEPTH` `SCOPE` `EXCLUDE` `BLIND_XSS`
`PARALLEL` `JWT_FORGE` (path to jwt-forge for JWT analysis) `NUCLEI_TEMPLATES`.

## What the deep JS engine does (per JS file)
1. parse `//# sourceMappingURL=` (comment, **inline data:URI**, and probe `.map`)
2. parse the **webpack runtime** → enumerate **all lazy/dynamic chunks** (hidden admin code)
3. recurse into chunks + recovered original source
4. scan **38 secret rule-sets** with placeholder/entropy filtering + **public-key suppression**
5. mine endpoints / GraphQL, reconstruct relative paths
6. flag DOM **source→sink** XSS candidates

## Severity model (report.py)
- **critical** — TruffleHog-verified secrets, live-validated API keys, deep-engine critical secrets
- **high** — source maps unpacked, subdomain takeover, XSS, DAST hits
- **medium** — JWTs, DOM XSS candidates, GraphQL, CORS
- **info/low** — mined endpoints, generic secret-like strings

## Honest limits
Static analysis: runtime-only tokens (post-login memory/localStorage) and heavily
obfuscated secrets can be missed; DOM candidates need manual verification. This is
a **high-signal surface finder**, not a 100% guarantee — verify every finding
before reporting. Authorized targets only.
