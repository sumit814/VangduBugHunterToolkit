# bachunter — Broken Access Control hunter

A modular **Broken Access Control (BAC)** testing tool built around a
*differential* engine (the same idea behind Burp's Autorize): fire the same
request as several identities and reason about the difference. It does three
things:

1. **Real-world BAC scanner** — discovers endpoints, logs in as several
   identities (Account A / Account B / admin / anonymous), and runs 14 technique
   modules against them, then writes a ranked report with a clear verdict.
2. **Replay (Autorize) mode** — you browse a target as Account A, export the
   traffic (HAR / Burp / URL-list), and bachunter replays every request as B and
   anonymously. This is the **rule-compliant** way to test programs that forbid
   active scanning, and it covers the app's *real* surface.
3. **PortSwigger lab auto-solver** — detects and solves the Web Security Academy
   Access-Control labs end to end.

> **Authorized testing only.** Point this at labs you own, local practice apps
> (DVWA, Juice Shop), or targets you have **explicit written permission** to
> test. Read **Responsible use** below — many programs forbid automated
> scanning; use `--safe` / replay mode accordingly.

---

## Install

```bash
pip install -r requirements.txt
```

Python 3.10+ (developed on 3.13).

---

## Quick start

```bash
# Auto: solves a PortSwigger lab, or scans anything else
python -m bachunter https://YOUR-LAB-ID.web-security-academy.net

# Full BAC scan of an authorized target (two-account cross-tenant IDOR)
python -m bachunter https://target.example.com --mode scan \
    --roles user user2 --success-marker "Admin panel"

# Replay mode — the rule-safe workflow (browse as A, export HAR, replay as B/anon)
python -m bachunter https://target.example.com --mode replay --har traffic.har \
    --roles user user2 --user-agent "Mozilla/5.0 ... <program-token>"

# Read-only / production-safe: only GET/HEAD leave the tool, no scraping wordlist
python -m bachunter https://target.example.com --mode scan --safe --throttle 1

# Route through Burp, or batch-solve labs
python -m bachunter https://target.example.com --proxy http://127.0.0.1:8080
python -m bachunter --solve-all labs.txt
```

### Test accounts (the two-account model)

The first time it runs against a target, bachunter asks for **two accounts you
create yourself**:

- **Account A** (`user`) — the attacker/primary session.
- **Account B** (`user2`) — a second normal account. A tries to read/modify B's
  objects; B's own session is the ground-truth baseline. This powers
  **cross-account horizontal IDOR** — the highest-yield real-world BAC test.
- **admin** (optional) — only for vertical privilege-escalation tests.

Credentials are stored **encrypted** under `~/.bachunter/` (override with
`BACHUNTER_HOME`) and reused — you're never asked twice. Wipe with
`--forget <url>`. (Logins needing OTP/2FA can't be automated — use replay mode:
you log in with your phone, export the HAR, the tool replays it.)

---

## Modes

| Mode | What it does |
|------|--------------|
| `auto` (default) | Web Security Academy lab → solve it. Otherwise → scan. |
| `scan` | Full differential BAC scan: discover → login all identities → 14 techniques → report. |
| `replay` | Replay captured traffic (`--har`) as B/anon and diff vs A. Covers reads **and** delete/revoke. |
| `lab`  | Force the PortSwigger lab solver (all 13 BAC labs). |

---

## Techniques (14)

| Module | What it catches |
|--------|-----------------|
| `idor` | Horizontal access via id-like params (+ unauthenticated auth-drop) |
| `priv-esc` | Forced browsing + role-via-parameter |
| `mass-assignment` | Privilege-field injection on profile updates |
| `header-bypass` | `X-Original-URL` / `X-Forwarded-*` routing bypass |
| `method-tamper` | Verb swap + method-override headers |
| `multistep-process` | Skipping an access-controlled step |
| `referer-based` | Referer-gated admin actions |
| `api-idor` | IDOR on JSON/REST endpoints |
| `graphql-idor` | IDOR via GraphQL queries |
| `cookie-jwt-tamper` | Privilege escalation via tampered privilege cookies / JWTs |
| `param-pollution` | HTTP parameter pollution auth bypass |
| `verb-fuzz` | Request-shape / verb-case fuzzing |
| `auth-drop` | Protected object served to a lower/anonymous identity |
| `open-redirect` | User-controlled redirect (chains to OAuth token theft / ATO) |

Replay mode adds `replay-autorize` (read access) and `replay-action`
(cross-account **delete / revoke / update** — B performs A's captured
state-changing request on A's object).

---

## How the scan works

```
   discover endpoints                 log in each identity
   (crawl as admin+user+user2+anon,   (admin = ground truth,
    JS-bundle mining, sitemap,         user/user2 = low-priv,
    robots, wordlist, param-mining,    anon = unauthenticated)
    identity + action seeding)
            │                                   │
            └─────────────────┬─────────────────┘
                              ▼
              run every technique module (14)
                              ▼
             differential engine decides each case
      (admin sees it + low-priv ALSO sees it ⇒ MISSING_AC)
                              ▼
        dedupe + rank → JSON + HTML report → verdict banner
```

The **differential engine** never needs business logic. It uses a
higher-privilege response as ground truth and asks: *did the low-priv identity
get access it shouldn't have?* Each finding carries a **confidence**:

- **Certain** — a privileged success-marker reached the low-priv user.
- **Firm** — strong differential signal (near-identical privileged response).
- **Tentative** — overlap a human should verify.

Pass `--success-marker "<text>"` (repeatable) with strings that only appear on
privileged pages to sharpen confidence.

---

## Key flags

| Flag | Purpose |
|------|---------|
| `--mode {auto,scan,lab,replay}` | Select mode |
| `--har FILE` | Replay mode: HAR / Burp-XML / URL-list captured as Account A |
| `--roles user user2 [admin]` | Which identities to authenticate |
| `--user-agent "..."` | **Required by most programs** (e.g. `bugbounty-0421`) — sets your UA |
| `--safe` | Read-only: only GET/HEAD leave the tool; no scraping wordlist; non-mutating techniques only |
| `--throttle N` | Seconds between requests (adaptive rate-governor on top) |
| `--depth N` / `--max-endpoints N` | Spider depth / cap |
| `--success-marker "..."` | Privileged-content marker (repeatable) |
| `--proxy URL` | Route through Burp/ZAP |
| `--forget URL` | Delete stored credentials for a target |

---

## Output

Written to `./bac_reports/` (or `--out DIR`):

- `bac_report.json` — machine-readable.
- `bac_report.html` — ranked findings with curl PoCs and response evidence.

The CLI prints a colour table, a final **BAC verdict** banner
(*"Broken access control FOUND — N findings"* / *"No BAC detected"*), and exits
non-zero on any High+ finding (handy in CI).

---

## Responsible use

BAC testing sends real requests as real identities. Before pointing this at a
program, read its rules:

- **Many programs forbid "automated scanners / scraping / brute force."** For
  those, **do not** run `--mode scan` (crawl + wordlist = scraping). Use
  **replay mode** (you browse manually, tool replays only your captured
  requests) and/or **`--safe`** (GET/HEAD only, no wordlist, no writes).
- **Never brute-force OTP/2FA or spam auth** — that is out of scope on every
  serious program and harms real users. Test 2FA *logic* flaws manually instead.
- **Set the program's required `--user-agent` token** or you'll be blocked.
- **State-changing tests** (`replay-action`) only replay requests **you**
  captured on **your own** objects — never a blind spray. `--safe` blocks them.
- Findings are leads: **verify each one manually** and add your own analysis —
  most programs reject raw tool output.

---

## Project layout

```
bachunter/
├── core/        models, config, vault, http client, session mgr,
│                differential, ratelimit governor, capture (HAR/Burp)
├── discovery/   crawler (links + forms + JS-bundle + sitemap), wordlist, params
├── techniques/  14 modules (see table above)
├── labs/        portswigger lab auto-solver + detection probe (all 13 BAC labs)
├── reporting/   JSON + HTML report
├── engine.py    orchestrator (mode routing, discovery → techniques → report)
└── cli.py       argparse + rich CLI + verdict banner
tests/           mock_app + test_integration + test_replay +
                 test_open_redirect + test_lab_solver   (22 tests)
```

---

## Tests

```bash
python -m pytest tests/ -q          # 22 tests
```

Verified end-to-end against a local vulnerable mock, PortSwigger's Gin & Juice
Shop (found a real unauthenticated IDOR), and DVWA (login + spider + techniques).

---

## Extending

Add a technique by subclassing `core.base.Technique`, implementing
`run(ctx) -> Iterable[Finding]`, setting `read_only` appropriately (True only if
it never mutates data), and registering it in `engine.TECHNIQUES`. The
`ScanContext` gives you authenticated sessions, discovered endpoints,
`ctx.diff(priv, test)`, and `ctx.success_markers`.

---

## Reality check

For **labs**, this solves them outright. For **real targets**, it automates the
boring 90% — discovery, multi-identity replay, every bypass technique, reporting
— and scores findings by confidence. The final confirmation and the creative
chaining that turns a finding into a high-impact bug is **yours**. No BAC tool is
"zero-human"; this one makes the human fast and accurate. It also stays in its
lane: it finds **access-control** bugs, not SQLi/XSS/RCE — pair it with other
tools and manual testing for full coverage.
```
