# master_hunt v2 — Master Bug Bounty Hunter

All-in-one hunter with its **own advanced spider** feeding active vulnerability
testing (XSS, SQLi, LFI, RFI, SSRF, open-redirect, GraphQL, CORS, 403 bypass,
IDOR). Delegates JS analysis to the SecretCrawler v3 deep engine (no duplication).

## Pipeline (21 phases)
1. **Recon** — subfinder/assetfinder/findomain/amass → dnsx + permutations (dnsgen/alterx) → httpx alive
2. **★ Advanced spider ★** — katana (headless `-jc -kf all`) + hakrawler + gospider + gau + wayback
3. **Param discovery** — arjun + x8 (bruteforce) + paramspider + crawled → uro dedup → alive-filter → gf categorize
4. **JS recon** — hands live JS to `jsrecon_deep.py` (source maps, chunks, secrets, endpoints)
5. **XSS (reflection-first)** — kxss/Gxss find reflected params → dalfox (+ `BLIND_XSS`)
6. **SQLi** — nuclei `-dast` + sqlmap on gf_sqli
7. **LFI** — nuclei + **ffuf payload fuzzing** (matches `root:x:0:0` / `[boot loader]`)
8. **RFI / SSRF** — nuclei + OOB injection (`COLLAB`)
9. **Open redirect** — qsreplace + `redirect_url` confirmation
10. **GraphQL** — introspection test on common paths
11. **SSTI** — engine-agnostic math probe (`{{7*191}}`/`${{7*191}}` → 1337)
12. **★ Nuclei DAST ★** — full fuzzing (xss/sqli/lfi/ssrf/ssti/crlf/redirect/cmdi/prototype) with **interactsh OOB** = blind bugs auto-confirmed
13. **CRLF injection** — crlfuzz
14. **Host header injection** — X-Forwarded-Host reflection (reset-poisoning surface)
15. **Web cache poisoning** — unkeyed X-Forwarded-Host persistence check
16. **Cloud / S3 buckets** — s3scanner + cloud_enum
17. **CORS** — corsy + inline origin-reflection
18. **Subdomain takeover** — subzy + nuclei
19. **403 bypass + HTTP methods** — header tricks + PUT/DELETE/PATCH
20. **IDOR candidates** + admin panels
21. **Full nuclei** (crit/high/med)

## Run
```bash
./master_hunt.sh example.com
# scope:        SCOPE='example\.com' ./master_hunt.sh example.com
# blind XSS:    BLIND_XSS='https://xss.ht/x' ./master_hunt.sh example.com
# OOB (RFI/SSRF): COLLAB='abc.oast.pro' ./master_hunt.sh example.com
# single host:  ./master_hunt.sh 10.10.10.5:8080
# sequential:   PARALLEL=0 ./master_hunt.sh example.com
```

## Env knobs
`THREADS RATELIMIT CRAWL_DEPTH SCOPE EXCLUDE BLIND_XSS COLLAB PARALLEL PAYLOADS
JSRECON_DEEP NUCLEI_TEMPLATES`

## Payloads
Self-contained in `payloads/` (LFI, XSS, SQLi, RFI markers, param names) — built
from SecLists + PayloadsAllTheThings. Override with `PAYLOADS=/path`.

## Output
`<target>_hunt_<date>/final_report.txt` — severity-tagged HIGH/MEDIUM findings +
per-phase raw files. Checkpoint/resume via `.checkpoint`.

## Honest limits
LFI/redirect are actively confirmed; nuclei/sqlmap findings and IDOR/admin
candidates need manual verification. RFI/SSRF blind cases need a real OOB host
(`COLLAB`). Authorized targets only — respect each program's scanning rules.

## Validated
Core detections tested on a local vulnerable server: LFI (ffuf+payloads →
`/etc/passwd`), open-redirect (→ attacker host), param dedup/categorization.
