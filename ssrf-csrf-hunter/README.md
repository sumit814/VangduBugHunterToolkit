# ForgeHound 🐺 — SSRF + CSRF Request-Forgery Hunter

Both bugs are literally *Request Forgery* (SSRF = **S**erver-**S**ide, CSRF =
**C**ross-**S**ite) — ForgeHound hunts both, with out-of-band
(Collaborator/interactsh) confirmation. On start it asks for your Collaborator
link; blank = it auto-starts `interactsh-client` and polls callbacks itself.

## Spider-this-host (live param discovery)
`-d domain` runs a Burp-style **live active spider** (katana headless + form
crawl + JS) that follows links and **parses live `<form>` fields into
parameterised URLs**, plus arjun brute-discovery on param-less endpoints — so it
finds LIVE parameters that never appear in gau/wayback archives. Those params are
then injected with your collaborator payloads automatically.

## What it does

### SSRF (3 detection modes)
1. **Blind / OOB** — injects unique-marker payloads into ~70 URL params **and**
   ~24 request headers (Referer, X-Forwarded-For/Host, True-Client-IP, …). Any
   callback to the collaborator = **confirmed SSRF**, mapped back to the exact
   injection point. Includes filter-bypass forms (`@`, `#`, `//`, decimal/hex IP,
   double-encode, whitespace, backslash).
2. **Response-based cloud metadata (the chain to cloud takeover)** — points
   URL params at AWS `169.254.169.254`, GCP `metadata.google.internal`, Azure IMDS,
   Alibaba/DO/Oracle, plus `file://` and k8s SA token. Matches `AccessKeyId /
   SecretAccessKey / computeMetadata / token` signatures → **critical** (creds).
3. **Internal probing** — `127.0.0.1`, `[::1]`, `2130706433`, redis/ssh ports.

### CSRF
- POST forms with **no anti-CSRF token** → finding + auto-generated HTML PoC
- Forms with a token → **active check**: replay without/altered token; if accepted,
  the token isn't validated → **high** (real CSRF)
- Cookie **SameSite** posture (None/absent = cross-site sendable)

## Usage
```bash
# it will PROMPT for the collaborator link:
python3 hunter.py -u "https://target.com/page?url=x"

# provide Burp Collaborator up-front:
python3 hunter.py -u "https://target.com/fetch?u=x" --collab abc123.oastify.com

# list of URLs, authenticated (for CSRF active checks):
python3 hunter.py -l urls.txt --cookie "session=..." --outdir run1

# only one module / skip OOB:
python3 hunter.py -u https://t/ --only ssrf
python3 hunter.py -u https://t/ --only csrf --no-oob
```
Flags: `--proxy http://127.0.0.1:8080`, `--insecure`, `--header 'K: V'`.

## Output
`<outdir>/findings.json` + `csrf_poc_*.html`. Console shows severity-sorted hits.

## Files
- `hunter.py` — orchestrator + reporting
- `oob.py` — interactsh auto-start / Burp Collaborator marker correlation
- `payloads.py` — SSRF params, headers, OOB bypass templates, cloud-metadata KB
- `csrf.py` — form/token/SameSite analysis + active check + PoC generator

## Honest limits
- **SSRF OOB & metadata = high confidence** (callback or creds is proof).
- **CSRF** detection is firm, but *exploitability* (does the cookie go cross-site?
  does the action matter?) needs human review — the PoC is a starting point.
- Blind SSRF needs the target to be able to reach your collaborator host.
Authorized targets only; respect each program's scanning/OOB rules.

## Validated
Local vuln server: SSRF→cloud-metadata creds extraction (critical), SSRF→file://,
internal-port reach, CSRF token-less form + PoC generation.
