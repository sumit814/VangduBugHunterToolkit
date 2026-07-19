# VangduScripts — Bug Bounty Toolkit
# @VangduSec | Kali Linux

## Structure
```
VangduScripts/
├── js-recon/
│   ├── secretcrawler.sh          → JS recon + secret scanning (21 phases)
│   └── secretcrawler_install.sh  → Install all dependencies
├── endpoint-hunter/
│   └── endpoint_hunter.sh        → Deep endpoint analysis (IDOR, 403, GraphQL, methods)
├── master-hunt/
│   └── vangdu_hunt.sh            → All-in-one master scanner with confidence report
├── port-hunter/
│   └── port_hunter.sh            → Full 65535 port scan + service exploitation
├── chain-fuzzer/
│   └── domain_chain.sh           → Recursive domain discovery (chain fuzzing)
└── utils/                        → Future scripts
```

---

## Tools & Usage

### 1. secretcrawler — JS Recon
Full JS-focused recon: subdomains → URLs → JS files → secrets → vulns
```bash
secretcrawler <domain | ip | ip:port>

# Examples
secretcrawler circlelytics.com
secretcrawler 192.168.1.1
secretcrawler 10.0.0.1:8080

# Resume if stopped
secretcrawler circlelytics.com        # auto-resumes from checkpoint
rm ~/target_recon/.checkpoint         # fresh start
```
**Phases:** Subdomain enum → Live probing → Tech detect → Screenshots → URL harvest →
JS filter → Secret scanning → Takeover → CORS → Open redirect → XSS → SQLi →
SSRF → LFI → Param discovery → Dir fuzzing → 403 bypass → JWT → S3/Cloud →
Broken links → Full nuclei scan

---

### 2. endpoint_hunter — Endpoint Analysis
Deep endpoint discovery and access control testing
```bash
endpoint_hunter <domain>

# Example
endpoint_hunter circlelytics.com
```
**Checks:** URL collection → Categorization (API/auth/admin/upload) → HTTP method testing →
Live probing → 403 bypass → IDOR candidates → GraphQL introspection → Param fuzzing

---

### 3. vangdu_hunt — Master All-in-One
Runs everything and gives a confidence-based final report
```bash
vangdu_hunt <domain>

# Example
vangdu_hunt circlelytics.com
```
**Output:**
```
HIGH CONFIDENCE (report these):
  ▶ XSS confirmed by dalfox!
MEDIUM CONFIDENCE (manually verify):
  ▶ IDOR candidates found (12)
Total: 2 HIGH | 3 MEDIUM
```

---

### 4. port_hunter — Port Scanner
Full 65535 port scan + service-specific vulnerability checks
```bash
port_hunter <ip | domain>

# Examples
port_hunter circlelytics.com
port_hunter 192.168.1.1
```
**Checks:** nmap full scan → Service detection → FTP anon login → SSH CVEs →
SMTP open relay → cPanel default creds → MySQL/MongoDB/Redis/Elasticsearch exposure →
RDP/SMB/VNC vulns → Docker/Kubernetes unauth → Nuclei network scan

---

### 5. domain_chain — Recursive Chain Fuzzer
Finds hidden domains recursively — each new domain gets fuzzed again
```bash
domain_chain <domain> [wordlist]

# Examples
domain_chain circlelytics.com                              # uses master wordlist (13.4M)
domain_chain circlelytics.com ~/wordlists/dns/seclists_5k.txt  # fast mode
```
**How it works:**
```
circlelytics.com (depth 1)
├── found: secure.circlelytics.com → fuzz again (depth 2)
├── found: api.circlelytics.com    → fuzz again (depth 2)
│
secure.circlelytics.com (depth 2)
└── found: dev.secure.circlelytics.com → fuzz again (depth 3)
```

---

## Install Dependencies
```bash
secretcrawler_install    # installs all 40+ tools
```

## Wordlists
```
~/wordlists/
├── subdomains_master.txt     ← 13.4M words (SecLists + Assetnote + Jhaddix + n0kovo + CommonSpeak2)
├── common.txt                ← directory fuzzing
├── params.txt                ← parameter fuzzing
└── dns/                      ← individual wordlists
```

## Global Commands
All scripts are globally accessible from anywhere:
```bash
secretcrawler       secretcrawler_install
endpoint_hunter     vangdu_hunt
port_hunter         domain_chain
```

## API Keys (subfinder)
```
~/.config/subfinder/provider-config.yaml
```
Configured: shodan, github, virustotal, urlscan, alienvault, whoisxmlapi

---

## Tools Used
| Category | Tools |
|---|---|
| Subdomain | subfinder, assetfinder, findomain, amass |
| Crawling | katana, hakrawler, waybackurls, gau, subjs |
| JS Secrets | mantra, jsluice, jsleak, cariddi, trufflehog, SecretFinder, LinkFinder |
| Scanning | nuclei, dalfox, sqlmap, ffuf, feroxbuster |
| Network | nmap, httpx, dnsx |
| Misc | subzy, corsy, socialhunter, gowitness, arjun, paramspider |

---

*Built for authorized bug bounty hunting only. @VangduSec*
