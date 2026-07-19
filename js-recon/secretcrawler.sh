#!/bin/bash
# SecretCrawler v2.1 - Full Bug Bounty Automation
# @VangduSec

export PATH=$PATH:/usr/local/bin:/usr/local/go/bin:/root/go/bin

TOOLS_DIR="$HOME/tools/jstool"
WORDLIST_COMMON="/usr/share/wordlists/common.txt"
NUCLEI_CREDS="$HOME/Downloads/credentials-disclosure-all.yaml"
NUCLEI_TEMPLATES="/root/nuclei-templates"
THREADS=50

# ── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${NC}"; }
found()   { echo -e "${RED}${BOLD}[FOUND]${NC} $1"; }

# ── Checkpoint System ─────────────────────────────────────────────────────────
CHECKPOINT_FILE=".checkpoint"

phase_done() { echo "$1" >> "$CHECKPOINT_FILE"; }
phase_skip() { grep -qx "$1" "$CHECKPOINT_FILE" 2>/dev/null; }
run_phase() {
    local name="$1"; shift
    if phase_skip "$name"; then
        warn "Skipping [$name] — already completed"
        return 0
    fi
    "$@"
    phase_done "$name"
}

# ── Input Parsing ─────────────────────────────────────────────────────────────
[ $# -eq 0 ] && { echo -e "${RED}Usage:${NC} $0 <ip | ip:port | domain>"; exit 1; }

RAW_TARGET="$1"
RAW_TARGET="${RAW_TARGET#http://}"; RAW_TARGET="${RAW_TARGET#https://}"; RAW_TARGET="${RAW_TARGET%/}"

PORT=""; IS_IP=false; IS_DOMAIN=false; ROOT_DOMAIN=""

if [[ "$RAW_TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+$ ]]; then
    IS_IP=true; TARGET="${RAW_TARGET%%:*}"; PORT="${RAW_TARGET##*:}"; BASE_URL="http://$TARGET:$PORT"
elif [[ "$RAW_TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IS_IP=true; TARGET="$RAW_TARGET"; BASE_URL="http://$TARGET"
else
    IS_DOMAIN=true; TARGET="$RAW_TARGET"; ROOT_DOMAIN="${TARGET#www.}"; BASE_URL="https://$TARGET"
fi

OUTDIR="${TARGET//:/_}_recon"
mkdir -p "$OUTDIR" && cd "$OUTDIR"

# ── Banner ────────────────────────────────────────────────────────────────────
clear
echo -e "${GREEN}${BOLD}"
cat << 'EOF'
  ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
  ██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
  ███████╗█████╗  ██║     ██████╔╝█████╗     ██║   
  ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║   
  ███████║███████╗╚██████╗██║  ██║███████╗   ██║   
  ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝  
   ██████╗██████╗  █████╗ ██╗    ██╗██╗     ███████╗██████╗ 
  ██╔════╝██╔══██╗██╔══██╗██║    ██║██║     ██╔════╝██╔══██╗
  ██║     ██████╔╝███████║██║ █╗ ██║██║     █████╗  ██████╔╝
  ██║     ██╔══██╗██╔══██║██║███╗██║██║     ██╔══╝  ██╔══██╗
  ╚██████╗██║  ██║██║  ██║╚███╔███╔╝███████╗███████╗██║  ██║
   ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝ ╚══╝╚══╝ ╚══════╝╚══════╝╚═╝  ╚═╝
EOF
echo -e "${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${BOLD}  v2.1  |  Full Bug Bounty Automation  |  @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${YELLOW}Target${NC}  : ${CYAN}$RAW_TARGET${NC}"
echo -e "  ${YELLOW}Mode${NC}    : $([ "$IS_IP" = true ] && echo "${RED}IP${NC}" || echo "${GREEN}Domain${NC}")"
echo -e "  ${YELLOW}Output${NC}  : ${CYAN}$(pwd)/${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""

# Resume check
if [ -f "$CHECKPOINT_FILE" ]; then
    warn "Checkpoint found — resuming from last stopped phase..."
    warn "To start fresh: rm $CHECKPOINT_FILE && secretcrawler $RAW_TARGET"
    echo ""
fi

# ── Phase 1: Subdomain Enumeration ───────────────────────────────────────────
if [ "$IS_DOMAIN" = true ]; then
    section "01. SUBDOMAIN ENUMERATION"
    if ! phase_skip "subdomain_enum"; then
        info "subfinder...";   subfinder -d "$ROOT_DOMAIN" -all -recursive -silent 2>/dev/null | anew subfinder.txt || true
        info "assetfinder..."; assetfinder --subs-only "$ROOT_DOMAIN" 2>/dev/null | anew assetfinder.txt || true
        info "findomain...";   findomain -t "$ROOT_DOMAIN" -q 2>/dev/null | anew findomain.txt || true
        info "amass (30s)..."; timeout 30 amass enum -passive -d "$ROOT_DOMAIN" -silent 2>/dev/null | anew amass.txt || true
        cat subfinder.txt assetfinder.txt findomain.txt amass.txt 2>/dev/null | sort -u > subs.txt
        phase_done "subdomain_enum"
    else
        warn "Skipping [subdomain_enum] — already completed"
    fi
    info "Total unique subdomains: $(wc -l < subs.txt)"

    section "02. PROBING LIVE HOSTS"
    if ! phase_skip "probe_hosts"; then
        cat subs.txt | httpx -silent -threads "$THREADS" | anew alive.txt || true
        phase_done "probe_hosts"
    else
        warn "Skipping [probe_hosts] — already completed"
    fi
    info "Live hosts: $(wc -l < alive.txt)"
    TARGETS_FILE="alive.txt"; SUBS_FILE="subs.txt"
else
    section "01. IP TARGET"
    echo "$BASE_URL" > alive.txt; echo "$TARGET" > subs.txt
    TARGETS_FILE="alive.txt"; SUBS_FILE="subs.txt"
    info "Target: $BASE_URL"
fi

# ── Phase 2: Tech Detection ───────────────────────────────────────────────────
section "03. TECH DETECTION"
if ! phase_skip "tech_detect"; then
    info "whatweb..."; while read -r url; do whatweb -q "$url" 2>/dev/null >> tech_whatweb.txt || true; done < "$TARGETS_FILE"
    info "httpx tech detect..."; cat "$TARGETS_FILE" | httpx -silent -tech-detect -title -status-code -web-server 2>/dev/null | tee tech_httpx.txt || true
    phase_done "tech_detect"
else
    warn "Skipping [tech_detect] — already completed"; fi

# ── Phase 3: Screenshots ──────────────────────────────────────────────────────
section "04. SCREENSHOTS"
if ! phase_skip "screenshots"; then
    mkdir -p screenshots
    info "gowitness..."; gowitness scan file -f "$TARGETS_FILE" --screenshot-path screenshots/ 2>/dev/null || true
    phase_done "screenshots"
else
    warn "Skipping [screenshots] — already completed"; fi

# ── Phase 4: URL & JS Harvesting ─────────────────────────────────────────────
section "05. URL & JS HARVESTING"
if ! phase_skip "url_harvest"; then
    info "waybackurls..."; cat "$SUBS_FILE" | waybackurls 2>/dev/null | anew wayback.txt || true
    info "gau...";         cat "$SUBS_FILE" | gau --threads 5 2>/dev/null | anew gau.txt || true
    info "katana...";      cat "$TARGETS_FILE" | katana -d 5 -jc -c 50 -silent 2>/dev/null | anew katana.txt || true
    info "hakrawler...";   cat "$TARGETS_FILE" | hakrawler -d 3 -subs 2>/dev/null | anew hakrawler.txt || true
    info "subjs...";       cat "$TARGETS_FILE" | subjs 2>/dev/null | anew subjs.txt || true
    phase_done "url_harvest"
else
    warn "Skipping [url_harvest] — already completed"; fi

section "06. FILTERING JS FILES"
if ! phase_skip "js_filter"; then
    cat wayback.txt gau.txt katana.txt hakrawler.txt subjs.txt 2>/dev/null | grep -iE "\.js(\?.*)?$" | sort -u > all_js.txt
    cat all_js.txt | httpx -silent -mc 200 | sort -u > live_js.txt
    phase_done "js_filter"
else
    warn "Skipping [js_filter] — already completed"; fi
info "Live JS files: $(wc -l < live_js.txt)"

# ── Phase 5: JS Secret Scanning ───────────────────────────────────────────────
section "07. JS SECRET SCANNING"
if ! phase_skip "js_secrets"; then
    info "mantra...";   cat live_js.txt | mantra 2>/dev/null | grep -v "Regex Error" | tee secrets_mantra.txt || true
    info "jsluice...";  cat live_js.txt | jsluice secrets 2>/dev/null | tee secrets_jsluice.txt || true
    info "jsleak...";   cat live_js.txt | jsleak -s -l -k 2>/dev/null | tee secrets_jsleak.txt || true
    info "cariddi...";  cat live_js.txt | cariddi -s -e -err -info 2>/dev/null | tee secrets_cariddi.txt || true
    info "trufflehog..."; trufflehog filesystem --directory=. --only-verified 2>/dev/null | tee secrets_trufflehog.txt || true
    if [ -f "$NUCLEI_CREDS" ]; then
        cat live_js.txt | nuclei -t "$NUCLEI_CREDS" -c 30 -silent 2>/dev/null | tee secrets_nuclei.txt || true
    else
        cat live_js.txt | nuclei -tags exposure,token,secret,api -c 30 -silent 2>/dev/null | tee secrets_nuclei.txt || true
    fi
    mkdir -p py_out
    info "SecretFinder..."; while IFS= read -r url; do python3 "$TOOLS_DIR/SecretFinder/SecretFinder.py" -i "$url" -o cli 2>/dev/null >> py_out/secretfinder.txt || true; done < live_js.txt
    info "LinkFinder...";   while IFS= read -r url; do python3 "$TOOLS_DIR/LinkFinder/linkfinder.py" -i "$url" -o cli 2>/dev/null >> py_out/linkfinder.txt || true; done < live_js.txt
    info "lazyegg...";      while IFS= read -r url; do python3 "$TOOLS_DIR/lazyegg/lazyegg.py" "$url" 2>/dev/null >> py_out/lazyegg.txt || true; done < live_js.txt
    info "Downloading JS for offline analysis..."
    mkdir -p js_files
    wget -q -i live_js.txt -P js_files/ --timeout=10 --tries=2 2>/dev/null || true
    grep -r -iE "aws_access_key|api_key|jwt|slack_token|firebase|password|secret|token|private_key|client_secret|authorization|bearer" js_files/ 2>/dev/null | tee secrets_grep.txt || true
    phase_done "js_secrets"
else
    warn "Skipping [js_secrets] — already completed"; fi

# ── Phase 6: Subdomain Takeover ───────────────────────────────────────────────
section "08. SUBDOMAIN TAKEOVER"
if ! phase_skip "takeover"; then
    info "subzy..."; subzy run --targets "$SUBS_FILE" --hide-fails 2>/dev/null | tee takeover_subzy.txt || true
    info "nuclei takeover..."; cat "$SUBS_FILE" | nuclei -t "$NUCLEI_TEMPLATES/http/takeovers/" -c 30 -silent 2>/dev/null | tee takeover_nuclei.txt || true
    phase_done "takeover"
else
    warn "Skipping [takeover] — already completed"; fi

# ── Phase 7: CORS ─────────────────────────────────────────────────────────────
section "09. CORS MISCONFIGURATION"
if ! phase_skip "cors"; then
    info "corsy..."; python3 "$TOOLS_DIR/corsy/corsy.py" -i "$TARGETS_FILE" -t 10 2>/dev/null | tee cors_corsy.txt || true
    info "CORStest..."; while read -r url; do python3 "$TOOLS_DIR/CORStest/corstest.py" "$url" 2>/dev/null >> cors_corstest.txt || true; done < "$TARGETS_FILE"
    phase_done "cors"
else
    warn "Skipping [cors] — already completed"; fi

# ── Phase 8: Open Redirect ────────────────────────────────────────────────────
section "10. OPEN REDIRECT"
if ! phase_skip "open_redirect"; then
    cat wayback.txt gau.txt katana.txt 2>/dev/null | grep "=" | sort -u > all_params_urls.txt
    info "openredirex..."; cat all_params_urls.txt | python3 "$TOOLS_DIR/OpenRedireX/openredirex.py" -p 2>/dev/null | tee openredirect_results.txt || true
    phase_done "open_redirect"
else
    warn "Skipping [open_redirect] — already completed"; fi

# ── Phase 9: XSS ──────────────────────────────────────────────────────────────
section "11. XSS SCANNING"
if ! phase_skip "xss"; then
    [ -f all_params_urls.txt ] || cat wayback.txt gau.txt katana.txt 2>/dev/null | grep "=" | sort -u > all_params_urls.txt
    info "dalfox..."; cat all_params_urls.txt | dalfox pipe --silence --no-spinner 2>/dev/null | tee xss_dalfox.txt || true
    info "XSStrike..."; while read -r url; do python3 "$TOOLS_DIR/XSStrike/xsstrike.py" -u "$url" --crawl 2>/dev/null >> xss_xsstrike.txt || true; done < "$TARGETS_FILE"
    phase_done "xss"
else
    warn "Skipping [xss] — already completed"; fi

# ── Phase 10: SQLi ────────────────────────────────────────────────────────────
section "12. SQL INJECTION"
if ! phase_skip "sqli"; then
    info "nuclei sqli..."; cat all_params_urls.txt | nuclei -t "$NUCLEI_TEMPLATES/http/vulnerabilities/" -tags sqli -c 20 -silent 2>/dev/null | tee sqli_nuclei.txt || true
    info "sqlmap..."; head -20 all_params_urls.txt | while read -r url; do python3 "$TOOLS_DIR/sqlmap/sqlmap.py" -u "$url" --batch --level=2 --risk=2 --output-dir=sqli_sqlmap/ -q 2>/dev/null || true; done
    phase_done "sqli"
else
    warn "Skipping [sqli] — already completed"; fi

# ── Phase 11: SSRF ────────────────────────────────────────────────────────────
section "13. SSRF"
if ! phase_skip "ssrf"; then
    info "nuclei ssrf..."; cat all_params_urls.txt | nuclei -t "$NUCLEI_TEMPLATES/http/vulnerabilities/" -tags ssrf -c 20 -silent 2>/dev/null | tee ssrf_nuclei.txt || true
    phase_done "ssrf"
else
    warn "Skipping [ssrf] — already completed"; fi

# ── Phase 12: LFI ─────────────────────────────────────────────────────────────
section "14. LFI"
if ! phase_skip "lfi"; then
    info "nuclei lfi..."; cat all_params_urls.txt | nuclei -t "$NUCLEI_TEMPLATES/http/vulnerabilities/" -tags lfi -c 20 -silent 2>/dev/null | tee lfi_nuclei.txt || true
    phase_done "lfi"
else
    warn "Skipping [lfi] — already completed"; fi

# ── Phase 13: Parameter Discovery ────────────────────────────────────────────
section "15. PARAMETER DISCOVERY"
if ! phase_skip "params"; then
    info "paramspider..."; while read -r url; do domain=$(echo "$url" | sed 's|https\?://||;s|/.*||'); python3 "$TOOLS_DIR/ParamSpider/paramspider/main.py" -d "$domain" 2>/dev/null >> params_paramspider.txt || true; done < "$TARGETS_FILE"
    info "arjun..."; while read -r url; do arjun -u "$url" -oT params_arjun.txt -q 2>/dev/null || true; done < "$TARGETS_FILE"
    phase_done "params"
else
    warn "Skipping [params] — already completed"; fi

# ── Phase 14: Directory Fuzzing ───────────────────────────────────────────────
section "16. DIRECTORY FUZZING"
if ! phase_skip "fuzzing"; then
    [ -f "$WORDLIST_COMMON" ] || wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt -O "$WORDLIST_COMMON"
    info "ffuf..."; while read -r url; do safe=$(echo "$url" | sed 's|https\?://||;s|[/:]|_|g'); ffuf -u "${url}/FUZZ" -w "$WORDLIST_COMMON" -mc 200,201,301,302,403 -t 50 -s -o "fuzz_${safe}.json" -of json 2>/dev/null || true; done < "$TARGETS_FILE"
    phase_done "fuzzing"
else
    warn "Skipping [fuzzing] — already completed"; fi

# ── Phase 15: 403 Bypass ──────────────────────────────────────────────────────
section "17. 403 BYPASS"
if ! phase_skip "bypass403"; then
    info "nomore403..."; while read -r url; do nomore403 -u "$url" 2>/dev/null >> bypass403_results.txt || true; done < "$TARGETS_FILE"
    info "bypass-403..."; while read -r url; do bash "$TOOLS_DIR/bypass-403/bypass-403.sh" "$url" 2>/dev/null >> bypass403_results.txt || true; done < "$TARGETS_FILE"
    phase_done "bypass403"
else
    warn "Skipping [bypass403] — already completed"; fi

# ── Phase 16: JWT Analysis ────────────────────────────────────────────────────
section "18. JWT ANALYSIS"
if ! phase_skip "jwt"; then
    info "Extracting JWTs..."
    grep -r -oE "eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+" js_files/ 2>/dev/null | sort -u > jwt_found.txt || true
    if [ -s jwt_found.txt ]; then
        found "JWTs found: $(wc -l < jwt_found.txt)"
        while IFS= read -r jwt; do python3 "$TOOLS_DIR/jwt_tool/jwt_tool.py" "$jwt" -T 2>/dev/null >> jwt_analysis.txt || true; done < jwt_found.txt
    else
        info "No JWTs found."; fi
    phase_done "jwt"
else
    warn "Skipping [jwt] — already completed"; fi

# ── Phase 17: S3 / Cloud Buckets ─────────────────────────────────────────────
section "19. S3 / CLOUD BUCKET ENUM"
if ! phase_skip "s3"; then
    if [ -n "$ROOT_DOMAIN" ]; then
        info "cloud_enum..."; python3 "$TOOLS_DIR/cloud_enum/cloud_enum.py" -k "$ROOT_DOMAIN" --disable-azure --disable-gcp 2>/dev/null | tee s3_cloud_enum.txt || true
        info "s3scanner..."; s3scanner scan --bucket "$ROOT_DOMAIN" 2>/dev/null | tee s3_scanner.txt || true
    else
        warn "Skipping cloud enum (IP target)"; fi
    phase_done "s3"
else
    warn "Skipping [s3] — already completed"; fi

# ── Phase 18: Broken Link Hijacking ──────────────────────────────────────────
section "20. BROKEN LINK HIJACKING"
if ! phase_skip "broken_links"; then
    info "socialhunter..."; cat "$TARGETS_FILE" | socialhunter 2>/dev/null | tee broken_links.txt || true
    phase_done "broken_links"
else
    warn "Skipping [broken_links] — already completed"; fi

# ── Phase 19: Full Nuclei Scan ────────────────────────────────────────────────
section "21. FULL NUCLEI SCAN"
if ! phase_skip "nuclei_full"; then
    info "nuclei (critical/high/medium)..."
    cat "$TARGETS_FILE" | nuclei -severity critical,high,medium -c 50 -silent -o nuclei_full.txt 2>/dev/null || true
    phase_done "nuclei_full"
else
    warn "Skipping [nuclei_full] — already completed"; fi

# ── Summary ───────────────────────────────────────────────────────────────────
section "SCAN COMPLETE - SUMMARY"
echo ""
echo -e "  ${CYAN}${BOLD}Output: $(pwd)/${NC}"
echo ""

for f in subs.txt alive.txt live_js.txt \
          secrets_mantra.txt secrets_jsluice.txt secrets_jsleak.txt \
          secrets_nuclei.txt secrets_grep.txt secrets_trufflehog.txt \
          py_out/secretfinder.txt py_out/linkfinder.txt \
          takeover_subzy.txt takeover_nuclei.txt \
          cors_corsy.txt cors_corstest.txt \
          openredirect_results.txt xss_dalfox.txt \
          sqli_nuclei.txt ssrf_nuclei.txt lfi_nuclei.txt \
          jwt_found.txt s3_cloud_enum.txt \
          broken_links.txt nuclei_full.txt bypass403_results.txt; do
    if [ -f "$f" ] && [ -s "$f" ]; then
        count=$(wc -l < "$f")
        [ "$count" -gt 0 ] && printf "  ${GREEN}%-42s${NC} ${BOLD}%s lines${NC}\n" "$f" "$count"
    fi
done

echo ""
echo -e "  ${GREEN}${BOLD}Happy Hunting! - @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
