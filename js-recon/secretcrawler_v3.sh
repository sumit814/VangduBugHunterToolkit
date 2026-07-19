#!/bin/bash
# SecretCrawler v3.0 — Full Bug Bounty Automation, JS-recon focused
# @VangduSec
#
# v3 changes over v2.1 (all 18 review items):
#   correctness : DRY run_phase, param dedup (uro/gf), alive-filter before testing,
#                 robust JWT extraction, domain-deduped paramspider, portable paths
#   efficiency  : parallel independent phases, JS content-hash dedup, rate limits
#   JS-recon    : source-map unpacking, JS endpoint mining -> probe -> fuzz,
#                 DOM XSS sink analysis, inline/dynamic JS, API-key validation
#   scope/safety: scope include/exclude filter, blind XSS/OOB, aggregated secret report

set -o pipefail

# ── PATH (portable: go bins, pipx/local bins) ────────────────────────────────
export PATH="$PATH:/usr/local/bin:/usr/local/go/bin:$HOME/go/bin:/root/go/bin:$HOME/.local/bin"

# absolute dir of this script (capture BEFORE any cd) — locates helpers
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ── Config (override via env) ────────────────────────────────────────────────
TOOLS_DIR="${TOOLS_DIR:-$HOME/tools/jstool}"
THREADS="${THREADS:-50}"
RATELIMIT="${RATELIMIT:-150}"          # nuclei/httpx requests/sec cap
CRAWL_DEPTH="${CRAWL_DEPTH:-3}"
SCOPE_REGEX="${SCOPE:-}"               # e.g. SCOPE='example\.com' to stay in-scope
EXCLUDE_REGEX="${EXCLUDE:-}"           # drop matching hosts
BLIND_XSS="${BLIND_XSS:-}"             # dalfox blind callback, e.g. https://xss.ht/xxxx
PARALLEL="${PARALLEL:-1}"              # run independent phases concurrently
JWT_FORGE="${JWT_FORGE:-$HOME/VangduScripts/PortswiggerScripts/JWT/jwt-forge}"

WORDLIST_COMMON="${WORDLIST_COMMON:-$HOME/.local/share/seclists-common.txt}"
NUCLEI_TEMPLATES="${NUCLEI_TEMPLATES:-$HOME/nuclei-templates}"
[ -d "$NUCLEI_TEMPLATES" ] || NUCLEI_TEMPLATES="/root/nuclei-templates"
NUCLEI_CREDS="${NUCLEI_CREDS:-$HOME/Downloads/credentials-disclosure-all.yaml}"

# ── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${NC}"; }
found()   { echo -e "${RED}${BOLD}[FOUND]${NC} $1"; }
have()    { command -v "$1" >/dev/null 2>&1; }

# ── Checkpoint / phase runner (now actually used everywhere) ──────────────────
CHECKPOINT_FILE=".checkpoint"
phase_done() { echo "$1" >> "$CHECKPOINT_FILE"; }
phase_skip() { grep -qx "$1" "$CHECKPOINT_FILE" 2>/dev/null; }
run_phase() {                      # run_phase <id> <function>
    local name="$1"; shift
    if phase_skip "$name"; then warn "Skipping [$name] — already done"; return 0; fi
    "$@"; phase_done "$name"
}

# ── scope filter: keep only in-scope, drop excluded ──────────────────────────
scope_filter() {                   # reads stdin -> stdout
    if [ -n "$SCOPE_REGEX" ]; then grep -Ei "$SCOPE_REGEX"; else cat; fi \
      | { if [ -n "$EXCLUDE_REGEX" ]; then grep -Eiv "$EXCLUDE_REGEX"; else cat; fi; }
}

# ── Input Parsing ─────────────────────────────────────────────────────────────
[ $# -eq 0 ] && { echo -e "${RED}Usage:${NC} $0 <ip | ip:port | domain>   (SCOPE='regex' optional)"; exit 1; }
RAW_TARGET="$1"
RAW_TARGET="${RAW_TARGET#http://}"; RAW_TARGET="${RAW_TARGET#https://}"; RAW_TARGET="${RAW_TARGET%/}"
PORT=""; IS_IP=false; IS_DOMAIN=false; ROOT_DOMAIN=""
if [[ "$RAW_TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+$ ]]; then
    IS_IP=true; TARGET="${RAW_TARGET%%:*}"; PORT="${RAW_TARGET##*:}"; BASE_URL="http://$TARGET:$PORT"
elif [[ "$RAW_TARGET" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IS_IP=true; TARGET="$RAW_TARGET"; BASE_URL="http://$TARGET"
else
    IS_DOMAIN=true; TARGET="$RAW_TARGET"; ROOT_DOMAIN="${TARGET#www.}"; BASE_URL="https://$TARGET"
    [ -z "$SCOPE_REGEX" ] && SCOPE_REGEX="$(echo "$ROOT_DOMAIN" | sed 's/\./\\./g')"
fi
OUTDIR="${TARGET//:/_}_recon"; mkdir -p "$OUTDIR" && cd "$OUTDIR" || exit 1

# ── Banner ────────────────────────────────────────────────────────────────────
clear; echo -e "${GREEN}${BOLD}"
cat << 'EOF'
  ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
  ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║
  ███████║███████╗╚██████╗██║  ██║███████╗   ██║   CRAWLER v3
EOF
echo -e "${NC}"
echo -e "  ${BOLD}v3.0 | JS-recon focused | @VangduSec${NC}"
echo -e "  ${YELLOW}Target${NC} : ${CYAN}$RAW_TARGET${NC}   ${YELLOW}Scope${NC} : ${CYAN}${SCOPE_REGEX:-<any>}${NC}"
echo -e "  ${YELLOW}Output${NC} : ${CYAN}$(pwd)/${NC}"
[ -f "$CHECKPOINT_FILE" ] && warn "Resuming from checkpoint (rm $CHECKPOINT_FILE to restart)"
echo ""

# ═══════════════════════════════════════════════════════════════════════════════
#  PHASE 01 — SUBDOMAINS + LIVE HOSTS
# ═══════════════════════════════════════════════════════════════════════════════
p_subs() {
    section "01. SUBDOMAIN ENUMERATION"
    have subfinder   && { info "subfinder";   subfinder -d "$ROOT_DOMAIN" -all -recursive -silent 2>/dev/null | anew -q subfinder.txt; }
    have assetfinder && { info "assetfinder"; assetfinder --subs-only "$ROOT_DOMAIN" 2>/dev/null | anew -q assetfinder.txt; }
    have findomain   && { info "findomain";   findomain -t "$ROOT_DOMAIN" -q 2>/dev/null | anew -q findomain.txt; }
    have amass       && { info "amass (30s)"; timeout 30 amass enum -passive -d "$ROOT_DOMAIN" -silent 2>/dev/null | anew -q amass.txt; }
    cat subfinder.txt assetfinder.txt findomain.txt amass.txt 2>/dev/null | scope_filter | sort -u > subs.txt
    # ── DNS permutations (finds hosts passive sources miss) ──
    : > subs_perms.txt
    nsub=$(wc -l < subs.txt 2>/dev/null)
    if [ "${nsub:-0}" -gt 0 ] && [ "${nsub:-0}" -le 400 ]; then
        info "DNS permutations (dnsgen/alterx)"
        { have dnsgen && dnsgen subs.txt 2>/dev/null; have alterx && alterx -l subs.txt -silent 2>/dev/null; } \
          | sort -u | head -200000 > subs_perms.txt
    elif [ "${nsub:-0}" -gt 400 ]; then
        warn "skipping permutations (${nsub} subs — too many, would explode)"
    fi
    cat subs.txt subs_perms.txt 2>/dev/null | sort -u > subs_all.txt
    if have dnsx; then dnsx -l subs_all.txt -silent 2>/dev/null | scope_filter | sort -u > subs_resolved.txt; else cp subs.txt subs_resolved.txt; fi
    [ -s subs_resolved.txt ] || cp subs.txt subs_resolved.txt
    info "in-scope subdomains: $(wc -l < subs.txt) (+perms resolved: $(wc -l < subs_resolved.txt))"
}
p_probe() {
    section "02. PROBING LIVE HOSTS"
    cat subs_resolved.txt | httpx -silent -threads "$THREADS" -rl "$RATELIMIT" 2>/dev/null | scope_filter | anew -q alive.txt
    info "live hosts: $(wc -l < alive.txt 2>/dev/null)"
}
if [ "$IS_DOMAIN" = true ]; then
    run_phase subdomain_enum p_subs
    run_phase probe_hosts    p_probe
    SUBS_FILE="subs.txt"
else
    section "01. IP TARGET"; echo "$BASE_URL" > alive.txt; echo "$TARGET" > subs.txt; SUBS_FILE="subs.txt"
    info "target: $BASE_URL"
fi
TARGETS_FILE="alive.txt"
[ -s "$TARGETS_FILE" ] || { warn "no live hosts; exiting"; exit 1; }

# ═══════════════════════════════════════════════════════════════════════════════
#  TECH + SCREENSHOTS
# ═══════════════════════════════════════════════════════════════════════════════
p_tech() {
    section "03. TECH DETECTION"
    cat "$TARGETS_FILE" | httpx -silent -tech-detect -title -status-code -web-server -rl "$RATELIMIT" 2>/dev/null > tech_httpx.txt
    have whatweb && { while read -r u; do whatweb -q "$u" 2>/dev/null; done < "$TARGETS_FILE" >> tech_whatweb.txt; }
}
p_shots() { section "04. SCREENSHOTS"; mkdir -p screenshots; have gowitness && gowitness scan file -f "$TARGETS_FILE" --screenshot-path screenshots/ 2>/dev/null; }

# ═══════════════════════════════════════════════════════════════════════════════
#  URL / JS HARVEST
# ═══════════════════════════════════════════════════════════════════════════════
p_harvest() {
    section "05. URL & JS HARVESTING"
    have waybackurls && { info "waybackurls"; cat "$SUBS_FILE" | waybackurls 2>/dev/null | anew -q wayback.txt; }
    have gau         && { info "gau";         cat "$SUBS_FILE" | gau --threads 5 2>/dev/null | anew -q gau.txt; }
    have katana      && { info "katana(+jc)"; cat "$TARGETS_FILE" | katana -d "$CRAWL_DEPTH" -jc -kf all -c 50 -silent 2>/dev/null | anew -q katana.txt; }
    have hakrawler   && { info "hakrawler";   cat "$TARGETS_FILE" | hakrawler -d "$CRAWL_DEPTH" -subs 2>/dev/null | anew -q hakrawler.txt; }
    cat wayback.txt gau.txt katana.txt hakrawler.txt 2>/dev/null | scope_filter | sort -u > all_urls.txt
    info "URLs harvested: $(wc -l < all_urls.txt 2>/dev/null)"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  ★★★  JS RECON  (the money phase)  ★★★
# ═══════════════════════════════════════════════════════════════════════════════
p_jsrecon() {
    section "06. ★ JS RECON (deep) ★"
    mkdir -p js_files js_src py_out

    info "collecting JS URLs from all sources"
    grep -iE "\.js(\?|$|#)" all_urls.txt 2>/dev/null > js_urls_raw.txt || true
    have subjs && cat "$TARGETS_FILE" | subjs 2>/dev/null >> js_urls_raw.txt
    have getJS && getJS --input "$TARGETS_FILE" --complete --resolve 2>/dev/null >> js_urls_raw.txt
    sort -u js_urls_raw.txt | scope_filter > js_urls.txt
    cat js_urls.txt | httpx -silent -mc 200 -rl "$RATELIMIT" 2>/dev/null | sort -u > live_js.txt
    info "live JS files: $(wc -l < live_js.txt 2>/dev/null)"
    [ -s live_js.txt ] || { warn "no live JS"; return 0; }

    # ★ DEEP JS ENGINE: webpack chunk enum + inline sourcemaps + secret/endpoint/DOM ★
    DEEP="$SCRIPT_DIR/jsrecon_deep.py"
    if [ -f "$DEEP" ]; then
        info "deep engine: webpack chunks + inline sourcemaps + secrets"
        mkdir -p deep
        python3 "$DEEP" --js-list live_js.txt --outdir deep --scope "$SCOPE_REGEX" --insecure 2>/dev/null
        # fold discovered lazy chunks back into the live JS set (they get scanned too)
        [ -s deep/discovered_chunks.txt ] && cat deep/discovered_chunks.txt | httpx -silent -mc 200 -rl "$RATELIMIT" 2>/dev/null | anew -q live_js.txt
        info "after chunk enum, live JS: $(wc -l < live_js.txt 2>/dev/null)"
    fi

    info "downloading + de-duplicating by content hash"
    wget -q -i live_js.txt -P js_files/ --timeout=10 --tries=2 2>/dev/null || true
    declare -A seen; mkdir -p js_uniq
    for f in js_files/*; do
        [ -f "$f" ] || continue
        h=$(sha1sum "$f" | cut -d' ' -f1)
        [ -n "${seen[$h]}" ] && continue
        seen[$h]=1; cp "$f" "js_uniq/$(basename "$f" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-50)_${h:0:8}.js"
    done
    info "unique JS bundles: $(ls js_uniq 2>/dev/null | wc -l)"

    # ★ SOURCE MAP UNPACKING ★
    if have sourcemapper; then
        info "hunting + unpacking source maps (.js.map)"
        # candidate maps = deep-engine discoveries (comment/inline/probe) + naive .map
        { [ -f deep/sourcemaps.txt ] && cat deep/sourcemaps.txt; \
          sed 's/$/\.map/' live_js.txt; } 2>/dev/null | sort -u > map_candidates.txt
        while IFS= read -r cand; do
            [ -n "$cand" ] || continue
            code=$(curl -sk -o /dev/null -w '%{http_code}' -m 8 "$cand" 2>/dev/null)
            if [ "$code" = "200" ]; then
                safe=$(echo "$cand" | sed 's|https\?://||;s|[/:?&=]|_|g' | cut -c1-70)
                sourcemapper -url "$cand" -output "js_src/$safe" >/dev/null 2>&1 \
                  && found "source map: $cand -> js_src/$safe"
            fi
        done < map_candidates.txt
    fi
    # inline-map sources recovered by the deep engine also feed source scanning
    [ -d deep/inline_sources ] && cp -r deep/inline_sources js_src/_inline 2>/dev/null || true
    SRC_DIRS="js_uniq"; [ -n "$(ls -A js_src 2>/dev/null)" ] && SRC_DIRS="js_uniq js_src"

    # SECRET SCANNING
    section "07. SECRET SCANNING"
    have mantra     && { info "mantra";  cat live_js.txt | mantra 2>/dev/null | grep -v "Regex Error" > secrets_mantra.txt; }
    # jsluice reads LOCAL FILE paths from stdin (not URLs) -> feed downloaded/unpacked files
    have jsluice    && { info "jsluice"; find $SRC_DIRS -type f 2>/dev/null | jsluice secrets 2>/dev/null > secrets_jsluice.txt; }
    have trufflehog && { info "trufflehog verified"; trufflehog filesystem $SRC_DIRS --only-verified 2>/dev/null > secrets_trufflehog_verified.txt;
                         info "trufflehog all";      trufflehog filesystem $SRC_DIRS 2>/dev/null > secrets_trufflehog_all.txt; }
    if have nuclei; then info "nuclei exposures"
        if [ -f "$NUCLEI_CREDS" ]; then cat live_js.txt | nuclei -t "$NUCLEI_CREDS" -c 30 -rl "$RATELIMIT" -silent 2>/dev/null > secrets_nuclei.txt
        else cat live_js.txt | nuclei -tags exposure,token,secret,api -c 30 -rl "$RATELIMIT" -silent 2>/dev/null > secrets_nuclei.txt; fi
    fi
    [ -f "$TOOLS_DIR/SecretFinder/SecretFinder.py" ] && { info "SecretFinder"; while IFS= read -r u; do python3 "$TOOLS_DIR/SecretFinder/SecretFinder.py" -i "$u" -o cli 2>/dev/null; done < live_js.txt > py_out/secretfinder.txt; }
    info "regex sweep over source"
    grep -rhInoE "(AKIA[0-9A-Z]{16}|api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|xox[baprs]-[0-9A-Za-z-]+|gh[pousr]_[0-9A-Za-z]{36}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{24}|-----BEGIN [A-Z ]*PRIVATE KEY-----|firebaseio\.com)" $SRC_DIRS 2>/dev/null | sort -u > secrets_regex.txt || true

    # ENDPOINT MINING -> probe
    section "08. JS ENDPOINT MINING"
    have jsluice && find $SRC_DIRS -type f 2>/dev/null | jsluice urls 2>/dev/null | grep -oE 'https?://[^" ]+|/[A-Za-z0-9_./?=&%-]+' >> endpoints_raw.txt
    have xnLinkFinder && { info "xnLinkFinder"; xnLinkFinder -i js_uniq -o endpoints_xnl.txt >/dev/null 2>&1; cat endpoints_xnl.txt 2>/dev/null >> endpoints_raw.txt; }
    [ -f "$TOOLS_DIR/LinkFinder/linkfinder.py" ] && { while IFS= read -r u; do python3 "$TOOLS_DIR/LinkFinder/linkfinder.py" -i "$u" -o cli 2>/dev/null; done < live_js.txt >> endpoints_raw.txt; }
    [ -f deep/endpoints.txt ] && cat deep/endpoints.txt >> endpoints_raw.txt
    grep -oE "(/[A-Za-z0-9_./?=&%-]+|https?://[A-Za-z0-9_./?=&%-]+)" endpoints_raw.txt 2>/dev/null | sort -u > endpoints.txt
    awk -v b="$BASE_URL" '/^\//{print b $0} /^http/{print}' endpoints.txt 2>/dev/null | sort -u > endpoints_full.txt
    if have httpx && [ -s endpoints_full.txt ]; then
        cat endpoints_full.txt | scope_filter | httpx -silent -mc 200,201,204,301,302,401,403,405 -rl "$RATELIMIT" 2>/dev/null | sort -u > endpoints_live.txt
        info "live JS-mined endpoints: $(wc -l < endpoints_live.txt 2>/dev/null)"
    fi

    # DOM XSS SINKS
    section "09. DOM XSS SINK ANALYSIS"
    grep -rhInoE "(innerHTML|outerHTML|document\.write|insertAdjacentHTML|eval\(|Function\(|location\.(href|hash|search)|document\.(URL|documentURI)|postMessage|dangerouslySetInnerHTML)" $SRC_DIRS 2>/dev/null | sort -u > dom_sinks.txt || true
    info "DOM sink hits: $(wc -l < dom_sinks.txt 2>/dev/null)"

    # API KEY VALIDATION (safe, read-only, ONE check per key — keyhacks-style)
    section "10. API KEY VALIDATION"
    : > keys_validated.txt
    for gk in $(grep -rhoE "AIza[0-9A-Za-z_-]{35}" $SRC_DIRS 2>/dev/null | sort -u); do
        r=$(curl -sk -m 8 "https://maps.googleapis.com/maps/api/staticmap?center=0,0&zoom=1&size=1x1&key=$gk" -o /dev/null -w '%{http_code}')
        [ "$r" = "200" ] && { found "VALID Google Maps key: $gk"; echo "google_maps VALID $gk" >> keys_validated.txt; }
    done
    for mb in $(grep -rhoE "(sk|pk|tk)\.eyJ[0-9A-Za-z._-]{20,}" $SRC_DIRS 2>/dev/null | sort -u); do
        r=$(curl -sk -m 8 "https://api.mapbox.com/tokens/v2?access_token=$mb" -o /dev/null -w '%{http_code}')
        [ "$r" = "200" ] && { found "VALID Mapbox token: $mb"; echo "mapbox VALID $mb" >> keys_validated.txt; }
    done
    for gh in $(grep -rhoE "gh[pousr]_[0-9A-Za-z]{36}" $SRC_DIRS 2>/dev/null | sort -u); do
        r=$(curl -sk -m 8 -H "Authorization: token $gh" https://api.github.com/user -o /dev/null -w '%{http_code}')
        [ "$r" = "200" ] && { found "VALID GitHub token: $gh"; echo "github VALID $gh" >> keys_validated.txt; }
    done
    for sl in $(grep -rhoE "xox[baprs]-[0-9A-Za-z-]{10,72}" $SRC_DIRS 2>/dev/null | sort -u); do
        curl -sk -m 8 "https://slack.com/api/auth.test?token=$sl" 2>/dev/null | grep -q '"ok":true' \
          && { found "VALID Slack token: $sl"; echo "slack VALID $sl" >> keys_validated.txt; }
    done
    for sg in $(grep -rhoE "SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}" $SRC_DIRS 2>/dev/null | sort -u); do
        r=$(curl -sk -m 8 -H "Authorization: Bearer $sg" https://api.sendgrid.com/v3/scopes -o /dev/null -w '%{http_code}')
        [ "$r" = "200" ] && { found "VALID SendGrid key: $sg"; echo "sendgrid VALID $sg" >> keys_validated.txt; }
    done
    for st in $(grep -rhoE "sk_live_[0-9a-zA-Z]{24}" $SRC_DIRS 2>/dev/null | sort -u); do
        r=$(curl -sk -m 8 https://api.stripe.com/v1/balance -u "$st:" -o /dev/null -w '%{http_code}')
        [ "$r" = "200" ] && { found "VALID Stripe live key: $st"; echo "stripe VALID $st" >> keys_validated.txt; }
    done

    # JWTs -> jwt-forge / jwt_tool
    section "11. JWT EXTRACTION + ANALYSIS"
    grep -rhoE "eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*" $SRC_DIRS all_urls.txt 2>/dev/null | sort -u > jwt_found.txt || true
    if [ -s jwt_found.txt ]; then
        found "JWTs found: $(wc -l < jwt_found.txt)"
        JF="$(pwd)/jwt_found.txt"; JA="$(pwd)/jwt_analysis.txt"
        if [ -d "$JWT_FORGE" ]; then
            ( cd "$JWT_FORGE" && while IFS= read -r j; do echo "== $j"; python3 -m jwt_forge decode "$j" 2>/dev/null; done < "$JF" ) > "$JA" 2>/dev/null
        elif [ -f "$TOOLS_DIR/jwt_tool/jwt_tool.py" ]; then
            while IFS= read -r j; do python3 "$TOOLS_DIR/jwt_tool/jwt_tool.py" "$j" -T 2>/dev/null; done < "$JF" > "$JA"
        fi
    else info "no JWTs found"; fi

    # AGGREGATE secrets
    section "12. AGGREGATED SECRET REPORT"
    # include deep-engine structured findings (highest signal, already deduped)
    [ -f deep/secrets.jsonl ] && python3 -c "import json,sys
for l in open('deep/secrets.jsonl'):
    d=json.loads(l); print(f\"[{d['severity'].upper()}] {d['type']} {d['confidence']} :: {d['match']} ({d['source']})\")" 2>/dev/null > secrets_deep.txt
    cat secrets_deep.txt secrets_mantra.txt secrets_jsluice.txt secrets_nuclei.txt secrets_regex.txt \
        secrets_trufflehog_verified.txt secrets_trufflehog_all.txt py_out/secretfinder.txt 2>/dev/null \
        | sed 's/\x1b\[[0-9;]*m//g' \
        | grep -aiE "key|secret|token|password|bearer|firebase|aws|AKIA|AIza|-----BEGIN|CRITICAL|HIGH" \
        | sort -u > secrets_ALL.txt || true
    info "aggregated unique secret lines: $(wc -l < secrets_ALL.txt 2>/dev/null)"
}

# ═══════════════════════════════════════════════════════════════════════════════
#  PARAM PIPELINE (uro/gf dedup -> alive -> categorised)
# ═══════════════════════════════════════════════════════════════════════════════
p_params() {
    section "13. PARAMETER PIPELINE"
    grep "=" all_urls.txt 2>/dev/null | grep -iEv "\.(png|jpg|jpeg|gif|svg|css|woff2?|ico)(\?|$)" > params_dirty.txt
    if have uro; then uro -i params_dirty.txt 2>/dev/null > params.txt; else sort -u params_dirty.txt > params.txt; fi
    if have httpx; then cat params.txt | httpx -silent -mc 200,301,302,401,403 -rl "$RATELIMIT" 2>/dev/null | sort -u > params_live.txt; else cp params.txt params_live.txt; fi
    info "deduped live param-URLs: $(wc -l < params_live.txt 2>/dev/null)"
    if have gf; then for c in xss sqli ssrf lfi redirect ssti idor; do gf "$c" < params_live.txt 2>/dev/null | sort -u > "gf_${c}.txt"; done; fi
    if [ -f "$TOOLS_DIR/ParamSpider/paramspider/main.py" ]; then
        awk -F/ '{print $3}' "$TARGETS_FILE" | sort -u | while read -r d; do python3 "$TOOLS_DIR/ParamSpider/paramspider/main.py" -d "$d" 2>/dev/null; done >> params_paramspider.txt
    fi
    have arjun && arjun -i "$TARGETS_FILE" -oT params_arjun.txt -q 2>/dev/null
}

# ═══════════════════════════════════════════════════════════════════════════════
#  VULN TESTING
# ═══════════════════════════════════════════════════════════════════════════════
p_xss() {
    section "14. XSS"; local src="gf_xss.txt"; [ -s "$src" ] || src="params_live.txt"
    have dalfox || return 0
    if [ -n "$BLIND_XSS" ]; then cat "$src" | dalfox pipe -b "$BLIND_XSS" --silence --no-spinner 2>/dev/null > xss_dalfox.txt
    else cat "$src" | dalfox pipe --silence --no-spinner 2>/dev/null > xss_dalfox.txt; fi
}
p_dast() { section "15. NUCLEI DAST"; have nuclei && cat params_live.txt | nuclei -dast -rl "$RATELIMIT" -c 30 -silent -o nuclei_dast.txt 2>/dev/null; }
p_sqli() {
    section "16. SQLi (targeted)"; local src="gf_sqli.txt"; [ -s "$src" ] || src="params_live.txt"
    [ -f "$TOOLS_DIR/sqlmap/sqlmap.py" ] && head -25 "$src" | while read -r u; do python3 "$TOOLS_DIR/sqlmap/sqlmap.py" -u "$u" --batch --level=2 --risk=2 --output-dir=sqli_sqlmap/ -q 2>/dev/null; done
}
p_takeover() {
    section "17. SUBDOMAIN TAKEOVER"
    have subzy  && subzy run --targets "$SUBS_FILE" --hide-fails 2>/dev/null > takeover_subzy.txt
    have nuclei && [ -d "$NUCLEI_TEMPLATES/http/takeovers/" ] && cat "$SUBS_FILE" | nuclei -t "$NUCLEI_TEMPLATES/http/takeovers/" -c 30 -rl "$RATELIMIT" -silent 2>/dev/null > takeover_nuclei.txt
}
p_cors() { section "18. CORS"; [ -f "$TOOLS_DIR/corsy/corsy.py" ] && python3 "$TOOLS_DIR/corsy/corsy.py" -i "$TARGETS_FILE" -t 10 2>/dev/null > cors_corsy.txt; }
p_bypass() { section "19. 403 BYPASS"; have nomore403 && { while read -r u; do nomore403 -u "$u" 2>/dev/null; done < "$TARGETS_FILE" >> bypass403.txt; }; }
p_nuclei_full() { section "20. FULL NUCLEI"; have nuclei && cat "$TARGETS_FILE" | nuclei -severity critical,high,medium -c 50 -rl "$RATELIMIT" -silent -o nuclei_full.txt 2>/dev/null; }

# ── harvest first ────────────────────────────────────────────────────────────
run_phase url_harvest p_harvest

# ── independent phases in parallel ───────────────────────────────────────────
if [ "$PARALLEL" = "1" ]; then
    run_phase tech_detect p_tech & run_phase screenshots p_shots & run_phase takeover p_takeover & wait
else
    run_phase tech_detect p_tech; run_phase screenshots p_shots; run_phase takeover p_takeover
fi

# ── money phase ──────────────────────────────────────────────────────────────
run_phase js_recon p_jsrecon

# ── params -> vuln testing ───────────────────────────────────────────────────
run_phase params p_params
if [ "$PARALLEL" = "1" ]; then
    run_phase xss p_xss & run_phase dast p_dast & run_phase cors p_cors & wait
    run_phase sqli p_sqli & run_phase bypass403 p_bypass & wait
else
    run_phase xss p_xss; run_phase dast p_dast; run_phase cors p_cors
    run_phase sqli p_sqli; run_phase bypass403 p_bypass
fi
run_phase nuclei_full p_nuclei_full

# ── Summary ───────────────────────────────────────────────────────────────────
section "SCAN COMPLETE — SUMMARY"
echo -e "  ${CYAN}${BOLD}Output: $(pwd)/${NC}\n"
for f in subs.txt alive.txt all_urls.txt live_js.txt endpoints_live.txt \
         secrets_ALL.txt secrets_trufflehog_verified.txt keys_validated.txt dom_sinks.txt jwt_found.txt \
         params_live.txt gf_xss.txt gf_sqli.txt gf_ssrf.txt gf_lfi.txt \
         xss_dalfox.txt nuclei_dast.txt takeover_subzy.txt cors_corsy.txt bypass403.txt nuclei_full.txt; do
    [ -s "$f" ] && printf "  ${GREEN}%-32s${NC} ${BOLD}%s lines${NC}\n" "$f" "$(wc -l < "$f")"
done
[ -s keys_validated.txt ] && found "VALIDATED KEYS -> keys_validated.txt"
[ -s secrets_trufflehog_verified.txt ] && found "VERIFIED SECRETS -> secrets_trufflehog_verified.txt"
[ -n "$(ls -A js_src 2>/dev/null)" ] && found "SOURCE MAPS unpacked -> js_src/"

# ── HTML report + severity scoring ───────────────────────────────────────────
if [ -f "$SCRIPT_DIR/report.py" ]; then
    python3 "$SCRIPT_DIR/report.py" . 2>/dev/null && found "REPORT -> $(pwd)/report.html"
fi
have notify && [ -s secrets_ALL.txt ] && cat secrets_ALL.txt | notify -silent 2>/dev/null
echo -e "\n  ${GREEN}${BOLD}Happy Hunting! — @VangduSec${NC}"
