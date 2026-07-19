#!/bin/bash
# endpoint_hunter.sh - Deep Endpoint Analysis
# @VangduSec

export PATH=$PATH:/usr/local/bin:/usr/local/go/bin:/root/go/bin

[ $# -eq 0 ] && { echo "Usage: $0 <domain>"; exit 1; }

TARGET="$1"
ROOT="${TARGET#www.}"
OUTDIR="${TARGET}_endpoints"
mkdir -p "$OUTDIR" && cd "$OUTDIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
found()   { echo -e "${RED}${BOLD}[FOUND]${NC} $1"; }
section() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${NC}"; }

echo -e "${CYAN}${BOLD}  ENDPOINT HUNTER | @VangduSec | Target: $TARGET ${NC}\n"

# ── Step 1: Collect all URLs ──────────────────────────────────────────────────
section "01. URL COLLECTION"
info "katana deep crawl..."
katana -u "https://$TARGET" -d 5 -jc -c 50 -silent 2>/dev/null | anew katana.txt || true

info "waybackurls..."
echo "$ROOT" | waybackurls 2>/dev/null | anew wayback.txt || true

info "gau..."
echo "$ROOT" | gau --threads 5 2>/dev/null | anew gau.txt || true

info "hakrawler..."
echo "https://$TARGET" | hakrawler -d 4 -subs 2>/dev/null | anew hakrawler.txt || true

# Merge all
cat katana.txt wayback.txt gau.txt hakrawler.txt 2>/dev/null | sort -u > all_urls.txt
info "Total URLs: $(wc -l < all_urls.txt)"

# ── Step 2: Filter & Categorize ───────────────────────────────────────────────
section "02. CATEGORIZING ENDPOINTS"

# API endpoints
grep -iE "/api/|/v[0-9]/|/v[0-9]\.[0-9]/|/rest/|/graphql|/gql" all_urls.txt | sort -u > endpoints_api.txt
info "API endpoints: $(wc -l < endpoints_api.txt)"

# AJAX endpoints
grep -iE "/ajax/|/xhr/|/async/|\.json|\.xml" all_urls.txt | sort -u > endpoints_ajax.txt
info "AJAX endpoints: $(wc -l < endpoints_ajax.txt)"

# Auth endpoints
grep -iE "login|logout|signin|signup|register|auth|oauth|token|password|reset|forgot|verify|2fa|mfa" all_urls.txt | sort -u > endpoints_auth.txt
info "Auth endpoints: $(wc -l < endpoints_auth.txt)"

# Admin endpoints
grep -iE "admin|dashboard|manage|panel|console|config|setup|install|backup|debug|test|dev|staging" all_urls.txt | sort -u > endpoints_admin.txt
info "Admin endpoints: $(wc -l < endpoints_admin.txt)"

# URLs with parameters
grep "=" all_urls.txt | sort -u > endpoints_with_params.txt
info "URLs with params: $(wc -l < endpoints_with_params.txt)"

# File uploads
grep -iE "upload|file|import|attachment|media|image|document" all_urls.txt | sort -u > endpoints_upload.txt
info "Upload endpoints: $(wc -l < endpoints_upload.txt)"

# ── Step 3: HTTP Method Testing ───────────────────────────────────────────────
section "03. HTTP METHOD TESTING"
info "Testing PUT/DELETE/PATCH/OPTIONS on API endpoints..."
while read -r url; do
    for method in PUT DELETE PATCH OPTIONS TRACE; do
        status=$(curl -s -o /dev/null -w "%{http_code}" -X "$method" "$url" --max-time 5 2>/dev/null)
        if [[ "$status" != "405" && "$status" != "404" && "$status" != "000" ]]; then
            found "$method $url → $status"
            echo "$method $url $status" >> method_findings.txt
        fi
    done
done < <(head -30 endpoints_api.txt)

# ── Step 4: Probe all endpoints for live status ───────────────────────────────
section "04. PROBING ENDPOINTS"
info "httpx probing all endpoints..."
cat endpoints_api.txt endpoints_ajax.txt endpoints_admin.txt 2>/dev/null \
    | sort -u \
    | httpx -silent -status-code -title -content-length -mc 200,201,301,302,401,403 \
    | tee probe_results.txt || true

# Interesting: 401 (needs auth — potential IDOR target)
grep " 401 " probe_results.txt | tee endpoints_401.txt || true
info "401 endpoints (auth required): $(wc -l < endpoints_401.txt)"

# 403 endpoints (forbidden — try bypass)
grep " 403 " probe_results.txt | tee endpoints_403.txt || true
info "403 endpoints (try bypass): $(wc -l < endpoints_403.txt)"

# ── Step 5: 403 Bypass on found endpoints ────────────────────────────────────
section "05. 403 BYPASS"
while read -r line; do
    url=$(echo "$line" | awk '{print $1}')
    info "Trying bypass: $url"
    # Header bypass techniques
    for header in "X-Original-URL" "X-Rewrite-URL" "X-Custom-IP-Authorization" "X-Forwarded-For"; do
        status=$(curl -s -o /dev/null -w "%{http_code}" -H "$header: 127.0.0.1" "$url" --max-time 5 2>/dev/null)
        [[ "$status" == "200" ]] && found "BYPASS via $header: $url" && echo "$header $url" >> bypass_success.txt
    done
    # Path bypass
    path=$(echo "$url" | sed 's|https\?://[^/]*||')
    domain=$(echo "$url" | grep -oE 'https?://[^/]+')
    for bypass in "/%2e$path" "/$path/" "/.$path" "/$path/." "/$path%20" "/$path%09"; do
        status=$(curl -s -o /dev/null -w "%{http_code}" "${domain}${bypass}" --max-time 5 2>/dev/null)
        [[ "$status" == "200" ]] && found "PATH BYPASS: ${domain}${bypass}" && echo "${domain}${bypass}" >> bypass_success.txt
    done
done < <(head -20 endpoints_403.txt)

# ── Step 6: IDOR Testing on API endpoints ────────────────────────────────────
section "06. IDOR DETECTION"
info "Finding numeric/ID parameters..."
grep -oE "[?&][a-z_]*(id|ID|Id|user|account|profile|order|item|doc)[^&]*=[0-9]+" \
    endpoints_with_params.txt | sort -u | tee idor_candidates.txt || true
info "IDOR candidates: $(wc -l < idor_candidates.txt)"

# ── Step 7: GraphQL Detection ─────────────────────────────────────────────────
section "07. GRAPHQL"
for path in /graphql /gql /api/graphql /v1/graphql /graphiql /playground; do
    status=$(curl -s -o /dev/null -w "%{http_code}" "https://$TARGET$path" --max-time 5 2>/dev/null)
    [[ "$status" != "404" && "$status" != "000" ]] && {
        found "GraphQL endpoint: https://$TARGET$path ($status)"
        echo "https://$TARGET$path $status" >> graphql_found.txt
        # Test introspection
        curl -s -X POST "https://$TARGET$path" \
            -H "Content-Type: application/json" \
            -d '{"query":"{__schema{types{name}}}"}' --max-time 10 2>/dev/null >> graphql_introspection.txt || true
    }
done

# ── Step 8: Parameter Fuzzing on top endpoints ────────────────────────────────
section "08. PARAMETER FUZZING"
[ -f "$HOME/wordlists/params.txt" ] || \
    wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt \
    -O "$HOME/wordlists/params.txt"

info "arjun parameter discovery..."
head -10 endpoints_api.txt | while read -r url; do
    arjun -u "$url" -oT params_found.txt -q 2>/dev/null || true
done

# ── Summary ───────────────────────────────────────────────────────────────────
section "SUMMARY"
echo ""
for f in endpoints_api.txt endpoints_ajax.txt endpoints_auth.txt endpoints_admin.txt \
          endpoints_with_params.txt endpoints_401.txt endpoints_403.txt \
          method_findings.txt bypass_success.txt idor_candidates.txt \
          graphql_found.txt params_found.txt; do
    [ -f "$f" ] && [ -s "$f" ] && {
        count=$(wc -l < "$f")
        [ "$count" -gt 0 ] && printf "  ${GREEN}%-35s${NC} ${BOLD}%s lines${NC}\n" "$f" "$count"
    }
done

echo ""
echo -e "${CYAN}${BOLD}Next Steps:${NC}"
echo "  1. endpoints_401.txt  → Try accessing with different user tokens (IDOR)"
echo "  2. bypass_success.txt → 403 bypassed endpoints — report immediately"
echo "  3. idor_candidates.txt → Manually test ID manipulation"
echo "  4. method_findings.txt → Unexpected HTTP methods — test for data modification"
echo "  5. graphql_found.txt  → Test introspection + batch queries"
echo ""
echo -e "${GREEN}${BOLD}Happy Hunting! - @VangduSec${NC}"
