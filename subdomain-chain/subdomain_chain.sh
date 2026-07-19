#!/bin/bash
# subdomain_chain.sh - Recursive Subdomain Discovery
# @VangduSec
# Usage: subdomain_chain <domain> [wordlist]

export PATH=$PATH:/usr/local/bin:/usr/local/go/bin:/root/go/bin

[ $# -eq 0 ] && { echo "Usage: $0 <domain> [wordlist]"; exit 1; }

ROOT="$1"
WORDLIST="${2:-}"
OUTDIR="${ROOT}_chain"
MAX_DEPTH=3
THREADS=50

# ── Wordlist Setup ────────────────────────────────────────────────────────────
WORDLIST_DIR="$HOME/wordlists"
MASTER_WL="/usr/share/wordlists/subdomains_master.txt"
FAST_WL="/usr/share/wordlists/dns/seclists_5k.txt"

# If user provided wordlist, use it; else auto-select
if [ -n "$WORDLIST" ] && [ -f "$WORDLIST" ]; then
    ACTIVE_WL="$WORDLIST"
elif [ -f "$MASTER_WL" ]; then
    ACTIVE_WL="$MASTER_WL"
elif [ -f "$FAST_WL" ]; then
    ACTIVE_WL="$FAST_WL"
else
    warn "No wordlist found. Downloading SecLists 5k..."
    mkdir -p "$WORDLIST_DIR/dns"
    wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt \
        -O "$FAST_WL"
    ACTIVE_WL="$FAST_WL"
fi

mkdir -p "$OUTDIR" && cd "$OUTDIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${NC}"; }
found()   { echo -e "${RED}${BOLD}[NEW]${NC} $1"; echo "$1" >> all_discovered.txt; }

clear
echo -e "${CYAN}${BOLD}"
cat << 'EOF'
  ██████╗██╗  ██╗ █████╗ ██╗███╗   ██╗    ███████╗██╗   ██╗███████╗███████╗███████╗██████╗
 ██╔════╝██║  ██║██╔══██╗██║████╗  ██║    ██╔════╝██║   ██║╚══███╔╝╚══███╔╝██╔════╝██╔══██╗
 ██║     ███████║███████║██║██╔██╗ ██║    █████╗  ██║   ██║  ███╔╝   ███╔╝ █████╗  ██████╔╝
 ██║     ██╔══██║██╔══██║██║██║╚██╗██║    ██╔══╝  ██║   ██║ ███╔╝   ███╔╝  ██╔══╝  ██╔══██╗
 ╚██████╗██║  ██║██║  ██║██║██║ ╚████║    ██║     ╚██████╔╝███████╗███████╗███████╗██║  ██║
  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝    ╚═╝      ╚═════╝ ╚══════╝╚══════╝╚══════╝╚═╝  ╚═╝
EOF
echo -e "${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${BOLD}  Chain Fuzzer v1.0  |  Recursive Domain Discovery  |  @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${YELLOW}Root Domain${NC} : ${CYAN}$ROOT${NC}"
echo -e "  ${YELLOW}Max Depth${NC}   : ${CYAN}$MAX_DEPTH${NC}"
echo -e "  ${YELLOW}Wordlist${NC}    : ${CYAN}$ACTIVE_WL ($(wc -l < "$ACTIVE_WL") words)${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"

# ── Tracking files ────────────────────────────────────────────────────────────
touch all_discovered.txt processed.txt
echo "$ROOT" > queue.txt

# ── Core function: discover subdomains of a domain ───────────────────────────
discover() {
    local domain="$1"
    local depth="$2"
    local new_found=0

    section "Depth $depth | Scanning: $domain"

    # Mark as processed
    echo "$domain" >> processed.txt

    local tmpfile="tmp_${domain//[^a-zA-Z0-9]/_}.txt"

    # 1. Passive: subfinder
    info "subfinder on $domain..."
    subfinder -d "$domain" -all -silent 2>/dev/null | tee -a "$tmpfile" | while read -r s; do echo -e "  ${CYAN}→${NC} $s"; done || true

    # 2. Passive: assetfinder
    info "assetfinder on $domain..."
    assetfinder --subs-only "$domain" 2>/dev/null | anew "$tmpfile" | while read -r s; do echo -e "  ${CYAN}→${NC} $s"; done || true

    # 3. Active: ffuf DNS fuzzing
    local safe_domain="${domain//[^a-zA-Z0-9]/_}"
    info "ffuf DNS fuzzing ($(wc -l < "$ACTIVE_WL") words)..."
    ffuf -u "https://FUZZ.$domain" \
        -w "$ACTIVE_WL" \
        -mc 200,201,301,302,401,403 \
        -t "$THREADS" \
        -o "ffuf_${safe_domain}.json" \
        -of json 2>/dev/null | grep -v "^$" || true

    # Extract ffuf results
    if [ -f "ffuf_${safe_domain}.json" ]; then
        python3 -c "
import json, sys
try:
    data = json.load(open('ffuf_${safe_domain}.json'))
    for r in data.get('results', []):
        print(r['input']['FUZZ'] + '.$domain')
except Exception as e:
    pass
" 2>/dev/null | anew "$tmpfile" || true
    fi

    # 4. Active: httpx to verify live
    info "Probing live hosts from $domain..."
    cat "$tmpfile" 2>/dev/null | httpx -silent -threads "$THREADS" -status-code | tee -a "live_${depth}.txt" | while read -r line; do
        echo -e "  ${GREEN}✓${NC} $line"
    done || true

    # 5. Find NEW domains not yet processed
    while IFS= read -r subdomain; do
        subdomain=$(echo "$subdomain" | sed 's|https\?://||;s|/.*||')
        [ -z "$subdomain" ] && continue
        # Only process subdomains of our root
        echo "$subdomain" | grep -q "$ROOT" || continue
        # Skip if already processed
        grep -qx "$subdomain" processed.txt && continue
        # New domain found!
        found "$subdomain (depth $depth → from $domain)"
        new_found=$((new_found + 1))
        # Add to queue for next depth
        [ "$depth" -lt "$MAX_DEPTH" ] && echo "$subdomain" >> next_queue.txt
    done < "$tmpfile"

    rm -f "$tmpfile"
    info "New domains found from $domain: $new_found"
}

# ── Main recursive loop ───────────────────────────────────────────────────────
DEPTH=1
while [ "$DEPTH" -le "$MAX_DEPTH" ]; do
    [ ! -s queue.txt ] && break

    section "DEPTH $DEPTH — Processing $(wc -l < queue.txt) domains"
    > next_queue.txt

    while IFS= read -r domain; do
        [ -z "$domain" ] && continue
        grep -qx "$domain" processed.txt && continue
        discover "$domain" "$DEPTH"
    done < queue.txt

    # next_queue becomes queue for next iteration
    cp next_queue.txt queue.txt 2>/dev/null || > queue.txt
    DEPTH=$((DEPTH + 1))
done

# ── Probe all discovered domains ──────────────────────────────────────────────
section "FINAL — PROBING ALL DISCOVERED DOMAINS"
sort -u all_discovered.txt > all_unique.txt
info "Total unique domains discovered: $(wc -l < all_unique.txt)"

cat all_unique.txt | httpx -silent -status-code -title -tech-detect -threads "$THREADS" | tee final_live.txt || true

# ── Summary ───────────────────────────────────────────────────────────────────
section "CHAIN COMPLETE — SUMMARY"
echo ""
echo -e "  ${CYAN}${BOLD}Root: $ROOT | Depth: $MAX_DEPTH${NC}\n"
echo -e "  ${YELLOW}Total discovered :${NC} $(wc -l < all_unique.txt 2>/dev/null || echo 0)"
echo -e "  ${YELLOW}Live hosts       :${NC} $(wc -l < final_live.txt 2>/dev/null || echo 0)"
echo ""
echo -e "  ${GREEN}${BOLD}Discovered Domains:${NC}"
cat all_unique.txt 2>/dev/null | while read -r d; do
    echo -e "    ${CYAN}▶${NC} $d"
done
echo ""
echo -e "  ${GREEN}${BOLD}Live with details:${NC}"
cat final_live.txt 2>/dev/null | while read -r line; do
    echo -e "    ${GREEN}▶${NC} $line"
done
echo ""
echo -e "  ${GREEN}${BOLD}Happy Hunting! - @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
