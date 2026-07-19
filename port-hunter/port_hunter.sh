#!/bin/bash
# port_hunter.sh - Full Port Scan + Service Exploitation
# @VangduSec
# Usage: port_hunter <ip | domain>

export PATH=$PATH:/usr/local/bin:/usr/local/go/bin:/root/go/bin

[ $# -eq 0 ] && { echo "Usage: $0 <ip | domain>"; exit 1; }

RAW="$1"
RAW="${RAW#http://}"; RAW="${RAW#https://}"; RAW="${RAW%/}"
TARGET=$(echo "$RAW" | sed 's|/.*||')
OUTDIR="${TARGET//:/_}_ports"
mkdir -p "$OUTDIR" && cd "$OUTDIR"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
section() { echo -e "\n${CYAN}${BOLD}━━━ $1 ━━━${NC}"; }
found()   { echo -e "${RED}${BOLD}[FOUND]${NC} $1"; echo "[FOUND] $1" >> findings.txt; }

# Checkpoint
CHECKPOINT=".checkpoint"
phase_done() { echo "$1" >> "$CHECKPOINT"; }
phase_skip() { grep -qx "$1" "$CHECKPOINT" 2>/dev/null; }

clear
echo -e "${RED}${BOLD}"
cat << 'EOF'
  ██████╗  ██████╗ ██████╗ ████████╗    ██╗  ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗
  ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██║  ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
  ██████╔╝██║   ██║██████╔╝   ██║       ███████║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
  ██╔═══╝ ██║   ██║██╔══██╗   ██║       ██╔══██║██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
  ██║     ╚██████╔╝██║  ██║   ██║       ██║  ██║╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
  ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
EOF
echo -e "${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${BOLD}  Port Hunter v1.0  |  Full Port Scan & Exploit  |  @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  ${YELLOW}Target${NC} : ${CYAN}$TARGET${NC}"
echo -e "  ${YELLOW}Output${NC} : ${CYAN}$(pwd)/${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"

[ -f "$CHECKPOINT" ] && warn "Resuming from checkpoint..." && echo ""

# ── Phase 1: Fast Full Port Discovery ────────────────────────────────────────
section "01. FULL PORT SCAN (0-65535)"
if ! phase_skip "port_scan"; then
    info "Running nmap full port scan (this may take a while)..."
    nmap -p- --min-rate 5000 -T4 -sV --open -oN nmap_full.txt "$TARGET" 2>/dev/null || \
    nmap -p- -T4 --open -oN nmap_full.txt "$TARGET" 2>/dev/null
    phase_done "port_scan"
else
    warn "Skipping [port_scan] — already completed"
fi

# Extract open ports - only valid port numbers
OPEN_PORTS=$(grep "^[0-9]*/tcp.*open" nmap_full.txt 2>/dev/null | awk '{print $1}' | cut -d'/' -f1 | tr '\n' ',' | sed 's/,$//')
info "Open ports: $OPEN_PORTS"
echo "$OPEN_PORTS" > open_ports.txt

# ── Phase 2: Detailed Service Scan ───────────────────────────────────────────
section "02. SERVICE & VERSION DETECTION"
if ! phase_skip "service_scan" && [ -n "$OPEN_PORTS" ]; then
    info "Deep service scan on open ports..."
    nmap -p "$OPEN_PORTS" -sV -sC -A --open -oN nmap_services.txt "$TARGET" 2>/dev/null
    phase_done "service_scan"
else
    warn "Skipping [service_scan] — already completed"
fi

# ── Phase 3: Categorize & Check Known Vulnerable Ports ───────────────────────
section "03. VULNERABILITY CHECKS BY SERVICE"

check_port() {
    local port="$1"
    grep -q "^$port/" nmap_full.txt 2>/dev/null
}

# FTP (21)
if check_port 21; then
    info "FTP detected on port 21..."
    # Anonymous login check
    result=$(curl -s --max-time 10 "ftp://$TARGET/" --user "anonymous:anonymous" 2>/dev/null)
    [ -n "$result" ] && found "FTP Anonymous login allowed on port 21!" && echo "$result" > ftp_anon.txt
    # Nuclei FTP
    echo "$TARGET:21" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee ftp_nuclei.txt || true
    [ -s ftp_nuclei.txt ] && found "FTP vulnerability found! Check ftp_nuclei.txt"
fi

# SSH (22)
if check_port 22; then
    info "SSH detected on port 22..."
    echo "$TARGET:22" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee ssh_nuclei.txt || true
    [ -s ssh_nuclei.txt ] && found "SSH vulnerability found! Check ssh_nuclei.txt"
    # Check SSH version
    ssh_ver=$(grep "22/tcp" nmap_services.txt 2>/dev/null | grep -oE "OpenSSH [0-9.]+")
    [ -n "$ssh_ver" ] && info "SSH Version: $ssh_ver" && echo "$ssh_ver" >> findings.txt
fi

# SMTP (25, 465, 587)
for port in 25 465 587; do
    if check_port $port; then
        info "SMTP detected on port $port..."
        echo "$TARGET:$port" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee smtp_${port}_nuclei.txt || true
        [ -s smtp_${port}_nuclei.txt ] && found "SMTP vulnerability on port $port!"
        # Open relay check
        result=$(echo -e "EHLO test\nMAIL FROM:<test@test.com>\nRCPT TO:<test@gmail.com>\nQUIT" | nc -w5 "$TARGET" $port 2>/dev/null | grep -i "250")
        [ -n "$result" ] && found "Possible SMTP Open Relay on port $port!"
    fi
done

# HTTP/HTTPS (80, 443, 8080, 8443, 8888)
for port in 80 443 8080 8443 8888 8000 3000 5000; do
    if check_port $port; then
        proto="http"; [ "$port" = "443" ] || [ "$port" = "8443" ] && proto="https"
        url="${proto}://${TARGET}:${port}"
        info "HTTP service on port $port → $url"
        echo "$url" >> http_services.txt
    fi
done

# Run httpx on all HTTP services
if [ -s http_services.txt ]; then
    info "Probing HTTP services..."
    cat http_services.txt | httpx -silent -status-code -title -tech-detect -web-server | tee http_probe.txt || true
fi

# CPanel (2082, 2083, 2086, 2087, 2095, 2096)
for port in 2082 2083 2086 2087 2095 2096; do
    if check_port $port; then
        found "cPanel detected on port $port → http://$TARGET:$port"
        echo "http://$TARGET:$port" | nuclei -t "/root/nuclei-templates/" -tags cpanel -silent 2>/dev/null | tee cpanel_${port}.txt || true
        [ -s cpanel_${port}.txt ] && found "cPanel vulnerability on port $port!"
        # Default creds check
        status=$(curl -s -o /dev/null -w "%{http_code}" -u "root:root" "http://$TARGET:$port" --max-time 5 2>/dev/null)
        [ "$status" = "200" ] && found "cPanel default credentials work on port $port!"
    fi
done

# Plesk (8880, 8443)
for port in 8880 8443; do
    if check_port $port; then
        result=$(curl -sk "https://$TARGET:$port" --max-time 5 2>/dev/null | grep -i "plesk")
        [ -n "$result" ] && found "Plesk panel detected on port $port → https://$TARGET:$port"
    fi
done

# MySQL (3306)
if check_port 3306; then
    found "MySQL exposed on port 3306!"
    echo "$TARGET:3306" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee mysql_nuclei.txt || true
    [ -s mysql_nuclei.txt ] && found "MySQL vulnerability found!"
fi

# MongoDB (27017)
if check_port 27017; then
    found "MongoDB exposed on port 27017!"
    result=$(curl -s --max-time 5 "http://$TARGET:27017" 2>/dev/null | grep -i "mongo\|looks like")
    [ -n "$result" ] && found "MongoDB unauthenticated access possible!"
fi

# Redis (6379)
if check_port 6379; then
    found "Redis exposed on port 6379!"
    result=$(echo "PING" | nc -w3 "$TARGET" 6379 2>/dev/null)
    echo "$result" | grep -q "PONG" && found "Redis unauthenticated access confirmed!"
fi

# Elasticsearch (9200, 9300)
for port in 9200 9300; do
    if check_port $port; then
        result=$(curl -s --max-time 5 "http://$TARGET:$port" 2>/dev/null | grep -i "cluster_name\|elasticsearch")
        [ -n "$result" ] && found "Elasticsearch exposed on port $port — unauthenticated!" && echo "$result" > elastic_${port}.txt
    fi
done

# RDP (3389)
if check_port 3389; then
    found "RDP exposed on port 3389!"
    echo "$TARGET:3389" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee rdp_nuclei.txt || true
    [ -s rdp_nuclei.txt ] && found "RDP vulnerability found!"
fi

# SMB (445, 139)
for port in 445 139; do
    if check_port $port; then
        found "SMB exposed on port $port!"
        echo "$TARGET:$port" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee smb_nuclei.txt || true
        [ -s smb_nuclei.txt ] && found "SMB vulnerability found! (EternalBlue?)"
    fi
done

# Telnet (23)
if check_port 23; then
    found "Telnet exposed on port 23 — insecure protocol!"
fi

# VNC (5900, 5901)
for port in 5900 5901; do
    if check_port $port; then
        found "VNC exposed on port $port!"
        echo "$TARGET:$port" | nuclei -t "/root/nuclei-templates/network/detection/" -silent 2>/dev/null | tee vnc_nuclei.txt || true
    fi
done

# Docker (2375, 2376)
for port in 2375 2376; do
    if check_port $port; then
        result=$(curl -s --max-time 5 "http://$TARGET:$port/version" 2>/dev/null | grep -i "docker\|Version")
        [ -n "$result" ] && found "Docker API exposed on port $port — unauthenticated!" && echo "$result" > docker_${port}.txt
    fi
done

# Kubernetes (6443, 8001, 10250)
for port in 6443 8001 10250; do
    if check_port $port; then
        found "Kubernetes API possibly exposed on port $port!"
        result=$(curl -sk --max-time 5 "https://$TARGET:$port/api/v1/namespaces" 2>/dev/null | grep -i "namespace\|items")
        [ -n "$result" ] && found "Kubernetes unauthenticated access on port $port!"
    fi
done

# ── Phase 4: Nuclei Full Network Scan ────────────────────────────────────────
section "04. NUCLEI NETWORK SCAN"
if ! phase_skip "nuclei_network"; then
    info "Running nuclei on all open HTTP services..."
    [ -s http_services.txt ] && cat http_services.txt | nuclei -severity critical,high,medium -c 30 -silent | tee nuclei_network.txt || true
    [ -s nuclei_network.txt ] && found "Nuclei found issues! Check nuclei_network.txt"
    phase_done "nuclei_network"
else
    warn "Skipping [nuclei_network] — already completed"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
section "SCAN COMPLETE — SUMMARY"
echo ""
echo -e "  ${CYAN}${BOLD}Target: $TARGET${NC}"
echo -e "  ${CYAN}Open Ports: $OPEN_PORTS${NC}\n"

if [ -s findings.txt ]; then
    echo -e "  ${RED}${BOLD}FINDINGS:${NC}"
    while read -r line; do
        echo -e "    ${RED}▶${NC} ${line#\[FOUND\] }"
    done < findings.txt
else
    echo -e "  ${GREEN}No critical findings.${NC}"
fi

echo ""
echo -e "  ${YELLOW}Files:${NC}"
for f in nmap_full.txt nmap_services.txt http_probe.txt nuclei_network.txt findings.txt; do
    [ -f "$f" ] && [ -s "$f" ] && printf "  ${GREEN}%-30s${NC} %s lines\n" "$f" "$(wc -l < $f)"
done

echo ""
echo -e "  ${GREEN}${BOLD}Happy Hunting! - @VangduSec${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
