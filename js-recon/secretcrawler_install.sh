#!/bin/bash
# secretcrawler_install.sh - Full Bug Bounty Toolkit Installer
# SecretCrawler v2.0 by @VangduSec

export PATH=$PATH:/usr/local/bin:/usr/local/go/bin:/root/go/bin

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
info() { echo -e "${GREEN}[+]${NC} $1"; }
warn() { echo -e "${YELLOW}[!]${NC} $1"; }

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
echo -e "  ${BOLD}         INSTALLER v2.0  |  Full Bug Bounty Toolkit      ${NC}"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""

TOOLS_DIR="$HOME/tools/jstool"
mkdir -p "$TOOLS_DIR"

# ── Go Installation ──────────────────────────────────────────────────────────
if ! command -v go &>/dev/null; then
    info "Installing Go..."
    wget -q https://go.dev/dl/go1.22.3.linux-amd64.tar.gz -O /tmp/go.tar.gz
    sudo tar -C /usr/local -xzf /tmp/go.tar.gz
    export PATH=$PATH:/usr/local/go/bin
    echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
fi
export PATH=$PATH:/usr/local/go/bin:/root/go/bin

go_install() {
    local name="$1" pkg="$2"
    if command -v "$name" &>/dev/null; then
        warn "$name already installed, skipping."
    else
        info "Installing $name..."
        go install "${pkg}@latest" 2>/dev/null && \
            sudo install -m755 "$(go env GOPATH)/bin/$name" /usr/local/bin/$name 2>/dev/null || true
    fi
}

clone_tool() {
    local name="$1" repo="$2"
    if [ ! -d "$TOOLS_DIR/$name" ]; then
        info "Cloning $name..."
        git clone -q "$repo" "$TOOLS_DIR/$name"
        [ -f "$TOOLS_DIR/$name/requirements.txt" ] && \
            pip3 install -q -r "$TOOLS_DIR/$name/requirements.txt" 2>/dev/null || true
    else
        warn "$name already cloned, skipping."
    fi
}

# ── Subdomain Enumeration ────────────────────────────────────────────────────
info "=== Subdomain Enumeration ==="
go_install subfinder    github.com/projectdiscovery/subfinder/v2/cmd/subfinder
go_install assetfinder  github.com/tomnomnom/assetfinder
go_install amass        github.com/owasp-amass/amass/v4/...

if ! command -v findomain &>/dev/null; then
    info "Installing findomain..."
    wget -q https://github.com/Findomain/Findomain/releases/latest/download/findomain-linux-i386.zip -O /tmp/fd.zip
    unzip -q -o /tmp/fd.zip -d /tmp/fd/
    sudo install -m755 /tmp/fd/findomain /usr/local/bin/findomain
fi

# ── Recon & Crawling ─────────────────────────────────────────────────────────
info "=== Recon & Crawling ==="
go_install httpx        github.com/projectdiscovery/httpx/cmd/httpx
go_install waybackurls  github.com/tomnomnom/waybackurls
go_install anew         github.com/tomnomnom/anew
go_install gau          github.com/lc/gau/v2/cmd/gau
go_install katana       github.com/projectdiscovery/katana/cmd/katana
go_install subjs        github.com/lc/subjs
go_install hakrawler    github.com/hakluke/hakrawler

# ── JS Secret Scanning ───────────────────────────────────────────────────────
info "=== JS Secret Scanning ==="
go_install mantra       github.com/MrEmpy/mantra
go_install jsluice      github.com/BishopFox/jsluice/cmd/jsluice
go_install nuclei       github.com/projectdiscovery/nuclei/v3/cmd/nuclei
go_install cariddi      github.com/edoardottt/cariddi/cmd/cariddi
go_install jsleak       github.com/channyein1337/jsleak
go_install trufflehog   github.com/trufflesecurity/trufflehog/v3

# ── Subdomain Takeover ───────────────────────────────────────────────────────
info "=== Subdomain Takeover ==="
go_install subzy        github.com/PentestPad/subzy
go_install dnsx         github.com/projectdiscovery/dnsx/cmd/dnsx

# ── CORS ─────────────────────────────────────────────────────────────────────
info "=== CORS ==="
clone_tool CORStest     https://github.com/RUB-NDS/CORStest.git
clone_tool corsy        https://github.com/s0md3v/Corsy.git

# ── XSS ──────────────────────────────────────────────────────────────────────
info "=== XSS ==="
go_install dalfox       github.com/hahwul/dalfox/v2
clone_tool XSStrike     https://github.com/s0md3v/XSStrike.git

# ── SQLi ─────────────────────────────────────────────────────────────────────
info "=== SQLi ==="
if ! command -v sqlmap &>/dev/null; then
    info "Installing sqlmap..."
    clone_tool sqlmap https://github.com/sqlmapproject/sqlmap.git
    sudo ln -sf "$TOOLS_DIR/sqlmap/sqlmap.py" /usr/local/bin/sqlmap
fi

# ── SSRF ─────────────────────────────────────────────────────────────────────
info "=== SSRF ==="
clone_tool SSRFmap      https://github.com/swisskyrepo/SSRFmap.git
go_install interactsh-client github.com/projectdiscovery/interactsh/cmd/interactsh-client

# ── LFI ──────────────────────────────────────────────────────────────────────
info "=== LFI ==="
clone_tool LFISuite     https://github.com/D35m0nd142/LFISuite.git

# ── Fuzzing ───────────────────────────────────────────────────────────────────
info "=== Fuzzing ==="
go_install ffuf         github.com/ffuf/ffuf/v2
go_install feroxbuster  github.com/epi052/feroxbuster  2>/dev/null || \
    (curl -sL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s /usr/local/bin 2>/dev/null) || true

# ── Parameter Discovery ───────────────────────────────────────────────────────
info "=== Parameter Discovery ==="
clone_tool ParamSpider  https://github.com/devanshbatham/ParamSpider.git
go_install x8           github.com/sh1yo/x8 2>/dev/null || true
go_install arjun        github.com/s0md3v/Arjun 2>/dev/null || \
    pip3 install -q arjun 2>/dev/null || true

# ── Open Redirect ─────────────────────────────────────────────────────────────
info "=== Open Redirect ==="
clone_tool OpenRedireX  https://github.com/devanshbatham/OpenRedireX.git
go_install oralyzer     github.com/r0075h3ll/oralyzer 2>/dev/null || true

# ── 403 Bypass ────────────────────────────────────────────────────────────────
info "=== 403 Bypass ==="
clone_tool bypass-403   https://github.com/iamj0ker/bypass-403.git
go_install nomore403    github.com/devploit/nomore403 2>/dev/null || true

# ── S3 / Cloud ────────────────────────────────────────────────────────────────
info "=== S3 / Cloud Enum ==="
clone_tool cloud_enum   https://github.com/initstring/cloud_enum.git
clone_tool S3Scanner    https://github.com/sa7mon/S3Scanner.git
pip3 install -q s3scanner 2>/dev/null || true

# ── Screenshots ───────────────────────────────────────────────────────────────
info "=== Screenshots ==="
go_install gowitness    github.com/sensepost/gowitness/v3/cmd/gowitness

# ── Tech Detection ────────────────────────────────────────────────────────────
info "=== Tech Detection ==="
go_install wappalyzergo github.com/projectdiscovery/wappalyzergo/cmd/update-wappalyzer 2>/dev/null || true
if ! command -v whatweb &>/dev/null; then
    apt-get install -y -q whatweb 2>/dev/null || true
fi

# ── JWT ───────────────────────────────────────────────────────────────────────
info "=== JWT ==="
clone_tool jwt_tool     https://github.com/ticarpi/jwt_tool.git
pip3 install -q termcolor cprint pycryptodomex requests 2>/dev/null || true

# ── Broken Link Hijacking ─────────────────────────────────────────────────────
info "=== Broken Link Hijacking ==="
go_install socialhunter github.com/utkusen/socialhunter

# ── Python Tools ─────────────────────────────────────────────────────────────
info "=== Python JS Tools ==="
clone_tool SecretFinder https://github.com/m4ll0k/SecretFinder.git
clone_tool LinkFinder   https://github.com/GerbenJavado/LinkFinder.git
clone_tool lazyegg      https://github.com/schooldropout1337/lazyegg.git

pip3 install -q requests jsbeautifier 2>/dev/null

# ── Wordlists ─────────────────────────────────────────────────────────────────
info "=== Wordlists ==="
mkdir -p ~/wordlists
[ ! -f ~/wordlists/common.txt ] && \
    wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt \
    -O ~/wordlists/common.txt
[ ! -f ~/wordlists/params.txt ] && \
    wget -q https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/burp-parameter-names.txt \
    -O ~/wordlists/params.txt

# ── Nuclei Templates ─────────────────────────────────────────────────────────
info "Updating nuclei templates..."
nuclei -update-templates -silent 2>/dev/null || true

# ── Global symlinks ───────────────────────────────────────────────────────────
info "Setting up global symlinks..."
for bin in /root/go/bin/*; do
    name=$(basename "$bin")
    [ ! -f "/usr/local/bin/$name" ] && sudo install -m755 "$bin" /usr/local/bin/$name 2>/dev/null || true
done

echo ""
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
info "All tools installed! Run: secretcrawler <target>"
echo -e "  ${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
