#!/bin/bash
# SecretCrawler v3 — self-contained installer
# Installs every tool the pipeline uses. Idempotent: skips what's already present.
# Usage:  ./install.sh          (installs everything)
#         ./install.sh --check  (only report what's missing)

set -u
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; CYAN='\033[0;36m'; NC='\033[0m'
ok(){ echo -e "${GREEN}[✓]${NC} $1"; }; miss(){ echo -e "${YELLOW}[ ]${NC} $1"; }
info(){ echo -e "${CYAN}[*]${NC} $1"; }; err(){ echo -e "${RED}[!]${NC} $1"; }
have(){ command -v "$1" >/dev/null 2>&1; }

CHECK_ONLY=0; [ "${1:-}" = "--check" ] && CHECK_ONLY=1
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:/root/go/bin:$HOME/.local/bin"

GO_TOOLS=(
  "subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder"
  "httpx:github.com/projectdiscovery/httpx/cmd/httpx"
  "dnsx:github.com/projectdiscovery/dnsx/cmd/dnsx"
  "naabu:github.com/projectdiscovery/naabu/v2/cmd/naabu"
  "katana:github.com/projectdiscovery/katana/cmd/katana"
  "nuclei:github.com/projectdiscovery/nuclei/v3/cmd/nuclei"
  "notify:github.com/projectdiscovery/notify/cmd/notify"
  "anew:github.com/tomnomnom/anew"
  "gf:github.com/tomnomnom/gf"
  "qsreplace:github.com/tomnomnom/qsreplace"
  "unfurl:github.com/tomnomnom/unfurl"
  "waybackurls:github.com/tomnomnom/waybackurls"
  "assetfinder:github.com/tomnomnom/assetfinder"
  "gau:github.com/lc/gau/v2/cmd/gau"
  "hakrawler:github.com/hakluke/hakrawler"
  "subjs:github.com/lc/subjs"
  "getJS:github.com/003random/getJS/v2"
  "jsluice:github.com/BishopFox/jsluice/cmd/jsluice"
  "gowitness:github.com/sensepost/gowitness"
  "dalfox:github.com/hahwul/dalfox/v2"
  "subzy:github.com/PentestPad/subzy"
  "mantra:github.com/brosck/mantra"
  "sourcemapper:github.com/denandz/sourcemapper"
  "nomore403:github.com/devploit/nomore403"
  "gotator:github.com/Josue87/gotator"
  "alterx:github.com/projectdiscovery/alterx/cmd/alterx"
)
PIPX_TOOLS=( "uro" "xnLinkFinder" "arjun" "cariddi" "dnsgen" )
APT_TOOLS=( "gron" "whatweb" "amass" "findomain" "python3-selenium" "chromium-driver" "python3-gmpy2" "pipx" "jq" )
PY_MODULES=( "httpx:httpx" "cryptography:cryptography" "PyYAML:yaml" "rich:rich" )  # pipname:importname

need_go(){ have go || { err "Go not installed — get it from https://go.dev/dl (needed for most tools)"; return 1; }; }

install_all() {
  info "1/6 apt packages"
  if have apt-get; then sudo apt-get update -qq 2>/dev/null
    for p in "${APT_TOOLS[@]}"; do dpkg -s "$p" >/dev/null 2>&1 && ok "apt $p" || { info "apt install $p"; sudo apt-get install -y "$p" >/dev/null 2>&1 && ok "apt $p" || miss "apt $p (manual)"; }; done
  else miss "apt-get not found — install ${APT_TOOLS[*]} manually"; fi

  info "2/6 Go tools"
  if need_go; then for entry in "${GO_TOOLS[@]}"; do
      bin="${entry%%:*}"; pkg="${entry#*:}"
      have "$bin" && { ok "go $bin"; continue; }
      info "go install $bin"; GOFLAGS=-mod=mod go install -v "${pkg}@latest" >/dev/null 2>&1 \
        && ok "go $bin" || miss "go $bin (retry manually: go install ${pkg}@latest)"
    done; fi

  info "3/6 pipx tools"
  have pipx || { python3 -m pip install --user pipx >/dev/null 2>&1; }
  for t in "${PIPX_TOOLS[@]}"; do have "$t" && ok "pipx $t" || { info "pipx install $t"; pipx install "$t" >/dev/null 2>&1 && ok "pipx $t" || miss "pipx $t"; }; done

  info "4/6 python modules (for jsrecon_deep / report / jwt-forge)"
  for entry in "${PY_MODULES[@]}"; do pip="${entry%%:*}"; imp="${entry#*:}"
      python3 -c "import ${imp}" 2>/dev/null && ok "py $pip" \
      || { python3 -m pip install --user --break-system-packages "$pip" >/dev/null 2>&1 && ok "py $pip" || miss "py $pip"; }; done

  info "5/6 nuclei templates + gf patterns"
  have nuclei && { nuclei -update-templates -silent >/dev/null 2>&1 && ok "nuclei templates" || miss "nuclei templates"; }
  if [ ! -d "$HOME/.gf" ] || [ -z "$(ls -A "$HOME/.gf" 2>/dev/null)" ]; then
    info "fetching gf patterns"; mkdir -p "$HOME/.gf"
    git clone -q https://github.com/tomnomnom/gf /tmp/_gf 2>/dev/null && cp /tmp/_gf/examples/*.json "$HOME/.gf/" 2>/dev/null
    git clone -q https://github.com/1ndianl33t/Gf-Patterns /tmp/_gfp 2>/dev/null && cp /tmp/_gfp/*.json "$HOME/.gf/" 2>/dev/null
    ok "gf patterns -> ~/.gf ($(ls "$HOME/.gf" 2>/dev/null | wc -l))"
  else ok "gf patterns present"; fi

  info "6/6 wordlist"
  WL="$HOME/.local/share/seclists-common.txt"; mkdir -p "$(dirname "$WL")"
  [ -s "$WL" ] || { curl -s https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt -o "$WL" 2>/dev/null && ok "wordlist -> $WL" || miss "wordlist"; }

  echo; info "add this to your ~/.bashrc if not already:"
  echo '  export PATH="$PATH:$HOME/go/bin:$HOME/.local/bin"'
}

report_status() {
  echo -e "\n${CYAN}=== TOOL STATUS ===${NC}"
  local missing=0
  for entry in "${GO_TOOLS[@]}"; do b="${entry%%:*}"; have "$b" && ok "$b" || { miss "$b"; missing=$((missing+1)); }; done
  for t in "${PIPX_TOOLS[@]}" gron whatweb sourcemapper; do have "$t" && ok "$t" || { miss "$t"; missing=$((missing+1)); }; done
  for entry in "${PY_MODULES[@]}"; do imp="${entry#*:}"; python3 -c "import ${imp}" 2>/dev/null && ok "py:${entry%%:*}" || { miss "py:${entry%%:*}"; missing=$((missing+1)); }; done
  [ -d "$HOME/.gf" ] && ok "gf patterns" || { miss "gf patterns"; missing=$((missing+1)); }
  echo -e "\n${missing} missing."
}

echo -e "${GREEN}SecretCrawler v3 installer${NC}"
[ "$CHECK_ONLY" = 1 ] || install_all
report_status
