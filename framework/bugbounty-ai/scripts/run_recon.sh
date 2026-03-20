#!/usr/bin/env bash
# =============================================================================
#  scripts/run_recon.sh
#  Automated recon pipeline — runs all tools and saves outputs to recon/
#
#  Usage:
#    chmod +x scripts/run_recon.sh
#    ./scripts/run_recon.sh -t target.com
#    ./scripts/run_recon.sh -t target.com -w wordlist.txt -o recon/
#
#  After this script finishes, run the AI pipeline:
#    python scripts/run_ai.py --target target.com
# =============================================================================

set -euo pipefail

# ── Defaults ─────────────────────────────────────────────────────────────────
TARGET=""
WORDLIST="/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt"
RECON_DIR="recon"
THREADS=50
NMAP_FLAGS="-sV -sC --open -T4"
NUCLEI_TEMPLATES="cves,vulnerabilities,misconfiguration,exposures"
DATE=$(date +%F)

# ── Colours ──────────────────────────────────────────────────────────────────
GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
info()  { echo -e "${GREEN}[*]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; exit 1; }
ok()    { echo -e "${GREEN}[✔]${NC} $*"; }

# ── Parse args ───────────────────────────────────────────────────────────────
while getopts "t:w:o:T:" opt; do
  case $opt in
    t) TARGET="$OPTARG" ;;
    w) WORDLIST="$OPTARG" ;;
    o) RECON_DIR="$OPTARG" ;;
    T) THREADS="$OPTARG" ;;
    *) error "Usage: $0 -t target.com [-w wordlist] [-o recon_dir] [-T threads]" ;;
  esac
done

[[ -z "$TARGET" ]] && error "Target (-t) is required."

# ── Setup dirs ───────────────────────────────────────────────────────────────
mkdir -p "$RECON_DIR"/{nuclei,nmap,httpx,wayback,js,cve,logs,payloads}
info "Recon dir: $RECON_DIR"
info "Target   : $TARGET"
echo ""

# ── 1. Subdomain enumeration ─────────────────────────────────────────────────
SCOPE_FILE="$RECON_DIR/scope_${DATE}.txt"
if command -v subfinder &>/dev/null; then
  info "Running subfinder…"
  subfinder -d "$TARGET" -silent -o "$SCOPE_FILE"
  ok "subfinder → $SCOPE_FILE ($(wc -l < "$SCOPE_FILE") subdomains)"
else
  warn "subfinder not found — creating single-target scope file."
  echo "$TARGET" > "$SCOPE_FILE"
fi

# ── 2. HTTPX — live hosts + tech detection ───────────────────────────────────
HTTPX_OUT="$RECON_DIR/httpx/endpoints_${DATE}.json"
if command -v httpx &>/dev/null; then
  info "Running httpx…"
  httpx -l "$SCOPE_FILE" \
        -json \
        -tech-detect \
        -status-code \
        -title \
        -server \
        -threads "$THREADS" \
        -silent \
        -o "$HTTPX_OUT" || warn "httpx returned non-zero exit."
  ok "httpx → $HTTPX_OUT"
else
  warn "httpx not found — skipping."
fi

# ── 3. Nmap — port scan ───────────────────────────────────────────────────────
NMAP_BASE="$RECON_DIR/nmap/scan_${DATE}"
if command -v nmap &>/dev/null; then
  info "Running nmap on $TARGET…"
  nmap $NMAP_FLAGS -oA "$NMAP_BASE" "$TARGET" -p 21,22,23,25,53,80,110,143,443,445,\
3306,3389,5432,5900,6379,8080,8443,8888,9200,27017 \
    --script=banner,http-title,ssl-cert \
    -v 2>/dev/null || warn "nmap returned non-zero exit."
  ok "nmap → ${NMAP_BASE}.xml"
else
  warn "nmap not found — skipping."
fi

# ── 4. Nuclei — vulnerability scan ───────────────────────────────────────────
NUCLEI_OUT="$RECON_DIR/nuclei/scan_${DATE}.jsonl"
if command -v nuclei &>/dev/null; then
  info "Running nuclei…"
  nuclei -l "$SCOPE_FILE" \
         -t "$NUCLEI_TEMPLATES" \
         -json \
         -silent \
         -o "$NUCLEI_OUT" \
         -c "$THREADS" || warn "nuclei returned non-zero exit."
  ok "nuclei → $NUCLEI_OUT"
else
  warn "nuclei not found — skipping."
fi

# ── 5. GAU / Waybackurls ─────────────────────────────────────────────────────
GAU_OUT="$RECON_DIR/wayback/gau_${DATE}.txt"
WB_OUT="$RECON_DIR/wayback/waybackurls_${DATE}.txt"
if command -v gau &>/dev/null; then
  info "Running gau…"
  gau "$TARGET" --threads "$THREADS" --o "$GAU_OUT" || warn "gau returned non-zero exit."
  ok "gau → $GAU_OUT"
fi
if command -v waybackurls &>/dev/null; then
  info "Running waybackurls…"
  echo "$TARGET" | waybackurls > "$WB_OUT" || warn "waybackurls returned non-zero exit."
  ok "waybackurls → $WB_OUT"
fi

# ── 6. Katana — JavaScript extraction ────────────────────────────────────────
if command -v katana &>/dev/null && [[ -f "$HTTPX_OUT" ]]; then
  info "Running katana (JS extraction)…"
  JS_URLS=$(jq -r '.url' "$HTTPX_OUT" 2>/dev/null | head -20 || true)
  if [[ -n "$JS_URLS" ]]; then
    echo "$JS_URLS" | while read -r url; do
      katana -u "$url" -jc -d 2 -silent 2>/dev/null \
        | grep '\.js$' \
        | head -5 \
        | while read -r js_url; do
            FNAME=$(echo "$js_url" | md5sum | cut -c1-8)
            wget -q -O "$RECON_DIR/js/${FNAME}.js" "$js_url" 2>/dev/null || true
          done
    done
    ok "katana → recon/js/"
  fi
else
  warn "katana not found or no HTTPX output — skipping JS extraction."
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "═══════════════════════════════════════════════"
ok  "Recon complete for $TARGET"
echo "  Scope     : $SCOPE_FILE"
echo "  HTTPX     : $HTTPX_OUT"
echo "  Nmap      : ${NMAP_BASE}.xml"
echo "  Nuclei    : $NUCLEI_OUT"
echo "  Wayback   : $RECON_DIR/wayback/"
echo "  JS files  : $RECON_DIR/js/"
echo "═══════════════════════════════════════════════"
echo ""
echo -e "${GREEN}Next step:${NC}"
echo "  python scripts/run_ai.py --target $TARGET --recon-dir $RECON_DIR --report html"
