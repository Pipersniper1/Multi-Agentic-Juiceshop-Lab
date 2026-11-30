#!/usr/bin/env bash
# =============================================================================
# CYB 331 Agentic Secure-Code Review: one-command installer (Ubuntu / Debian)
#
#   bash install.sh                 # install everything
#   bash install.sh --skip-source   # skip the Juice Shop source build (no remediation)
#
# Safe to re-run: every step skips work that is already done.
# =============================================================================
set -eo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
SKIP_SOURCE=0
[[ "${1:-}" == "--skip-source" ]] && SKIP_SOURCE=1

step() { echo; echo "==> [$1/8] $2"; }
ok()   { echo "    ✓ $*"; }
warn() { echo "    ! $*"; }

if [[ "$(id -u)" -eq 0 ]]; then
  echo "Run this as your normal user (it uses sudo where needed), not as root."; exit 1
fi
if ! command -v apt-get >/dev/null; then
  echo "This installer supports Ubuntu/Debian (apt). See README for manual steps."; exit 1
fi

# -----------------------------------------------------------------------------
step 1 "System packages (git, python, docker, sqlmap, go)"
sudo apt-get update -y
sudo apt-get install -y git curl unzip python3 python3-venv python3-pip docker.io sqlmap golang-go
sudo systemctl enable --now docker
if ! id -nG "$USER" | grep -qw docker; then
  sudo usermod -aG docker "$USER"
  warn "added $USER to the docker group (takes effect in a new login; this script uses sudo meanwhile)"
fi
ok "system packages installed"

# -----------------------------------------------------------------------------
step 2 "dalfox (XSS scanner)"
export PATH="$PATH:$HOME/go/bin"
if ! command -v dalfox >/dev/null; then
  go install github.com/hahwul/dalfox/v2@latest
fi
grep -q 'go/bin' "$HOME/.bashrc" || echo 'export PATH=$PATH:$HOME/go/bin' >> "$HOME/.bashrc"
ok "dalfox: $(command -v dalfox)"

# -----------------------------------------------------------------------------
step 3 "fuxploider (file-upload scanner) -> ~/fuxploider"
if [[ ! -f "$HOME/fuxploider/fuxploider.py" ]]; then
  git clone --depth 1 https://github.com/almandin/fuxploider "$HOME/fuxploider"
fi
ok "fuxploider: $HOME/fuxploider/fuxploider.py"

# -----------------------------------------------------------------------------
step 4 "Node.js 22 via nvm (Remediation Agent runs Juice Shop from source)"
export NVM_DIR="$HOME/.nvm"
if [[ ! -s "$NVM_DIR/nvm.sh" ]]; then
  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash
fi
set +e                                   # nvm's own scripts don't tolerate `set -e`
# shellcheck disable=SC1091
. "$NVM_DIR/nvm.sh"
nvm install 22 >/dev/null && nvm alias default 22 >/dev/null
set -e
ok "node $(node --version), npm $(npm --version)"

# -----------------------------------------------------------------------------
step 5 "Python virtual environment + requirements.txt"
[[ -d venv ]] || python3 -m venv venv
venv/bin/pip install --upgrade pip -q
venv/bin/pip install -r requirements.txt -q
venv/bin/playwright install chromium
sudo "$ROOT/venv/bin/playwright" install-deps chromium
ok "Python packages + headless Chromium installed in ./venv"

# -----------------------------------------------------------------------------
step 6 ".env configuration"
if [[ ! -f .env ]]; then
  cat > .env <<'EOF'
LLM_PROVIDER=groq
GROQ_API_KEY=paste_your_key_here
GROQ_MODEL=openai/gpt-oss-120b
GROQ_BASE_URL=https://api.groq.com/openai/v1
TARGET_URL=http://localhost:3000
MAX_STEPS=14
TOOL_TIMEOUT=300
EOF
  warn "created .env: paste your Groq API key into it (free at https://console.groq.com)"
else
  ok ".env already exists (left unchanged)"
fi

# -----------------------------------------------------------------------------
step 7 "OWASP Juice Shop container (local only: 127.0.0.1:3000)"
if sudo docker ps -a --format '{{.Names}}' | grep -qx juiceshop; then
  sudo docker start juiceshop >/dev/null
else
  sudo docker run -d --name juiceshop -p 127.0.0.1:3000:3000 bkimminich/juice-shop >/dev/null
fi
for _ in $(seq 1 60); do
  curl -s -o /dev/null http://localhost:3000 && break
  sleep 2
done
if curl -s -o /dev/null http://localhost:3000; then ok "Juice Shop is up at http://localhost:3000"
else warn "Juice Shop is still starting; check with: curl -I http://localhost:3000"; fi

# -----------------------------------------------------------------------------
step 8 "Juice Shop source for the Remediation Agent -> ~/juice-shop (10+ min, one time)"
if [[ $SKIP_SOURCE -eq 1 ]]; then
  warn "skipped (--skip-source). Remediation will build it on the first pipeline run instead."
else
  [[ -d "$HOME/juice-shop/.git" ]] || git clone --depth 1 https://github.com/juice-shop/juice-shop "$HOME/juice-shop"
  if [[ ! -d "$HOME/juice-shop/node_modules" || ! -d "$HOME/juice-shop/frontend/dist" ]]; then
    (cd "$HOME/juice-shop" && CYPRESS_INSTALL_BINARY=0 npm install)
  fi
  ok "source ready at ~/juice-shop"
fi

# -----------------------------------------------------------------------------
echo
echo "============================================================"
echo " Install complete. Checks:"
for t in git docker sqlmap dalfox node npm; do
  if command -v "$t" >/dev/null; then echo "   ✓ $t"; else echo "   ✗ $t  (not on PATH)"; fi
done
[[ -f "$HOME/fuxploider/fuxploider.py" ]] && echo "   ✓ fuxploider" || echo "   ✗ fuxploider"
grep -q 'paste_your_key_here' .env && echo "   ✗ GROQ_API_KEY not set yet: edit .env" || echo "   ✓ GROQ_API_KEY set"
echo
echo " Next:"
echo "   1. Open a NEW terminal (so PATH, nvm and docker-group changes apply)"
echo "   2. cd \"$ROOT\" && source venv/bin/activate"
echo "   3. python3 orchestrator.py"
echo "============================================================"
