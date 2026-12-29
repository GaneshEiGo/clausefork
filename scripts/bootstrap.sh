#!/usr/bin/env bash
# ClauseFork bootstrap script for Fly.io Sprite (hackmas-agent)
# Enforces zero-secrets discipline: gateway URLs live ONLY in ~/.config/clausefork/gateways.env (chmod 600).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GW_DIR="${HOME}/.config/clausefork"
GW_FILE="${GW_DIR}/gateways.env"

echo "==> [ClauseFork] Bootstrapping in ${REPO_ROOT}"

# 1. Verify runtime toolchain
python3 --version
git --version

# 2. Ensure private gateways.env exists outside Git with 0600 permissions
mkdir -p "${GW_DIR}"
chmod 700 "${GW_DIR}"
if [[ ! -f "${GW_FILE}" ]]; then
  cp "${REPO_ROOT}/.env.example" "${GW_FILE}"
  chmod 600 "${GW_FILE}"
  echo "==> Created template ${GW_FILE} (chmod 600). Populate your 5 sprite.internal gateway URLs before live runs."
else
  chmod 600 "${GW_FILE}"
  echo "==> Verified ${GW_FILE} permissions (0600)."
fi

# 3. Verify zero API keys leaked in environment
if env | grep -Eqi '(AIza|ghp_|gho_|pcsk_|sk-|BOX_TOKEN|DEEPGRAM_API_KEY|FLY_API_TOKEN|SPRITES_TOKEN)'; then
  echo "ERROR: Detected secret-like token in shell environment! Unset all API keys before running ClauseFork." >&2
  exit 1
fi

# 4. Install Python dependencies inside virtualenv
cd "${REPO_ROOT}"
if [[ ! -d ".venv" ]]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
pip install --upgrade pip --quiet
pip install -r requirements.txt --quiet

# 5. Run core verification suite
echo "==> Running ClauseFork verification tests..."
python3 -m unittest discover -s tests -v

echo ""
echo "==> Bootstrap complete! Next commands on hackmas-agent:"
echo "  1) source .venv/bin/activate && python3 scripts/smoke_test_connectors.py"
echo "  2) python3 scripts/seed_box_and_cache_demo.py"
echo "  3) uvicorn backend.main:app --host 0.0.0.0 --port 8080"
echo "  4) (From your local machine) fly sprites url update --sprite hackmas-agent --auth public"