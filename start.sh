#!/usr/bin/env bash
# VulnHunter launcher — Kali / Linux / WSL2
set -e
cd "$(dirname "$0")"

echo "[*] VulnHunter — starting up"

# Optional system tools (graceful demo fallback if missing)
for t in nmap nikto searchsploit gobuster wkhtmltopdf; do
  command -v "$t" >/dev/null 2>&1 && echo "    [+] $t found" || echo "    [-] $t missing (demo fallback)"
done

# Python venv
if [ ! -d ".venv" ]; then
  echo "[*] Creating virtualenv"
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Installing Python deps"
pip install -q --upgrade pip
pip install -q -r backend/requirements.txt

echo "[*] Launching VulnHunter on http://localhost:${VH_PORT:-8000}"
echo "    Default login: admin / changeme  (change via VH_ADMIN_PASS)"
cd backend
exec python -m uvicorn app:app --host "${VH_HOST:-0.0.0.0}" --port "${VH_PORT:-8000}"
