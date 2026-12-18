#!/usr/bin/env bash
set -e

SCRIPT_NAME="traffic_lookup.py"

# 1. Verify root privileges (required for apt-get, tcpdump, and ss process inspection)
if [ "$EUID" -ne 0 ]; then
  echo "[-] Root privileges required. Run with: sudo -E ./run.sh"
  exit 1
fi

# 2. Verify the Python dashboard script exists
if [ ! -f "$SCRIPT_NAME" ]; then
  echo "[-] Error: '$SCRIPT_NAME' not found in $(pwd)"
  exit 1
fi

# 3. Warn if IPINFO_TOKEN is not set in the environment
if [ -z "$IPINFO_TOKEN" ]; then
  echo "[!] Warning: IPINFO_TOKEN is not set in your environment."
  echo "    Make sure you pasted your token inside $SCRIPT_NAME or run:"
  echo "    export IPINFO_TOKEN=\"your_token\" && sudo -E ./run.sh"
  sleep 2
fi

# 4. Install required Ubuntu system packages
echo "[*] Checking and installing system dependencies (tcpdump, iproute2, python3-venv)..."
apt-get update -qq
apt-get install -y -qq python3 python3-venv tcpdump iproute2

# 5. Create an isolated virtual environment for Python packages
if [ ! -d ".venv" ]; then
  echo "[*] Creating Python virtual environment (.venv)..."
  python3 -m venv .venv
fi

# 6. Install/upgrade the official IPinfo SDK and requests
echo "[*] Installing Python dependencies (ipinfo, requests)..."
.venv/bin/pip install -q --upgrade ipinfo requests

# 7. Launch the curses dashboard
echo "[+] Launching live traffic dashboard..."
sleep 0.5
.venv/bin/python3 "$SCRIPT_NAME"
