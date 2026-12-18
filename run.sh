#!/usr/bin/env bash
set -e

SCRIPT_NAME="traffic_lookup.py"

if [ "$EUID" -ne 0 ]; then
  echo "[-] Root privileges required. Run with: sudo ./run.sh"
  exit 1
fi

if [ ! -f "$SCRIPT_NAME" ]; then
  echo "[-] Error: '$SCRIPT_NAME' not found in $(pwd)"
  exit 1
fi

echo "[*] Installing required Ubuntu packages (tcpdump, iproute2, python3-requests)..."
apt-get update -qq
apt-get install -y -qq python3 python3-requests tcpdump iproute2

echo "[+] Launching live traffic dashboard..."
python3 "$SCRIPT_NAME"
