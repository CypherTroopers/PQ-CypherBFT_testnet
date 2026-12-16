#!/usr/bin/env bash
# Shared PM2 launcher for both publicTestNet roles. Mining is started over IPC.
set -euo pipefail
umask 077

start_miner_pm2() {
    local name=$1 script=$2 mode=$3 root
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    cd -- "$root"
    command -v pm2 >/dev/null || { echo "Install PM2 with ./update.sh first." >&2; exit 1; }

    # PM2 can reuse a stopped process's old arguments. Never silently switch
    # modes or start two processes against the same snapshot and ports.
    exec 8<"$root/start-miner.sh"
    flock -n 8 || { echo "Another PM2 launcher is running." >&2; exit 1; }
    pm2 jlist --silent | python3 -I -c '
import json, sys
for process in json.load(sys.stdin):
    name = process.get("name")
    if name in ("cypher-miner", "cypher-rpc-miner"):
        sys.exit(f"{name} already registered. Use pm2 restart {name} or remove that entry before switching modes.")
'

    # Complete the original checks and any first download outside the restart loop.
    ./start.sh --setup-only
    CYPHER_DATADIR=$(cd -- "${CYPHER_DATADIR:-$HOME/chaindb-161666}" && pwd -P)
    NODE_IP=${NODE_IP:-$(curl -4fsS --max-time 10 https://ifconfig.io)} ||
        { echo "Cannot detect your IPv4 address. Set NODE_IP and retry." >&2; exit 1; }
    python3 -I -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$NODE_IP" 2>/dev/null ||
        { echo "Set NODE_IP to a valid IPv4 address." >&2; exit 1; }
    export CYPHER_DATADIR NODE_IP

    # PM2 treats a script name containing spaces as a shell command.
    exec pm2 start "$script" --name "$name" --cwd "$root" \
        --interpreter /bin/bash --kill-timeout 120000 --restart-delay 3000 --max-restarts 5 -- "$mode"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    (( $# == 0 )) || { echo "Usage: ./start-miner.sh" >&2; exit 1; }
    start_miner_pm2 cypher-miner ./start.sh --no-console
fi
