#!/usr/bin/env bash
# Shared PM2 launcher for both roles. Unlock the mining wallet over local IPC.
set -euo pipefail
umask 077

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

check_database() {
    local db=$1/chaindata manifest
    [[ -d "$1" && ! -L "$1" && -d "$db" && ! -L "$db" &&
       -s "$1/nodekey" && ! -L "$1/nodekey" && -f "$db/CURRENT" && ! -L "$db/CURRENT" ]] ||
        die "Incomplete node data in $1. Refusing to replace it."
    IFS= read -r manifest < "$db/CURRENT" || die "Cannot read $db/CURRENT."
    [[ "$manifest" =~ ^MANIFEST-[0-9]+$ && -s "$db/$manifest" && ! -L "$db/$manifest" ]] ||
        die "Incomplete database at $db. Check your data or use a fresh CYPHER_DATADIR."
}

prepare_data() (
    local mode=$1 stage
    exec 9<"$CYPHER_DATADIR"
    flock -n 9 || die "Another launcher is preparing this directory."
    if [[ -e "$CYPHER_DATADIR/cypher" || -L "$CYPHER_DATADIR/cypher" ]]; then
        check_database "$CYPHER_DATADIR/cypher"
        return
    fi
    [[ "$mode" != --pm2 ]] || die "Node data missing on restart. Check CYPHER_DATADIR."
    # Only publish the new node directory after a complete, successful init.
    stage=$(mktemp -d "$CYPHER_DATADIR/.init.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    "$bin" --datadir "$stage" init "$root/genesis.json"
    check_database "$stage/cypher"
    mv -nT -- "$stage/cypher" "$CYPHER_DATADIR/cypher"
    [[ ! -e "$stage/cypher" ]] || die "Node directory appeared during setup. Left unchanged."
)

# A single public enode serves both as the static TCP peer and as the v4/v5 seed.
# Reject other TOML settings, including unexpected RPC overrides.
read_seed() {
    python3 -I - "$root/bft-peers.toml" <<'PY'
import ipaddress, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
match = re.fullmatch(r'\s*\[Node\.P2P\]\s+StaticNodes\s*=\s*\[\s*"(enode://[0-9a-fA-F]{128}@([0-9.]+):([0-9]+))"\s*,?\s*\]\s*', text)
if not match or not 1 <= int(match[3]) <= 65535:
    sys.exit("Expected one static P2P enode in bft-peers.toml.")
ipaddress.IPv4Address(match[2])
print(match[1])
PY
}

start_miner_pm2() {
    local name=$1 script=$2
    command -v pm2 >/dev/null || die "Install PM2 with ./update.sh first."
    # Serialize registration even across two checkouts using the same PM2 daemon.
    local home=${PM2_HOME:-$HOME/.pm2}
    mkdir -p -- "$home"
    exec 8<"$home"
    flock -n 8 || die "Another PM2 launcher is running."
    pm2 jlist --silent | python3 -I -c '
import json, sys
for process in json.load(sys.stdin):
    name = process.get("name")
    if name in ("cypher-miner", "cypher-rpc-miner"):
        sys.exit(f"{name} already registered. Use pm2 restart {name} or remove that entry before switching modes.")
'
    NODE_IP=${NODE_IP:-$(curl -q -4fsS --max-time 10 https://ifconfig.io)} ||
        die "Cannot detect your IPv4 address. Set NODE_IP and retry."
    export NODE_IP CYPHER_DATADIR
    check_network "$name"
    prepare_data start
    printf 'Using %s. After sync, attach over IPC and run miner.start().\n' "$CYPHER_DATADIR"
    exec pm2 start "$script" --name "$name" --cwd "$root" \
        --interpreter /bin/bash --kill-timeout 120000 --restart-delay 3000 --max-restarts 5 -- --pm2
}

check_network() {
    python3 -I - "$NODE_IP" "$1" <<'PY'
import ipaddress, socket, sys
try:
    ip = ipaddress.IPv4Address(sys.argv[1])
    if ip.is_unspecified or ip.is_multicast:
        raise ValueError
except ValueError:
    sys.exit("Set NODE_IP to this server's reachable IPv4 address.")
ports = [('tcp', 30303), ('udp', 30303), ('udp', 7012)]
if sys.argv[2] == 'cypher-rpc-miner':
    ports.extend([('tcp', 18545), ('tcp', 8000)])
for proto, port in ports:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM) as sock:
        if proto == 'tcp':
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(('127.0.0.1' if port == 18545 else '0.0.0.0', port))
        except OSError as err:
            sys.exit(f"Cannot bind {proto.upper()} {port}: {err.strerror}")
PY
}

launch_miner() {
    local name=$1 script=$2 root bin seed
    shift 2
    root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
    cd -- "$root"
    bin="$root/build/bin/cypher"
    [[ $(uname -sm) == 'Linux x86_64' ]] || die "Use Debian or Ubuntu on x86-64."
    [[ -x "$bin" && -x "$root/build/bin/qc" ]] || die "Run make cypher to build cypher and qc."
    [[ $# == 0 || ( $# == 1 && ( $1 == --setup-only || ( $1 == --pm2 && -n ${pm_id:-} ) ) ) ]] ||
        die "Usage: $script [--setup-only]"
    printf '%s  genesis.json\n' '29c02c11d69119f823b04bae3bc12922043beb5f34f49879f3bbbef998134d0b' |
        sha256sum --status -c - || die "Expected the bundled 1616666 genesis.json."
    seed=$(read_seed)
    if [[ ${1:-} == --pm2 ]]; then
        : "${CYPHER_DATADIR:?Missing PM2 data directory}" "${NODE_IP:?Missing PM2 node IP}"
    else
        CYPHER_DATADIR=${CYPHER_DATADIR:-"$HOME/chaindb-1616666"}
        mkdir -p -- "$CYPHER_DATADIR"
    fi
    CYPHER_DATADIR=$(cd -- "$CYPHER_DATADIR" && pwd -P)
    [[ "$CYPHER_DATADIR" != / && "$CYPHER_DATADIR" != "$root" ]] ||
        die "Use a dedicated data directory."
    case ${1:-} in
        --setup-only) prepare_data --setup-only; echo "Data ready in $CYPHER_DATADIR"; return ;;
        --pm2) check_network "$name"; prepare_data --pm2 ;;
        *) start_miner_pm2 "$name" "$script" ;;
    esac

    local http=()
    if [[ "$name" == cypher-rpc-miner ]]; then
        http=(--http --http.addr 127.0.0.1 --http.port 18545
              --http.api eth,net,web3 --http.vhosts localhost --rpc.gascap 50000000)
        start_gateway
    fi
    exec "$bin" --networkid 1616666 --datadir "$CYPHER_DATADIR" \
        --config "$root/bft-peers.toml" --bootnodes "$seed" --discovery.dns "" \
        --nat "extip:$NODE_IP" --port 30303 --rnetport 7002 \
        --syncmode full --gcmode archive --cache 512 \
        --miner.threads 1 --verbosity 3 --metrics "${http[@]}"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    launch_miner cypher-miner ./start-miner.sh "$@"
fi
