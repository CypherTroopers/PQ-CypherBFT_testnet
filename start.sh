#!/usr/bin/env bash
# Bootstrap or resume a publicTestNet participant. Never initialize the live DB.
set -euo pipefail
umask 077

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

mode=${1:-}
case "$mode" in
    '') ;;
    --setup-only|--no-console) ;;
    -h|--help)
        echo "Usage: ./start.sh [--setup-only | --no-console]"
        echo "Set CYPHER_DATADIR to change the data directory, NODE_IP to specify your IPv4 address."
        exit 0 ;;
    *) die "Unknown option: $mode. See ./start.sh --help." ;;
esac
(( $# <= 1 )) || die "Use one option at a time. See ./start.sh --help."

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
root=$(pwd -P)
bin="$root/build/bin/cypher"
[[ $(uname -sm) == 'Linux x86_64' ]] || die "This testnet build requires Linux x86-64."
[[ -x "$bin" && -x "$root/build/bin/qc" ]] || die "Run 'make cypher' to build cypher and qc."

data=${CYPHER_DATADIR:-"$HOME/chaindb-161666"}
[[ -d "$data" ]] || mkdir -p -- "$data"
data=$(cd -- "$data" && pwd -P)
[[ "$data" != / && ! -L "$data/cypher" ]] || die "Use a dedicated testnet data directory."
exec 9<"$data"
flock -n 9 || die "Another start.sh is using $data."

chain="$data/cypher/chaindata"
archive=chaindata0-393884.tar.zst
release=https://github.com/CypherTroopers/tarlatest/releases/download/393884
digest=5b4555f7f06db52d6ddc3392b487cd097631a21e0861e4bbc7e08ca6983ca4ff

# Check for an interrupted restore or a genesis-only database. Cypher checks
# the actual block hashes, historical committee and state before joining peers.
check_database() {
    local db=$1 manifest
    [[ -d "$db" && ! -L "$db" && -f "$db/CURRENT" ]] ||
        die "Missing or incomplete database at $db. Refusing to replace it."
    IFS= read -r manifest < "$db/CURRENT" || die "Cannot read $db/CURRENT. Left unchanged."
    [[ "$manifest" =~ ^MANIFEST-[0-9]+$ && -s "$db/$manifest" && -s "$db/ancient/hashes.ridx" ]] ||
        die "Incomplete database at $db. Check your data or use a fresh CYPHER_DATADIR."
}

# Keep the public roster and peer list in one place. Never overwrite local files.
public_file() (
    local name=$1 expected=$2 tmp
    cd -- "$data"
    if [[ ! -e "$name" && ! -L "$name" ]]; then
        tmp=$(mktemp ".${name}.XXXXXXXX")
        trap 'rm -f -- "$tmp"' EXIT
        awk -v file="$name" '
            $0 == "<!-- 161666 " file " -->" { found = 1; next }
            found && /^```/ { if (copy) exit; copy = 1; next }
            copy { print }
        ' "$root/README.md" > "$tmp"
        printf '%s  %s\n' "$expected" "$tmp" | sha256sum --status -c - ||
            die "Invalid $name in README.md."
        mv -nT -- "$tmp" "$name"
    fi
    [[ -f "$name" && ! -L "$name" ]] || die "Expected a regular file at $data/$name."
    printf '%s  %s\n' "$expected" "$name" | sha256sum --status -c - ||
        die "$data/$name does not match publicTestNet. Left unchanged."
)

fetch_release_file() {
    wget --no-hsts --timeout=30 --tries=3 --progress=dot:giga -O "$1" "$release/$1"
}

install_snapshot() (
    local stage tool
    [[ -f "$root/genesis.json" ]] || die "Missing genesis.json."
    for tool in wget tar zstd; do
        command -v "$tool" >/dev/null || die "Install $tool before the first start."
    done
    # Stage on the destination filesystem. Only remove the database created
    # by this init. A failed transfer must never publish a partial chaindata.
    stage=$(mktemp -d "$data/.setup.XXXXXXXX")
    trap 'rm -rf -- "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    echo "Initializing the original genesis in a temporary directory..."
    "$bin" --datadir "$stage" init "$root/genesis.json"
    [[ -s "$stage/cypher/chaindata/CURRENT" && -s "$stage/cypher/nodekey" ]] ||
        die "Genesis initialization did not create the expected database and node key."
    rm -rf -- "$stage/cypher/chaindata"

    cd -- "$stage"
    echo "Downloading and verifying the 393884 snapshot..."
    fetch_release_file "$archive.sha256"
    # Only accept a checksum for this exact archive and fork.
    [[ $(<"$archive.sha256") == "$digest  $archive" ]] || die "Unexpected release checksum."
    fetch_release_file "$archive"
    sha256sum --strict -c "$archive.sha256"
    echo "Restoring the snapshot..."
    tar --no-same-owner --no-same-permissions -I zstd -xf "$archive" -C cypher -- chaindata
    check_database "$stage/cypher/chaindata"

    mkdir -p -- "$data/cypher" "$data/keystore"
    if [[ ! -e "$data/cypher/nodekey" && ! -L "$data/cypher/nodekey" ]]; then
        mv -nT -- cypher/nodekey "$data/cypher/nodekey"
    fi
    mv -nT -- cypher/chaindata "$chain"
    [[ ! -e cypher/chaindata ]] || die "Database appeared during setup. Left unchanged."
)

new_db=false
if [[ -e "$chain" || -L "$chain" ]]; then
    check_database "$chain"
else
    new_db=true
fi
public_file committee.json f1ce997a8b36c7ed81df3498fa65c33a1b44115dabaec8fd63ed7bcf50a4efd4
public_file peers.toml 55c02192fd532578ac244731c49bbe3ef519dfd0835e7b5c2abd7786b55934de
if [[ "$new_db" == true ]]; then
    install_snapshot
fi
echo "Testnet data ready in $data"
[[ "$mode" != --setup-only ]] || exit 0

ip=${NODE_IP:-$(curl -4fsS --max-time 10 https://ifconfig.io)} ||
    die "Cannot detect your IPv4 address. Set NODE_IP and retry."
python3 -I -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$ip" 2>/dev/null ||
    die "Set NODE_IP to a valid IPv4 address."
bootnodes=$(awk -F '"' '$2 ~ /^enode:/ {print $2}' "$data/peers.toml" | paste -sd, -)
args=(console)
[[ "$mode" != --no-console ]] || args=()
exec "$bin" \
    --networkid 161666 --datadir "$data" \
    --forkcommittee "$data/committee.json" --config "$data/peers.toml" \
    --bootnodes "$bootnodes" --nat "extip:$ip" \
    --port 6000 --rnetport 7102 \
    --syncmode full --gcmode archive --cache 512 \
    --miner.threads 1 --verbosity 4 --metrics \
    "${args[@]}"
