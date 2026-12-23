#!/usr/bin/env bash
# Install or refresh the build and node tools on Debian/Ubuntu amd64.
# Go and Node.js are system-wide. Rust belongs to the invoking user.
set -Eeuo pipefail
umask 022
trap 'rc=$?; printf "update.sh failed at line %d (exit %d).\n" "$LINENO" "$rc" >&2; exit "$rc"' ERR

die() { printf 'update.sh: %s\n' "$*" >&2; exit 1; }
as_root() {
    if (( EUID == 0 )); then "$@"; else sudo -H -- "$@"; fi
}
download() {
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
        --retry 3 --connect-timeout 20 --max-time 1200 -o "$2" "$1"
}

(( $# == 0 )) || die "Usage: $0"
[[ -r /etc/os-release ]] || die "Debian or Ubuntu is required."
# shellcheck disable=SC1091
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) ;;
    *) die "Unsupported OS: ${ID:-unknown}. Expected Debian or Ubuntu." ;;
esac
# crypto/bls/lib contains x86-64 ELF archives. Check before changing any packages.
[[ $(uname -m) == x86_64 && $(dpkg --print-architecture) == amd64 ]] ||
    die "The bundled BLS libraries require Linux amd64."
if (( EUID != 0 )) && ! command -v sudo >/dev/null; then
    die "Run as root or as a user with sudo."
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
prefix=/usr/local
system_path="$prefix/bin:/usr/bin:/bin:/usr/sbin:/sbin"
if [[ -e "$prefix/go" && ! -x "$prefix/go/bin/go" ]]; then
    die "Refusing to replace an unrecognized $prefix/go. Inspect it first."
fi
export PATH="$system_path:$PATH"
packages=(
    sudo build-essential cmake patch pkg-config libssl-dev openssl libgmp-dev
    bzip2 m4 git curl wget texinfo python3 file ca-certificates pcscd
    coreutils tar gzip xz-utils zstd iproute2 util-linux
)
# Bootstrap n with a packaged npm on a fresh machine, without running a
# downloaded shell script as root. Never run a user's private npm with sudo.
if [[ ! -x "$prefix/bin/npm" && ! -x /usr/bin/npm ]]; then
    packages+=(npm)
fi
as_root env DEBIAN_FRONTEND=noninteractive apt-get update
as_root env DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove \
    -o Dpkg::Options::=--force-confold install "${packages[@]}"

# Both repositories update the same tools. Keep their installs serialized.
as_root mkdir -p "$prefix/bin"
exec 9<"$prefix"
flock -n 9 || die "Another toolchain update is running."
work=$(mktemp -d)
stage=
cleanup() {
    local rc=$?
    trap - EXIT ERR
    trap '' INT TERM HUP
    if [[ -n "$stage" ]]; then
        # A failed switch must not discard the only copy of a working tool.
        if (( rc != 0 )); then
            if [[ -e "$stage/previous-go" || -L "$stage/previous-go" ]]; then
                if [[ -e "$prefix/go" || -L "$prefix/go" ]]; then
                    as_root mv -T -- "$prefix/go" "$stage/failed-go"
                fi
                as_root mv -T -- "$stage/previous-go" "$prefix/go"
            fi
            if [[ -f "$stage/previous-n" ]]; then
                as_root mv -fT -- "$stage/previous-n" "$prefix/bin/n"
            fi
        fi
        as_root rm -rf -- "$stage"
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
stage=$(as_root mktemp -d "$prefix/.cypher-update.XXXXXXXXXX")
# Allow the invoking user to test the staged binaries without root privileges.
as_root chmod 711 "$stage"

# Select the newest stable archive for this platform and its exact digest.
download 'https://go.dev/dl/?mode=json' "$work/go.json"
metadata=$(python3 -I - "$work/go.json" "$repo/go.mod" <<'PY'
import json, pathlib, re, sys

def version(s):
    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", s):
        raise SystemExit("Invalid Go version in release metadata or go.mod")
    return tuple(map(int, s.split(".")))

mod = pathlib.Path(sys.argv[2])
minimum = "1.27.5"
if mod.is_file():
    match = re.search(r"^go\s+(\S+)", mod.read_text(), re.M)
    if not match:
        raise SystemExit("Missing Go requirement in go.mod")
    minimum = match.group(1)
releases = json.loads(pathlib.Path(sys.argv[1]).read_text())
stable = [r for r in releases if r.get("stable") is True and r["version"].startswith("go")]
if not stable:
    raise SystemExit("Missing stable Go release")
latest = max(stable, key=lambda r: version(r["version"][2:]))
name = latest["version"]
if version(name[2:]) < version(minimum):
    raise SystemExit(f"{name} is too old for this repository (Go {minimum} required)")
files = [f for f in latest["files"] if f["filename"] == name + ".linux-amd64.tar.gz"
         and f["os"] == "linux" and f["arch"] == "amd64" and f["kind"] == "archive"]
if len(files) != 1 or not re.fullmatch(r"[0-9a-f]{64}", files[0]["sha256"]):
    raise SystemExit("Missing or ambiguous Go archive or SHA-256")
print(name, files[0]["sha256"])
PY
)
read -r go_version go_sha <<< "$metadata"
go_matches() {
    local result
    result=$(GOENV=off GOTOOLCHAIN=local GOROOT="$1" "$1/bin/go" version) || return 1
    [[ "$result" == "go version $go_version linux/amd64" && -x "$1/bin/gofmt" ]]
}
replace_go=false
if [[ ! -x "$prefix/go/bin/go" ]] || ! go_matches "$prefix/go"; then
    download "https://go.dev/dl/${go_version}.linux-amd64.tar.gz" "$work/go.tar.gz"
    # Verify the root-owned copy that tar will actually read.
    as_root install -m 600 "$work/go.tar.gz" "$stage/go.tar.gz"
    printf '%s  %s\n' "$go_sha" "$stage/go.tar.gz" | as_root sha256sum --check -
    as_root tar --no-same-owner -C "$stage" -xzf "$stage/go.tar.gz"
    go_matches "$stage/go" || die "Staged Go toolchain failed validation."
    replace_go=true
fi

# Keep the existing Node.js LTS, n, npm and PM2 workflow.
npm_bin="$prefix/bin/npm"
if [[ ! -x "$npm_bin" ]]; then npm_bin=/usr/bin/npm; fi
if [[ -f "$prefix/bin/n" && ! -L "$prefix/bin/n" ]]; then
    as_root mv -T -- "$prefix/bin/n" "$stage/previous-n"
fi
as_root env PATH="$system_path" "$npm_bin" install -g --prefix "$prefix" n@latest
as_root env PATH="$system_path" N_PREFIX="$prefix" "$prefix/bin/n" lts
as_root env PATH="$system_path" "$prefix/bin/npm" install -g --prefix "$prefix" npm@latest pm2@latest
hash -r

# Use the platform installer and its published SHA-256 for a new rustup.
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
if ! command -v rustup >/dev/null; then
    rust_url=https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
    download "$rust_url.sha256" "$work/rustup-init.sha256"
    download "$rust_url" "$work/rustup-init"
    rust_sha=$(cut -d ' ' -f 1 "$work/rustup-init.sha256")
    [[ "$rust_sha" =~ ^[0-9a-f]{64}$ ]] || die "Invalid rustup SHA-256."
    printf '%s  %s\n' "$rust_sha" "$work/rustup-init" | sha256sum --check -
    chmod 700 "$work/rustup-init"
    "$work/rustup-init" -y --profile minimal --default-toolchain stable
else
    # Respect rustup self-update settings, including distro-managed installs.
    rustup update stable
fi
rustup default stable

# Check the other tools before replacing Go or changing any of its links.
# Running the PM2 CLI for a version check can start a daemon.
[[ -x "$prefix/bin/pm2" ]] || die "PM2 executable missing."
node_version=$("$prefix/bin/node" -v)
npm_version=$("$prefix/bin/npm" -v)
n_version=$("$prefix/bin/n" --version)
pm2_version=$("$prefix/bin/node" -p "require('$prefix/lib/node_modules/pm2/package.json').version")
rustup_version=$(rustup --version)
rustc_version=$(rustc +stable --version)
cargo_version=$(cargo +stable --version)

# Move the verified tree on the same filesystem. Keep the old one until
# the new installation and the version checks have all succeeded.
if [[ "$replace_go" == true ]]; then
    if [[ -e "$prefix/go" || -L "$prefix/go" ]]; then
        as_root mv -T -- "$prefix/go" "$stage/previous-go"
    fi
    as_root mv -T -- "$stage/go" "$prefix/go"
fi
go_matches "$prefix/go" || die "Installed Go toolchain failed validation."
as_root ln -sfnT "$prefix/go/bin/go" "$prefix/bin/go"
as_root ln -sfnT "$prefix/go/bin/gofmt" "$prefix/bin/gofmt"
if [[ ! -e /etc/profile.d/golang.sh && ! -L /etc/profile.d/golang.sh ]]; then
    printf '%s\n' 'export PATH=/usr/local/go/bin:$PATH' | as_root tee /etc/profile.d/golang.sh >/dev/null
fi

echo "========== Installed Versions =========="
printf 'node %s\nnpm %s\nn %s\npm2 %s\n' "$node_version" "$npm_version" "$n_version" "$pm2_version"
printf '%s\n' "$rustup_version" "$rustc_version" "$cargo_version" "go version $go_version linux/amd64"
echo "========================================"
if [[ -f /var/run/reboot-required ]]; then echo "A reboot is required."; fi
