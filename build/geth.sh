#!/usr/bin/env bash
# Prepare the execution dependency without writing into the shared Go cache.
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
module=github.com/ethereum/go-ethereum
version=v1.17.12
dest=build/cache/geth-$version-pqfees1
mkdir -p build/cache
exec 9<build/cache
flock 9
tmp=$(mktemp -d build/cache/geth.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT

# Resolve outside the main module's replace directive. Verify both the
# downloaded archive and the extracted source against the pinned checksums.
grep -F "$module $version" go.sum > "$tmp/go.sum"
test "$(wc -l < "$tmp/go.sum")" = 2
printf 'module cypher.build/geth\n\ngo 1.25.0\nrequire %s %s\n' "$module" "$version" > "$tmp/go.mod"
(
    cd "$tmp"
    export GOWORK=off GO111MODULE=on GOFLAGS=-mod=readonly
    go mod download "$module"
    go mod verify
    src=$(go list -m -f '{{.Dir}}' "$module")
    cp -R -- "$src" source
    chmod -R u+w source
)
patch --batch --fuzz=0 -s -d "$tmp/source" -p1 < build/geth.patch
if [[ -e "$dest" || -L "$dest" ]]; then
    if [[ -L "$dest" ]] || ! diff -qr --no-dereference "$dest" "$tmp/source"; then
        echo "Unexpected changes in $dest. Move it aside and rebuild." >&2
        exit 1
    fi
else
    mv -T -- "$tmp/source" "$dest"
fi
