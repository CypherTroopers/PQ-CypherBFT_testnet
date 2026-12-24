#!/usr/bin/env bash
# Build the same five portable liboqs implementations for the node and wallet.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in native|wallet) mode=$1 ;; *) echo "Expected native or wallet" >&2; exit 2 ;; esac

root="$PWD/build/cache/liboqs-0.17.0"
mkdir -p "$root"
exec 9<"$root"
flock 9

# A first build needs HTTPS. Subsequent builds also work offline.
unpack() {
    local archive=$1 url=$2 hash=$3 dest=$4
    if [[ ! -f $archive ]]; then
        curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 30 --retry 3 "$url" -o "$archive.part"
        printf '%s  %s\n' "$hash" "$archive.part" | sha256sum --check -
        mv "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$hash" "$archive" | sha256sum --check -
    if [[ ! -d $dest ]]; then
        local tmp
        tmp=$(mktemp -d "$root/extract.XXXXXXXX")
        tar -xzf "$archive" --no-same-owner --strip-components=1 -C "$tmp"
        mv "$tmp" "$dest"
    fi
}
unpack "$root/liboqs.tar.gz" \
    https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83 \
    9efcddba2df9a0e8af9fc2c840a152a501cb1bb8b3bc271aa437bddee5ae0200 "$root/src"

flags=()
if [[ $mode == wallet ]]; then
    if [[ -z ${WASI_SDK_PATH:-} ]]; then
        [[ $(uname -sm) == 'Linux x86_64' ]] || { echo "Set WASI_SDK_PATH to WASI SDK 35." >&2; exit 1; }
        WASI_SDK_PATH="$root/wasi-sdk-35"
        unpack "$root/wasi-sdk-35.tar.gz" \
            https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz \
            92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72 "$WASI_SDK_PATH"
    fi
    flags+=("-DCMAKE_TOOLCHAIN_FILE=$WASI_SDK_PATH/share/cmake/wasi-sdk-p1.cmake"
            -DOQS_PERMIT_UNSUPPORTED_ARCHITECTURE=ON -DOQS_EMBEDDED_BUILD=ON
            -DCMAKE_C_FLAGS=-DSQISIGN_SINGLE_THREADED)
else
    flags+=(-DCMAKE_POSITION_INDEPENDENT_CODE=ON -DOQS_EMBEDDED_BUILD=OFF)
fi

out="$root/$mode"
# Configuring liboqs regenerates headers, triggering a complete C rebuild.
if [[ ! -f $out/Makefile || $0 -nt $out/Makefile ]]; then
    cmake -S "$root/src" -B "$out" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
        -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF \
        -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic \
        '-DOQS_MINIMAL_BUILD=SIG_falcon_padded_512;SIG_falcon_padded_1024;SIG_mayo_1;SIG_sqisign_p324_3;SIG_sqisign_p664_17' \
        "${flags[@]}"
fi
# Only the WebAssembly build replaces the OS reader with Web Crypto.
# Check cached builds as well as fresh configurations.
if [[ $mode == native ]] && ! grep -Fxq 'OQS_EMBEDDED_BUILD:BOOL=OFF' "$out/CMakeCache.txt"; then
    echo "Expected the native liboqs system random source." >&2
    exit 1
fi
cmake --build "$out" --target oqs --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"

if [[ $mode == wallet ]]; then
    "$WASI_SDK_PATH/bin/clang" -O3 -mexec-model=reactor -I"$out/include" \
        wallet/src/oqs.c "$out/lib/liboqs.a" -Wl,-z,stack-size=8388608 \
        -Wl,--strip-all -o "$out/signatures.wasm"
fi
