#!/usr/bin/env bash
# Open the local IPC console for either PM2 role.
set -euo pipefail
umask 077
unset CDPATH
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
(( $# == 0 )) || die "Usage: ./atach.sh"
[[ -x ./build/bin/cypher ]] || die "Run make cypher first."

data=${CYPHER_DATADIR:-"$HOME/chaindb-1616666"}
[[ -S "$data/cypher.ipc" ]] ||
    die "No IPC socket at $data/cypher.ipc. Check pm2 status and CYPHER_DATADIR."
data=$(cd -- "$data" && pwd -P)
exec ./build/bin/cypher attach "ipc:$data/cypher.ipc"
