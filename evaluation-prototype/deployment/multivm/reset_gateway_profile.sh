#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if (( $# == 0 )); then
  set -- enp3s0 enp11s0 enp26s0
fi

for interface in "$@"; do
  "$SCRIPT_DIR/reset_netem.sh" "$interface"
done
