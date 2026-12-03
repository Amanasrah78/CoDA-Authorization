#!/usr/bin/env bash
set -euo pipefail

PROFILE="${1:-clean}"
shift || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if (( $# == 0 )); then
  set -- enp3s0 enp11s0 enp26s0
fi

for interface in "$@"; do
  "$SCRIPT_DIR/apply_netem.sh" "$interface" "$PROFILE"
done
