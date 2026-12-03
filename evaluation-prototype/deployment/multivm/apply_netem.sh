#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-eth0}"
PROFILE="${2:-clean}"

sudo tc qdisc del dev "$IFACE" root 2>/dev/null || true

case "$PROFILE" in
  clean)
    echo "Network profile: clean"
    ;;

  5ms)
    sudo tc qdisc add dev "$IFACE" root netem delay 5ms
    echo "Network profile: 5 ms delay"
    ;;

  15ms)
    sudo tc qdisc add dev "$IFACE" root netem delay 15ms loss 0.1%
    echo "Network profile: 15 ms delay, 0.1% loss"
    ;;

  40ms)
    sudo tc qdisc add dev "$IFACE" root netem delay 40ms loss 0.5%
    echo "Network profile: 40 ms delay, 0.5% loss"
    ;;

  80ms)
    sudo tc qdisc add dev "$IFACE" root netem delay 80ms loss 1%
    echo "Network profile: 80 ms delay, 1% loss"
    ;;

  *)
    echo "Unknown profile: $PROFILE"
    exit 1
    ;;
esac

tc qdisc show dev "$IFACE"
