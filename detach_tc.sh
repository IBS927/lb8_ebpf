#!/bin/bash
set -euo pipefail

# Detach tc eBPF programs and remove clsact qdisc from 8 container devs and FPGA dev.

FPGA_DEV="enp2s0f1"
CONTAINER_DEVS_DEFAULT=("eth12" "eth13" "eth14" "eth15" "eth16" "eth17" "eth18" "eth19")
CONTAINER_DEVS=("${CONTAINER_DEVS_DEFAULT[@]}")

usage() {
  cat <<EOF
Usage: $0 [--container-devs "eth12 eth13 ... eth19"] [--fpga-dev <dev>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --container-devs)
      read -r -a CONTAINER_DEVS <<<"$2"
      shift 2
      ;;
    --fpga-dev) FPGA_DEV="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown arg: $1" >&2; usage; exit 1;;
  esac
done

if [[ "${#CONTAINER_DEVS[@]}" -ne 8 ]]; then
  echo "ERROR: --container-devs must specify exactly 8 devices (got ${#CONTAINER_DEVS[@]})." >&2
  exit 1
fi

set -x
for dev in "${CONTAINER_DEVS[@]}"; do
  tc qdisc del dev "$dev" clsact 2>/dev/null || true
done

if [[ -n "$FPGA_DEV" ]]; then
  tc qdisc del dev "$FPGA_DEV" clsact 2>/dev/null || true
fi
set +x
echo "Detach complete."

