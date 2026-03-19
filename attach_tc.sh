#!/bin/bash
set -euo pipefail

# Build and attach tc eBPF programs for TOE <-> simple_proto translation (8-way LB).

OBJ="toe_tc.o"
SRC="toe_tc.c"
FPGA_DEV="enp2s0f1"      # optional: ingress on FPGA NIC for TOE->simple

# 8 container devices (ingress from container side: simple_proto -> TOE)
CONTAINER_DEVS_DEFAULT=("eth12" "eth13" "eth14" "eth15" "eth16" "eth17" "eth18" "eth19")
CONTAINER_DEVS=("${CONTAINER_DEVS_DEFAULT[@]}")

MAP_PATH="/sys/fs/bpf/tc/globals/ifindex_map"

usage() {
  cat <<EOF
Usage: $0 [--src toe_tc.c] [--obj toe_tc.o] [--container-devs "eth12 eth13 ... eth19"] [--fpga-dev <dev>]
  --src              eBPF C source (default: toe_tc.c)
  --obj              eBPF object output (default: toe_tc.o)
  --container-devs   8 devices to attach tc_container_to_fpga on ingress
                    (default: "eth12 eth13 eth14 eth15 eth16 eth17 eth18 eth19")
  --fpga-dev         Optional: device to attach tc_fpga_to_container on ingress (default: enp2s0f1)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --src) SRC="$2"; shift 2;;
    --obj) OBJ="$2"; shift 2;;
    --container-devs)
      read -r -a CONTAINER_DEVS <<<"$2"
      shift 2
      ;;
    --fpga-dev) FPGA_DEV="$2"; shift 2;;
    -h|--help) usage; exit 0;;
    *) echo "Unknown arg: $1" >&2; usage; exit 1;;
  esac
done

if [[ ! -f "$SRC" ]]; then
  echo "Source not found: $SRC" >&2
  exit 1
fi

if [[ "${#CONTAINER_DEVS[@]}" -ne 8 ]]; then
  echo "ERROR: --container-devs must specify exactly 8 devices (got ${#CONTAINER_DEVS[@]})." >&2
  echo "Example: --container-devs \"eth12 eth13 eth14 eth15 eth16 eth17 eth18 eth19\"" >&2
  exit 1
fi

read_ifindex() {
  cat "/sys/class/net/$1/ifindex"
}

# sudo 判定（sudo ./attach_tc.sh でも ./attach_tc.sh でもOK）
if [[ "$(id -u)" -eq 0 ]]; then
  SUDO=""
else
  SUDO="sudo"
fi

echo "[*] Building $OBJ from $SRC"
$SUDO clang -g -O2 -target bpf -c "$SRC" -o "$OBJ"

set -x

# ---- 重要：古い pinned map を消して parameter mismatch を回避 ----
# 古いプログラムが attach されたままでも pin ファイルは消せる（map本体は参照が切れるまで残る）
$SUDO rm -f "$MAP_PATH" 2>/dev/null || true

# ---- ついでに、古い filter を掃除（ベストエフォート）----
for dev in "${CONTAINER_DEVS[@]}"; do
  $SUDO tc filter del dev "$dev" ingress 2>/dev/null || true
  $SUDO tc qdisc add dev "$dev" clsact 2>/dev/null || true
done

if [[ -n "${FPGA_DEV}" ]]; then
  $SUDO tc filter del dev "$FPGA_DEV" ingress 2>/dev/null || true
  $SUDO tc qdisc add dev "$FPGA_DEV" clsact 2>/dev/null || true
fi

# ---- Attach container-side ingress (8 devices) ----
for dev in "${CONTAINER_DEVS[@]}"; do
  $SUDO tc filter replace dev "$dev" ingress prio 1 handle 1 bpf da obj "$OBJ" sec tc_container_to_fpga
done

# ---- Optional FPGA-side ingress ----
IFIDX_FPGA=""
if [[ -n "${FPGA_DEV}" ]]; then
  IFIDX_FPGA=$(read_ifindex "$FPGA_DEV")
  $SUDO tc filter replace dev "$FPGA_DEV" ingress prio 1 handle 1 bpf da obj "$OBJ" sec tc_fpga_to_container
fi

# ---- Populate ifindex map (pinned by tc loader) ----
if [[ -e "$MAP_PATH" ]]; then
  for i in $(seq 0 7); do
    dev="${CONTAINER_DEVS[$i]}"
    IFIDX_CONT=$(read_ifindex "$dev")
    $SUDO bpftool map update pinned "$MAP_PATH" \
      key $i 0 0 0 \
      value ${IFIDX_CONT} 0 0 0
  done

  if [[ -n "${FPGA_DEV}" ]]; then
    $SUDO bpftool map update pinned "$MAP_PATH" \
      key 8 0 0 0 \
      value ${IFIDX_FPGA} 0 0 0
  fi
fi

set +x
echo "Attach complete."

