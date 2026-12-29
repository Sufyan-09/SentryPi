#!/usr/bin/env bash
# SentryPi network namespace lab — bring up.
#
# Creates an isolated network namespace ("lab") containing two virtual endpoints
# (lab-wan and lab-lan) connected by a Linux bridge (br-lab), and starts the
# SentryPi application inside that namespace with SENTRYPI_HAL=lab so it captures
# frames on br-lab instead of a real bridge.
#
# This is used to test bridge create/verify/rollback, nftables block/rate-limit,
# DNS block, helper socket authentication, and capture-on-bridge behaviour
# without touching the host's firewall, router, or real network.
#
# Everything is cleaned up by scripts/lab/down.sh.
#
# Requires: root (CAP_NET_ADMIN for namespace/bridge/ip/link), iproute2,
#           nftables, dnsmasq (optional, for DHCP/DNS tests).
#
# Usage:
#   sudo bash scripts/lab/up.sh
#   # ... run tests ...
#   sudo bash scripts/lab/down.sh
set -euo pipefail

LAB_NS="sentrypi-lab"
LAB_BR="br-lab"
LAB_WAN="lab-wan"
LAB_LAN="lab-lab"
LAB_VETH_WAN="lab-veth-wan"
LAB_VETH_LAN="lab-veth-lan"
LAB_PID_FILE="/run/sentrypi-lab.pid"
LAB_LOG="/var/log/sentrypi-lab.log"

log() { echo "[lab] $(date -Is) $*" | tee -a "$LAB_LOG"; }

fail() { echo "[lab] ERROR: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Preconditions
# ---------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || fail "up.sh must run as root (sudo bash scripts/lab/up.sh)"

for cmd in ip nft ip link; do
    command -v "$cmd" >/dev/null 2>&1 || fail "$cmd not found (install iproute2)"
done

# ---------------------------------------------------------------------------
# Idempotent: if already running, just report
# ---------------------------------------------------------------------------
if ip netns list 2>/dev/null | grep -q "^${LAB_NS} "; then
    echo "[lab] namespace ${LAB_NS} already exists; use down.sh first"
    exit 0
fi

# ---------------------------------------------------------------------------
# 1. Create the network namespace
# ---------------------------------------------------------------------------
log "creating network namespace ${LAB_NS}"
ip netns add "${LAB_NS}"

# ---------------------------------------------------------------------------
# 2. Create the bridge and veth pair in the host (host side)
# ---------------------------------------------------------------------------
log "creating bridge ${LAB_BR} and veth pair"
ip link add name "${LAB_BR}" type bridge || fail "cannot create bridge ${LAB_BR}"
ip link set dev "${LAB_BR}" up

ip link add name "${LAB_VETH_WAN}" type veth peer name "${LAB_VETH_WAN}-peer" || fail "cannot create wan veth"
ip link add name "${LAB_VETH_LAN}" type veth peer name "${LAB_VETH_LAN}-peer" || fail "cannot create lan veth"

# Move the peer ends into the namespace
ip link set dev "${LAB_VETH_WAN}-peer" netns "${LAB_NS}" name "${LAB_WAN}"
ip link set dev "${LAB_VETH_LAN}-peer" netns "${LAB_NS}" name "${LAB_LAN}"

# Attach host ends to the bridge
ip link set dev "${LAB_VETH_WAN}" master "${LAB_BR}"
ip link set dev "${LAB_VETH_LAN}" master "${LAB_BR}"

# Bring host-side ends up
ip link set dev "${LAB_VETH_WAN}" up
ip link set dev "${LAB_VETH_LAN}" up

# ---------------------------------------------------------------------------
# 3. Configure namespace side
# ---------------------------------------------------------------------------
log "configuring namespace interfaces"
ip netns exec "${LAB_NS}" ip link set dev lo up
ip netns exec "${LAB_NS}" ip link set dev "${LAB_WAN}" up
ip netns exec "${LAB_NS}" ip link set dev "${LAB_LAN}" up
ip netns exec "${LAB_NS}" ip addr add 10.100.1.1/24 dev "${LAB_WAN}"
ip netns exec "${LAB_NS}" ip addr add 10.100.2.1/24 dev "${LAB_LAN}"

# ---------------------------------------------------------------------------
# 4. Start SentryPi inside the namespace (lab mode)
# ---------------------------------------------------------------------------
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LAB_PYTHON="${LAB_PYTHON:-python3}"

log "starting SentryPi inside namespace (HAL=lab)"
ip netns exec "${LAB_NS}" env \
    SENTRYPI_HAL=lab \
    SENTRYPI_CAPTURE_INTERFACE="${LAB_LAN}" \
    SENTRYPI_ENV=prod \
    SENTRYPI_DATA_DIR=/tmp/sentrypi-lab-data \
    SENTRYPI_DB_PATH=/tmp/sentrypi-lab-data/sentrypi.db \
    SENTRYPI_CONFIG_DIR="${LAB_DIR}/config" \
    SENTRYPI_HOST=127.0.0.1 \
    SENTRYPI_PORT=5000 \
    "${LAB_PYTHON}" -m sentrypi.app --host 127.0.0.1 --port 5000 --no-simulate \
    > "${LAB_LOG}" 2>&1 &
echo $! > "${LAB_PID_FILE}"

# Wait for the app to be reachable
log "waiting for SentryPi to become ready inside namespace"
for _ in $(seq 1 30); do
    if ip netns exec "${LAB_NS}" curl -sf http://127.0.0.1:5000/api/v1/health >/dev/null 2>&1; then
        log "SentryPi is ready inside ${LAB_NS}"
        echo
        echo "Lab is up. Commands:"
        echo "  # Run a command inside the namespace:"
        echo "  sudo ip netns exec ${LAB_NS} <command>"
        echo "  # Check SentryPi health:"
        echo "  sudo ip netns exec ${LAB_NS} curl -s http://127.0.0.1:5000/api/v1/health"
        echo "  # Teardown:"
        echo "  sudo bash scripts/lab/down.sh"
        exit 0
    fi
    sleep 1
done

fail "SentryPi did not become ready inside ${LAB_NS}; see ${LAB_LOG}"
