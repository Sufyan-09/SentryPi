#!/usr/bin/env bash
# SentryPi network namespace lab — tear down.
#
# Stops the SentryPi process inside the namespace, removes the veth pair,
# bridge, and namespace. Safe to run multiple times.
#
# Usage:
#   sudo bash scripts/lab/down.sh
set -euo pipefail

LAB_NS="sentrypi-lab"
LAB_BR="br-lab"
LAB_VETH_WAN="lab-veth-wan"
LAB_VETH_LAN="lab-veth-lan"
LAB_PID_FILE="/run/sentrypi-lab.pid"

log() { echo "[lab] $(date -Is) $*"; }

# ---------------------------------------------------------------------------
# 1. Stop SentryPi inside the namespace (if running)
# ---------------------------------------------------------------------------
if [ -f "${LAB_PID_FILE}" ]; then
    PID="$(cat "${LAB_PID_FILE}")"
    if kill -0 "${PID}" 2>/dev/null; then
        log "stopping SentryPi (pid ${PID}) inside namespace"
        ip netns exec "${LAB_NS}" kill "${PID}" 2>/dev/null || true
        # Give it a moment to exit
        for _ in $(seq 1 10); do
            kill -0 "${PID}" 2>/dev/null || break
            sleep 0.5
        done
        if kill -0 "${PID}" 2>/dev/null; then
            log "SentryPi did not exit; sending SIGKILL"
            kill -9 "${PID}" 2>/dev/null || true
        fi
    fi
    rm -f "${LAB_PID_FILE}"
fi

# Also try to kill any remaining sentrypi.app in the namespace (idempotent)
ip netns list 2>/dev/null | grep -q "^${LAB_NS} " && {
    ip netns exec "${LAB_NS}" pkill -f "sentrypi.app" 2>/dev/null || true
    sleep 1
    ip netns exec "${LAB_NS}" pkill -9 -f "sentrypi.app" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 2. Remove the veth peer ends from the bridge
# ---------------------------------------------------------------------------
ip link set dev "${LAB_VETH_WAN}" nomaster 2>/dev/null || true
ip link set dev "${LAB_VETH_LAN}" nomaster 2>/dev/null || true

# ---------------------------------------------------------------------------
# 3. Delete the namespace (this also deletes its veth ends and any links)
# ---------------------------------------------------------------------------
ip netns del "${LAB_NS}" 2>/dev/null || true

# ---------------------------------------------------------------------------
# 4. Delete the bridge (now empty)
# ---------------------------------------------------------------------------
ip link set dev "${LAB_BR}" down 2>/dev/null || true
ip link del dev "${LAB_BR}" type bridge 2>/dev/null || true

# ---------------------------------------------------------------------------
# 5. Clean up any leftover host-side veth ends (should be gone with the ns,
#    but be safe)
# ---------------------------------------------------------------------------
ip link del dev "${LAB_VETH_WAN}" 2>/dev/null || true
ip link del dev "${LAB_VETH_LAN}" 2>/dev/null || true

log "lab teardown complete"
