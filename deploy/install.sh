#!/usr/bin/env bash
# SentryPi appliance installer (Debian / Raspberry Pi OS).
#
# Run from the repository root on the appliance:
#   sudo bash deploy/install.sh
#   sudo bash deploy/install.sh --passive <interface>   # only listen; see deploy/README.md
#
# What it does, in order, and why:
#   1. creates the unprivileged `sentrypi` user (the app never runs as root),
#   2. installs the code to /opt/sentrypi with its own virtualenv,
#   3. creates /var/lib/sentrypi (data) with the right ownership,
#   4. generates /etc/sentrypi.env with a real secret (T-CF-01 requires one),
#   5. installs and enables the two systemd units. With --passive there is only one: no
#      helper, no bridge, and no privilege but opening a packet socket.
#
# It does NOT touch iptables/nftables at runtime: the ruleset is loaded through
# the helper by the app itself, so the file on disk stays the source of truth.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="${PREFIX:-/opt/sentrypi}"
DATA_DIR="${DATA_DIR:-/var/lib/sentrypi}"
ENV_FILE="${ENV_FILE:-/etc/sentrypi.env}"
SERVICE_USER="sentrypi"

PASSIVE_IF=""
if [ "${1:-}" = "--passive" ]; then
    PASSIVE_IF="${2:-}"
    if [ -z "$PASSIVE_IF" ] || [ ! -e "/sys/class/net/$PASSIVE_IF" ]; then
        echo "--passive needs an interface of this machine (list them: ip -br link)" >&2
        exit 1
    fi
elif [ -n "${1:-}" ]; then
    echo "unknown option: $1" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh must run as root (sudo bash deploy/install.sh)" >&2
    exit 1
fi

echo "==> creating the unprivileged service user"
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi
mkdir -p "$DATA_DIR"
chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR"
chmod 750 "$DATA_DIR"

echo "==> installing code to $PREFIX"
mkdir -p "$PREFIX"
rsync -a --delete \
    --exclude '.git' --exclude '.venv' --exclude '__pycache__' \
    --exclude 'data' --exclude '.pytest_cache' --exclude '.freebuff' \
    "$REPO_ROOT/" "$PREFIX/"

echo "==> creating the virtualenv"
if [ ! -x "$PREFIX/.venv/bin/python" ]; then
    python3 -m venv "$PREFIX/.venv"
fi
"$PREFIX/.venv/bin/pip" install --quiet --upgrade pip
# The appliance captures packets and scans devices, so the capture extra is not
# optional here. Override with SENTRYPI_EXTRAS (e.g. "capture,redis,llm").
EXTRAS="${SENTRYPI_EXTRAS:-capture}"
"$PREFIX/.venv/bin/pip" install --quiet -e "${PREFIX}[${EXTRAS}]"
"$PREFIX/.venv/bin/python" -c 'import scapy, nmap, zeroconf' \
    || { echo "capture dependencies are missing; packet capture would not start" >&2; exit 1; }
chown -R "$SERVICE_USER:$SERVICE_USER" "$PREFIX/.venv" 2>/dev/null || true

echo "==> writing $ENV_FILE"
if [ ! -f "$ENV_FILE" ]; then
    SECRET="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    umask 077
    if [ -n "$PASSIVE_IF" ]; then
        sed -e "s|^SENTRYPI_SECRET_KEY=.*|SENTRYPI_SECRET_KEY=$SECRET|" \
            -e "s|^SENTRYPI_CAPTURE_INTERFACE=.*|SENTRYPI_CAPTURE_INTERFACE=$PASSIVE_IF|" \
            "$REPO_ROOT/deploy/passive.env.example" > "$ENV_FILE"
    else
        cat > "$ENV_FILE" <<EOF
# SentryPi service environment (root:sentrypi, 0600).
SENTRYPI_SECRET_KEY=$SECRET
EOF
    fi
    chown root:"$SERVICE_USER" "$ENV_FILE"
    chmod 640 "$ENV_FILE"
else
    echo "    $ENV_FILE already exists — leaving it untouched"
    if [ -n "$PASSIVE_IF" ] && ! grep -Eq '^SENTRYPI_CAPTURE_INTERFACE=.+' "$ENV_FILE"; then
        echo "add SENTRYPI_CAPTURE_INTERFACE=$PASSIVE_IF to $ENV_FILE, then run this again" >&2
        exit 1
    fi
fi

echo "==> installing systemd units"
if [ -n "$PASSIVE_IF" ]; then
    if [ -e /etc/systemd/system/sentrypi-helper.service ]; then
        systemctl disable --now sentrypi-helper.service
    fi
    install -m 644 "$REPO_ROOT/deploy/systemd/sentrypi-passive.service" /etc/systemd/system/sentrypi.service
    systemctl daemon-reload
else
    install -m 644 "$REPO_ROOT/deploy/systemd/sentrypi-helper.service" /etc/systemd/system/
    install -m 644 "$REPO_ROOT/deploy/systemd/sentrypi.service" /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now sentrypi-helper.service
fi
systemctl enable --now sentrypi.service

echo
echo "SentryPi installed."
echo "  logs:        journalctl -u sentrypi -f"
echo "  first login: journalctl -u sentrypi | grep -A3 'first-run credentials'"
echo "  API:         http://127.0.0.1:5000/  (loopback by default; see deploy/README.md)"
