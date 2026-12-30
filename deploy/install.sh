#!/usr/bin/env bash
# SentryPi appliance installer (Debian / Raspberry Pi OS).
#
# Run from the repository root on the appliance:
#   sudo bash deploy/install.sh
#   sudo bash deploy/install.sh --passive <interface>   # only listen; see deploy/README.md
#
# What it does, in order, and why:
#   1. creates the unprivileged `sentrypi` user (the app never runs as root),
#   2. creates /var/lib/sentrypi (data) with the right ownership,
#   3. generates /etc/sentrypi.env with a real secret (T-CF-01 requires one),
#   4. builds this version in a folder of its own, /opt/sentrypi/releases/<version>-<commit>,
#      with its own virtualenv (deploy/release.py prepare),
#   5. switches to it (deploy/release.py activate): tries the migration on a copy, backs up the
#      database, settings and service definitions, starts the new version, and goes back to the
#      previous one by itself when the new one does not work.
#
# An earlier version stays where it is, so running this again is also how to upgrade. To go back
# later: python3 deploy/release.py recover. See docs/deployment/RELEASES.md.
#
# With --passive there is no helper, no bridge, and no privilege but opening a packet socket.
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

RELEASE=(python3 "$REPO_ROOT/deploy/release.py" --root "$PREFIX")

echo "==> preparing the release"
# The appliance captures packets and scans devices, so the capture extra is not
# optional here. Override with SENTRYPI_EXTRAS (e.g. "capture,redis,llm").
PREPARED="$("${RELEASE[@]}" prepare --source "$REPO_ROOT" --extras "${SENTRYPI_EXTRAS:-capture}" | tee /dev/stderr | tail -n 1)"

echo "==> activating $PREPARED"
if [ -n "$PASSIVE_IF" ]; then
    if [ -e /etc/systemd/system/sentrypi-helper.service ]; then
        systemctl disable --now sentrypi-helper.service
    fi
    "${RELEASE[@]}" activate "$PREPARED" --placement passive
else
    "${RELEASE[@]}" activate "$PREPARED" --placement inline
fi

echo
echo "SentryPi installed."
echo "  logs:        journalctl -u sentrypi -f"
echo "  first login: journalctl -u sentrypi | grep -A3 'first-run credentials'"
echo "  API:         http://127.0.0.1:5000/  (loopback by default; see deploy/README.md)"
