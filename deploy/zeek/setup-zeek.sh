#!/usr/bin/env bash
# Set up Zeek as SentryPi's record of network traffic, in one step.
#
# Run from the SentryPi checkout, as root:
#   sudo SNIFF_IFACE=br0 bash deploy/zeek/setup-zeek.sh
#
# It:
#   1. installs Zeek from the Zeek project's packages on openSUSE Build Service if it
#      is missing (Debian 12/13, Raspberry Pi OS, Ubuntu 22.04/24.04; INSTALL=0 skips);
#   2. installs config/zeek/sentrypi.zeek into Zeek's site directory and loads it from
#      local.zeek (JSON logs, home networks as local, the notices SentryPi alerts on);
#   3. checks that Zeek accepts the policy, and puts the previous files back if not;
#   4. points zeekctl at your interface and installs a systemd unit plus a 5-minute timer for
#      `zeekctl cron` (log rotation, restart after a crash). Both run Zeek only while somebody
#      has given consent to monitor the network (deploy/engines);
#   5. turns on Zeek ingestion in /etc/sentrypi.env and restarts SentryPi.
#
# Safe to run again after changing config/zeek/sentrypi.zeek.
#
# Environment overrides:
#   SNIFF_IFACE    interface to record                    (default br0)
#   ZEEK_PREFIX    where Zeek is installed                (default /opt/zeek)
#   ZEEK_PACKAGE   package to install: zeek or zeek-lts   (default zeek)
#   INSTALL=0      do not install Zeek when it is missing
#   ENV_FILE       SentryPi's environment file            (default /etc/sentrypi.env)
#   SERVICE_USER   the user SentryPi runs as              (default sentrypi)
#   NO_SYSTEMD=1   install and validate only; no zeekctl, units or restarts (containers, CI)
set -euo pipefail

SNIFF_IFACE="${SNIFF_IFACE:-br0}"
ZEEK_PREFIX="${ZEEK_PREFIX:-/opt/zeek}"
ZEEK_PACKAGE="${ZEEK_PACKAGE:-zeek}"
INSTALL="${INSTALL:-1}"
ENV_FILE="${ENV_FILE:-/etc/sentrypi.env}"
SERVICE_USER="${SERVICE_USER:-sentrypi}"
NO_SYSTEMD="${NO_SYSTEMD:-0}"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SITE="$ZEEK_PREFIX/share/zeek/site"
LOAD_LINE="@load sentrypi  # SentryPi: JSON logs and notices (deploy/zeek/setup-zeek.sh)"

# shellcheck source=deploy/engines/guard.sh
. "$REPO/deploy/engines/guard.sh"

say() { printf '==> %s\n' "$*"; }
die() { printf 'setup-zeek: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root (sudo bash $0)"
[[ "$SNIFF_IFACE" =~ ^[A-Za-z0-9._-]+$ ]] || die "SNIFF_IFACE is not an interface name: $SNIFF_IFACE"
[[ "$ZEEK_PACKAGE" =~ ^zeek(-lts|-[0-9.]+)?$ ]] || die "ZEEK_PACKAGE must be zeek, zeek-lts or zeek-<version>"
export PATH="$ZEEK_PREFIX/bin:$PATH"

obs_repo() {
    # The Zeek project's packages: https://software.opensuse.org/download.html?project=security:zeek
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian) echo "Debian_${VERSION_ID%%.*}" ;;
        raspbian) echo "Raspbian_${VERSION_ID%%.*}" ;;
        ubuntu) echo "xUbuntu_${VERSION_ID}" ;;
        *) return 1 ;;
    esac
}

if ! command -v zeek >/dev/null; then
    [[ "$INSTALL" == "1" ]] || die "zeek is not installed (see deploy/zeek/README.md)"
    repo="$(obs_repo)" || die "no Zeek packages for this system; build from source (deploy/zeek/README.md)"
    say "Installing $ZEEK_PACKAGE from the Zeek project's $repo packages"
    base="https://download.opensuse.org/repositories/security:/zeek/$repo"
    if ! command -v curl >/dev/null || ! command -v gpg >/dev/null; then
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q curl gpg
    fi
    curl -fsSL "$base/Release.key" | gpg --dearmor >/etc/apt/trusted.gpg.d/security_zeek.gpg
    echo "deb $base/ /" >/etc/apt/sources.list.d/security:zeek.list
    apt-get update -q
    # Zeek's packages recommend a mail server for zeekctl's mail; SentryPi notifies itself.
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends "$ZEEK_PACKAGE"
    command -v zeek >/dev/null || die "Zeek installed, but $ZEEK_PREFIX/bin/zeek is missing (set ZEEK_PREFIX)"
fi
version="$(zeek --version | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p')"
[[ "${version%%.*}" -ge 6 ]] 2>/dev/null || die "Zeek $version is too old: 6.0 or later is needed"
say "Zeek $version"
[[ -d "$SITE" ]] || die "Zeek's site directory $SITE is missing (set ZEEK_PREFIX)"

say "Installing SentryPi's Zeek policy"
backup="$(mktemp -d)"
trap 'rm -rf "$backup"' EXIT
for f in "$SITE/sentrypi.zeek" "$SITE/local.zeek"; do
    if [[ -f "$f" ]]; then cp -p "$f" "$backup/$(basename "$f")"; fi
done
restore() {
    rm -f "$SITE/sentrypi.zeek"
    for f in sentrypi.zeek local.zeek; do
        if [[ -f "$backup/$f" ]]; then cp -p "$backup/$f" "$SITE/$f"; fi
    done
    return 0
}
install -m 0644 "$REPO/config/zeek/sentrypi.zeek" "$SITE/sentrypi.zeek"
touch "$SITE/local.zeek"
grep -qxF "$LOAD_LINE" "$SITE/local.zeek" || printf '\n%s\n' "$LOAD_LINE" >>"$SITE/local.zeek"

say "Checking the policy"
if ! out="$(cd "$backup" && zeek -a local 2>&1)"; then
    printf '%s\n' "$out" >&2
    restore
    die "Zeek rejected the policy; the previous files were put back and nothing else changed"
fi
say "Policy OK"

if [[ "$NO_SYSTEMD" == "1" ]]; then
    say "NO_SYSTEMD=1: skipping zeekctl, systemd units and SentryPi's settings"
    exit 0
fi
command -v systemctl >/dev/null || die "systemctl not found; rerun with NO_SYSTEMD=1"
command -v zeekctl >/dev/null || die "zeekctl not found in $ZEEK_PREFIX/bin"

say "Recording interface $SNIFF_IFACE"
node="$ZEEK_PREFIX/etc/node.cfg"
[[ -f "$node" ]] || die "$node is missing"
cp -p "$node" "$backup/node.cfg"
if grep -q '^interface=' "$node"; then
    sed -i "s#^interface=.*#interface=$SNIFF_IFACE#" "$node"
else
    printf '[zeek]\ntype=standalone\nhost=localhost\ninterface=%s\n' "$SNIFF_IFACE" >"$node"
fi
# Not `zeekctl deploy`: that would start Zeek whether there is consent or not.
if ! zeekctl check || ! zeekctl install; then
    cp -p "$backup/node.cfg" "$node"
    restore
    die "zeekctl did not accept the configuration; the previous files were put back"
fi

say "Installing the systemd unit and the zeekctl cron timer"
sed "s#/opt/zeek#$ZEEK_PREFIX#g" "$REPO/deploy/systemd/zeek.service.example" | guarded >/etc/systemd/system/zeek.service
sed "s#/opt/zeek#$ZEEK_PREFIX#g" "$REPO/deploy/systemd/zeek-cron.service.example" | guarded >/etc/systemd/system/zeek-cron.service
install -m 0644 "$REPO/deploy/systemd/zeek-cron.timer.example" /etc/systemd/system/zeek-cron.timer
install_guard zeek
systemctl daemon-reload
start_guarded zeek 10
systemctl enable --now zeek-cron.timer

# SentryPi only reads the logs: let its user into the log directory.
if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    chmod o+rx "$ZEEK_PREFIX/logs" "$ZEEK_PREFIX/spool" "$ZEEK_PREFIX/spool/zeek" 2>/dev/null || true
else
    say "warning: user $SERVICE_USER does not exist yet; run deploy/install.sh, then this script again"
fi

say "Turning on Zeek ingestion in $ENV_FILE"
touch "$ENV_FILE"
set_env() {
    local key="$1" value="$2"
    if grep -q "^${key}=" "$ENV_FILE"; then
        sed -i "s#^${key}=.*#${key}=${value}#" "$ENV_FILE"
    else
        printf '%s=%s\n' "$key" "$value" >>"$ENV_FILE"
    fi
}
set_env SENTRYPI_ZEEK_ENABLED 1
set_env SENTRYPI_ZEEK_LOG_DIR "$ZEEK_PREFIX/logs/current"
if systemctl list-unit-files sentrypi.service >/dev/null 2>&1; then
    systemctl restart sentrypi || say "warning: could not restart sentrypi"
fi
say "Done. The SOC's sensor list shows Zeek's network events within a minute."
