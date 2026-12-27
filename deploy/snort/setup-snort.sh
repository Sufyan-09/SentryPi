#!/usr/bin/env bash
# Set up an installed Snort 3 as SentryPi's IDS sensor, in one step.
#
# Run after deploy/snort/build-snort3.sh, from the SentryPi checkout, as root:
#   sudo bash deploy/snort/setup-snort.sh
#
# It does steps 2 to 4 of deploy/snort/README.md:
#   1. installs config/snort/sentrypi.lua and rules/sentrypi.rules next to snort.lua;
#   2. validates the configuration with `snort -T` (stops here if it does not load);
#   3. creates the unprivileged "snort" user and lets the sentrypi user read its alerts;
#   4. installs and enables the systemd unit for the chosen interface;
#   5. turns on alert ingestion in /etc/sentrypi.env and restarts SentryPi.
#
# Safe to run again: after changing sentrypi.rules (the SOC view then reports the
# installed copy as outdated), rerun it to install the new rules and reload Snort.
#
# Environment overrides:
#   PREFIX         where Snort is installed              (default /usr/local)
#   SNORT_IFACE    interface to inspect                  (default br0)
#   HOME_NET       your LAN, e.g. 192.168.1.0/24         (default: all private ranges)
#   ENV_FILE       SentryPi's environment file           (default /etc/sentrypi.env)
#   SERVICE_USER   the user SentryPi runs as             (default sentrypi)
#   NO_SYSTEMD=1   install and validate only; no users, unit or restarts (containers, CI)
set -euo pipefail

PREFIX="${PREFIX:-/usr/local}"
SNORT_IFACE="${SNORT_IFACE:-br0}"
HOME_NET="${HOME_NET:-}"
ENV_FILE="${ENV_FILE:-/etc/sentrypi.env}"
SERVICE_USER="${SERVICE_USER:-sentrypi}"
NO_SYSTEMD="${NO_SYSTEMD:-0}"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SNORT_BIN="$PREFIX/bin/snort"
ETC="$PREFIX/etc/snort"
RULES="$ETC/rules"
LOG_DIR=/var/log/snort
UNIT=/etc/systemd/system/snort.service

say() { printf '==> %s\n' "$*"; }
die() { printf 'setup-snort: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 || "$NO_SYSTEMD" == "1" ]] || die "run as root (sudo bash $0)"
[[ -x "$SNORT_BIN" ]] || die "$SNORT_BIN not found: build it first (deploy/snort/build-snort3.sh)"
[[ -f "$ETC/snort.lua" ]] || die "$ETC/snort.lua not found: is PREFIX right?"
home_net_re='^[][0-9a-fA-F:./, ]+$'
if [[ -n "$HOME_NET" && ! "$HOME_NET" =~ $home_net_re ]]; then
    die "HOME_NET must be addresses or CIDR ranges, got: $HOME_NET"
fi
[[ "$SNORT_IFACE" =~ ^[A-Za-z0-9._-]+$ ]] || die "SNORT_IFACE is not an interface name: $SNORT_IFACE"

say "Installing SentryPi's Snort settings and rules into $ETC"
# Keep the previous copies, so a configuration Snort rejects can be put back.
backup="$(mktemp -d)"
trap 'rm -rf "$backup"' EXIT
for f in "$ETC/sentrypi.lua" "$RULES/sentrypi.rules"; do
    [[ -f "$f" ]] && cp -p "$f" "$backup/$(basename "$f")"
done
restore() {
    [[ -f "$backup/sentrypi.lua" ]] && cp -p "$backup/sentrypi.lua" "$ETC/sentrypi.lua"
    [[ -f "$backup/sentrypi.rules" ]] && cp -p "$backup/sentrypi.rules" "$RULES/sentrypi.rules"
    return 0
}
install -m 0644 "$REPO/config/snort/sentrypi.lua" "$ETC/sentrypi.lua"
install -d -m 0755 "$RULES"
install -m 0644 "$REPO/config/snort/rules/sentrypi.rules" "$RULES/sentrypi.rules"

say "Validating the configuration"
validate_env=(SENTRYPI_RULE_DIR="$RULES")
[[ -n "$HOME_NET" ]] && validate_env+=(SENTRYPI_HOME_NET="$HOME_NET")
if ! out="$(env "${validate_env[@]}" "$SNORT_BIN" -c "$ETC/snort.lua" --tweaks sentrypi -T 2>&1)"; then
    printf '%s\n' "$out" >&2
    restore
    die "Snort rejected the configuration; the previous files were put back and nothing else changed"
fi
grep -q "successfully validated" <<<"$out" || { printf '%s\n' "$out" >&2; restore; die "validation did not succeed"; }
rule_count="$(grep -cE '^(alert|drop|block|reject) ' "$RULES/sentrypi.rules")"
if [[ -f "$RULES/snort3-community-rules/snort3-community.rules" ]]; then
    say "Configuration OK: $rule_count SentryPi rules plus the community ruleset"
else
    say "Configuration OK: $rule_count SentryPi rules (community ruleset not installed; see README)"
fi

if [[ "$NO_SYSTEMD" == "1" ]]; then
    say "NO_SYSTEMD=1: skipping users, the systemd unit and SentryPi's settings"
    exit 0
fi
command -v systemctl >/dev/null || die "systemctl not found; rerun with NO_SYSTEMD=1"

say "Creating the snort user"
if ! id -u snort >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin snort
fi
if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    usermod -aG snort "$SERVICE_USER"
else
    say "warning: user $SERVICE_USER does not exist yet; run deploy/install.sh, then this script again"
fi

say "Installing the systemd unit for interface $SNORT_IFACE"
tmp_unit="$backup/snort.service"
sed -e "s#/usr/local/bin/snort#$SNORT_BIN#" \
    -e "s#/usr/local/etc/snort/snort.lua#$ETC/snort.lua#" \
    -e "s#-i br0 #-i $SNORT_IFACE #" \
    "$REPO/deploy/systemd/snort.service.example" >"$tmp_unit"
install -m 0644 "$tmp_unit" "$UNIT"
dropin=/etc/systemd/system/snort.service.d
install -d -m 0755 "$dropin"
{
    echo "# Written by deploy/snort/setup-snort.sh"
    echo "[Service]"
    echo "Environment=SENTRYPI_RULE_DIR=$RULES"
    [[ -n "$HOME_NET" ]] && echo "Environment=\"SENTRYPI_HOME_NET=$HOME_NET\""
} >"$dropin/sentrypi.conf"
chmod 0644 "$dropin/sentrypi.conf"
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify "$UNIT" || die "systemd-analyze rejected $UNIT"
fi
systemctl daemon-reload
if systemctl is-active --quiet snort; then
    systemctl restart snort
else
    systemctl enable --now snort
fi
sleep 2
systemctl is-active --quiet snort || { journalctl -u snort -n 30 --no-pager >&2 || true; die "Snort did not start"; }

say "Turning on Snort ingestion in $ENV_FILE"
touch "$ENV_FILE"
set_env() {
    local key="$1" value="$2"
    if grep -q "^${key}=" "$ENV_FILE"; then
        sed -i "s#^${key}=.*#${key}=${value}#" "$ENV_FILE"
    else
        printf '%s=%s\n' "$key" "$value" >>"$ENV_FILE"
    fi
}
set_env SENTRYPI_SNORT_ENABLED 1
set_env SENTRYPI_SNORT_ALERT_LOG "$LOG_DIR/alert_json.txt"
set_env SENTRYPI_SNORT_RULES_DIR "$RULES"
set_env SENTRYPI_SNORT_INTERFACE "$SNORT_IFACE"
if systemctl list-unit-files sentrypi.service >/dev/null 2>&1 && systemctl is-enabled --quiet sentrypi; then
    systemctl restart sentrypi
    say "SentryPi restarted"
fi

say "Done. Snort is inspecting $SNORT_IFACE and SentryPi follows $LOG_DIR/alert_json.txt."
say "Test it from a LAN device: nc -vz 203.0.113.1 23  (SOC view: Telnet connection attempt)"
