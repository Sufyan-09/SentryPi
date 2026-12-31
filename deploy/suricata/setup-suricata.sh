#!/usr/bin/env bash
# Set up Suricata as SentryPi's signature engine, in one step.
#
# Run from the SentryPi checkout, as root:
#   sudo HOME_NET=192.168.1.0/24 bash deploy/suricata/setup-suricata.sh
#
# It:
#   1. installs Suricata from the distribution if it is missing (7.0 or later is needed;
#      on Debian 12 enable bookworm-backports first, see deploy/suricata/README.md);
#   2. installs config/suricata/sentrypi.yaml and SentryPi's rules, and fetches the
#      Emerging Threats Open ruleset with suricata-update (ET_OPEN=0 skips it);
#   3. validates everything with `suricata -T`, and puts the previous files back if
#      Suricata rejects the new ones;
#   4. creates the unprivileged "suricata" user, lets the sentrypi user read alerts,
#      installs the systemd unit for your interface and a daily rules-update timer. The unit
#      runs Suricata only while somebody has given consent to monitor the network (deploy/engines);
#   5. turns on alert ingestion in /etc/sentrypi.env and restarts SentryPi.
#
# Safe to run again: after changing config/suricata/rules/sentrypi.rules (the SOC then
# reports the installed copy as outdated), rerun it to install the rules and reload.
#
# Environment overrides:
#   SNIFF_IFACE    interface to inspect                   (default br0)
#   HOME_NET       your LAN, e.g. 192.168.1.0/24          (default: all private ranges)
#   ET_OPEN=0      do not download Emerging Threats Open (SentryPi's rules only)
#   INSTALL=0      do not apt-get install Suricata when it is missing
#   ENV_FILE       SentryPi's environment file            (default /etc/sentrypi.env)
#   SERVICE_USER   the user SentryPi runs as              (default sentrypi)
#   NO_SYSTEMD=1   install and validate only; no users, units or restarts (containers, CI)
#   SURICATA_ETC, SURICATA_RULES   config and rule directories (default /etc/suricata,
#                  /var/lib/suricata/rules; for tests)
set -euo pipefail

SNIFF_IFACE="${SNIFF_IFACE:-br0}"
HOME_NET="${HOME_NET:-}"
ET_OPEN="${ET_OPEN:-1}"
INSTALL="${INSTALL:-1}"
ENV_FILE="${ENV_FILE:-/etc/sentrypi.env}"
SERVICE_USER="${SERVICE_USER:-sentrypi}"
NO_SYSTEMD="${NO_SYSTEMD:-0}"
ETC="${SURICATA_ETC:-/etc/suricata}"
RULES="${SURICATA_RULES:-/var/lib/suricata/rules}"
LOG_DIR=/var/log/suricata
DEFAULT_HOME_NET="[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UNIT=/etc/systemd/system/suricata.service

# shellcheck source=deploy/engines/guard.sh
. "$REPO/deploy/engines/guard.sh"

say() { printf '==> %s\n' "$*"; }
die() { printf 'setup-suricata: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 || "$NO_SYSTEMD" == "1" ]] || die "run as root (sudo bash $0)"
home_net_re='^[][0-9a-fA-F:./, ]+$'
if [[ -n "$HOME_NET" && ! "$HOME_NET" =~ $home_net_re ]]; then
    die "HOME_NET must be addresses or CIDR ranges, got: $HOME_NET"
fi
[[ "$SNIFF_IFACE" =~ ^[A-Za-z0-9._-]+$ ]] || die "SNIFF_IFACE is not an interface name: $SNIFF_IFACE"
home_net="${HOME_NET:-$DEFAULT_HOME_NET}"
[[ "$home_net" == \[* ]] || home_net="[$home_net]"
home_net="${home_net// /}"

if ! command -v suricata >/dev/null; then
    [[ "$INSTALL" == "1" ]] || die "suricata is not installed (apt install suricata)"
    say "Installing Suricata"
    DEBIAN_FRONTEND=noninteractive apt-get install -y suricata
fi
version="$(suricata -V | sed -n 's/.*version \([0-9][0-9.]*\).*/\1/p')"
[[ "${version%%.*}" -ge 7 ]] 2>/dev/null \
    || die "Suricata $version is too old: 7.0 or later is needed (Debian 12: bookworm-backports)"
say "Suricata $version"

say "Installing SentryPi's Suricata settings and rules"
backup="$(mktemp -d)"
trap 'rm -rf "$backup"' EXIT
install -d -m 0755 "$ETC" "$RULES"
for f in "$ETC/sentrypi.yaml" "$RULES/sentrypi.rules"; do
    if [[ -f "$f" ]]; then cp -p "$f" "$backup/$(basename "$f")"; fi
done
restore() {
    if [[ -f "$backup/sentrypi.yaml" ]]; then cp -p "$backup/sentrypi.yaml" "$ETC/sentrypi.yaml"; fi
    if [[ -f "$backup/sentrypi.rules" ]]; then cp -p "$backup/sentrypi.rules" "$RULES/sentrypi.rules"; fi
    return 0
}
sed "s#^default-rule-path: .*#default-rule-path: $RULES#" "$REPO/config/suricata/sentrypi.yaml" >"$backup/new.yaml"
install -m 0644 "$backup/new.yaml" "$ETC/sentrypi.yaml"
install -m 0644 "$REPO/config/suricata/rules/sentrypi.rules" "$RULES/sentrypi.rules"

if [[ "$ET_OPEN" == "1" ]]; then
    say "Fetching the Emerging Threats Open ruleset (suricata-update)"
    if ! suricata-update --quiet --suricata-conf "$ETC/suricata.yaml" --output "$RULES" --no-test; then
        say "warning: suricata-update failed; continuing with SentryPi's rules only"
    fi
fi
# The include lists suricata.rules; with -T Suricata refuses a missing rule file.
[[ -f "$RULES/suricata.rules" ]] || : >"$RULES/suricata.rules"

say "Validating the configuration"
if ! out="$(suricata -T -c "$ETC/suricata.yaml" --include "$ETC/sentrypi.yaml" \
        --set "vars.address-groups.HOME_NET=$home_net" -l "$backup" 2>&1)"; then
    printf '%s\n' "$out" >&2
    restore
    die "Suricata rejected the configuration; the previous files were put back and nothing else changed"
fi
grep -q "successfully loaded" <<<"$out" || { printf '%s\n' "$out" >&2; restore; die "validation did not succeed"; }
own="$(grep -cE '^(alert|drop|reject|pass) ' "$RULES/sentrypi.rules")"
et="$(grep -cE '^(alert|drop|reject|pass) ' "$RULES/suricata.rules" || true)"
say "Configuration OK: $own SentryPi rules, ${et:-0} Emerging Threats rules"

if [[ "$NO_SYSTEMD" == "1" ]]; then
    say "NO_SYSTEMD=1: skipping users, systemd units and SentryPi's settings"
    exit 0
fi
command -v systemctl >/dev/null || die "systemctl not found; rerun with NO_SYSTEMD=1"

say "Creating the suricata user"
if ! id -u suricata >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin suricata
fi
chgrp -R suricata "$RULES"
if id -u "$SERVICE_USER" >/dev/null 2>&1; then
    usermod -aG suricata "$SERVICE_USER"
else
    say "warning: user $SERVICE_USER does not exist yet; run deploy/install.sh, then this script again"
fi

say "Installing the systemd unit for interface $SNIFF_IFACE"
sed -e "s#SNIFF_IFACE#$SNIFF_IFACE#" -e "s#HOME_NET_VALUE#$home_net#" \
    -e "s#/etc/suricata/suricata.yaml#$ETC/suricata.yaml#" -e "s#/etc/suricata/sentrypi.yaml#$ETC/sentrypi.yaml#" \
    "$REPO/deploy/systemd/suricata.service.example" | guarded >"$backup/suricata.service"
install_guard suricata
install -m 0644 "$backup/suricata.service" "$UNIT"
install -m 0644 "$REPO/deploy/systemd/suricata-update.service.example" /etc/systemd/system/suricata-update.service
install -m 0644 "$REPO/deploy/systemd/suricata-update.timer.example" /etc/systemd/system/suricata-update.timer
if command -v systemd-analyze >/dev/null; then
    systemd-analyze verify "$UNIT" || die "systemd-analyze rejected $UNIT"
fi
systemctl daemon-reload
start_guarded suricata
if [[ "$ET_OPEN" == "1" ]]; then systemctl enable --now suricata-update.timer; fi

say "Turning on Suricata ingestion in $ENV_FILE"
touch "$ENV_FILE"
set_env() {
    local key="$1" value="$2"
    if grep -q "^${key}=" "$ENV_FILE"; then
        sed -i "s#^${key}=.*#${key}=${value}#" "$ENV_FILE"
    else
        printf '%s=%s\n' "$key" "$value" >>"$ENV_FILE"
    fi
}
set_env SENTRYPI_SURICATA_ENABLED 1
set_env SENTRYPI_SURICATA_EVE_LOG "$LOG_DIR/eve.json"
set_env SENTRYPI_SURICATA_RULES_DIR "$RULES"
set_env SENTRYPI_SURICATA_INTERFACE "$SNIFF_IFACE"
if systemctl list-unit-files sentrypi.service >/dev/null 2>&1 && systemctl is-enabled --quiet sentrypi; then
    systemctl restart sentrypi
    say "SentryPi restarted"
fi

say "Done. With consent, Suricata inspects $SNIFF_IFACE and SentryPi follows $LOG_DIR/eve.json."
say "Test it from a LAN device: nc -vz 203.0.113.1 23  (SOC: Telnet connection attempt)"
