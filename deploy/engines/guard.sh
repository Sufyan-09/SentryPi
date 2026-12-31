# shellcheck shell=bash
# The consent guard for the engine setup scripts: deploy/suricata, deploy/snort and deploy/zeek
# source this file. It is not a program.
#
# They need REPO, ENV_FILE and SERVICE_USER, and the functions say and die. Overrides:
#   CONSENT_NOTICE   the file SentryPi writes (default: what SentryPi's settings or unit say)

GUARD=/usr/local/lib/sentrypi/consent_guard.py
GUARD_EXAMPLE_NOTICE=/run/sentrypi-consent/consent.json

# Where this SentryPi writes its notice: its settings file, then its unit, then the default.
consent_notice() {
    local found="${CONSENT_NOTICE:-}"
    if [[ -z "$found" && -r "$ENV_FILE" ]]; then
        found="$(sed -n 's/^SENTRYPI_CONSENT_FILE=//p' "$ENV_FILE" | tail -n 1)"
    fi
    if [[ -z "$found" ]]; then
        found="$(systemctl cat sentrypi.service 2>/dev/null \
            | sed -n 's/^Environment=SENTRYPI_CONSENT_FILE=//p' | tail -n 1)"
    fi
    if [[ -z "$found" ]]; then
        if systemctl cat sentrypi.service >/dev/null 2>&1; then
            found=/var/lib/sentrypi/consent.json # a unit from before Stage 19C.1
        else
            found="$GUARD_EXAMPLE_NOTICE"
        fi
    fi
    local path_re='^/[A-Za-z0-9._/-]+$'
    [[ "$found" =~ $path_re ]] || die "the consent notice must be a plain full path, got: $found"
    printf '%s\n' "$found"
}

# install_guard ENGINE: the guard, readable by everybody and changeable by root only, and the
# path unit that starts ENGINE after new consent.
install_guard() {
    install -d -o root -g root -m 0755 "$(dirname "$GUARD")"
    install -o root -g root -m 0755 "$REPO/deploy/engines/consent_guard.py" "$GUARD"
    sed -e "s#ENGINE_NAME#$1#g" -e "s#$GUARD_EXAMPLE_NOTICE#$(consent_notice)#" \
        "$REPO/deploy/engines/engine-consent.path.example" >"/etc/systemd/system/$1-consent.path"
    chmod 0644 "/etc/systemd/system/$1-consent.path"
}

# guarded: fill the notice and the user of this SentryPi into a unit that is read from stdin.
guarded() {
    sed -e "s#$GUARD_EXAMPLE_NOTICE#$(consent_notice)#" -e "s#--owner sentrypi#--owner $SERVICE_USER#"
}

# start_guarded ENGINE: start it, and tell an engine that waits for consent from one that failed.
start_guarded() {
    systemctl enable --now "$1-consent.path"
    systemctl enable "$1"
    systemctl reset-failed "$1" 2>/dev/null || true
    systemctl restart "$1" || true
    sleep "${2:-5}"
    if systemctl is-active --quiet "$1"; then
        say "$1 runs: there is consent to monitor this network"
    elif systemctl is-failed --quiet "$1"; then
        journalctl -u "$1" -n 30 --no-pager >&2 || true
        die "$1 did not start"
    else
        say "$1 is installed and waits: it starts when somebody gives consent in SentryPi's console"
    fi
}
