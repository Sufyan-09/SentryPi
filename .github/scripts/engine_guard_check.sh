#!/usr/bin/env bash
# Install one detection engine the way deploy/ does it, on a machine with a real systemd, and check
# that it runs only while SentryPi's notice says that there is consent (Stage 19C.1, D01).
#
#   sudo -E PYTHON="$(command -v python)" bash .github/scripts/engine_guard_check.sh ENGINE PROGRAM SETUP_SCRIPT
#
# It changes the machine it runs on: for GitHub's throw-away runners, never for a SentryPi.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == "true" ]] || { echo "only for GitHub's runners" >&2; exit 64; }
engine="$1" program="$2" setup="$3"
notice=/run/sentrypi-consent/consent.json

id -u sentrypi >/dev/null 2>&1 || useradd --system --no-create-home sentrypi
install -d -o sentrypi -g sentrypi -m 0755 /run/sentrypi-consent
ip link add mon0 type veth peer name mon1 2>/dev/null || true
ip link set mon0 up
ip link set mon1 up

say() { # as SentryPi writes it: a new file that takes the old one's place
    if [[ "$1" == true ]]; then install -m 0644 -o sentrypi /dev/null "$notice.alive"; fi
    printf '{"consent": %s, "consent_version": %s}' "$1" \
        "$(sed -n 's/^CONSENT_VERSION = //p' deploy/engines/consent_guard.py)" >"$notice.tmp"
    chmod 0644 "$notice.tmp"
    chown sentrypi "$notice.tmp"
    mv "$notice.tmp" "$notice"
}
expect() { # expect runs|off WHEN
    local seen=off
    for _ in $(seq 40); do
        seen=off
        if pgrep -f "^$program " >/dev/null; then seen=runs; fi
        [[ "$seen" != "$1" ]] || break
        sleep 1
    done
    printf '%-50s engine %-5s %s\n' "$2" "$seen" \
        "$(systemctl show -p ActiveState,SubState,Result,ExecMainStatus --value "$engine" | tr '\n' ' ')"
    [[ "$seen" == "$1" ]] || { journalctl -u "$engine" -n 40 --no-pager; ps -eo comm,args | tail -n 40; exit 1; }
}
console_sees() { # what SentryPi's console would say about the engine's process: True or False
    local seen
    seen="$("$PYTHON" - "$engine" <<'PY'
import sys
from sentrypi.hal.real.drivers import PiHealth
from sentrypi.services.soc.engine_state import KINDS
print(any(PiHealth({}).process_running(name) for name in KINDS[sys.argv[1]].processes))
PY
)"
    echo "SentryPi sees the engine's process: $seen"
    [[ "$seen" == "$1" ]] || { ps -eo comm,args | tail -n 40; exit 1; }
}
stays_off() {
    sleep 6
    expect off "$1"
}

SNIFF_IFACE=mon0 SNORT_IFACE=mon0 HOME_NET=192.168.1.0/24 ET_OPEN=0 INSTALL=0 bash "$setup"
stays_off "installed, nobody has given consent"
systemctl start "$engine" || true
stays_off "started by hand without consent"
say true;                            expect runs "consent given"
console_sees True
say false;                           expect off "consent withdrawn"
console_sees False
sleep 2
say true;                            expect runs "given again"
systemctl stop "$engine";            expect off "stopped by the administrator"
touch "$notice.alive";               stays_off "still off after SentryPi's sign of life"
systemctl start "$engine";           expect runs "started by the administrator"
touch -d '-1 hour' "$notice" "$notice.alive"
expect off "SentryPi silent for an hour"
say true;                            expect runs "SentryPi is back"
rm "$notice" "$notice.alive";        expect off "notice gone"
systemctl restart "$engine" || true; stays_off "restarted without a notice"
echo "$engine runs with consent only"
