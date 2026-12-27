# Deploying SentryPi on the appliance

This directory is everything needed to run SentryPi as an appliance on a Raspberry
Pi 5 (or any Debian box) — the privilege model, the systemd units, the nftables
ruleset, and the installer.

```
deploy/
├── sentrypi_helper.py          # root daemon: the ONLY process allowed to run ip/nft
├── systemd/
│   ├── sentrypi-helper.service # runs the helper as root, heavily sandboxed
│   └── sentrypi.service        # runs the app as the unprivileged sentrypi user
├── nftables/sentrypi.nft       # the ruleset the helper loads (reviewable as a unit)
├── snort/                      # Snort 3 build script and setup steps (README.md)
└── install.sh                  # end-to-end installer (user, venv, units, secrets)
```

## Install

```bash
sudo bash deploy/install.sh
journalctl -u sentrypi -f        # first-run credentials are printed once, here
```

The installer creates the `sentrypi` user, installs the code and a virtualenv to
`/opt/sentrypi`, puts data in `/var/lib/sentrypi`, generates
`/etc/sentrypi.env` (0640, `root:sentrypi`) with a real `SENTRYPI_SECRET_KEY`,
and enables both units. Nothing else on the box is modified; nftables is only
touched at runtime, through the helper.

Two details of that install are deliberate and worth not undoing:

* **The `capture` extra is installed by default.** It holds `scapy`, `python-nmap`,
  `zeroconf` and `maxminddb`, for device scans and the network map. Packet capture itself
  reads the kernel directly and needs only Linux and `CAP_NET_RAW`. Override the set with
  `SENTRYPI_EXTRAS=... sudo -E bash deploy/install.sh` (for example
  `capture,redis,llm`); the installer fails if the capture imports are missing.
* **`sentrypi.service` starts the app with `--no-simulate`.** With HAL `real` or
  `lab` the app would otherwise run against a frozen clock and never process live
  traffic. The flag is redundant-but-explicit there, and the code refuses
  `simulate` on a non-mock HAL anyway.

## The privilege model (D-04)

The app runs as `sentrypi` and **never** executes `ip` or `nft` itself. It writes
one line of JSON to `/run/sentrypi/helper.sock`:

```json
{"verb": "nft.block_mac", "params": {"mac": "84:0D:8E:AA:BB:CC"}}
```

and reads one line back: `{"ok": true, "result": {...}}`.

The helper (root) refuses everything that is not on its fixed verb allow-list,
re-validates every value (MAC/IP/domain/interface syntax) before it touches a
command, and builds argv lists — never a shell command line. On Linux it also
checks `SO_PEERCRED`, so only the `sentrypi` uid can connect even if the socket
mode is wrong.

Why not `sudoers`? Because a per-command allow-list with no arguments is unusable
for `nft add element …`, and a wrapper that *does* take arguments needs exactly
the validation this helper performs. Centralising it in one ~500-line auditable
process is the smaller risk.

Both halves are pinned together by tests: `tests/unit/test_helper.py` asserts the
client's verb set equals the server's, and drives the real `handle()` entry point.

## systemd units

| unit | runs as | purpose |
|---|---|---|
| `sentrypi-helper.service` | root, sandboxed | Unix-socket daemon for `ip`/`nft`/dnsmasq |
| `sentrypi.service` | `sentrypi` + `CAP_NET_RAW` | the appliance itself (AF_PACKET capture needs the capability, not root) |

The app binds `127.0.0.1:5000` by default — the management interface is separate
from the data path (FR-01). To expose it to the LAN (only after reviewing that
exposure), set `SENTRYPI_HOST=0.0.0.0` in `/etc/sentrypi.env`.

`SENTRYPI_ENV=prod` refuses to boot with the default secret (T-CF-01); put the
real key in `/etc/sentrypi.env`, which the installer generates for you.

## nftables

`nftables/sentrypi.nft` is loaded by the helper (`nft.apply` verb) after a syntax
check (`nft -c -f`), so a broken ruleset can never replace a working one. It is:

* a `bridge` family table for MAC-level blocking (works even when the device
  changes its IP),
* an `inet` family table for IP blocks and a rate-limit set,
* default-`accept`, because a default-drop policy would break the home network
  the first time a rule was wrong,
* counters on every terminal rule, which is what the dashboard shows.

Runtime changes are *set elements* (`nft add element …`), never file rewrites:
the ruleset on disk is always the ruleset you reviewed.

## Verifying a deployment

```bash
# protocol + unit tests (no root needed)
/opt/sentrypi/.venv/bin/python -m pytest tests/ -q

# helper is up and answering
sudo systemctl status sentrypi-helper
ls -l /run/sentrypi/helper.sock          # srw-rw---- root:sentrypi

# the app can reach it (runs as sentrypi)
sudo -u sentrypi python3 -c "
from sentrypi.hal.real.drivers import PrivilegedHelperClient
print(PrivilegedHelperClient().call('bridge.state', bridge='br0'))"
```

On a laptop, use the mock HAL (`SENTRYPI_HAL=mock`); the helper and both units
are appliance-only, and `tests/unit/test_helper.py` runs the helper in
`--dry-run` mode so its protocol is still covered without root.
