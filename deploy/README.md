# Deploying SentryPi on the appliance

This directory is everything needed to run SentryPi as an appliance on a Raspberry
Pi 5 (or any Debian box) — the privilege model, the systemd units, the nftables
ruleset, and the installer.

```
deploy/
├── sentrypi_helper.py          # root daemon: the ONLY process allowed to run ip/nft
├── systemd/
│   ├── sentrypi-helper.service # runs the helper as root, heavily sandboxed
│   ├── sentrypi-passive.service # the app where it only listens: no helper, CAP_NET_RAW only
│   └── sentrypi.service        # runs the app as the unprivileged sentrypi user
├── passive.env.example         # /etc/sentrypi.env for a passive placement
├── nftables/sentrypi.nft       # the ruleset the helper loads (reviewable as a unit)
├── snort/                      # Snort 3 build script and setup steps (README.md)
└── install.sh                  # end-to-end installer (user, venv, units, secrets)
```

## Install

```bash
sudo bash deploy/install.sh
journalctl -u sentrypi -f        # first-run credentials are printed once, here
```

The installer creates the `sentrypi` user, builds this version with a virtualenv of its own in
`/opt/sentrypi/releases/<version>-<commit>`, puts data in `/var/lib/sentrypi`, generates
`/etc/sentrypi.env` (0640, `root:sentrypi`) with a real `SENTRYPI_SECRET_KEY`,
and enables both units. Nothing else on the box is modified; nftables is only
touched at runtime, through the helper.

Run it again from a newer checkout to upgrade. The version that ran before stays, the database is
backed up, and a version that does not start is taken back by itself:
[Releases](../docs/deployment/RELEASES.md) describes this, going back, and other layouts.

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

## Passive placement

On a mirror port, a shared segment or a virtual network in promiscuous mode, SentryPi only
listens. Name the interface that receives the traffic:

```bash
sudo bash deploy/install.sh --passive eth1
```

This installs `systemd/sentrypi-passive.service` as `sentrypi.service`, without the helper, and
writes `/etc/sentrypi.env` from `passive.env.example` if there is none. An existing file is left
alone; the installer stops if it does not name a capture interface. The interface needs no IP
address, only to be up. SentryPi never sends on it and changes no network or firewall setting.

Then check what arrives: **System → Packet capture** in the console, or `GET /api/v1/capture`.

* `visibility.state` is `third_party_visible` once traffic *between other devices* is received,
  `limited` when other devices are heard broadcasting for ten minutes with almost nothing
  between them, and `undetermined` until there is enough to judge. None of them means that
  everything is heard: traffic that never arrives cannot be counted.
* On an ordinary switch port expect `limited`. Use a mirror (SPAN) port. In VirtualBox, set the
  adapter's *Promiscuous Mode* to *Allow VMs* or *Allow All*.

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
mode is wrong. It refuses to block this machine, its gateway and
`SENTRYPI_PROTECTED_TARGETS`, whatever the application asks. After every change the
application reads the rules back, and calls a block applied only when it is in them.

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

* a `bridge` family table for every block: by MAC (works even when the device changes its
  IP), by IPv4 address, and a rate limit of 512 kbytes/s for each device. Frames that cross
  a transparent bridge pass no other table,
* an `inet` family table that logs the appliance's own traffic to private networks,
* safe to load again: rules are not doubled, and blocked devices stay blocked,
* default-`accept`, because a default-drop policy would break the home network
  the first time a rule was wrong,
* counters on every terminal rule, which is what the dashboard shows.

Runtime changes are *set elements* (`nft add element …`), never file rewrites:
the ruleset on disk is always the ruleset you reviewed.

## Verifying a deployment

```bash
# protocol + unit tests (no root needed)
python -m pytest tests/ -q               # in a development checkout; tests are not installed

# the release that really runs
sudo python3 deploy/release.py status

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
