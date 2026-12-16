# SentryPi — Raspberry Pi 5 Hardware Validation Results

**Date:** 2026-12-06  
**Status:** PLANNED — requires physical Pi 5 hardware  
**Hardware profile:** `config/hardware.pi5.yaml` (Pi 5 16 GB, eth0 WAN, USB GbE LAN, br0 bridge, mgmt0 macvlan, NVMe)  
**Verification method:** HIL (Hardware-in-the-Loop) on physical Pi 5 + netns lab on Linux  
**All results below are UNVERIFIED until executed on physical Pi 5 hardware.**

---

## HIL-01 — Bridge create and verify (br0)

| Step | Command | Expected | Result |
|---|---|---|---|
| Create bridge | `ip link add br0 type bridge` | `br0` appears in `ip link` | UNVERIFIED |
| Add WAN port | `ip link set eth0 master br0` | eth0 shows master br0 | UNVERIFIED |
| Add LAN port | `ip link set enxXXX master br0` | USB GbE shows master br0 | UNVERIFIED |
| Bring up | `ip link set br0 up` | br0 state UP | UNVERIFIED |
| Verify | `bridge link show` | Both ports listed as UP | UNVERIFIED |

**Rollback:** `ip link del br0 type bridge` restores original interface config.

---

## HIL-02 — Bridge failure recovery

| Step | Action | Expected | Result |
|---|---|---|---|
| Simulate failure | `ip link set br0 down` | br0 state DOWN | UNVERIFIED |
| Restore | `ip link set br0 up` | br0 state UP, traffic resumes | UNVERIFIED |
| Verify capture | Send test frame on br0 | SentryPi capture sees frame | UNVERIFIED |

---

## HIL-03 — nftables apply and block

| Step | Command | Expected | Result |
|---|---|---|---|
| Load ruleset | `nft -f /etc/nftables.conf` | No errors, ruleset active | UNVERIFIED |
| Block IP | `nft add rule ip filter input ip saddr 1.2.3.4 drop` | Packets from 1.2.3.4 dropped | UNVERIFIED |
| Verify | `nft list ruleset` | Rule present and hit counter increments | UNVERIFIED |
| Flush | `nft flush ruleset` | All rules removed | UNVERIFIED |

---

## HIL-04 — nftables rate limiting

| Step | Command | Expected | Result |
|---|---|---|---|
| Rate limit | `nft add rule ip filter input ip dport 53 limit rate 100/second accept` | DNS queries limited to 100/s | UNVERIFIED |
| Verify | `nft list ruleset` | Rule present with limit counter | UNVERIFIED |

---

## HIL-05 — dnsmasq reload (DNS blocklist)

| Step | Action | Expected | Result |
|---|---|---|---|
| Write config | Update `/etc/dnsmasq.d/sentrypi-block.conf` | File written | UNVERIFIED |
| Reload | `kill -HUP $(pidof dnsmasq)` | dnsmasq reloads without restart | UNVERIFIED |
| Verify | Query blocked domain | Returns NXDOMAIN or block page | UNVERIFIED |

---

## HIL-06 — Health and thermal monitoring

| Step | Action | Expected | Result |
|---|---|---|---|
| Read thermal | `cat /sys/class/thermal/thermal_zone0/temp` | Returns millicelsius | UNVERIFIED |
| Read vcgencmd | `/usr/bin/vcgencmd measure_temp` | Returns temperature | UNVERIFIED |
| Throttle check | `/usr/bin/vcgencmd get_throttled` | Returns 0x0 (no throttling) under load | UNVERIFIED |

---

## HIL-07 — Helper socket authentication

| Step | Action | Expected | Result |
|---|---|---|---|
| Start helper | `systemctl start sentrypi-helper` | Socket `/run/sentrypi/helper.sock` created | UNVERIFIED |
| Connect | App connects as `sentrypi` user | Helper accepts peer-uid check | UNVERIFIED |
| Unauthorized | App connects as different user | Helper rejects connection | UNVERIFIED |

---

## HIL-08 — Capture on br0 (AF_PACKET)

| Step | Action | Expected | Result |
|---|---|---|---|
| Start SentryPi | `systemctl start sentrypi` | App runs as `sentrypi` user | UNVERIFIED |
| Generate traffic | Send frame on br0 | Capture path sees frame | UNVERIFIED |
| Verify no root | `ps -o user,pid,cmd -p $(pgrep sentrypi.app)` | Runs as `sentrypi`, not root | UNVERIFIED |

---

## HIL-09 — systemd unit verification

| Step | Command | Expected | Result |
|---|---|---|---|
| Verify sentrypi.service | `systemd-analyze verify deploy/systemd/sentrypi.service` | No errors | UNVERIFIED |
| Verify helper service | `systemd-analyze verify deploy/systemd/sentrypi-helper.service` | No errors | UNVERIFIED |
| Verify snort service | `systemd-analyze verify deploy/systemd/snort.service.example` | No errors | UNVERIFIED |

**Note:** `systemd-analyze verify` requires Linux with systemd; cannot run on Windows host.

---

## HIL-10 — Throughput test

| Step | Action | Expected | Result |
|---|---|---|---|
| Baseline | iperf3 between lab-wan and lab-lan | Near line rate (~940 Mbps) | UNVERIFIED |
| With SentryPi | Same test with SentryPi capturing | <10% throughput reduction | UNVERIFIED |
| CPU during test | `top`/`mpstat` during capture | <50% CPU per core | UNVERIFIED |

---

## HIL-11 — Packet loss under load

| Step | Action | Expected | Result |
|---|---|---|---|
| Flood traffic | `ping -f` or high-rate UDP | Minimal packet loss (<1%) | UNVERIFIED |
| Recovery | Stop flood, send normal traffic | Capture resumes normally | UNVERIFIED |

---

## HIL-12 — Power-loss recovery

| Step | Action | Expected | Result |
|---|---|---|---|
| Simulate power loss | `systemctl stop sentrypi` + hard reboot | System boots cleanly | UNVERIFIED |
| Verify services | `systemctl status sentrypi sentrypi-helper` | Both services active | UNVERIFIED |
| Verify DB integrity | SQLite integrity check | No corruption | UNVERIFIED |

---

## HIL-13 — Snort 3 on Pi 5 (primary IDS)

| Step | Action | Expected | Result |
|---|---|---|---|
| Build/install | `sudo bash deploy/snort/build-snort3.sh` (steps in `deploy/snort/README.md`) | `snort -V` prints 3.x | UNVERIFIED |
| Validate config | `snort -c /usr/local/etc/snort/snort.lua --tweaks sentrypi -T` | Config valid | UNVERIFIED |
| Run | `systemctl start snort` | Snort daemon runs | UNVERIFIED |
| JSON output | Telnet from a LAN device (`nc -vz 203.0.113.1 23`) | Alert "SENTRYPI Telnet connection attempt from a home device" in the dashboard | UNVERIFIED |
| Resource cap | `CPUQuota=50%`, `MemoryMax=512M` | Snort stays within limits | UNVERIFIED |

---

## HIL-14 — Clean install on Pi OS

| Step | Action | Expected | Result |
|---|---|---|---|
| Flash Pi OS | Raspberry Pi OS (64-bit) on NVMe | Boot successful | UNVERIFIED |
| Run install.sh | `sudo bash deploy/install.sh` | All deps installed, services configured | UNVERIFIED |
| First boot | `systemctl status sentrypi` | Appliance running | UNVERIFIED |

---

## Systemd unit files

| File | Path | Status |
|---|---|---|
| SentryPi appliance | `deploy/systemd/sentrypi.service` | Created (UNVERIFIED on Pi) |
| Privileged helper | `deploy/systemd/sentrypi-helper.service` | Created (UNVERIFIED on Pi) |
| Snort 3 example | `deploy/systemd/snort.service.example` | Created (UNVERIFIED on Pi) |

## Netns lab scripts

| File | Path | Status |
|---|---|---|
| Lab bring-up | `scripts/lab/up.sh` | Created (reviewed, untested on Windows) |
| Lab teardown | `scripts/lab/down.sh` | Created (reviewed, untested on Windows) |
| DNS burst generator | `scripts/lab/gen_dns_burst.py` | Created (reviewed, untested on Windows) |

**Lab note:** These scripts require Linux with `iproute2`, `nftables`, and root/CAP_NET_ADMIN. Cannot be executed on Windows host.

## Installer script

| File | Path | Status |
|---|---|---|
| Appliance installer | `deploy/install.sh` | Created (UNVERIFIED on Pi OS) |

**OTA note:** Release artifact name mismatch documented — OTA expects `sentrypi.tar.gz` but release produces `sentrypi-<ver>-appliance.tar.gz`. Default `releases_url` is `https://api.github.com/repos/example/sentrypi` placeholder.

---

## Pass/fail criteria (all must pass on physical Pi 5)

| Criterion | Threshold |
|---|---|
| Bridge create/verify | br0 UP with eth0 + USB GbE |
| Bridge recovery | Traffic resumes after down/up cycle |
| nftables block | Blocked IP cannot reach services |
| dnsmasq reload | Blocked domain returns NXDOMAIN |
| Thermal | No throttling under expected load |
| Helper socket | Authorized peer-UID connects; unauthorized rejected |
| Capture | AF_PACKET on br0 sees frames as unprivileged user |
| systemd verify | All three units verify without errors |
| Throughput | <10% reduction with SentryPi capture |
| Packet loss | <1% under flood conditions |
| Power-loss recovery | Services restart; DB intact |
| Snort (optional) | Runs within CPU/memory caps |
| Clean install | install.sh succeeds on fresh Pi OS |

---

## Known limitations (documented, not bugs)

1. **nftables default policy is `accept`** — documented design decision; operator must set `drop` for inbound WAN if desired.
2. **Rate limiter is in-memory** — Redis not integrated; shared rate limiting across workers not available.
3. **WSGI not tested on Pi** — gunicorn/waitress production serving not validated on actual hardware.
4. **TLS config not validated** — Caddyfile/nginx examples exist but TLS hardening not verified.
5. **TOTP migration path untested** — plaintext-to-Fernet migration not exercised.
6. **Physical Pi 5 not available** — all Pi 5 hardware claims are UNVERIFIED.
