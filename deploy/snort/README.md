# Snort 3 on the appliance (optional second engine)

Suricata is SentryPi's signature engine since 2026-12-20 (see
[`../suricata/README.md`](../suricata/README.md)). Snort 3 can still run beside it, with the
same signatures under the same SIDs (`config/snort/rules/sentrypi.rules`, kept in step with
the Suricata file by `tests/unit/test_soc_catalog.py`). Snort 3 was the primary IDS from
2026-12-15 to 2026-12-20 ([audit](../../docs/architecture/TOOL_INTEGRATION_AUDIT.md#primary-ids-decision)).
Running both roughly doubles the CPU load on a Pi 5.

It runs as its own systemd unit and writes JSON alerts; SentryPi follows that file and
never starts, stops or configures Snort.

```
deploy/snort/build-snort3.sh        build and install LibDAQ 3 and Snort 3 from source
deploy/systemd/snort.service.example  the systemd unit
config/snort/sentrypi.lua           SentryPi's settings, loaded on top of the stock snort.lua
config/snort/rules/sentrypi.rules   SentryPi's own rules
```

## Quick setup

After building (step 1), one script does steps 2 to 4: it installs SentryPi's settings
and rules, validates them with `snort -T`, creates the `snort` user, installs and starts
the systemd unit, and turns on ingestion in `/etc/sentrypi.env`:

```bash
sudo HOME_NET=192.168.1.0/24 bash deploy/snort/setup-snort.sh   # SNORT_IFACE=br0 by default
```

Rerun it after changing `config/snort/rules/sentrypi.rules`. If Snort rejects the new
rules, the script puts the previous files back and changes nothing else. `NO_SYSTEMD=1`
only installs and validates. The manual steps below do the same thing by hand.

**Consent:** the unit runs Snort only while there is consent in SentryPi's console. A unit from before Stage 19C.1 does
not ask: run the script again. Details: [`IDS_LIFECYCLE.md`](../../docs/architecture/IDS_LIFECYCLE.md).

## 1. Build and install

Snort 3 has no Debian package (Debian's `snort` is 2.9), so it is built from source:

```bash
sudo bash deploy/snort/build-snort3.sh            # MAKE_JOBS=2 on a 4 GB Pi
snort -V
```

The script pins each release tag to a reviewed commit and stops if the clone is at any
other commit. To build a newer release, look up its commit with
`git ls-remote https://github.com/snort3/snort3.git refs/tags/<tag>` (and the same for
`libdaq`), review it, and pass `SNORT_VERSION`/`SNORT_COMMIT` (`DAQ_VERSION`/`DAQ_COMMIT`).

## 2. Configure

```bash
sudo install -m 0644 config/snort/sentrypi.lua /usr/local/etc/snort/sentrypi.lua
sudo install -d -m 0755 /usr/local/etc/snort/rules
sudo install -m 0644 config/snort/rules/sentrypi.rules /usr/local/etc/snort/rules/
sudo snort -c /usr/local/etc/snort/snort.lua --tweaks sentrypi -T   # must end "successfully validated"
```

To narrow the home network from the private ranges to your LAN, set it in a drop-in
(`sudo systemctl edit snort`):

```
[Service]
Environment=SENTRYPI_HOME_NET=192.168.1.0/24
```

### Rules

`sentrypi.rules` holds SentryPi's 23 signatures for home IoT networks (listed in
[`docs/architecture/SOC.md`](../../docs/architecture/SOC.md)). For broader coverage, add the free Snort 3
community ruleset; `sentrypi.lua` loads it automatically when it is present:

```bash
curl -fsSL -o /tmp/snort3-community-rules.tar.gz \
  https://www.snort.org/downloads/community/snort3-community-rules.tar.gz
tar -tzf /tmp/snort3-community-rules.tar.gz          # look before extracting as root
sudo tar -xzf /tmp/snort3-community-rules.tar.gz -C /usr/local/etc/snort/rules
sudo snort -c /usr/local/etc/snort/snort.lua --tweaks sentrypi -T
sudo systemctl reload snort
```

The community ruleset changes often and has no fixed checksum to pin, so the download is
trusted on HTTPS from snort.org alone. Rules are data that Snort parses, not code it runs,
and `-T` rejects a ruleset that does not load.

## 3. Run it

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin snort
sudo usermod -aG snort sentrypi                       # lets SentryPi read the alerts
sudo install -d -m 0755 /usr/local/lib/sentrypi                # the consent guard that the unit starts
sudo install -m 0755 deploy/engines/consent_guard.py /usr/local/lib/sentrypi/consent_guard.py
sudo install -m 0644 deploy/systemd/snort.service.example /etc/systemd/system/snort.service
sed 's/ENGINE_NAME/snort/' deploy/engines/engine-consent.path.example | sudo tee /etc/systemd/system/snort-consent.path
sudo systemd-analyze verify /etc/systemd/system/snort.service
sudo systemctl daemon-reload
sudo systemctl enable --now snort-consent.path snort      # waits until there is consent
```

## 4. Turn on ingestion in SentryPi

In `/etc/sentrypi.env`:

```
SENTRYPI_SNORT_ENABLED=1
SENTRYPI_SNORT_ALERT_LOG=/var/log/snort/alert_json.txt
```

Then `sudo systemctl restart sentrypi`. `/api/v1/status` → `snort` shows whether the file
is present and how many alerts were read.

SentryPi saves its place in the alert log in its database. After a restart it resumes
there, so alerts Snort wrote while SentryPi was stopped are read once and nothing is
replayed. (On the very first start, or after more than 24 hours down, it starts at the end
of the file instead, so old history does not flood the dashboard.) When the file reaches
`alert_json.limit` (16 MB), Snort renames it within `/var/log/snort`; SentryPi finds the
renamed file and reads its last unread alerts before moving on to the new one.

## Check it end to end

From another device on the LAN, open a Telnet connection to any address
(`nc -vz 203.0.113.1 23`). Within a few seconds SentryPi shows
"SENTRYPI Telnet connection attempt from a home device".
