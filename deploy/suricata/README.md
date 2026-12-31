# Suricata on the appliance

Suricata is SentryPi's signature engine (decided 2026-12-20; it replaces Snort 3, which
stays available as an optional second engine in [`../snort/`](../snort/README.md)). It runs
as its own systemd unit and writes alerts to `eve.json`; SentryPi follows that file and
never starts, stops or configures Suricata. Zeek, not Suricata, records connections and
protocols.

```
deploy/suricata/setup-suricata.sh          install, validate, enable: one step
deploy/systemd/suricata.service.example    the systemd unit
deploy/systemd/suricata-update.*.example   daily Emerging Threats Open update
config/suricata/sentrypi.yaml              SentryPi's settings, loaded with --include
config/suricata/rules/sentrypi.rules       SentryPi's 23 signatures
```

## Set it up

Suricata 7.0 or 8.0 is needed; both are tested. OISF ended support for 7 in July 2026, so prefer 8 where you can. Raspberry Pi OS based on Debian
13 and Ubuntu 24.04 ship it. On Debian 12 (bookworm) enable backports first:

```bash
echo "deb http://deb.debian.org/debian bookworm-backports main" | sudo tee /etc/apt/sources.list.d/backports.list
sudo apt-get update && sudo apt-get install -y -t bookworm-backports suricata
```

Then, from the SentryPi checkout:

```bash
sudo HOME_NET=192.168.1.0/24 bash deploy/suricata/setup-suricata.sh   # SNIFF_IFACE=br0 by default
```

The script installs Suricata if it is missing, installs SentryPi's settings and rules,
fetches the Emerging Threats Open ruleset, validates everything with `suricata -T`
(putting the previous files back if Suricata rejects them), creates the `suricata` user,
installs the unit and a daily update timer, and sets `SENTRYPI_SURICATA_ENABLED=1` in
`/etc/sentrypi.env`. Rerun it after changing `config/suricata/rules/sentrypi.rules`.
`NO_SYSTEMD=1` only installs and validates; `ET_OPEN=0` skips Emerging Threats.

## Rules

* **SentryPi's signatures** (`sentrypi.rules`, SIDs 1000001 and up): 23 rules for home IoT
  networks, listed in [`docs/architecture/SOC.md`](../../docs/architecture/SOC.md). Each has a
  `# @soc` line with its kind and MITRE ATT&CK techniques, and each is tested against the
  real Suricata in CI (`pytest -m suricata`).
* **Emerging Threats Open** (`suricata.rules`, written by `suricata-update`): tens of
  thousands of community signatures. The SOC gives their alerts a kind from their
  Suricata category, and a MITRE technique where the category has one clear technique.

## How SentryPi reads it

`SENTRYPI_SURICATA_EVE_LOG=/var/log/suricata/eve.json`. SentryPi saves its place in the
file, so a restart resumes where it stopped and nothing is replayed, and it follows the
file across rotation. The SOC's sensor list shows whether Suricata is running, whether
the installed `sentrypi.rules` matches SentryPi's copy, and how many Emerging Threats
rules are loaded.

**Consent:** the unit runs Suricata only while there is consent in SentryPi's console, and ends it within seconds of a
withdrawal. A unit from before Stage 19C.1 does not: run the setup script again. Details: [`IDS_LIFECYCLE.md`](../../docs/architecture/IDS_LIFECYCLE.md).

## Check it end to end

From another device on the LAN, open a Telnet connection to any address
(`nc -vz 203.0.113.1 23`). Within a few seconds the SOC shows
"Telnet connection attempt from a home device".

Without a Pi, `sentrypi` on mock hardware replays alerts recorded from the real Suricata
(`config/suricata/sim/recorded_eve.jsonl`, made by `scripts/record_suricata_alerts.py`),
so the SOC has live data; turn it off with `--no-sim-ids`.
