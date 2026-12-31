# Zeek: SentryPi's record of network traffic

Zeek records what happens on the bridge (connections, DNS lookups, web requests, TLS
sessions) and writes it as logs. SentryPi reads those logs; it never starts Zeek and
never captures packets itself. Signature detection is Suricata's job
(`deploy/suricata/`); Zeek is the record you look at around an alert.

| Zeek log     | In SentryPi |
|--------------|-------------|
| `conn.log`, `dns.log`, `http.log`, `ssl.log` | network events: the SOC's **Network activity** card, and **Network evidence (Zeek)** beside each alert (same addresses, 5 minutes either side; the same connection is highlighted) |
| `notice.log` | alerts (Zeek's own verdicts, such as invalid certificates or traceroutes) |

Network events are kept for `SENTRYPI_ZEEK_RETENTION_DAYS` (default 7) days; alerts keep
their own evidence for the normal retention period.

## Set up

```bash
sudo SNIFF_IFACE=br0 bash deploy/zeek/setup-zeek.sh
```

The script installs Zeek from the Zeek project's packages (openSUSE Build Service,
`security:zeek`) when it is missing, installs `config/zeek/sentrypi.zeek` into Zeek's
site directory, checks that Zeek accepts it (putting the old files back if not), points
`zeekctl` at the interface, installs `zeek.service` and a 5-minute `zeekctl cron` timer
(log rotation, restart after a crash), and sets in `/etc/sentrypi.env`:

```
SENTRYPI_ZEEK_ENABLED=1
SENTRYPI_ZEEK_LOG_DIR=/opt/zeek/logs/current
```

`NO_SYSTEMD=1` only installs and checks (containers, CI). Other overrides are listed at
the top of the script.

If there is no package for your system, build Zeek 6 or newer from source
(<https://docs.zeek.org/en/current/install.html>), install it under `/opt/zeek`, and run
the script again: it skips the install when `zeek` is found.

**Consent:** Zeek runs only while there is consent in SentryPi's console, and the `zeekctl cron` timer asks too. Units from
before Stage 19C.1 do not: run the script again. Do not use `zeekctl deploy` or `zeekctl start` by hand, because they start Zeek
without asking; `systemctl restart zeek` asks. Details:
[`IDS_LIFECYCLE.md`](../../docs/architecture/IDS_LIFECYCLE.md).

## Check it

* SOC tab, **Sensors**: "Zeek network capture" shows the network events of the last
  5 minutes. It warns when nothing arrived for 15 minutes and is critical when the
  `zeek` process is gone.
* `sudo /opt/zeek/bin/zeekctl status`

## Tests

`tests/integration/test_zeek_real.py` (marker `zeek`) runs the real Zeek with SentryPi's
policy on ordinary home traffic and on every signature's attack capture, and checks the
network events that result. It runs in CI (job "Real Zeek"); locally:

```bash
python -m pytest -m zeek -o addopts=""
```

On mock hardware the SOC replays Zeek logs recorded from these captures
(`config/zeek/sim/recorded_zeek.jsonl`, from `scripts/record_zeek_traffic.py`) beside
the replayed Suricata alerts.
