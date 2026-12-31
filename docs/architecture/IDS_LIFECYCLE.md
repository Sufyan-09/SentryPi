# Detection engines: who runs them, and what consent does to them

Suricata, Snort and Zeek are programs of their own with their own systemd units. SentryPi reads their logs. It
has no right to start, stop or configure them. Their units ask for the consent themselves, through the guard below.

## Two switches, not one

| | Switched by | Without consent |
|---|---|---|
| SentryPi's packet capture and its reading of engine logs | consent in the console | off, at once; checked before every round |
| An engine's own capture | systemd, and the consent guard in its unit | off within seconds. **An engine without the guard goes on until the administrator stops it** |

So a withdrawal never reports more than was done. The answer of `POST /api/v1/onboarding/consent/withdraw` has
`still_capturing` (engines whose process is seen) and `not_stopped` (parts of SentryPi that could not be
stopped; they are cut off and tried again), and the console names them. SentryPi can only see engines on its own
machine: an empty list is not proof that nothing captures elsewhere.

## Consent fails closed

* An answer that cannot be read counts as no. Monitoring stops, the reason is in `status` and it goes on when the
  answer can be read again.
* A withdrawal takes effect before it is stored. If it cannot be stored the request fails with `not_stored`, monitoring
  stays off, and SentryPi tries to store it every minute. A restart does not bring it back; the limits and the recovery are in
  [`AUTHORIZATION.md`](AUTHORIZATION.md#consent-that-lasts-and-a-withdrawal-that-lasts-obs-19b-01).
* Records an engine wrote while there was no consent are skipped, not read later.

## States of an engine

`GET /api/v1/services` (Professional) has `engine` with `state`, `label`, `detail`, `version` and `capturing`
(true, false, or null for "cannot be seen"). It is made from observations only: the process, `systemctl show` of the
unit, the program's version, the log file, and the reader's position.

| State | Seen |
|---|---|
| Disabled | reading is switched off in the settings |
| Awaiting consent | no consent; the detail says whether the engine itself runs |
| Not installed | no program, unit or process |
| Starting | the unit is activating, or the log is not there yet shortly after the start |
| Running | the process runs and its log can be read |
| Degraded | runs, with refused records, outdated rules or similar |
| Failed | the unit failed (with its exit status), restarts again and again, no process, or reading fails |
| Configuration invalid | the check before the start failed, or the log is not in the expected format |
| Log inaccessible | the log is missing, or SentryPi may not read it |
| Ingestion stalled | the log grows and the reader does not get further |
| Externally managed | reading works or is possible, but neither process nor unit can be seen |
| Unsupported version | not a major version SentryPi's tests cover: Suricata 7 or 8, Snort 3, Zeek 6 to 9 |

Home shows the same state of the part in plain words, without paths. If the units have other names, set
`SENTRYPI_SURICATA_SERVICE`, `SENTRYPI_SNORT_SERVICE` and `SENTRYPI_ZEEK_SERVICE`. A running engine is not proof
that it detects anything: that needs traffic with a known signature.

## One engine that fails

Each reader is started, read and stopped by itself. A failure is logged once, shown, and tried again every
minute. Capture, rules, discovery, the database, the consoles and the other engines go on. SentryPi never restarts
an engine. Alerts that the database cannot take wait in memory (at most 10,000) and are stored once.

## The consent guard: an engine runs only with consent

Standard since Stage 19C.1. `deploy/suricata/setup-suricata.sh`, `deploy/snort/setup-snort.sh` and `deploy/zeek/setup-zeek.sh`
install it with the units. **Units that were installed earlier, or made by somebody else, do not have it** until the
setup script runs again; SentryPi's console names engines that go on after a withdrawal.

SentryPi writes a notice, `/run/sentrypi-consent/consent.json` (`SENTRYPI_CONSENT_FILE`; the default without the setting is
`consent.json` in its data folder): the answer, the version of the wording, and since when. Nothing about persons. While
there is consent it touches `consent.json.alive` next to it every minute. `consent_guard.py` is the program that the unit starts. It starts the engine
only while the notice says yes, looks every second, and ends the engine when it does not.

| Status | Meaning | What systemd does |
|---|---|---|
| 75, 76 | consent not given; withdrawn | nothing, no failure. `<engine>-consent.path` starts the unit when the notice changes |
| 79 | no sign of life from SentryPi for 10 minutes: nobody is there to hear a withdrawal | the same |
| 80 | consent came back while the engine was ending | starts it again |
| 77, 78 | the notice cannot be read; is damaged, a link, about another wording, or could have been written by others | failed, not tried again until the notice changes |
| 70 | root would have to run a file that others can change | failed, not tried again |
| 64, 69 | called wrongly; no such program | failed, not tried again |
| other | the engine's own | tried again after 5 s, 10 s for Zeek, and **the guard asks for the consent again** |

**Security boundary**

* SentryPi gets no new right, and the guard adds no privileged service. It runs with the rights that the engine's unit already has (root
  for Suricata and Zeek, `snort` for Snort), under the same limits.
* It takes one fact from the notice: yes or no. The command is fixed in the unit, which belongs to root. Whoever can write the notice can let
  one engine run or not run, and nothing else. That is SentryPi's own user and root.
* It believes only a regular file of that user or root that nobody else can write. It opens it once and does not follow links.
* As root it refuses to run a program, or to be one, that others than root can change, or that lies in a folder they can change.
* It signals only the program it started. If the guard itself is killed, systemd ends the engine with it.
* An engine that the administrator stopped stays stopped, until the answer about consent changes or SentryPi restarts. To keep it off:
  `systemctl disable --now <engine>-consent.path <engine>`.

Zeek is started by `zeekctl`, which returns. The guard stays and runs `zeekctl stop` at the end (`--then-stop`). The five-minute
`zeekctl cron` runs under the guard too, because it starts Zeek again when it is not running.

A supervisor that reads SentryPi's **database** instead is fragile: while SentryPi is stopped, SQLite must create a file next to
the database, and a user who may not write there gets an error that is easily taken for "no consent" or a crash (OBS-19A-01).

## Versions

| Engine | Tested | Where |
|---|---|---|
| Suricata 7 | 7.0.3 of Ubuntu 24.04 | every CI run |
| Suricata 8 | 8.0.3; in CI the current 8.0 release of OISF's packages | CI, and by hand |
| Snort 3 | the version pinned in `deploy/snort/build-snort3.sh` | every CI run |
| Zeek | 9.0.2 on 2026-12-31: the current release of the Zeek project's packages | every CI run |

The tests load SentryPi's settings and rules, replay each attack, read the engine's own log, and run the engine under systemd with and without
consent. A later release of Suricata 8 is not covered until a CI run used it: its log starts with the version. OISF ended support for Suricata 7
with 7.0.17 in July 2026; new installations should use 8.

## When an engine is reported as failed

```bash
systemctl status <unit>; journalctl -u <unit> -n 100 --no-pager      # exit status and the last words
suricata -T -c /etc/suricata/suricata.yaml                           # is the configuration valid?
sudo -u sentrypi head -c 1 /var/log/suricata/eve.json                # may SentryPi read the log?
```
