# Detection engines: who runs them, and what consent does to them

Suricata, Snort and Zeek are programs of their own with their own systemd units. SentryPi reads their logs. It
has no right to start, stop or configure them, and Stage 19B did not give it one.

## Two switches, not one

| | Switched by | Without consent |
|---|---|---|
| SentryPi's packet capture and its reading of engine logs | consent in the console | off, at once; checked before every round |
| An engine's own capture | systemd, by the administrator | **goes on until the administrator stops it**, unless the consent guard below is installed |

So a withdrawal never reports more than was done. The answer of `POST /api/v1/onboarding/consent/withdraw` has
`still_capturing` (engines whose process is seen) and `not_stopped` (parts of SentryPi that could not be
stopped; they are cut off and tried again), and the console names them. SentryPi can only see engines on its own
machine: an empty list is not proof that nothing captures elsewhere.

## Consent fails closed

* An answer that cannot be read counts as no. Monitoring stops, the reason is in `status` and it goes on when the
  answer can be read again.
* A withdrawal takes effect before it is stored. If it cannot be stored the request fails with `not_stored`, monitoring
  stays off, and SentryPi tries to store it every minute. **After a restart before that, the stored answer counts.**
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
| Unsupported version | not a major version SentryPi's tests cover: Suricata 7 or 8, Snort 3, Zeek 6 to 8 |

Home shows the same state of the part in plain words, without paths. If the units have other names, set
`SENTRYPI_SURICATA_SERVICE`, `SENTRYPI_SNORT_SERVICE` and `SENTRYPI_ZEEK_SERVICE`. A running engine is not proof
that it detects anything: that needs traffic with a known signature.

## One engine that fails

Each reader is started, read and stopped by itself. A failure is logged once, shown, and tried again every
minute. Capture, rules, discovery, the database, the consoles and the other engines go on. SentryPi never restarts
an engine. Alerts that the database cannot take wait in memory (at most 10,000) and are stored once.

## Optional: an engine that runs only with consent

SentryPi writes `consent.json` into its data folder (`SENTRYPI_CONSENT_FILE`): the answer, the version of the
wording, and since when. Nothing about persons. `deploy/engines/consent_guard.py` starts an engine only while the
notice says yes and ends it within seconds of a withdrawal.

* **Not installed by any script.** Whether it should be the default is a decision for the project owner.
* **Security boundary:** the guard runs with the rights the engine's unit already has, signals only the program it
  started, and takes one fact from the notice. Whoever can write the notice can start or stop that one engine with
  its fixed command line, and nothing else. SentryPi gets no new right.
* The user that the guard runs as must be able to read the notice. A notice that is missing, unreadable, damaged or
  about another wording means no.
* It does not loop: without consent it ends with 75 (not given) or 76 (withdrawn), and
  `suricata-consent.path` starts the unit again when the notice changes. 77 is unreadable, 78 damaged or too old.

`deploy/engines/suricata-consent.conf.example` has the steps. A supervisor that reads SentryPi's **database**
instead is fragile: while SentryPi is stopped, SQLite must create a file next to the database, and a user who may
not write there gets an error that is easily taken for "no consent" or a crash (OBS-19A-01).

## When an engine is reported as failed

```bash
systemctl status <unit>; journalctl -u <unit> -n 100 --no-pager      # exit status and the last words
suricata -T -c /etc/suricata/suricata.yaml                           # is the configuration valid?
sudo -u sentrypi head -c 1 /var/log/suricata/eve.json                # may SentryPi read the log?
```
