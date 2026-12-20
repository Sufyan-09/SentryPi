# Tool integration audit

Checked **2026-12-15** on `muneeb_main` (after PR #19). This is step 3 of the plan in
[`../STATUS.md`](../STATUS.md#plan): before running any external tool for real, find out
what each integration actually does with that tool's **real** output, not with the test
fixtures written next to it.

## How it was checked

Each log-reading adapter was fed records in the format the real tool writes (field names
and timestamp formats from the tools' own output), with nothing else changed. The fixtures
in `tests/unit/` were compared with the same formats. Nothing here was run on a Pi or
against a live Suricata, Zeek or Pi-hole. Snort 3 was later built and run on a generated
pcap with SentryPi's config and rules (`tests/integration/test_snort_real.py`), but not on
live traffic.

## Summary

| Integration | Wired into the tick? | Works on real output? | Verdict |
|---|---|---|---|
| Suricata (`services/suricata`) | Yes | **Yes**, alert records only | Closest to ready. Event time is replaced by ingest time |
| Snort 3 (`services/snort`) | Yes | **Partly** | Ingests, but titles, severity and time are wrong with Snort's default output, and the shipped config cannot load |
| Zeek (`services/zeek`) | Yes | **No** | Crashes the tick on default Zeek JSON; floods alerts when it does not crash |
| Pi-hole / AdGuard (`services/dns_security`) | Yes | **No** | Drops every query from a LAN client, so it never alerts in a home network |
| Netdata / Uptime Kuma (`services/monitoring`) | Yes | Not checked against a live instance | Reads HTTP APIs; low risk |
| Threat intel: CrowdSec, OTX, AbuseIPDB (`services/threatintel`) | Constructed, **never called** | n/a | Library only |
| Blocklist feeds and GeoIP (`services/feeds`) | Yes, cached feeds load at start | Yes (fixtures) | No refresh is scheduled at runtime |
| Nmap (`services/nmap`, `hal/real` `NmapScanner`) | **No caller** | n/a | Guarded library, no API or UI |
| Vulnerability scan and CVE cache (`services/vulnscan`) | Scheduler constructed, **never ticked** | n/a | Library only |
| mDNS / SSDP discovery | **Does not exist** | n/a | `zeroconf` is installed by the `capture` extra but unused |
| Backup, OTA | No runtime caller | n/a | Libraries (out of scope for IDS work) |

## Findings in detail

### Suricata

* Field names match real EVE JSON (`event_type`, `alert.signature`, `alert.severity` 1 to 3,
  `src_ip`, `dest_ip`, `flow_id`). Only `alert` records become alerts, which is right.
* Rotation, truncation, partial last lines and "do not replay on restart" are handled
  (`EveTailer`).
* Gap: EVE's `timestamp` is an ISO 8601 string, but `AlertPipeline.handle_suricata` only
  accepts a number, so every alert gets the ingest time instead of the event time.
* Gap: no systemd unit, `suricata.yaml` example, or rule-update job in `deploy/`.

### Snort 3

**Fixed in PR #21** (after the IDS decision): every item below. The adapter reads `seconds`
and both of Snort's timestamp layouts, prefers explicit `msg`/`sid`/`src_addr` fields,
follows the file with the same tailer as Suricata (no replay on start, partial lines left
for later), and no longer needs the Snort binary on the SentryPi host.
`config/snort/sentrypi.lua` is a Snort 3 Lua tweak that selects the alert fields SentryPi
needs; `deploy/snort/` has a build script and setup steps; the systemd unit was rewritten.
`tests/integration/test_snort_real.py` runs the real Snort binary on a pcap with this
config and rules and checks what the adapter makes of the output.

Original findings: fed a real Snort 3 `alert_json` line (default fields) and the same line with `msg`,
`priority` and `class` added:

| Input | Result |
|---|---|
| Default fields | MEDIUM, title `Snort rule 1:1000001`, time = ingest time |
| With `msg`/`priority`/`class` | CRITICAL, title from `msg`, time = ingest time |
| Adapter stopped and started again | **Both alerts replayed** |

* Snort 3's default `alert_json` fields are `timestamp pkt_num proto pkt_gen pkt_len dir
  src_ap dst_ap rule action`. They have no `msg`, `priority` or `class`, so the adapter
  cannot title or grade alerts unless the config sets `alert_json = { fields = ... }`.
* Snort writes timestamps as `MM/DD-HH:MM:SS.uuuuuu`. The parser expects
  `MM-DD-HH:MM:SS`, so the event time is always lost.
* `start()` resets the read position to 0, so every restart re-alerts (and re-notifies)
  everything already in the log. The Suricata adapter was fixed for exactly this.
* `enabled` requires the Snort **binary to exist on the SentryPi host**, although SentryPi
  only reads the log. The Suricata adapter dropped the same requirement as a bug.
* `config/snort/snort.conf.example` is **Snort 2 syntax** (`ipvar`, `var`, `output
  alert_json:`, `config ...`). Snort 3 only reads Lua (`snort.lua`), so this file cannot
  be loaded. It also sets `daq_mode: read-file`, which is for pcap files, not live capture.
* `deploy/systemd/snort.service.example` uses `CPUQuota=${VAR:-50%}`; systemd does not
  support shell default syntax, so it ignores both resource limits (`systemd-analyze
  verify`: "Invalid CPU quota ..., ignoring"). `MemoryDenyWriteExecute=yes`
  is likely to break LuaJIT inside Snort.
* Snort 3 is **not packaged in Debian**. Debian only has Snort 2.9, so Snort 3 must be
  built from source (with libdaq) on the Pi.

### Zeek

**Fixed in PR #21:** epoch timestamps, `id.*` keys, only `notice.log` becomes alerts, no
replay on start. Files are now followed with the shared `LineTailer`, so a line Zeek is
still writing is no longer lost and hourly rotation is detected by inode.

Original findings: fed 50 `conn.log` records for LAN-to-LAN DNS connections, in default Zeek JSON:

* With Zeek's default epoch `ts` (a JSON number) the adapter raises `AttributeError:
  'float' object has no attribute 'endswith'`. The exception is not caught in `poll()`,
  so it propagates out of `AppContext.tick()` and the rest of that tick (anomaly scoring,
  housekeeping) is skipped. It happens again on every tick while the record is unread.
* With ISO timestamps it produced **50 MEDIUM alerts from 50 ordinary connections**.
  The adapter looks for `src_ip`/`orig_h`/`client`, but Zeek writes `id.orig_h` and
  `id.resp_h`, so the LAN-to-LAN filter never applies, and the dedup key includes the
  per-connection `uid`, so nothing deduplicates.
* The unit tests use invented field names (`orig_h`), which is why they pass.
* Design issue: Zeek logs describe traffic, not attacks. Turning `conn`/`dns`/`http`
  records into alerts is the same mistake the Suricata adapter's history describes.
  Zeek output should feed device profiling and evidence, and only `notice.log` (and
  perhaps `weird.log`) should become alerts.

### Pi-hole / AdGuard Home (DNS security)

**Fixed in PR #21:** blocked lookups alert, including from LAN clients; `gravity`/`regex`/
`exactly` block lines are parsed; new default path; the log is followed with the shared
`LineTailer`. The v6 text format is tested against sample lines, not a live Pi-hole v6.

Original findings:

* `_normalize` drops any query whose **client** is a private address. In a home network
  every client is private, so a blocked lookup of a malware domain from `192.168.1.50`
  produces **no alert**. Verified with a dnsmasq log line.
* If it did pass, every query (not just blocked ones) would become an alert. The
  `gravity blocked` lines that mark a block are not parsed.
* The default path `/var/log/pihole.log` is the old Pi-hole location; current Pi-hole
  writes `/var/log/pihole/pihole.log`.

### Log followers: restarts and rotation

Snort, Suricata, Zeek and Pi-hole logs are all followed with the same `LineTailer`. It saves
the file's inode and its byte offset in `app_settings` after each poll and resumes there on
start, so alerts written while SentryPi was stopped are read once and nothing is replayed.
On rotation by rename within the directory (Snort at 16 MB, `pihole.log.1`,
`querylog.json.1`) it finds the old file by inode and reads its unread tail first.
Remaining limits: a saved place older than 24 hours is ignored (start at the end, so a long
outage does not flood the dashboard), and a rotation that moves the file elsewhere (Zeek's
dated archive directory) or truncates it in place can lose lines written after the last
poll.

### Not yet runtime features

Threat intel, Nmap scans, vulnerability scans and active discovery are tested libraries
with no runtime caller. Each needs a caller (tick, API route or UI) before it is a feature.
That work does not depend on the IDS choice.

## Primary IDS: decision

**Decided 2026-12-20: Suricata is the signature engine; Zeek records traffic.** This
replaces the 2026-12-15 decision (Snort 3 primary). Snort 3 stays as an optional second
engine running the same signatures (`deploy/snort/`). Suricata setup:
[`deploy/suricata/README.md`](../../deploy/suricata/README.md).

Earlier: **decided 2026-12-15: Snort 3 is the primary IDS.** The recommendation below was
Suricata; it is kept for the record.

**Recommendation was Suricata as the primary IDS.** Keep the Snort adapter, fixed, as an optional second
sensor if the FYP specification requires Snort.

| | Suricata | Snort 3 |
|---|---|---|
| Install on Raspberry Pi OS (Debian 13) | `apt install suricata` (7.0.x in stable, 8.0.x in trixie-backports) | Build from source with libdaq; no Debian package |
| Free ruleset | ET Open, updated daily, no account; `suricata-update` included | Community ruleset is small; Talos registered rules need an account and lag 30 days |
| Output | EVE JSON: alerts plus `dns`, `tls`, `http`, `flow` records in one file | `alert_json`: alerts only, fields must be configured |
| State of SentryPi adapter | Works on real EVE today; one timestamp fix | Five fixes listed above, plus a rewritten config |
| Extra value | EVE metadata can feed device profiling, overlapping much of what Zeek is used for here | None beyond alerts |

Caveat: `OPEN_SOURCE_TOOL_ASSESSMENT.md` calls Snort 3 a "mandatory objective per the master
execution prompt". If the supervisor or FYP specification requires Snort by name, the
alternative is Snort 3 as primary, which costs the build-from-source work and the five
adapter fixes before any SOC work can rely on it.

## Proposed order of work

1. **Done** (same PR): Zeek crash, field names and alert flood; DNS security private-client
   filter and blocked-query parsing; Suricata ISO timestamps. Tests now use records in the
   tools' real formats.
2. **Done:** Snort 3 build script, config, rules, systemd unit and a real-Snort test (PR
   #21); CI builds Snort from the pinned sources, caches it, and runs `pytest -m snort` on
   every pull request (job `snort`).
3. Give threat intel, Nmap, vulnerability scans and mDNS/SSDP discovery a runtime caller.
