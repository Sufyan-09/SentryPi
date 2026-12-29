# Stage 16 change log

Cumulative record of the controlled corrections made after the independent tests of commit
`afd496b3528913f1c6704ae8332e0b0d800b950e`. Every correction here is **awaiting independent
verification**. None is closed, merged or deployed.

`DEF-…` and `OBS-…` are the identifiers of the independent defect register and are never changed.
`DEV-16x-nn` marks a weakness that development found during Stage 16; the number is permanent.

| Stage | Commits | Subject |
|---|---|---|
| 16A | `74e5dca`, `3bfe4a4` | Scanner and remediation security |
| 16B | `4f71621` | Core application corrections |
| 16B.1 | the commits after `4f71621` on the same branch | Follow-up corrections |

## Findings of the independent register

| ID | Stage | State |
|---|---|---|
| DEF-14B-01 manual scan without consent | 16A | Corrected, awaiting independent verification |
| DEF-14B-02 scan outside the private LAN | 16A | Corrected, awaiting independent verification |
| DEF-14B-03 scanner errors escape | 16A | Corrected, awaiting independent verification |
| OBS-14C-01 combined remediation assertion | 16A | **Unresolved** until the assertion that failed is identified and independently retested. No bypass was found |
| OBS-12B3A-01 cooldown differs from persistence | 16B | Corrected by the policy Lupin chose on 2026-12-29, awaiting independent verification |
| DEF-12B3B-01 missing destination counted as one host | 16B | Corrected, awaiting independent verification |
| DEF-12B4-01 late ARP reverts a newer address | 16B | Corrected, awaiting independent verification |
| DEF-14A1-01 incomplete Suricata alert stored | 16B | Contract reviewed, confirmed as a defect; corrected, awaiting independent verification |

## Weaknesses found during development

| ID | Weakness | State |
|---|---|---|
| DEV-16A-01 | Any `Authorization` header, also an invalid one, switched off the CSRF check of a cookie session | Corrected, awaiting independent verification |
| DEV-16A-02 | Simultaneous confirmations of one action enforced it several times | Corrected, awaiting independent verification |
| DEV-16A-03 | `GET /remediation/pending` returned confirmation tokens | Corrected, awaiting independent verification |
| DEV-16A-04 | The appliance, gateway and other critical targets could be blocked | Corrected, awaiting independent verification |
| DEV-16A-05 | An empty `device_id` or unreadable request body scanned every device | Corrected, awaiting independent verification |
| DEV-16A-06 | Nmap had no execution deadline | Corrected, awaiting independent verification |
| DEV-16A-07 | Failed rollbacks and bridge removals answered 200; unexpected enforcement errors were not audited | Corrected, awaiting independent verification |
| DEV-16A-08 | Invalid remediation parameters gave a 500 | Corrected, awaiting independent verification |
| DEV-16A-09 | A non-ASCII confirmation token gave a 500 | Corrected, awaiting independent verification |
| DEV-16A-10 | A scan could go to an address that another device had taken over | Corrected, awaiting independent verification |
| DEV-16A-11 | A manual scan ignored the ignored and listen-only states | Corrected, awaiting independent verification |
| DEV-16A-12 | A host that Nmap gave up on looked like a device without open ports | Corrected, awaiting independent verification |
| DEV-16B-01 | One unreadable line in a Suricata or Snort log (a number of thousands of digits, extreme nesting) stopped the tick and lost every line read with it | Corrected, awaiting independent verification |
| DEV-16B-02 | The same in the Zeek and Pi-hole/AdGuard readers. Also: one Zeek record that the database cannot hold lost the records stored with it | Corrected in 16B.1, awaiting independent verification |
| DEV-16B-03 | After a restart the engine has forgotten its cooldowns, so a rule with one longer than 900 s can repeat after 900 s | Corrected in 16B.1, awaiting independent verification |
| DEV-16B-04 | SR-09 and SR-28 count malformed destinations as different addresses | Reproduced and corrected in 16B.1, awaiting independent verification. Live capture always writes valid addresses, so no live path is known |
| DEV-16B-05 | An address handed from one device to another within one 15-second write was lost, and two devices claiming one address could both get it | Corrected with DEF-12B4-01, awaiting independent verification |
| DEV-16B-06 | Duplicate suppression of Suricata alerts ignores the generator id (`gid`), so equal signature ids of two generators suppress each other | Found by reading in 16B, reproduced after its final commit `4f71621`, corrected in 16B.1, awaiting independent verification |
| DEV-16B-07 | An ARP frame read late made SR-20 blame the former holder of an address, and the new holder a second time | Found and corrected in 16B.1, awaiting independent verification |
| DEV-16B-08 | ARP probes carry the sender address 0.0.0.0 (RFC 5227). Two devices probing one after the other are reported by SR-20 as two machines claiming one address | **Open**, reproduced in 16B.1, not part of its authorization |

## Stage 16B: what changed

**Cooldown.** The engine allows a repeat once `cooldown_s` has elapsed, equality included. Storage
had a fixed window of 900 s that included its last instant. The report does not specify cooldowns.
Lupin chose: each rule's own cooldown decides at every stage. `Detection` now carries the cooldown,
storage waits for that or 900 s, whichever is shorter, and is open again at exactly the boundary.
Sources without a cooldown of their own keep 900 s, now also ending at exactly 900 s.

**SR-26.** An event counts only if `dst_ip` is text and an address one machine can have. Missing,
null, malformed, unspecified, loopback, multicast and broadcast values are left out before they
enter the window, counted in `RuleEngine.incomplete` and logged once. `MetricAggregator` is the only
producer of `port_contact`; it already marked such destinations as not external.

**Addresses.** Migration 006 adds `devices.ip_ts`, the time of the ARP claim. It is additive, and
the previous version runs on the upgraded database. See
[`CAPTURE_AND_TIME.md`](../architecture/CAPTURE_AND_TIME.md#device-addresses).

**Suricata.** Suricata 7.0.8 and 8.0.0 always write `alert.signature_id`, and write addresses for
every IP packet (`output-json-alert.c`, `output-json.c`). A record without them is refused. A packet
that is not IP has neither addresses nor protocol; such an alert is kept, without a device.

## Stage 16B.1: what changed

**Log readers.** Zeek, Pi-hole and AdGuard lines go through the same reader function as Suricata and
Snort lines, which treats every unreadable line as malformed. Zeek records are stored as one batch;
if that fails because of a record, they are stored one by one. Impossible times fall back to the time
of reading. The DNS reader counts `malformed_lines`, and refuses a domain or client that is not text.

**Cooldown after a restart.** When a rule is about to fire and the engine does not remember a last
alert, it asks the alert store for one within the rule's own cooldown. No migration was needed: the
time has always been stored with the alert. Alerts later than now are ignored, and if the store
cannot answer, the rule fires. Storage keeps its window of the rule's cooldown or 900 s, whichever is
shorter, as a safety net. It looks both ways in time, so a longer one would let an alert from a clock
that was a day ahead silence a day of real ones.

**SR-09 and SR-28.** A destination counts if it is a well-formed address other than 0.0.0.0 or `::`.
SR-26 is stricter because it speaks of one machine. A sweep or flood can be aimed at multicast and
broadcast addresses, so those still count here.

**Suricata identity.** The duplicate key and the row id contain the generator id. Generator 1, also
assumed when `gid` is missing, keeps the earlier form, so stored alerts still suppress duplicates.

**SR-20.** The time of the ARP frames decides who claimed an address after whom. All arrival orders of
up to four claims by three machines are tested: none blames a machine that the true order would not,
and none hides a conflict.

## Decisions

| Date (UTC) | Decision by Lupin |
|---|---|
| 2026-12-29 | Each rule's own cooldown decides at every stage, also across restarts |
| 2026-12-29 | Malformed Suricata alerts of IP packets are refused; valid alerts without IP are kept |
| 2026-12-29 | Counters of refused records on the dashboards: Stage 16C |
| 2026-12-29 | Consent of co-owners and co-users: Stage 16D |

## Limitations carried forward

From Stage 16A, all still valid:

1. Mock hardware only. No real Nmap scan, nftables change or helper call was made.
2. The gateway is recognised by the default route or observed traffic. With the default route on a
   separate management network and no internet traffic seen, it is unknown: name it in
   `SENTRYPI_PROTECTED_TARGETS`.
3. Consent is recorded once and cannot be withdrawn.
4. Stale addresses are detected only when SentryPi has seen the new holder. (DEF-12B4-01, which could
   store an old address, is now corrected.)
5. An action interrupted by power loss stays `executing`; its outcome is not in the audit log.
6. A timed-out enforcement may have taken effect.
7. A block without an active bridge is not refused by the application in an inline placement.
8. The rate limit value is recorded, but the shipped rules apply one fixed ceiling.
9. The root helper checks the form of an address, not whether it is protected.
10. A confirmation is bound to the user name, not to one browser session.
11. Home mode receives technical details from `scan/run`; the dashboard does not call it.
12. Nmap's SYN scan is expected to fail with the passive unit's privileges. Not tested.

From Stage 16B:

13. Two active devices that swap addresses keep their old ones until one is quiet for 5 minutes.
    The policy on device identity is unchanged.
14. SR-20 still reports an address that passes from one device to another in the ordinary way, for
    example by DHCP. Only the order of reading was corrected (DEV-16B-07).
15. Refused Suricata records are in the log and in `GET /api/v1/status`, not on the dashboards.
16. A backup made after migration 006 is refused by earlier versions, as for every migration.

From Stage 16B.1:

17. A machine that starts with a clock that is behind can hold back a repeated alert until the time is
    set, now for up to the rule's own cooldown instead of 15 minutes. The first alert is stored.
18. A Pi-hole or AdGuard alert is stamped with the time of reading, as before.
19. In a deployment that reads logs, no real malformed record was available. All are hand-written.

## Open decisions

* DEV-16B-08: whether to ignore ARP probes in SR-20. Recommended.
* Consent wording (REQ-15): the report names co-owners and co-users, the application says "own or
  administer this network". Assigned to Stage 16D.

## Cumulative inventory since `afd496b`

For the final Stage 16 handover. Keep it complete with every stage.

| Kind | Content |
|---|---|
| Database migrations | `006_device_address_time.sql` (16B): adds `devices.ip_ts`. Runs by itself at start |
| Dependencies | None added, removed or updated |
| Configuration | `SENTRYPI_SCAN_NETWORKS`, `SENTRYPI_PROTECTED_TARGETS` (16A), both optional and empty by default |
| Rule file | Unchanged: `config/static_rules.yaml` |
| Dashboards | Unchanged: `src/sentrypi/web` |
| Service units, installer, helper | Unchanged: `deploy/` |

| Files under `src/sentrypi/` | Stages |
|---|---|
| `api/routes.py`, `settings.py`, `hal/interfaces.py`, `hal/mock/drivers.py`, `hal/real/drivers.py` | 16A |
| `services/bridge/manager.py`, `services/nmap/__init__.py`, `services/vulnscan/scanner.py` | 16A |
| `services/remediation/service.py`, `services/remediation/safeguards.py` (new) | 16A |
| `context.py`, `storage/repos.py` | 16A, 16B, 16B.1 |
| `core/models.py`, `services/discovery/registry.py`, `storage/migrations/006_device_address_time.sql` (new) | 16B |
| `services/suricata/adapter.py`, `services/suricata/eve.py` (new) | 16B |
| `services/alerts/pipeline.py`, `services/capture/aggregator.py`, `services/rules/engine.py` | 16B, 16B.1 |
| `services/zeek/adapter.py`, `services/dns_security/adapter.py` | 16B.1 |

| Other files | Stages |
|---|---|
| `.env.example`, `SECURITY.md`, `scripts/gen_reference_docs.py`, `docs/development/API_REFERENCE.md`, `docs/development/CONFIGURATION.md` | 16A |
| `CHANGELOG.md`, `docs/STATUS.md` | 16A, 16B, 16B.1 |
| `docs/README.md` | 16B |
| `docs/architecture/ARCHITECTURE.md`, `docs/architecture/CAPTURE_AND_TIME.md`, this file | 16B, 16B.1 |

| New tests | Cases | Stage |
|---|---|---|
| `integration/test_scan_and_remediation_security.py`, `unit/test_security_safeguards.py` | 150 | 16A |
| `unit/test_alert_cooldown.py`, `unit/test_repeated_address_rule.py`, `unit/test_device_address_order.py`, `unit/test_eve_contract.py`, `integration/test_core_corrections.py` | 317 | 16B |
| `unit/test_log_recovery.py`, `unit/test_cooldown_restart.py`, `unit/test_distinct_address_rules.py`, `unit/test_signature_identity.py`, `unit/test_arp_conflict_order.py` | 295 | 16B.1 |

No test that existed at `afd496b` was changed.

**Before a deployment, once approved:** make a backup before the first start, because earlier versions
refuse a backup made after migration 006. For a rollback, the previous code runs on the migrated
database. Set `SENTRYPI_PROTECTED_TARGETS` where the gateway cannot be recognised (limitation 2).
