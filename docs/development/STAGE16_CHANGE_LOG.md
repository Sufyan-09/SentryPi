# Stage 16 change log

Cumulative record of the controlled corrections made after the independent tests of commit
`afd496b3528913f1c6704ae8332e0b0d800b950e`. Every correction here is **awaiting independent
verification**. None is closed, merged or deployed.

`DEF-…` and `OBS-…` are the identifiers of the independent defect register and are never changed.
`DEV-16x-nn` marks a weakness that development found during Stage 16; the number is permanent.

| Stage | Commits | Subject |
|---|---|---|
| 16A | `74e5dca`, `3bfe4a4` | Scanner and remediation security |
| 16B | the commits after `3bfe4a4` on the same branch | Core application corrections |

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
| DEV-16B-02 | The same in the Zeek and Pi-hole/AdGuard readers | **Open**, reproduced, not part of the 16B authorization |
| DEV-16B-03 | After a restart the engine has forgotten its cooldowns, so a rule with one longer than 900 s can repeat after 900 s | **Open**, unchanged behaviour, policy decision |
| DEV-16B-04 | SR-09 and SR-28 count malformed destinations as different addresses | **Open**. Live capture always writes valid addresses, so no live path is known |
| DEV-16B-05 | An address handed from one device to another within one 15-second write was lost, and two devices claiming one address could both get it | Corrected with DEF-12B4-01, awaiting independent verification |
| DEV-16B-06 | Duplicate suppression of Suricata alerts ignores the generator id (`gid`), so equal signature ids of two generators suppress each other | **Open**, found by reading, not reproduced |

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
14. SR-20 compares ARP frames in the order they arrive, so a late frame can still look like a conflict.
15. Refused Suricata records are in the log and in `GET /api/v1/status`, not on the dashboards.
16. A backup made after migration 006 is refused by earlier versions, as for every migration.

## Open decisions

* Consent wording: the report names co-owners and co-users, the application says "own or administer
  this network" (REQ-15).
* DEV-16B-02, DEV-16B-03, DEV-16B-04 and DEV-16B-06.
