# Capability and requirements matrix (Stage 16D and 16D.1, with notes from Stage 19)

What SentryPi can do today, judged from the code and its tests, against the FYP report and the
requirements register. "Tested" means automated tests in disposable environments. **No row is an
independent acceptance, and nothing here was validated on a Raspberry Pi or in the live laboratory.**

| Class | Meaning |
|---|---|
| **T** | Implemented and tested |
| **V** | Implemented but incompletely validated |
| **P** | Partially implemented |
| **N** | Not implemented |
| **D** | Deferred by project decision |
| **B** | Blocked by an architectural or environmental constraint |

The column "Operational" says what stands behind it: *real* (the code that would run on the appliance
was exercised), *mock* (only simulated hardware) or *none*.

## Register requirements

| ID | Subject | Class | Operational | What is there, and what is missing |
|---|---|---|---|---|
| REQ-01 | Placement: inline, passive, hybrid | **P** | real (namespaces) | Passive capture and an optional bridge exist. The bridge ruleset now stops traffic on a real kernel bridge (DEV-16D-02). Router-assisted enforcement does not exist: [design](../architecture/HYBRID_ENFORCEMENT.md), approved as a design only. Never run on two physical ports |
| REQ-02 | Onboarding, 90 s recovery, HTTPS | **P** | mock | Install script, web consent and setup, 90 s watchdog with rollback of the bridge. No setup access point or captive portal. HTTPS only through an example reverse proxy. No hardware bypass: a powered-off inline appliance interrupts the network |
| REQ-03 | Discovery and identity | **V** | real | OUI, ARP, DHCP, mDNS and SSDP read passively, 24 h learning, late ARP corrected in 16B. No active M-SEARCH. Class accuracy measured on written examples only, see below |
| REQ-04 | Vulnerability scan | **V** | real (loopback) | Consent, private LAN only, fragile devices excluded, 02:00 schedule, NVD with cache, Nmap deadline, now without root (DEV-16D-11). Default credentials are listed as candidates and never tried **Stage 19C:** one scan at a time, results dropped when consent ends. **Stage 19C.1:** permission for each device, denied by default; a running scan is cancelled when it ends |
| REQ-05 | Suricata and static rules | **V** | real (CI engine) | 32 rule families, 21 of them the report's. Real Suricata in CI on generated traffic. Not run continuously on a live network. No page to edit custom rules (UC5) **Stage 19B:** states of the engine from observations; **Stage 19C.1:** Suricata 7 and 8 in CI, and the units run an engine with consent only |
| REQ-06 | Isolation Forest | **D** | none | Integration and validation deferred by Lupin's decision. Code from before Stage 16 exists and is **switched off by default** since the amendment of 16D.1 (`SENTRYPI_ANOMALY_DETECTION_ENABLED`, OBS-16D-10). At `afd496b` it is on and cannot be switched off. Never validated on real traffic |
| REQ-07 | Local language model | **P** | mock | Templates for all rules are tested. A Qwen2.5 path through llama.cpp exists and was never run with the model or on a Pi |
| REQ-08 | Both dashboards | **T** | real (Chromium) | Home and Professional, live stream, mode per session (OBS-16C-02). Plain JavaScript and SSE instead of Next.js and SocketIO (decided 2026-12-16). Chromium only |
| REQ-09 | Access security | **P** | real | bcrypt, TOTP, recovery key, idle expiry, CSRF, rate limits. Certificates are left to the reverse proxy: no step-ca, no renewal check. Disk encryption is reported, not set up |
| REQ-10 | Remediation | **P** | real (namespaces) | Confirmed by the session that asked, protected targets on both sides of the privilege boundary, read back, undo, audit. **No expiry of a block. IPv4 addresses only.** Never run on a Pi **Stage 19C:** a block is bound to its device |
| REQ-11 | Notifications | **V** | mock | ntfy, and WhatsApp as opt-in with fallback to ntfy. No delivery through the real services was made |
| REQ-12 | MITRE mapping | **T** | real | Every rule is mapped and checked; shown in Professional only |
| REQ-13 | Failure handling | **P** | real, partly | See the failure table **Stage 19B:** one failing engine stays alone |
| REQ-14 | Updates | **P** | none | A library checks SHA-256 and GPG. Nothing calls it, releases are not signed, and there is no installer or 7-day rollback (OBS-16D-02). [Design](../architecture/UPDATE_DESIGN.md) **Stage 19A:** versions side by side with controlled activation and return (`deploy/release.py`); still manual, unsigned and never tried in the laboratory |
| REQ-15 | Consent and scope | **T** | real (namespaces) | Since 16D.1: nothing is captured, no engine log is read and nothing is scanned before consent in the wording of the report. It can be withdrawn, every answer is kept, and earlier installations are asked again. One user answers for the household; SentryPi cannot check that the others agreed **Stage 19B/C:** consent that cannot be read counts as no; engines outside SentryPi that go on capturing are named; no accounts for co-users (OBS-19C-01) **Stage 19C.1:** a withdrawal lasts although the database could not store it |
| REQ-16 | Physical hardware | **B** | none | No Raspberry Pi available to development |
| REQ-17 | Live MQTT traffic | **P** | real (namespaces) | Port 1883/8883 is recognised as MQTT use. The protocol itself is not parsed. Third-party traffic needs a mirror port |
| REQ-18 | Performance | **N** | none | No sustained measurement on target hardware. A container measurement of capture exists and says nothing about a Pi |
| REQ-19 | Laboratory safety | **T** | n/a | Kept: no live access, no automatic enforcement, no automatic update |

## Use cases of the report

| Use case | Class | Note |
|---|---|---|
| UC1 View alert | **T** | Home explanation and Professional detail, in browser tests |
| UC2 Block a device | **V** | By MAC or IPv4 with a confirmation. Needs an active bridge; refused with the reason elsewhere |
| UC3 Review device | **T** | Labels, class with its reason, services |
| UC4 Receive push notification | **V** | ntfy and optional WhatsApp; never sent through the real services |
| UC5 Configure IDS | **P** | Custom Suricata rules only as a file with the setup script, which validates them. No page |
| UC6 View MITRE | **T** | Professional only |
| UC7 View CVE | **V** | Tested with recorded answers of NVD; scan on real devices never run |
| UC8 Toggle mode | **T** | Per session, as the report says, now also in the code |
| UC9 Approve OTA | **N** | A verification library without a caller |
| UC10 Mark device as fragile | **T** | The scanner refuses it |

## Failure handling (report 6.15)

| Failure | Class | State |
|---|---|---|
| Application crash | **V** | systemd restarts it. Open actions are now compared with the firewall at the start (DEV-16D-06) |
| Loss of power | **P** | The database stays consistent. The last commits before the cut can be lost. A migration cut in half no longer locks the application out (DEV-16D-12) |
| Disk 80 % / 90 % | **P** | Warns, then prunes rows. SQLite does not hand the space back to the disk, and engine logs are not pruned (OBS-16D-07) |
| Broken IDS rules | **T** | The setup script validates and puts the earlier files back |
| CVE service unreachable | **T** | Cache, and "incomplete" is said |
| Lost second factor | **T** | Recovery key |
| Language model or ntfy unavailable | **T** | Templates; queue and retry |
| Network interface gone | **T** | Capture reports it and starts again |
| Overheating | **V** | Alert; scripted readings only |
| Certificate renewal | **N** | Left to the reverse proxy |
| IDS engine fails or its log is locked | **T** | The others go on; tried again every minute (DEV-19B-01) |
| Update or migration fails | **V** | Backup first, taken back by itself (Stage 19A) |
| Damaged anomaly model | **D** | With the Isolation Forest |

## Capabilities by area

| Area | Capability | Class | Operational |
|---|---|---|---|
| Visibility | AF_PACKET capture, drops counted | **V** | real, in namespaces |
| | Estimate of what is heard | **T** | real |
| | Router feeds (TZSP, NetFlow) | **N** | |
| | IPv6 analysis | **N** | counted only |
| Enforcement | Block by MAC or IPv4 on the bridge | **V** | real, in namespaces |
| | Slow down, 512 kbytes/s for each device | **V** | real, in namespaces |
| | Website block through dnsmasq | **V** | mock; clients must use this resolver |
| | Router-assisted | **N** | proposal |
| | Block expiry | **N** | proposal |
| | Traffic between two devices on one side of the bridge | **B** | does not pass SentryPi |
| Engines | Suricata records | **V** | real engine in CI |
| | Snort 3 records (optional) | **V** | real engine in CI |
| | Zeek records (optional) | **V** | real engine in CI |
| | Continuous live operation of any engine | **N** | never observed |
| Scanner | TCP connect scan without root | **V** | real, on loopback |
| | Isolated scanner service, cancellation | **N** | proposal |
| Discovery | Class from names, services, DHCP, behaviour | **V** | real |
| | Randomised MAC addresses recognised as such | **P** | shown as new devices |
| Data | Backup and restore with safety copy | **T** | real |
| | Migrations | **T** | real |
| | Controlled activation and return of a version | **V** | real systemd in a container; never in the laboratory |
| | Automatic application update | **N** | |

## Device recognition, measured

31 announcements written from the public behaviour of common products, none of them a laboratory
device. They are not recordings.

| | Before 16D | Now |
|---|---|---|
| Right, including two that must stay unknown | 20 | 23 |
| Undecided although a person could tell | 10 | 8 |
| Wrong | 1 (Apple TV taken for a speaker) | 0 |

The three improvements were found with the same examples, so the second column is not an independent
measurement. Undecided: TP-Link plug, a silent Tapo camera, Reolink, Ring, Nest thermostat, Google
speaker, Amazon Echo, Zigbee hub. All of them stay "unknown", as they should without better evidence.

* **Used:** MAC vendor, ARP, host name, DHCP vendor class, mDNS and SSDP services, model text, served
  ports, MQTT use, gateway behaviour. The reason is stored and shown.
* **Not used:** DHCP option order (option 55), TLS or HTTP fingerprints, traffic patterns over time.
* **Confidence** is a rank of evidence, not a percentage. Better evidence replaces weaker evidence only.
* Names can be faked, so a class never lowers suspicion. "Router" from a name does not protect a device.
