# Visibility, enforcement and scanning: current state and proposal

**Status.** Lupin approved the direction on 2026-12-30 as **architecture and design only**. Router-assisted
enforcement is not implemented and not operational. What exists is marked "today".

## Four modes, and what stands behind each

| Mode | Capability | State |
|---|---|---|
| **A. Passive monitoring** | Capture, discovery, traffic analysis, rules, alerts | Implemented and tested, in namespaces |
| | Vulnerability assessment, with consent | Implemented and tested on loopback |
| | Any blocking | **Unsupported.** The console says so |
| **B. Inline bridge** (optional) | Block by MAC or IPv4, one fixed rate limit, undo | Implemented and tested on a kernel bridge in namespaces |
| | Protected targets, read-back, reconciliation at start | Implemented and tested |
| | Return after a failed activation (90 s) | Implemented, tested on mock hardware |
| | Bridge up after a reboot, hardware bypass, expiry, IPv6 | **Not implemented.** Without power or before activation the network is interrupted |
| **C. Router-assisted** | Everything in "Router-assisted enforcement" below | **Proposed** |
| | Routers without a supported interface | **Unsupported**, falls back to A |
| **D. Monitoring only** (fallback) | Block refused with the reason, undo stays possible | Implemented and tested |

## Two separate questions

SentryPi must answer these on its own, and never derive one from the other:

1. **What can it hear?** (visibility)
2. **What can it stop?** (enforcement)

| Placement | Hears | Stops today | Stops with the proposal |
|---|---|---|---|
| Ordinary switch port or Wi-Fi client | Broadcast, multicast, its own traffic | Nothing | Internet access of a device, through the router |
| Mirror (SPAN) port or TAP | What the switch copies | Nothing | The same |
| Router-supported feed (TZSP) | What passes the router's processor | Nothing | The same |
| Inline bridge | What crosses the bridge | What crosses the bridge | The same |
| No supported router | As above | Nothing | Nothing: monitoring only, and the console says so |

## Today

```
frames -> AF_PACKET capture (CAP_NET_RAW) -> rules -> alerts -> console
eve.json / alert_json / Zeek logs ----------^
person confirms -> remediation service -> helper (root, fixed verbs) -> nftables on br0
                          ^---------------- reads the rules back --------'
```

* `enforcement.state` in `GET /api/v1/status` is `simulated`, `none` or `bridge`, asked of the kernel.
  With `none` a block is refused with the reason.
* "Executed" means that the rule was read back. Unknown is `uncertain`, and can be undone.
* After a restart open actions are compared with the rules. Nothing is applied again by itself.
* An inline bridge is not brought up at boot by the shipped unit (OBS-16D-06).

## Visibility

* **Promiscuous mode is not enough.** A switch sends a unicast frame only to the port of its receiver.
  SentryPi never gets the others, whatever its card accepts.
* **Mirror port:** the best passive source. Copies can be dropped when the mirrored ports together carry
  more than the mirror port can, and the switch does not tell SentryPi.
* **TAP:** complete for one link. Usually the link between router and switch, so not traffic inside the LAN.
* **Wi-Fi:** traffic between two wireless clients stays inside the access point. A mirror port on the
  wire does not show it. Monitor mode sees encrypted frames only.
* **RouterOS sniffer stream (TZSP, UDP 37008):** unencrypted, doubles the load of the path, and turns
  off FastTrack while it runs. Frames that the switch chip forwards never reach the processor and are
  not in it. It must be limited to a separate management path. Not proposed as the first step.
* **NAT:** between modem and router every device has one address, so nothing can be attributed.
* **Encryption:** contents of TLS, DoH and QUIC are not visible, and SentryPi does not break them. Names in
  TLS handshakes and plain DNS are visible until the devices use encrypted DNS or ECH.
* **IPv6** is counted and not analysed.

The estimate in `GET /api/v1/capture` stays honest because it only claims what was received: "other
devices' traffic is visible", "limited" or "not determined", and never "everything". Proposed addition:
let the owner name the placement (mirror, TAP, inline), so that the console can say when what is heard
does not fit it.

## Router-assisted enforcement

### Shape

One small interface with one implementation for each platform. The remediation service, its confirmation,
protection, read-back and audit stay as they are and do not know which backend is used.

```
EnforcementBackend
  probe()            -> platform, version, capabilities, problems
  block(target, ttl) -> receipt
  unblock(receipt)
  active()           -> what is in force, read back from the router
  health()           -> reachable, signed in, clock difference
```

| Capability | Local bridge | RouterOS | Others |
|---|---|---|---|
| Stop internet access of a device | yes, if inline | yes | unknown until probed |
| Stop access between networks (VLANs) | if it crosses the bridge | yes, if routed there | unknown |
| Stop traffic in the same LAN | only across the bridge | **no** | **no** |
| Expiry on the device itself | with nftables timeouts | yes, address-list timeouts | unknown |

### RouterOS, the first platform

* **Access:** REST over HTTPS (`www-ssl`). The password travels with every request, so plain HTTP is
  refused. The certificate is pinned when the owner sets the router up.
* **Account:** a group of its own with `read, write, api, rest-api` and no `policy`, `sensitive`, `reboot`,
  `sniff`, `ssh`, `winbox`; sign-in only from SentryPi's address. **Rest risk:** RouterOS rights are for
  whole groups. `write` allows other configuration too, so the account is not limited to one list.
  Whoever takes over SentryPi could change the router. The owner must accept this knowingly.
* **What SentryPi changes:** only entries of one address list, `sentrypi-blocked`, with the comment
  `sentrypi:<action id>`. The owner adds the two drop rules that use the list once, by hand, from an
  exact text that the console shows. SentryPi never adds, moves or removes a firewall rule. The probe
  checks that the rules exist, are enabled and stand before "accept established" and FastTrack. If they
  do not, blocking is not offered.
* **Block:** add the entry with a timeout, then read it back. Existing connections: the rule must stand
  before the accept rules, otherwise they live on; the probe checks that.
* **Unblock:** remove by the identifier of the entry, after comparing the comment. Entries of others are
  never touched.
* **Expiry:** the timeout runs on the router, so a block ends even if SentryPi is dead. Entries with a
  timeout do not survive a restart of the router. SentryPi then reports "no longer in force" and asks.
  It does not block again by itself.
* **Protected targets:** as today, and also the router's own addresses, the address SentryPi uses to
  reach it, and the DNS servers. Checked before sending.
* **By address, not by MAC:** a device with a new address escapes the block. The console says so, and
  SentryPi reports when a blocked device appears with another address.

* **Password of the router account:** typed once by the owner, stored encrypted like the TOTP secrets with a
  key outside the database, never returned by the API, never logged, and left out of backups. It can be
  replaced or deleted in the console. Deleting it turns the backend off.
* **Finding a router:** SentryPi proposes the gateway it already knows. It does not search for others and
  signs in nowhere until the owner has named the router and accepted its certificate.

### Reconciliation

At the start, when the router comes back, and every few minutes, the list on the router is compared with the
actions that should be in force:

| On the router | In SentryPi | Result |
|---|---|---|
| Entry with our comment | `executed` | Nothing to do |
| Entry with our comment | `uncertain` | `executed` |
| Entry with our comment | undone or unknown | Shown to the owner, with a button to remove it. Not removed by itself |
| No entry, time is up | `executed` | `expired` |
| No entry, time left (router restarted) | `executed` | `not_in_force`, asks whether to block again |
| Entry without our comment | | Left alone |

After a restart the router's clock can be wrong. Remaining time is therefore taken from the entry, and never
calculated from two clocks.

### When the router does not answer

| Situation | What is recorded | What the console says |
|---|---|---|
| Refused before sending | `failed` | Not blocked |
| Sent, no answer | `uncertain`, read back when it returns | Not known whether it is blocked |
| Entry missing after a restart of the router | `not_in_force` | The block has ended. Block again? |
| Credentials rejected or certificate changed | backend off, no retry | Monitoring only |
| Unknown platform or a missing right | backend never on | Monitoring only, block it on the router yourself |

### Other routers

Many home routers have no documented management interface, and UPnP offers port mappings, not blocking.
OpenWrt has JSON-RPC with access lists; users other than root need extra configuration. Each further
platform needs its own review. SentryPi does not scrape web pages and does not guess passwords.

### Steps, each with its own approval

1. The interface, with the existing bridge behind it, and `ttl` for blocks. *One migration:
   `expires_ts`, `backend`, `receipt` on the action.*
2. A read-only RouterOS probe against a disposable RouterOS CHR, no change to any router.
3. Block and unblock against that CHR, with the failures of the table above.
4. The live laboratory, only after independent tests and with a separate approval.

No new Python package is needed: `requests` is already used.

## Scanner

**Until 16D** the application asked for a SYN scan while running without root. Nmap 7.94 refuses that and
exits, also with the capability that the shipped unit grants (tried in a container). **Today** it makes
ordinary TCP connections (`-sT`), which need no right at all; `-sS` remains when the process is root.

| | Connect scan (today) | SYN scan |
|---|---|---|
| Rights | none | root, or raw sockets with Nmap told to try |
| Open TCP ports found | the same | the same |
| Seen by the device | complete connections, may be logged | half connections |
| Deviation from the report | **yes, 6.6 names a SYN scan** | no |

**Options for isolation.**

* **A. Stay as it is** (recommended for now). Nmap is a child process without rights, with a deadline, and
  its result is checked before it is stored. It shares the user of the application.
* **B. A scanner unit of its own** with its own user, no access to the database, and a filter that lets it
  reach private addresses only. Safer against a fault in Nmap. A new service, needs approval.
* **C. A privileged SYN helper.** Not recommended: root rights for no additional finding.

Still open: the owner cannot stop a running scan, a manual scan of all devices blocks its request until
it is done, and the number of devices in one run is not limited. Proposed for option A as well.

## Engines

| | Suricata | Snort 3 | Zeek |
|---|---|---|---|
| Role | primary | optional | optional record of connections |
| Package on Debian 13 | 7.0.10 with Debian's patches | none, built from source | Zeek project's packages |
| Upstream | **7.0 ended in July 2026**, 8.0 is supported | see its README | 9.0 is the current long-term release, 8.0 the previous |
| Started by | its own unit | example unit | its own unit |
| Real engine in CI | yes, Ubuntu's 7.0, x86 | yes, x86 | yes, x86 |
| Limits in the unit | 60 % CPU, 768 MB | example | none by SentryPi |
| Log rotation, restart, broken lines | followed, tested | the same | the same |
| Health | process, age of records, refused records | the same | the same |
| **Live, continuous, or on a Pi** | **never** | **never** | **never** |

SentryPi reads their files. It does not start, stop or configure them. All three together on one Pi were
never measured, and 768 MB for Suricata with the full Emerging Threats rules is an assumption.

## Address conflicts (SR-20, OBS-16C-01)

**Today, since Stage 16D.1.** Two machines naming one address are reported in every case. The severity says how
strong the evidence is:

| What was heard | Severity |
|---|---|
| An address passes to another machine once | **low**, "Address changed hands". This is what DHCP does, and SentryPi says that it cannot tell |
| The former holder is heard with the address again, by ARP or by ordinary traffic, within an hour of the other machine's last claim | **high** |
| The two take turns | **high** for both |
| The address belongs to the gateway, SentryPi or `SENTRYPI_PROTECTED_TARGETS` | **high** from the first claim |
| The former holder comes back more than an hour after the last claim of the other | **low**: also a new lease |
| ARP probes from 0.0.0.0, frames read late, one machine alone | No alert |

Low and high have cooldowns of their own, so that a low alert never holds back the high one. After a high one, no
low one follows within the 30 minutes. A frame that the former holder sent up to 2 seconds after the claim may
have been on its way and is not counted.

**What it cannot tell.** A victim that stays silent, at an address that is not protected, gives only a low
alert, and low alerts are not sent to the phone. Repeaters that rewrite hardware addresses can look like a
conflict. A restart forgets who held what. SentryPi does not read DHCP answers as proof, since they are often not
heard and can be forged. Not every ARP or DHCP attack can be recognised from what one port hears.

## Sources (read 2026-12-30)

* RouterOS: [REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api),
  [user groups](https://manual.mikrotik.com/docs/cli-reference/user/group),
  [address lists](https://manual.mikrotik.com/docs/firewall-and-quality-of-service/firewall/address-lists),
  [packet sniffer](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/packet-sniffer),
  [layer 2 misconfiguration](https://manual.mikrotik.com/docs/bridging-and-switching/user-guides/layer2-misconfiguration)
* OpenWrt: [JSON-RPC with users other than root](https://forum.openwrt.org/t/openwrt-24-10-x-rpcd-http-json-rpc-session-login-non-root-users-always-permission-denied/245489)
* Suricata: [end of 7.0](https://forum.suricata.io/t/suricata-8-0-6-and-7-0-17-released/6391),
  [Debian versions](https://salsa.debian.org/pkg-suricata-team/pkg-suricata/-/tags)
* Zeek: [current releases](https://zeek.org/get-zeek/)
