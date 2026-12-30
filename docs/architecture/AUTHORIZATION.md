# What each operation needs

Five things are easily taken for one another. SentryPi checks them separately, in the backend. The console only
hides what would be refused anyway.

| | Question | Where |
|---|---|---|
| Authentication | Who is it? | A session: password, optional TOTP, idle expiry, revocable |
| Application authorization | May this request act for that session? | CSRF token for cookies, forced password change, rate limits |
| Monitoring consent | May this network be listened to? | `ConsentLog`; checked every round, before and during each scan |
| Assessment authorization | May this device be probed? | Consent, scope, device state, and for port scans a confirmation |
| Enforcement authorization | May this target be cut off? | Protected targets, working enforcement, and a confirmation |

**There is one role.** Every account is an owner; co-owners and co-users have no accounts of their own (OBS-19C-01).
Consent is one answer for the appliance, given by whoever is signed in for everybody concerned.

| Operation | Session, CSRF | Consent | Confirmation | Further conditions | In the activity log |
|---|---|---|---|---|---|
| Vulnerability scan by hand, `scan/run` | yes | yes | no | LAN only; not fragile, ignored, in the first 24 h or at a disputed address; one scan at a time | requested, completed, failed, refused |
| Vulnerability scan at 02:00 | no user | yes | no | as above; waits up to an hour for a running scan and asks for consent again; can be switched off | the same, as `system` |
| Port scan | yes | yes | token, 5 min, once, same session | LAN only; not fragile; address still belongs to the device | requested, rejected, completed, failed, refused |
| Block, slow down | yes | no | token, 5 min, once, same session | target not protected; enforcement works; **target still belongs to the device** | requested, rejected, refused, executed, failed, uncertain, expired |
| Undo a block | yes | no | no | the action may be in force | rolled_back, rollback_failed |
| Bridge on or off | yes | no | `{"confirm": true}` | not in passive placement; one at a time | requested, completed, failed |
| Give or withdraw consent | yes | | the console asks | | monitoring_consent |
| Restore a backup | yes | no | `confirm` and the password | the copy passed every check | yes |
| Take a backup, refresh block lists | yes | no | no | 10 a minute | completed, failed |
| Start, stop or configure an engine | **not possible** | | | see [`IDS_LIFECYCLE.md`](IDS_LIFECYCLE.md) | |
| Automatic blocking | **does not exist** | | | | |

A scan that cannot be written into the log does not begin. Consent that ends during a scan ends the lookups, and
nothing that was found is stored or raised as an alert; a running Nmap process itself is not cancelled, it ends at its deadline
(OBS-16D-08).

A block names a device or an address on the internet. `device_id` is the device that is to be blocked; the alert that
led to it goes into `alert_id`. If the address is one of a device, the block is bound to that
device when it is asked for. If the address has passed to another device before the confirmation, it is refused.
After a block by address was applied, SentryPi does not follow the device to a new address: block by MAC address for that.

These are technical safeguards. They do not decide whether monitoring or scanning is lawful where you live.
