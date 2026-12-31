# What each operation needs

Five things are easily taken for one another. SentryPi checks them separately, in the backend. The console only
hides what would be refused anyway.

| | Question | Where |
|---|---|---|
| Authentication | Who is it? | A session: password, optional TOTP, idle expiry, revocable |
| Application authorization | May this request act for that session? | CSRF token for cookies, forced password change, rate limits |
| Monitoring consent | May this network be listened to? | `ConsentLog`; checked every round, before and during each scan |
| Assessment authorization | May this device be probed? | Consent **and** a permission for this device; scope, device state, and for port scans a confirmation |
| Enforcement authorization | May this target be cut off? | Protected targets, working enforcement, and a confirmation. Consent plays no part |

**There is one role.** Every account is an owner; co-owners and co-users have no accounts of their own (OBS-19C-01).
Consent is one answer for the appliance, given by whoever is signed in for everybody concerned.

| Operation | Session, CSRF | Consent | Confirmation | Further conditions | In the activity log |
|---|---|---|---|---|---|
| Vulnerability scan by hand, `scan/run` | yes | yes | no | **permission for each device**; LAN only; not fragile, ignored, in the first 24 h or at a disputed address; one scan at a time | requested, completed, cancelled, failed, refused |
| Vulnerability scan at 02:00 | no user | yes | no | as above, and the permission includes the nightly scan; waits up to an hour for a running scan and asks for consent again; can be switched off | the same, as `system` |
| Port scan | yes | yes | token, 5 min, once, same session | **permission for this device**; LAN only; not fragile; address still belongs to the device | requested, rejected, completed, cancelled, failed, refused |
| Give or withdraw the permission to scan a device | yes | to give it | `{"accepted": true}` | not a fragile device; 1 to 90 days | scan_permission |
| Block, slow down | yes | no | token, 5 min, once, same session | target not protected; enforcement works; **target still belongs to the device**; a block by address needs monitoring, see below | requested, rejected, refused, executed, failed, uncertain, expired |
| Undo a block | yes | no | no | the action may be in force | rolled_back, rollback_failed |
| Bridge on or off | yes | no | `{"confirm": true}` | not in passive placement; one at a time | requested, completed, failed |
| Give or withdraw consent | yes | | the console asks | | monitoring_consent |
| Restore a backup | yes | no | `confirm` and the password | the copy passed every check | yes |
| Take a backup, refresh block lists | yes | no | no | 10 a minute | completed, failed |
| Start, stop or configure an engine | **not possible** | | | see [`IDS_LIFECYCLE.md`](IDS_LIFECYCLE.md) | |
| Automatic blocking | **does not exist** | | | | |

## Consent that lasts, and a withdrawal that lasts (OBS-19B-01)

Consent counts only while two places agree on the same random number: the database, and the file `permits/monitoring`
in the folder of the database. So a withdrawal needs only one of the two to work, and removing a file still works on a full
disk.

| What happens | Monitoring now | After a restart |
|---|---|---|
| The database is read-only, full, locked, closed or fails half way | off at once | off: the file is gone |
| The file cannot be removed | off at once | off: the database says no |
| The process dies during the withdrawal | | off, unless it died before the first step. Nobody was told then that it worked |
| Either place is missing, damaged or unreadable, or about an earlier wording | off | off |
| An older copy of the database is put back, by a restore or by hand | today's answer | off: its number is an old one |
| Consent is given and withdrawn at the same time by several people | the last answer, whole | the same |
| **Neither place can be changed** | off at once | off while neither can be changed: SentryPi writes the file again at each start, and does not monitor if that fails |

SentryPi tries to store a withdrawal every minute. Until then the request fails with `not_stored`, says whether a restart is
safe, and the console shows a critical notice. Signing in, a restart, an update or a repaired disk never brings monitoring
back; only a new explicit answer does. The log then has `not_confirmed` where a stored consent did not count.

**What is not guaranteed.** If neither place could be changed, *and* SentryPi restarts before it could try again, *and* the
storage works again by then, the earlier consent counts. No program can store something without a place to store it. A copy of
the whole disk or virtual machine from an earlier day brings both places back together, and cannot be told from that day.

**Recovery.** When the console says that nothing could be stored, or after an earlier image of the machine was put back:

```bash
sudo systemctl stop sentrypi
sudo rm /var/lib/sentrypi/permits/monitoring      # the folder of SENTRYPI_DB_PATH
sudo systemctl start sentrypi                     # it waits until somebody gives consent again
```

`permits/` is not part of a backup, on purpose. If it is lost, consent and permissions to scan have to be given again.

## The permission to scan a device

Consent to monitoring does not contain it, and nobody has it after an update. It is given for **one device**, by a signed-in
user, for 1 to 90 days (30 unless said otherwise), and says whether the nightly scan is included. It is bound to the device's MAC address:
a scan goes to the address the device has now, and never to another device that got its old one. It ends by its date, when
somebody withdraws it, and with the consent to monitoring; new consent does not bring it back. It is stored like the consent,
with a file of its own. `GET /api/v1/scan/permissions` lists all of them.

Nmap runs without root as a plain connect scan with version detection. There is no OS detection, no script and no password guess.

A scan that cannot be written into the log does not begin. A **running scan is cancelled** within about a second when the
permission or the consent ends, the device's address changes hands, or SentryPi stops. Only the Nmap process that SentryPi
started itself is ended. Nothing that was found is stored or raised as an alert, the place for the next scan is free, and the log says
`cancelled` (OBS-16D-08).

## When a block is permitted

All of these, whether there is consent or not:

1. a signed-in user with the CSRF token asks for one target;
2. enforcement works here: an active bridge, not the passive placement;
3. the target is not protected: not the router, SentryPi itself, or on the owner's list, by either address;
4. the same session confirms within 5 minutes, with the token, once;
5. at that moment 2 and 3 still hold and the target still belongs to the device that was named.

Monitoring consent **neither permits a block nor excuses one of these**. Without monitoring SentryPi cannot know who has an
address now, so it refuses to block a device in the home *by address* and asks to block the device itself. A withdrawal
does not lift blocks: whoever blocked a device decides that. The kernel's rules are read back after each change, and compared
with the log at each start, after a restore and when the bridge is switched. Nothing is ever blocked by itself, and no answer about consent or scans changes the firewall.

## Blocks and addresses

A block names a device or an address on the internet. `device_id` is the device that is to be blocked; the alert that
led to it goes into `alert_id`. If the address is one of a device, the block is bound to that
device when it is asked for. If the address has passed to another device before the confirmation, it is refused.
After a block by address was applied, SentryPi does not follow the device to a new address: block by MAC address for that.

These are technical safeguards. They do not decide whether monitoring or scanning is lawful where you live.
