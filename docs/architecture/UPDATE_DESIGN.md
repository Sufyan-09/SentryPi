# Secure updates: design

**Status: design only (approved scope of 2026-12-30: updates stay manual and controlled). Nothing here is
implemented except where a line says "today".** Automatic, unattended or remotely triggered updates are not
planned.

## Today

* The owner installs a chosen commit by hand with `deploy/install.sh`. Since Stage 19A it does steps 6 to 9 below
  through `deploy/release.py`, run by the administrator: [Releases](../deployment/RELEASES.md).
* All pending migrations are one transaction, after a backup. A newer database is refused.
* `services/ota` can check SHA-256 and GPG. Nothing calls it. It must not be connected as it is: without a
  pinned key it accepts an unsigned release, it checks the signature over a list it builds itself, and it
  would take an older version for an update (OBS-16D-02).

## Proposed sequence

| Step | What happens | When it fails |
|---|---|---|
| 1. Release | CI builds the package once. The maintainer signs a manifest offline: version, commit, SHA-256 of each file, lowest version it can follow, schema version, dependency lock | No release |
| 2. Source | Only the project's release page over HTTPS. The public key is part of the installed version; a new key must be signed by the old one | Refused |
| 3. Check | Signature over the manifest **as received**, then the hash of each file, then version: newer than installed, compatible, same platform | Refused, and in the activity log |
| 4. Compare | The console shows version, changes, migrations, changed settings, units and dependencies | |
| 5. Approve | A signed-in user confirms with their password. One approval is for one manifest and expires | Nothing is installed |
| 6. Back up | Database, `/etc/sentrypi.env`, units and ruleset; the backup is verified | Stopped before any change |
| 7. Install beside | A new directory with its own environment, dependencies by hash, no network during the switch | The old version runs on |
| 8. Switch | Orderly stop, link to the new directory, migration, start. The firewall helper is replaced only if the manifest names it. The bridge is never activated by an update | Back to the old link |
| 9. Health | Within 90 s: process, schema, integrity, sign-in page, capture state as before, rules loaded | Automatic return, see below |
| 10. Record | Every step with version, hash, user and outcome in the hash-chained activity log | |

## Going back

* **Program:** the previous directory stays for 7 days (report 6.16) and is one link away.
* **Database:** if the update migrated it, going back needs the backup of step 6. What was recorded since is
  lost, and the console must say so before it is confirmed. Migrations should therefore only add, so that the
  previous version still runs on the newer database, as migration 006 does.
* **Consent** is never taken from a backup: the present answer stays.

## Interrupted updates

A small state file outside the database names the step. At start: before step 8 the half-installed directory is
deleted and the old version runs. In step 8 or 9 without a recorded success, the link goes back. The state is
written before each step, never after it. A migration cut by a power loss is finished by the next start (today).

## Needed first

1. A signing key and somebody who keeps it. **Owner decision.**
2. A privileged installer with fixed steps, since the application has no right to replace itself. **A new
   privileged service, needs approval.**
3. A production web server (OBS-16D-05). Before one is adopted, verify with it: sign-in and sessions, event
   streams that stay open for hours and end with their session, the number of streams at once, slow clients,
   orderly stop, limits on size and time, and the proxy headers for HTTPS.
4. Tests: a wrong signature, wrong hash, older version, unknown key, power loss in every step, full disk, a
   failed migration, a failed health check, and going back with and without a migration.
