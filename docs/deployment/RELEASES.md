# Releases: installing, activating and going back

`deploy/release.py` installs a version of SentryPi beside the ones that are there, switches to it, and goes
back. It works for the layout of `deploy/install.sh` and for any other: another folder, another service name,
another user, a unit that was started with `systemd-run`.

It has been tried from commit `25d6f44` to this version and back under a real systemd in an isolated
environment, with a working and with a broken candidate. It has **not** been tried on the live laboratory or
on a Raspberry Pi.

## Security boundary

* An administrator runs it as root at a terminal, like `install.sh`. It is no service and listens to nothing.
  SentryPi never calls it, has no right to, and no page or API leads to it.
* What belongs to a release (its Python, its settings check, its migrations) runs as the service's own user.
  A definition that would run SentryPi as root is refused.
* The code of a release belongs to root. The service reads it and cannot change it.
* `/var/lib/sentrypi-release` is readable by root only. It holds copies of the database (password hashes, every
  device in the home) and of the settings file (secret key).
* Building a release downloads packages and runs their build steps as root, as `install.sh` always did. Use
  `--wheels DIR` for an offline build from packages that were checked before.

## Commands

| Command | What it does | What it changes |
|---|---|---|
| `status` | What is meant to run, and what the running process really is: folder, commit, schema, consent | Nothing |
| `prepare --source DIR` | Builds a release in `/opt/sentrypi/releases/<version>-<commit>` with its own environment | Only that folder |
| `adopt --service NAME` | Makes the installation that a service runs known, wherever it is | Only its own list |
| `check ID` | Everything `activate` checks, including the migration on a copy | Nothing |
| `activate ID` | Switches to a release | See below |
| `recover` | Goes back to what ran before the last activation | See below |
| `list` | The known releases | Nothing |

`--root` and `--state` choose other folders. Exit status: 0 done, 2 refused or failed, 3 the previous release is
back but was **not started**, because of consent.

## Upgrading

The standard layout: check out the new version and run `sudo bash deploy/install.sh` again (with
`--passive <interface>` for a passive placement). It prepares and activates.

Any other layout, for example a service `my-monitor.service` with everything under `/home/me`:

```bash
sudo python3 deploy/release.py --root /home/me/sentrypi prepare --source .
sudo python3 deploy/release.py --root /home/me/sentrypi check    0.2.0-0123456789ab --service my-monitor.service
sudo python3 deploy/release.py --root /home/me/sentrypi activate 0.2.0-0123456789ab --service my-monitor.service
```

The present definition is used with the folder of the new release in place of the old one. Give `--unit-file` for
a definition of your own, `--placement passive|inline` for the units that ship with the release, and
`--replaces OLD.service` when the new service gets another name.

### What `activate` does

While the old release still runs, it checks, and refuses without a change when one of these fails:

1. The release is as it was prepared.
2. The service definition: it exists, runs this release's Python from this release's folder, its user exists and
   is not root, its settings file exists, no drop-in overrides it, and `systemd-analyze verify` accepts it.
3. The new release accepts the settings.
4. The database: undamaged, not newer than the release, enough free space.
5. The migration, on a copy, with the new release's code. No table may lose a record.

Then, each step noted before it is done:

1. Stop the service.
2. Back up the database. It is consistent and holds what was only in the write-ahead log.
3. If the schema changes: migrate a copy, check it, and put it in place in one step.
4. Install the definition, start, and wait up to 90 s (`--timeout`) until the running process says it is this
   release, and `/api/v1/health` answers.

When a step fails, it goes back by itself. The database that the failed release used is kept beside the copy.

### Recovery points

Every activation makes one in `/var/lib/sentrypi-release/points/<time>`: the service definitions with their
drop-ins, also of a transient unit; the settings files; the database with its SHA-256; the installed packages; the
file capabilities of its Python; and which release ran from which folder. Nothing is deleted automatically.
Remove points and releases by hand when they are no longer needed, never the ones that `status` names.

## Going back

```bash
sudo python3 deploy/release.py recover
```

* **Definition and settings** come back from the recovery point, even when systemd no longer knows the unit. A
  settings file that was changed since is kept in the recovery point.
* **Database.** If the older release can use the present one, it stays, with everything recorded since. If not
  (it was migrated, or is damaged), the copy from before the activation is used. What was recorded since is then
  not visible; the replaced database is kept in the recovery point. Sessions end, open confirmations expire.
* **Consent** is always today's answer, never the one in the copy. If today's cannot be read, or its permit file is missing, it
  counts as no. Permissions to scan a device are not brought back from a copy.
* **Everybody is asked again** after an update from before Stage 19C.1, because the wording changed (version 3). Until then
  SentryPi does not monitor. Going back to such a release asks again too.
* **The engines' units are not part of a release.** After an update from before Stage 19C.1 run the setup script of each engine
  once, so that its unit gets the consent guard. Before going back to an older release, know that it writes no sign of life and an older
  wording: guarded engines then stay off.
* **A release that does not check consent** (any before Stage 16D.1, such as `afd496b`) would monitor whatever the
  answer is. It is put back but not started when consent is withdrawn, was never given, or is not known. When
  consent is given, a person must take responsibility: `recover --authorized-by NAME`. That release also ignores
  a later withdrawal.
* Going back is safe to repeat, and finishes an activation or recovery that a power cut interrupted.
* A unit that was made with `systemd-run` becomes a file. Without an `[Install]` section it does not start by
  itself after a reboot, and `recover` says so.

What it does not bring back: IDS engines and their services, their rules and their monitors (they are not part of
a SentryPi release), the bridge and the firewall, and packages of the operating system.

## Databases and versions

| Database | Release | What happens |
|---|---|---|
| Older schema | Newer | Migrated forward, in one transaction, after a backup. If the backup fails, it is not migrated |
| Same schema | Any | Used as it is |
| Newer schema | Older | **Refused, and left as it is.** The process ends with status 78, which the units do not restart |

There is no downgrade of a database. Going back means using the copy from before.

A start without `release.py` has the same protection: SentryPi itself makes a backup in its backup folder before it
migrates. Versions up to `25d6f44` do **not** refuse a newer database, so do not start one by hand on a migrated
database.

## Which release runs

`status` compares three things: what was activated, the folder in the service definition, and the note
`runtime.json` that the running process writes in its data folder with its process number, release, commit and
schema. Professional mode shows the release under **System**; `GET /api/v1/status` has it under `release`. A build
without a `release.json` and outside a git checkout says that it is unknown.
