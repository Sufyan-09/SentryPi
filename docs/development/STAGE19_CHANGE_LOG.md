# Stage 19 change log

Cumulative record of Stages 19A to 19C, which continue from commit `25d6f44b761648beb6fa122331836c016f80d797`
(pull request 43). Every correction here is **awaiting independent verification**. None is closed, merged or
deployed. Identifiers of the independent register (`OPS-`, `GAP-`, `DEF-`, `OBS-`, `REQ-`) are never changed;
`DEV-19x-nn` marks a weakness and `OBS-19x-nn` an observation that development found in Stage 19.

## 19A: recoverable release baseline

| ID | Defect on `25d6f44` | Correction | Tests |
|---|---|---|---|
| OBS-16D-09 | A database with a newer schema was opened and written to | Refused before anything is written; the process ends with status 78, which the units do not restart | `test_upgrade_safety.py::TestUpgrade`, `test_release_tool.py::TestDatabasesThatDoNotFit` |
| OPS-18-02 | Going back depended on a unit that only the running systemd knew | Recovery points hold the definition, settings, database, package list and capabilities. Whether the laboratory can go back is still to be verified there | `test_release_tool.py::TestActivatingAndGoingBack`, `TestInterrupted` |
| DEV-19A-01 | A restore was copied over the live database first and migrated afterwards. When that failed, the backup stayed in use, with its older consent | The copy is migrated, cleaned and verified before it replaces anything | `TestRestore` |
| DEV-19A-02 | A restore revived ended sessions, used confirmations and old log positions | Taken out of the copy | `TestRestore::test_ended_sessions_and_used_confirmations_do_not_come_back` |
| DEV-19A-03 | An upgrade migrated without a backup, and several migrations were several transactions | A backup first, or no migration; all pending ones in one transaction | `TestUpgrade` |
| DEV-19A-04 | `install.sh` overwrote the only installed version and its environment, and did not restart a running service, so the old code went on running | Versions side by side, controlled activation and return | `test_release_tool.py` |
| DEV-19A-05 | Nothing said which build runs: every build is 0.2.0 | `release.json`, `runtime.json`, status, diagnostics, `release.py status` | `TestWhichReleaseRuns`, `test_a_missing_release_note_is_not_taken_for_success` |
| DEV-19A-06 | Backups did not look for records without their parent or for free space, left staged copies after a crash, and were readable by other users | Corrected | `TestBackups` |
| DEV-19A-07 | The code of the root helper kept the owner of the checkout it was copied from, and that user could change what root runs | The code of a release belongs to root | Tried by hand: a checkout of another user, prepared as root, contains no file that is not root's |
| DEV-19A-08 | `sentrypi.service` passed `--host`, so `SENTRYPI_HOST` had no effect | Removed; the default is still 127.0.0.1 | `test_enforcement_truth.py::TestDeployment` |
| OBS-19A-01 | A database user on the same machine cannot read the database while SentryPi is stopped unless it may write to its folder: SQLite must create the `-shm` file | Not a defect of SentryPi. A possible cause of OPS-18-01, not proven: see 19B | |
| OBS-19A-02 | Passwords, recovery codes and two-factor secrets of a backup come back with a restore | By design of a full restore; documented | |
