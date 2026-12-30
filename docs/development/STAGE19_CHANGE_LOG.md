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

## 19B: consent-safe IDS lifecycle

Test classes are in `tests/integration/test_engine_isolation.py` unless another file is named.

| ID | Defect on `25d6f44` | Correction | Tests |
|---|---|---|---|
| OPS-18-01 | Suricata's laboratory supervisor ended with status 3. Its script is not in this repository and the cause is **not established** | Nothing to correct in the application for the exit itself. SentryPi now shows a failed unit with its exit status, and offers a guard that does not need the database | `test_engine_state.py`, `test_consent_guard.py` |
| OBS-16D-01 | Withdrawing consent does not stop an external engine, and the answer did not say so | Running engines are named in the answer and in both consoles. Optional guard | `test_over_the_api_engines_that_go_on_are_named`, `test_consent_guard.py` |
| DEV-19B-01 | An engine log or folder that may not be read made start or round fail. SentryPi did not start, or captured on without anyone able to stop it | Each engine is started, read and stopped by itself, and tried again every minute | `TestOneFailingEngine` |
| DEV-19B-02 | A withdrawal that could not be stored left monitoring on | It takes effect first and is stored later | `TestAnswersThatCannotBeStoredOrRead` |
| DEV-19B-03 | When the consent could not be read, capture went on | Counts as no | `test_an_answer_that_cannot_be_read_is_no_answer` |
| DEV-19B-04 | Alerts read while the database could not store them were lost | They wait and are stored once | `TestTheDatabaseCannotStore` |
| DEV-19B-05 | A log that was locked at the start was later read from its beginning, including records from before the consent | It counts as older than the consent | `TestLogFiles` |
| DEV-19B-06 | The rest of a rotated log was lost when the new file could not be opened, and was read into memory in one piece | Kept, and read in parts | `TestLogFiles` |
| DEV-19B-07 | Zeek's folder and the DNS filter's log were only looked for at the start | Looked for every minute | `test_the_log_folder_of_zeek_and_the_dns_filter_may_appear_later` |
| DEV-19B-08 | "Not running" was all that was said about an engine: failed, missing, wrong version, unreadable and stalled looked alike | Twelve states from observations | `test_engine_state.py` |
| OBS-19B-01 | A withdrawal that was never stored is forgotten by a restart | Remains: there is nowhere to keep it. The request fails with `not_stored` | |
| OBS-19B-02 | The consent wording says that monitoring stops on withdrawal, which is not true for an engine outside SentryPi | Not changed: new wording asks everybody again. Decision for the project owner | |

## 19C: authorization of active operations

Test classes are in `tests/integration/test_active_operations.py`. On the 19B commit 94 of its 118 cases failed,
most of them variants of DEV-19C-06.

| ID | Defect on `25d6f44` | Correction | Tests |
|---|---|---|---|
| DEV-19C-01 | A port scan raised its alert although consent was withdrawn, or the address had moved, while it ran | The alert comes after both checks | `TestConsentEndsDuringAScan` |
| DEV-19C-02 | Findings and alerts of a vulnerability scan were stored, and more lookups sent out, after consent ended during the lookups | Checked after each lookup; nothing is stored before the last | `TestConsentEndsDuringAScan` |
| DEV-19C-03 | Manual, nightly and port scans could run at the same time against one device | One place for all scans | `TestOneScanAtATime` |
| DEV-19C-04 | A block by address was applied to whichever device had the address when it was confirmed. A request could name one device and hit another | Bound to the device, checked at the request and at the confirmation. The SOC page named the device of the alert when it asked for a block of the remote address; it no longer does, `alert_id` links the alert | `TestBlocksAreBoundToTheirDevice`, `browser/test_professional` |
| DEV-19C-05 | The bridge could be switched by one request without confirmation, record or limit, also twice at once | Explicit confirmation, record, limit, one at a time | `TestTheBridge` |
| DEV-19C-06 | JSON that is not an object gave a 500 in 15 routes (13 have a case). An unreadable port list became the usual ports | 400 | `TestWhatIsSent` |
| DEV-19C-07 | A new password of more than 72 bytes gave a 500 | 400 with the reason | `TestWhatIsSent` |
| DEV-19C-08 | Vulnerability scans, requested or refused port scans, backups and list refreshes were not in the activity log | Recorded; a scan that cannot be recorded does not begin | `TestWhatIsWrittenDown` |
| DEV-19C-09 | Refreshing the block lists changed the rules while a processing round could be reading them | Under the lock of the rounds | `test_a_backup_and_a_refresh_of_the_lists` |
| DEV-19C-10 | `"enabled": "false"` switched the language model on, and an unknown mode in `onboarding/complete` gave a 500 | Corrected | `TestWhatIsSent` |
| DEV-19C-11 | Entries of the activity log were ordered by time. With the same time, or after the clock was set back, an action could seem to be in an earlier state | Ordered as they were written | `TestWhatIsWrittenDown` |
| OBS-14C-01 | A test about an invalid confirmation token failed in Stage 14C; the original assertion is not known | **Unresolved.** Every way a token can be wrong now has a case of its own, and none reaches the bridge | `TestTheConfirmationToken` |
| OBS-16D-05 | Flask's development server serves the console | Not changed, deferred | |
| OBS-19C-01 | There are no accounts for co-owners and co-users, so consent and actions cannot be told apart by person | Not changed: missing functionality, decision for the project owner | |
| OBS-19C-02 | Monitoring consent also permits vulnerability scans, by hand and at 02:00 | Not changed: a separate permission is a change of policy, decision for the project owner | |

Two existing tests were adapted because the behaviour they describe was changed on purpose: `test_port_scans.py` expects
the request in the log as well, and `test_a_bridge_that_could_not_be_removed_is_an_error` sends the confirmation.
