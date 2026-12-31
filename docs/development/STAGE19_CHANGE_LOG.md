# Stage 19 change log

Cumulative record of Stages 19A to 19C and 19C.1, which continue from commit `25d6f44b761648beb6fa122331836c016f80d797`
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
| OBS-19B-01 | A withdrawal that was never stored is forgotten by a restart | Corrected in 19C.1, below |  |
| OBS-19B-02 | The consent wording says that monitoring stops on withdrawal, which is not true for an engine outside SentryPi | Corrected in 19C.1, below |  |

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
| OBS-19C-02 | Monitoring consent also permits vulnerability scans, by hand and at 02:00 | Corrected in 19C.1, below | |

Two existing tests were adapted because the behaviour they describe was changed on purpose: `test_port_scans.py` expects
the request in the log as well, and `test_a_bridge_that_could_not_be_removed_is_an_error` sends the confirmation.

## 19C.1: critical security, consent and IDS amendments

From `518fc5e7a1382d94b7819db19f2641e04885a55e`, with the project owner's decisions D01 to D09 of 2026-12-31. No migration (the schema stays 6), no new
dependency, no new privileged service. `DEV-19C1-nn` and `OBS-19C1-nn` are new here.

| ID | Defect on `518fc5e` | Correction | Tests |
|---|---|---|---|
| OBS-19B-01 | The answer about consent was only in the database. A withdrawal that it could not take existed in memory only, so a restart found the earlier yes and monitored | Consent counts only while the database and a permit file agree. A withdrawal needs one of them; without a place to store one, nothing is monitored. Limits and recovery: `AUTHORIZATION.md` | `test_consent_durability.py` |
| OBS-19B-02 | The wording said that monitoring stops, which was not true for an engine outside SentryPi | New wording for each dashboard, version 3 (D02), and the guard as the standard (D01) | `test_consent.py::TestTheWording` |
| OBS-19C-02 | Consent to monitoring also permitted vulnerability scans and port scans | A permission for each device, denied by default (D03) | `test_scan_permission.py`, `browser/test_scan_permission_dialog.py` |
| OBS-16D-08 | A running scan could not be stopped | Cancelled when its permission or the consent ends, the address changes hands or SentryPi stops. Only its own Nmap process is ended | `TestCancelling`, `test_security_safeguards.py::TestNmapDriver` |
| OBS-19C-03 | `test_watchdog_fires_when_verification_hangs` failed once on Windows: it gave a timer of 1 s only 0.4 s of delay | A wrong assumption of the test about scheduling, not a race in the bridge manager. It waits for the event, and checks that it is not early | with timers made 0.6 s late the old test fails and the new one passes |
| DEV-19C1-01 | A block of a device by address was accepted while SentryPi did not monitor, when it cannot know who has the address | Refused, with the advice to block the device itself (D04) | `test_enforcement_policy.py` |
| DEV-19C1-02 | The units of Suricata, Snort and Zeek ran without regard to consent; `setup-zeek.sh` started Zeek at once, and the timer of `zeekctl cron` starts it again | The consent guard is in every unit (D01) | `test_consent_guard.py`, `engine_guard_check.sh` in CI with real engines |
| DEV-19C1-03 | The optional guard went on believing a yes after SentryPi had died, followed links, and did not look who could write the notice or the program | A sign of life, `--owner`, no links; root runs only what root alone can change | `test_consent_guard.py` |
| DEV-19C1-04 | Stopping SentryPi with a database that cannot be written ended with an error half way: the database stayed open and the note about the running release stayed behind | The rest ends all the same | `test_stopping_with_a_broken_database_ends_everything` |
| DEV-19C1-05 | A damaged setup record gave a 500 at sign-in and on the setup page | Treated as empty: no consent | `test_the_setup_page_works_with_damaged_information_and_new_consent_repairs_it` |
| DEV-19C1-06 | The console called Zeek 9, the current release, an unsupported version, although CI tests it | Supported | `test_engine_state.py` |
| DEV-19C1-07 | A running Snort 3 was reported as not running, and was not named among the engines that go on after a withdrawal: its process calls itself `snort3`, and SentryPi looked for `snort` | Both names, from one list for both views | `test_engine_state.py`, `test_so_are_the_others`, `engine_guard_check.sh` with the real engine |
| OBS-19C1-01 | Every run of the Labeler ended with `startup_failure` since 2026-12-29 | GitHub blocks `pull_request_target` by default in public repositories, and this one became public that day. It uses `pull_request` now, with the same permissions. The old trigger goes on failing on a pull request until its base branch has the change | the run on pull request 44 |
| OBS-19C1-02 | Suricata 7 is no longer supported by OISF, and releases after 8.0.3 correct vulnerabilities | Not changed: updating an engine is a step in the laboratory. Decision for the project owner | |
| OBS-19C1-03 | The browser test `test_another_tab_follows_the_mode` failed once in a full run. It records the live stream right after an alert is sent, so that alert, sent correctly in the old mode, can be in the recording | An error of the test, not of the application: with that order forced, the old test always fails. It now judges what comes after the change of mode, and requires the second alert to be there | the test itself, with both orders |
| REQ-05 | CI ran Suricata 7 only | 7 and 8 (D07) | jobs "Real Suricata 7" and "8" |
| OBS-19C-01, OBS-16D-05 | No accounts for co-owners and co-users; development server without TLS | Deferred by decision (D05, D08) | |
| OBS-14C-01 | | **Unresolved**, as above | |

Tests that were adapted because the behaviour changed on purpose: those that scan now give the permission first, those that set the consent
by hand write the permit too, and a scan that is ended half way is `cancelled` where it was `refused`.
