# Historical documents (superseded)

Everything in this folder was written by earlier development sessions. It is kept for
traceability and for the FYP write-up. **None of it describes the current state.** For
that, read [`../STATUS.md`](../STATUS.md) and the feature table in
[`../../README.md`](../../README.md#features-and-their-status).

The files were moved with `git mv`, so `git log --follow <file>` shows their full history.
Their content is unchanged, apart from relative links fixed after the move.

## What is out of date

| Document | Written | Claims that are no longer true |
|---|---|---|
| [`planning/STATUS.md`](planning/STATUS.md) | 2026-10-18 | Tracks a "§07 master plan" (`07_MASTER_IMPLEMENTATION_PLAN.md`) that was never in the repository. Test counts from Windows / Python 3.14 |
| [`planning/BRAINSTORM.md`](planning/BRAINSTORM.md) | 2026-10 | "334 tests, 73 % coverage". Now 587 tests and a 78 % CI floor |
| [`planning/IMPLEMENTATION_ROADMAP.md`](planning/IMPLEMENTATION_ROADMAP.md), [`planning/IMPLEMENTATION_PROGRESS.md`](planning/IMPLEMENTATION_PROGRESS.md), [`planning/SESSION_HANDOFF.md`](planning/SESSION_HANDOFF.md) | 2026-12-06 | Say work is "UNCOMMITTED" because `.git` was read-only in that sandbox. That work was committed later. Phase status reflects that day only |
| [`planning/FYP_REMAINING_WORK_ROADMAP.md`](planning/FYP_REMAINING_WORK_ROADMAP.md) | 2026-12-06 | Lists the anomaly contamination guard as deferred. It is implemented (`services/anomaly`, `SENTRYPI_ANOMALY_CONTAMINATION_ABORT_PCT`) |
| [`reports/REPOSITORY_AUDIT.md`](reports/REPOSITORY_AUDIT.md) | 2026-12-04 | Audit of commit `bdb975d`. Its defects were fixed in PRs #9 to #13 |
| [`reports/FYP_PRODUCT_COMPLETION_REPORT.md`](reports/FYP_PRODUCT_COMPLETION_REPORT.md), [`reports/FYP_REPORT_COMPLIANCE_MATRIX.md`](reports/FYP_REPORT_COMPLIANCE_MATRIX.md) | 2026-12-06 | "MOSTLY COMPLETE, 39 of 52 requirements". Not re-measured since; the compliance mapping itself is still a useful checklist against the FYP report |
| [`reports/SENTRYPI_COMPLETE_PROJECT_REPORT.md`](reports/SENTRYPI_COMPLETE_PROJECT_REPORT.md) | 2026-12-06 | "470 tests". Written at `d2c3a76`, whose scenario edits were reverted |
| [`reports/SENTRYPI_COMPLETE_REPOSITORY_AUDIT_AND_IMPLEMENTATION_REPORT.md`](reports/SENTRYPI_COMPLETE_REPOSITORY_AUDIT_AND_IMPLEMENTATION_REPORT.md) | 2026-12-13 | The most accurate of these. Its PRs #9 to #13 only reached stacked branches; they landed on `muneeb_main` with PR #17 |
| [`sessions/`](sessions/README.md) | 2026-12-06 | Root-level session summaries claiming green CI. CI was red at the time |
| [`ui/UI-P01-HANDOFF.md`](ui/UI-P01-HANDOFF.md), [`ui/UI-P01-completion-report.md`](ui/UI-P01-completion-report.md) | 2026-10-10 | Session reports for the design-system work. The current design docs are in [`../ui/`](../ui/DESIGN_SYSTEM.md) |
