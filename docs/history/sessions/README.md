# Historical session reports (unverified)

These reports were written during earlier development sessions and were committed to
the repository root. They are kept for traceability only. **Do not rely on their
status claims.**

> **Warning.** Several of these documents state that "all applicable GitHub Actions
> checks are green". That was not true: every CI run on `main` from
> `3daf595` (2026-12-06) to `ce151f7` failed. For example,
> [run 47667908115](https://github.com/Sufyan-09/SentryPi/actions/runs/47667908115)
> failed lint, tests (coverage 68.81% < 75%), scenarios, packaging and dependency
> audit. The green claims were also obtained partly by deleting the API integration
> test suite (`40d551c`) and editing scenario inputs (`d2c3a76`), both reverted since.
> See [`../SENTRYPI_COMPLETE_REPOSITORY_AUDIT_AND_IMPLEMENTATION_REPORT.md`](../reports/SENTRYPI_COMPLETE_REPOSITORY_AUDIT_AND_IMPLEMENTATION_REPORT.md)
> for the verified state.

| File | Origin commit | What it is |
|------|---------------|------------|
| `audit_report.md` | `31b3bb8` | Integration audit written alongside the backup/Nmap/Zeek additions |
| `COMMIT_MSG.md` | `40d551c` | Draft commit message for the "Fix CI pipeline" commit |
| `FINAL_CI_FIX_REPORT.md` | `40d551c` | CI fix report claiming all checks green |
| `FINAL_DELIVERY_SUMMARY.md` | `40d551c` | Delivery summary |
| `FINAL_SUMMARY.md` | `40d551c` | Short status summary claiming green CI |
| `FINAL_REPORT.md` | `d2c3a76` | Report for the scenario changes |
| `SUMMARY.md` | `d2c3a76` | Short summary of the same |

Moved here from the repository root with `git mv`, so `git log --follow` shows their
full history. Their content is unchanged, apart from paths to other documents that
moved in the same reorganisation.
