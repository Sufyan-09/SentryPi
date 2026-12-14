# Archive

Material that is **not part of SentryPi** and is kept only so nothing is lost without
the owner's explicit decision. Nothing here is imported, packaged, linted, type-checked
or collected by pytest:

* `pyproject.toml` limits pytest to `tests/`;
* ruff excludes `archive/`;
* mypy checks only `src/`;
* setuptools packages only `src/`.

## `session-scratch/`: 42 throwaway scripts formerly in the repository root

These scripts were left behind by earlier development sessions (commits `31b3bb8`,
`40d551c`, `d2c3a76` and `ce151f7`). None of them is referenced by code, tests, CI,
packaging or deployment. Before archiving, each one was checked for that.

| Group | Files | Why it is obsolete |
|-------|-------|--------------------|
| One-off inspection helpers | `_check.py`, `check_*.py` (6), `find_*.py` (4), `get_*.py` (2), `read_*.py` (4), `ruff_analysis.py`, `ruff_details.py`, `review_git.py`, `analyze_pdf.py`, `extract_pdf.py` | Print-and-exit scripts for a single debugging session. Several hard-code `C:\Users\User\Documents\GitHub\SentryPi` |
| One-off "fix" scripts | `fix_*.py` (8), `create_dir.py` | Applied a single edit to the tree once. Re-running them is meaningless or harmful (`fix_scenarios.py` re-applies the scenario edits that were reverted) |
| Empty files | `fix_test.py`, `update_test.py` | 0 bytes |
| Ad-hoc "tests" outside `tests/` | `test_audit_durability.py`, `test_backup_service.py`, `test_staged_restore.py`, `test_strenum.py`, `test_wal.py` | Never collected by pytest. Two do not even parse (`test_staged_restore.py` has heredoc residue `PYEOF`; `test_strenum.py` raises an MRO error). They target the old backup module, which `tests/unit/test_backup.py` now covers properly |
| Status and verification scripts | `status_report.py`, `final_verification.py`, `run_tests.py`, `verify_db.py`, `debug_zeek.py` | Superseded by CI and the test suite. `debug_zeek.py` imports a `SnortAdapter` from the Zeek module that does not exist. Project docs already said it was "NOT to be committed" |

**Recommended owner action:** delete `archive/session-scratch/` in a follow-up commit.
`git log --follow` keeps every file's history either way.

## `ci-superseded/`: CI helpers replaced by stricter gates

| File | Replaced by |
|------|-------------|
| `lint_ratchet.py` | `ruff check .` and `mypy src` with **zero** findings allowed. The ratchet tolerated a fixed number of findings (5 ruff, 2 mypy). That baseline was exceeded on `main` (132 and 13) once the root scratch scripts and new modules landed. |
| `sbom_fallback.py` | `cyclonedx-py requirements requirements.lock` (pinned `cyclonedx-bom`). The old step called `python -m cyclonedx_bom`, which does not exist in `cyclonedx-python-lib`, so it always used this fallback under `continue-on-error`. |
