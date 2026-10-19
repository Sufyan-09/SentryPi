# CI/CD

SentryPi's CI tests every change on GitHub-hosted runners. Release builds are staged and
end in a **draft** GitHub Release. **No workflow deploys to an appliance**: a person installs
a reviewed release on the Pi by hand (see [Manual deployment](#manual-deployment)).

| File | Purpose |
|---|---|
| `.github/workflows/ci.yml` | Tests, lint, packaging, hygiene. Runs on PRs, pushes to `main`, manual dispatch, and is called by `release.yml`. |
| `.github/workflows/release.yml` | On a `v*` tag: checks the version, re-runs CI, builds and checksums artifacts, creates a draft release. |
| `.github/dependabot.yml` | Weekly update PRs for the pinned GitHub Actions. |
| `.github/scripts/*.py` | Stdlib-only helpers used by the workflows, which can also be run locally. |

## Triggers

| Event | Workflow | Notes |
|---|---|---|
| `pull_request` targeting `main` | CI | Read-only token, no secrets. A new push cancels the in-progress run for that PR. |
| `push` to `main` | CI | Never cancelled, so each merged commit gets a complete result. |
| `workflow_dispatch` | CI | Actions tab, then "CI", then "Run workflow". |
| `push` of a tag `v*` | Release | See [Releases](#releases). |

`pull_request_target` is not used anywhere. Fork PRs run with the same read-only, secret-free
permissions as any other PR.

## Jobs (`ci.yml`)

| Job | Runner | What it checks |
|---|---|---|
| `hygiene` | ubuntu-24.04 | No tracked `.env`, keys, SQLite files, `.audit_keys/` or `data/`; no private-key headers in tracked files; `bash -n` and `shellcheck --severity=warning` on `deploy/install.sh` and `scripts/*.sh`; `node --check` on the dashboard's `app.js`. |
| `ruleset` | ubuntu-24.04 | `nft -c -f deploy/nftables/sentrypi.nft`, run as root inside a throwaway network namespace (`unshare --net`), plus a negative control proving that `nft -c` rejects a broken ruleset. |
| `lint` | ubuntu-24.04, Python 3.11 | `ruff check .` and `mypy src`, using the configuration already in `pyproject.toml`, as ratchets (see below). |
| `test` | matrix (below) | Full `pytest` with JUnit, coverage (term/XML/HTML) and a coverage floor. Per-platform skip budget. On the primary cell it also runs all 8 scenarios (`scripts/run_all_scenarios.sh`) and counts `lab`/`pi` tests. |
| `package` | ubuntu-24.04, Python 3.11 | `python -m build` (sdist and wheel), `twine check --strict`, `check_dist.py` (version consistency, packaged static assets and migrations, entry point, no secrets). Installs the wheel into a clean venv, runs `pip check`, then the smoke test: `sentrypi --help`, `python -m sentrypi.settings`, scenario `bulb_exfil`, and booting the server to check `/api/v1/health`, `/` and an authenticated endpoint returning 401. |
| `ci-ok` ("CI result") | ubuntu-24.04 | Runs even if earlier jobs failed or were skipped, and fails unless every job above succeeded. **This is the one check to mark as required.** |

### Python versions and runners

`requires-python = ">=3.11"`. The **primary** version is 3.11 because Raspberry Pi OS (Debian 12)
ships it. Lint, packaging and the scenario regression all run there.

| OS | Python | Skip budget |
|---|---|---|
| ubuntu-24.04 | 3.11 (primary), 3.12, 3.13, 3.14 | 0 |
| windows-2025 | 3.14 | 4 |

The **skip budget** is the number of skipped tests allowed before the job fails. That stops tests
from silently disappearing behind a `skipif`. Linux must run every test. Windows
legitimately skips exactly four tests, the platform-gated ones:

- `test_hal_and_boundary.py`: the netns lab bundle.
- `test_helper.py`: two AF_UNIX helper-socket tests and one SO_PEERCRED test.

If a skip is added on purpose, raise the budget in the matrix in the same PR.

Runner labels are pinned (`ubuntu-24.04`, `windows-2025`), not `-latest`. A runner image change
then becomes a deliberate edit instead of a surprise.

### Lint and type-check ratchets

When CI was introduced, the code base already had **31 ruff findings and 26 mypy errors** (on Linux;
28 on Windows, where `socket.AF_UNIX` is missing from the stubs). Gating on zero would make CI red
from day one. Reformatting the code base would be a large unrelated diff. The counts are now
**5 and 2** (mypy: 2 on Windows, 0 on Linux). Two passes fixed the findings the correctness
work touched: unused imports, a broad `except` assertion, two `deque` type mixes, four stale
`type: ignore`s, `list` shadowing in `repos.py`, and the Socket.IO `request.sid` attribute —
plus the missing OTA, cache and onboarding tests. The five remaining ruff findings are all
`UP042` (`class X(str, Enum)`), which is deliberately not auto-fixed: `StrEnum` changes
`str()`/`format()` output. So instead:

- ruff and mypy versions are pinned in `ci.yml` (`RUFF_VERSION`, `MYPY_VERSION`), so counts
  can't move with an upstream release;
- `lint_ratchet.py` fails if the count **exceeds** `RUFF_BASELINE` / `MYPY_BASELINE`, and
  annotates each finding in the PR;
- when the count drops, the job prints a notice. Lower the baseline in the same PR so the gain
  is locked in.

`ruff format` is **not** enforced (50 files would change). Enforce it after a one-off
formatting commit, if wanted.

### Coverage

The baseline is 79% line coverage of `sentrypi`. `COVERAGE_FLOOR` is 75: it catches a big
regression, such as a test module that stops being collected, without blocking ordinary PRs.
It is a floor, not a target. Raise it as coverage rises. Do not use it as a reason to write
low-value tests.

## Artifacts

| Artifact | From | Retention | Contents |
|---|---|---|---|
| `test-reports-<os>-py<ver>` | `test` | 14 days | `junit.xml`, `coverage.xml`, `htmlcov/`, `pip-freeze.txt` |
| `python-dist` | `package` | 14 days | sdist and wheel |
| `release-<version>` | `release.yml` | 30 days | sdist, wheel, appliance archive, `SHA256SUMS` |

Each test job also writes a pass/fail/skip table, with skip reasons and failures, to the run
summary.

## Secrets and permissions

- **CI uses no secrets.** The default token is `contents: read` at the workflow level, and no job
  raises it.
- Every checkout uses `persist-credentials: false`, so the token isn't left in `.git/config`
  for later steps.
- All third-party actions are pinned to a full commit SHA (the version is in a trailing comment),
  and Dependabot proposes updates.
- The **only** write permission in the repository is `contents: write` on the `draft-release`
  job. That job runs only for tag pushes, never for pull requests, and is bound to the `release`
  environment.
- The release build does not use the pip cache, so a cache written by an earlier, less trusted
  run cannot influence a release.
- Tests run with no `SENTRYPI_SECRET_KEY`. `SENTRYPI_ENV` defaults to `dev`, which is allowed to
  use the development key. Never add a real key to CI.

### What a repository admin still has to configure

None of this is configured by the workflows, and none of it was changed as part of adding them:

1. **Branch protection / ruleset for `main`:** require a pull request, require the status check
   **`CI result`** (only that one; it covers every matrix cell), and require branches to be up to
   date before merging. Block force pushes and deletion.
2. **Environment `release`** (Settings → Environments): add required reviewers, and restrict
   deployment to tags matching `v*`. If the environment doesn't exist, GitHub creates it
   unprotected on first use. The job then runs without approval, though it still only creates a
   draft.
3. **Tag protection** (a ruleset on `refs/tags/v*`) so only maintainers can create release tags.
4. **Actions settings:** require approval for workflows from outside collaborators' forks.

## Linux-only and hardware-dependent tests

`pyproject.toml` deselects two markers by default (`addopts = "-m 'not lab and not pi'"`):

- `lab`: needs root and network namespaces (the `SENTRYPI_HAL=lab` bundle).
- `pi`: needs a Raspberry Pi with the bridge hardware.

**No test currently carries either marker.** The primary CI cell reports the count in the run
summary so that changes. There is deliberately no lab or Pi workflow, because it would have
nothing to run.

The Linux-only tests that *do* exist (netns lab bundle, AF_UNIX helper, SO_PEERCRED) run
unprivileged on Linux runners. The only privileged step in CI is `nft -c` in the `ruleset` job.
It runs inside a fresh network namespace that is discarded afterwards, so it cannot touch the
runner's firewall. No job runs the test suite as root.

**No self-hosted runner, and no Raspberry Pi runner.** A self-hosted runner attached to a home
network would execute PR code on that network. If Pi testing becomes necessary, use a dedicated,
isolated device. Trigger it only by `workflow_dispatch` or on `main` (never for PRs), protect it
with an environment, and select it with a dedicated runner label.

## Running the CI checks locally

From the repository root, in a virtualenv:

```bash
python -m pip install -e ".[dev,ml]" "ruff==0.17.0" "mypy==2.4.0"

# test job
python -m pytest -ra --junitxml=reports/junit.xml --cov=sentrypi \
  --cov-report=term-missing:skip-covered --cov-fail-under=75
python .github/scripts/junit_report.py reports/junit.xml --max-skips 0   # 4 on Windows
PYTHON=python bash scripts/run_all_scenarios.sh

# lint job
python .github/scripts/lint_ratchet.py ruff --baseline 5
python .github/scripts/lint_ratchet.py mypy --baseline 2

# package job
python -m pip install "build==1.6.1" "twine==7.0.0"
python -m build --outdir dist .
python -m twine check --strict dist/*
python .github/scripts/check_dist.py dist
python -m venv /tmp/wheel-venv && /tmp/wheel-venv/bin/python -m pip install dist/*.whl
(cd /tmp && /tmp/wheel-venv/bin/python "$OLDPWD/.github/scripts/smoke_installed.py" \
  --config-dir "$OLDPWD/config" --repo "$OLDPWD")

# hygiene and ruleset jobs (Linux)
shellcheck --severity=warning deploy/install.sh scripts/*.sh
node --check src/sentrypi/web/static/app.js
sudo unshare --net -- nft -c -f deploy/nftables/sentrypi.nft
```

`actionlint` (`pip install actionlint-py`) checks the workflow files themselves.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `skip budget exceeded` | A test started skipping on that platform. The summary lists each skip and its reason. Fix the cause, or raise the budget deliberately in the same PR. |
| `ruff findings increased` / `mypy errors increased` | New findings. Each is annotated in the PR's "Files changed" view. Fix them; don't raise the baseline. |
| `... dropped below the baseline` notice | Good. Lower `RUFF_BASELINE` / `MYPY_BASELINE` to the new count. |
| A ratchet fails right after a Dependabot or tool bump | The pinned linter changed. Bump the version and re-measure the baseline in one PR. |
| `Coverage failure: total of X is less than fail-under=75` | A large drop in coverage, often a test module that stopped being collected. Look at `coverage.xml` / `htmlcov` in the artifact. |
| Installed wheel: `hardware profile not found: .../config/hardware.<profile>.yaml` | The wheel doesn't ship `config/` (see below). The smoke test passes `SENTRYPI_CONFIG_DIR`; a manual run must do the same. |
| `ruleset` job fails | Run `nft -c -f deploy/nftables/sentrypi.nft` locally; the error names the line. If the *negative control* fails, the check itself has stopped proving anything. |
| `CI result` fails but every other job is green | One job was cancelled or skipped (for example, a superseded PR run). Re-run the workflow. |
| Windows-only test failure | Usually path, SQLite file-locking, or socket-family differences. Linux is the deployment target, but a Windows failure is still a real bug in a developer workflow. |

## Releases

1. On a branch, bump the version in **both** `pyproject.toml` and `src/sentrypi/__init__.py`.
   Merge to `main` through a PR.
2. Tag the merged commit and push the tag: `git tag -a v0.2.0 -m "SentryPi 0.2.0" && git push origin v0.2.0`.
3. `release.yml` then:
   - checks that the tag is `vX.Y.Z` (optionally `aN`/`bN`/`rcN`) and equals both version strings;
   - checks that the tagged commit is on `main`;
   - re-runs the full CI;
   - builds the sdist, the wheel and `sentrypi-<ver>-appliance.tar.gz` (`git archive` of the tag,
     reproducible via `SOURCE_DATE_EPOCH`), inspects them, and writes `SHA256SUMS`;
   - after the `release` environment approval, creates a **draft** release with those files.
4. A maintainer reviews the draft and publishes it by hand. Nothing is published to PyPI.

### Release signing and OTA: not ready yet

The artifacts are **checksummed, not signed**. A checksum published next to the file proves
the download wasn't corrupted. It doesn't prove who built it. Signing needs a key-management
decision that CI cannot make: who holds the key, where it is stored, and how the public key is
pinned on appliances. So no signing step was invented.

The OTA updater (`src/sentrypi/services/ota/updater.py`) had four defects found while adding
CI. They are **fixed and covered** by `tests/unit/test_ota.py`:

- `apply()` built `UpdateReport(version=..., dry_run=...)` without the required `ok` argument,
  so every call raised `TypeError`. It now constructs `UpdateReport(ok=False, ...)`;
- `check()` stored the URL of the `.sha256` asset instead of the digest. It now downloads the
  sidecar and parses the bare digest;
- an unsigned release fell back to digest-only verification *even with a signing key
  configured*. It is now rejected;
- the default `releases_url` still points at the placeholder `example/sentrypi` and must be
  changed before the updater is enabled.

The updater looks for assets named `sentrypi.tar.gz`, `.sha256` and `.sig`. The release
archive is deliberately named `sentrypi-<ver>-appliance.tar.gz`, so the updater finds nothing and
fails closed. Rename it only once release signing exists.

## Manual deployment

The automation stops at a draft release. Installing on an appliance is a manual,
reversible procedure run on the Pi itself. It assumes the layout created by
`deploy/install.sh` and `deploy/systemd/sentrypi.service`: code in `/opt/sentrypi`, data in
`/var/lib/sentrypi`, and the secret in `/etc/sentrypi.env`.

`install.sh` keeps no copy of the previous version (it `rsync --delete`s over `/opt/sentrypi`),
so take the backup first.

```bash
VER=0.2.0
# 1. fetch and verify (download the release assets into ~/sentrypi-$VER first)
cd ~/sentrypi-$VER && sha256sum -c SHA256SUMS
tar -xzf sentrypi-$VER-appliance.tar.gz

# 2. stop the services and back up code + data (stopping also flushes the SQLite WAL)
sudo systemctl stop sentrypi sentrypi-helper
STAMP=$(date +%Y%m%d-%H%M%S)
sudo cp -a /opt/sentrypi /opt/sentrypi.bak-$STAMP
sudo tar -C /var/lib -czf /var/backups/sentrypi-data-$STAMP.tar.gz sentrypi

# 3. install (keeps /etc/sentrypi.env; `enable --now` does not restart running units)
cd sentrypi-$VER && sudo bash deploy/install.sh
sudo systemctl restart sentrypi-helper sentrypi

# 4. verify
systemctl is-active sentrypi sentrypi-helper
curl -fsS http://127.0.0.1:5000/api/v1/health
journalctl -u sentrypi -n 50 --no-pager
```

**Rollback** (if step 4 fails):

```bash
sudo systemctl stop sentrypi sentrypi-helper
sudo rm -rf /opt/sentrypi && sudo mv /opt/sentrypi.bak-$STAMP /opt/sentrypi
# restore data only if the new version migrated the database:
# sudo rm -rf /var/lib/sentrypi && sudo tar -C /var/lib -xzf /var/backups/sentrypi-data-$STAMP.tar.gz
sudo systemctl start sentrypi-helper sentrypi
```

Install a new release on a non-critical appliance (or with a fallback network path) first.
A transparent bridge that fails to start takes the LAN down with it.

## Known packaging gap

The wheel contains the `sentrypi` package (including web assets and SQL migrations) but **not**
the repository's `config/` directory. `Settings.config_dir` defaults to `<repo>/config`, so a
non-editable install must set `SENTRYPI_CONFIG_DIR`. The appliance is unaffected: it installs
editable from the source tree, and its unit file sets `SENTRYPI_CONFIG_DIR=/opt/sentrypi/config`.
