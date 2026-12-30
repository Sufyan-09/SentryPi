# CI/CD

SentryPi's CI tests every change on GitHub-hosted runners. Release builds are staged and
end in a **draft** GitHub Release. **No workflow deploys to an appliance**: a person installs
a reviewed release on the Pi by hand (see [Manual deployment](#manual-deployment)).

Every gate is **strict**. Nothing uses `|| true`, `continue-on-error` or a findings
baseline. A red check means the code needs fixing. A genuine false positive is annotated
in place with its justification, like the three `# nosec B608` lines.

| File | Purpose |
|---|---|
| `.github/workflows/ci.yml` | Hygiene, lint/types, tests, packaging, security. Runs on every PR, pushes to `main`/`development`, manual dispatch, and is called by `release.yml`. |
| `.github/workflows/release.yml` | On a `v*` tag: checks the version, re-runs CI, builds artifacts with checksums and an SBOM, creates a **draft** release. |
| `.github/workflows/label.yml` | Path-based PR labels (`.github/labeler.yml`). |
| `.github/dependabot.yml` | Weekly update PRs for pinned GitHub Actions and for Python dependencies, with a 7-day cooldown so a new release ages a week before it is proposed. |
| `.github/scripts/*.py` | Stdlib-only helpers used by the workflows. Each can also be run locally. |

## Triggers

| Event | Workflow | Notes |
|---|---|---|
| `pull_request` (any base branch) | CI | Read-only token, no secrets. Stacked PRs are checked too. A new push cancels that PR's in-progress run. |
| `push` to `main` or `development` | CI | Never cancelled, so each merged commit gets a complete result. `development` is the repository's **default branch**. |
| `workflow_dispatch` | CI | Actions tab, then "CI", then "Run workflow". |
| `push` of a tag `v*` | Release | See [Releases](#releases). |
| `pull_request_target` | Labeler only | It never checks out PR code; it reads the changed-file list through the API. |

## Jobs (`ci.yml`)

| Job | Runner | What it checks |
|---|---|---|
| `hygiene` | ubuntu-24.04 | No tracked `.env`, keys, SQLite files, `.audit_keys/` or `data/`, and no private-key headers. No tracked file matches `.gitignore`. **`check_deps.py`**: `requirements.lock` pins every dependency of `pyproject.toml`. **`check_docs_links.py`**: Markdown links resolve. `bash -n` and `shellcheck --severity=warning` on `deploy/install.sh`, `scripts/*.sh` and `scripts/lab/*.sh`. `node --check` on the dashboard's `app.js`. **actionlint** (pinned, checksum-verified) over every workflow, and **zizmor** (pinned) auditing the workflows and Dependabot config for security problems at low severity and above. |
| `ruleset` | ubuntu-24.04 | `nft -c -f deploy/nftables/sentrypi.nft`, as root in a throwaway network namespace (`unshare --net`), plus a negative control proving `nft -c` rejects a broken ruleset. |
| `lint` | ubuntu-24.04, Python 3.11 | `ruff check .` over the whole repository and `mypy src`: **zero findings required**. |
| `test` | matrix (below) | Full `pytest` with JUnit, coverage (term/XML/HTML) and a **78% coverage floor**. Per-platform skip budget. The primary cell (Python 3.11) installs with `-c requirements.lock`, so it tests the exact versions pip-audit and the SBOM vouch for; the other cells take the newest versions `pyproject.toml` allows, to catch upstream breakage early. On the primary cell it also runs all 8 scenarios (`scripts/run_all_scenarios.sh`) and counts `lab`/`pi` tests. |
| `package` | ubuntu-24.04, Python 3.11 | `python -m build`, `twine check --strict` and `check_dist.py`. Then it installs the wheel into a **clean venv**, runs `pip check` and the smoke test: `sentrypi --help`, `python -m sentrypi.settings`, scenario `bulb_exfil`, and booting the server to probe `/api/v1/health`, `/` and an authenticated endpoint. |
| `e2e` | ubuntu-24.04, Python 3.11 | `scripts/e2e_dashboard_smoke.py` drives the real dashboard in headless Chrome (the runner's own; Playwright pinned). It covers a refused wrong password, login, the forced password change, live alerts, Layman hiding / Pro showing rule IDs, recording monitoring consent, acknowledging an alert, the device drawer, a block request that does nothing when cancelled and is executed and audited (verified chain) when confirmed, the System tab, map markers, and sign-out surviving a reload. Any console error, failed request, 5xx or CSP violation fails the job. A screenshot is uploaded. Then `pytest -m browser` runs `tests/browser/`: both dashboards with server faults, reconnection, session expiry, several tabs, desktop and phone screens. **No skips allowed.** |
| `snort` | ubuntu-24.04, Python 3.11 | Builds LibDAQ and Snort 3 with `deploy/snort/build-snort3.sh` (sources pinned to reviewed commits) into `~/snort3`, cached by the script's hash, so only a version change rebuilds (about 15 minutes; a cache hit takes seconds). Runs `pytest -m snort`: SentryPi's Snort config and rules must load, and Snort's alerts for a generated pcap must reach the adapter as expected. **No skips allowed.** |
| `security` | ubuntu-24.04, Python 3.11 | **pip-audit** over the full locked dependency closure (any known vulnerability fails). **Bandit** at medium severity and above. **Gitleaks** over the entire git history (pinned v8.24.3, checksum-verified), plus a negative control proving it catches a planted token. **CycloneDX SBOM** from the lock, uploaded as an artifact. |
| `ci-ok` ("CI result") | ubuntu-24.04 | Runs even if earlier jobs failed or were skipped, and fails unless every job above succeeded. **This is the one check to mark as required.** |

### Python versions and runners

`requires-python = ">=3.11"`. The **primary** version is 3.11, the oldest supported: Raspberry Pi
OS Legacy (Debian 12 "bookworm") ships it. Current Raspberry Pi OS (Debian 13 "trixie") ships
3.13, which the matrix also tests. Lint, packaging, security and the scenario regression run on
3.11.

| OS | Python | Skip budget |
|---|---|---|
| ubuntu-24.04 | 3.11 (primary), 3.12, 3.13, 3.14 | 0 |
| windows-2025 | 3.14 | 4 |

The **skip budget** is the number of skipped tests allowed before the job fails. That stops tests
from silently disappearing behind a `skipif`. Linux must run every test. Windows
legitimately skips exactly four, the platform-gated ones:

- `test_hal_and_boundary.py`: the netns lab bundle.
- `test_helper.py`: two AF_UNIX helper-socket tests and one SO_PEERCRED test.

If a skip is added on purpose, raise the budget in the matrix in the same PR.

Runner labels are pinned (`ubuntu-24.04`, `windows-2025`), not `-latest`. A runner image change
then becomes a deliberate edit instead of a surprise.

**No CI run happens on ARM64 or on a Raspberry Pi.** Every dependency in the lock is either
pure Python or publishes `aarch64` wheels, but that is checked by resolution, not by running
anything. See `docs/testing/HARDWARE_VALIDATION_PLAN.md`.

### Lint and type checks

ruff (`RUFF_VERSION`) and mypy (`MYPY_VERSION`) are pinned in `ci.yml`, and both must report
**zero** findings. The earlier "ratchet" tolerated a fixed count, and that count was silently
exceeded on `main` (132 ruff, 13 mypy) before this was fixed. The ratchet script was
removed; it remains in git history. `UP042` (`class X(str, Enum)` → `StrEnum`) is ignored in
`pyproject.toml` on purpose: `StrEnum` changes `str()`/`format()` output, so it is a
behaviour change, not a lint fix.

`ruff format` is **not** enforced. Enforce it after a one-off formatting commit, if wanted.

### Coverage

Measured line coverage of `sentrypi` is about **80%** on Linux. Windows is slightly lower,
because Linux-only code is skipped there. `COVERAGE_FLOOR` is **78**. It was raised from 75 when
the deleted API suite was restored and backup, Suricata, Nmap and SSE tests were added, so those
gains can't silently erode. It is a floor, not a target: raise it as coverage rises, and never
lower it to make a run pass.

### Security checks

| Tool | Scope | Gate |
|---|---|---|
| pip-audit | `requirements.lock`: the full transitive closure of runtime deps plus the `capture` and `ml` extras | Any known vulnerability fails. Fix by bumping the dependency and regenerating the lock. |
| Bandit | `src/` | Medium severity and above fails. The 14 low findings are the HAL's argv-list `subprocess` calls (B404/B603/B607), which are intended. |
| Gitleaks | full git history | Any finding fails. `.gitleaks.toml` allowlists exactly one string: the test suite's fixed JWT key. |
| CycloneDX | `requirements.lock` | Produces `sbom.cdx.json`, which must contain components. |

**Not available on this repository:** CodeQL code scanning, GitHub secret scanning and push
protection all need GitHub Advanced Security on a private repository. Gitleaks in CI covers
secret detection. Dependabot alerts work on private repositories and should be enabled by the
owner (see below).

## Artifacts

| Artifact | From | Retention | Contents |
|---|---|---|---|
| `test-reports-<os>-py<ver>` | `test` | 14 days | `junit.xml`, `coverage.xml`, `htmlcov/`, `pip-freeze.txt` |
| `python-dist` | `package` | 14 days | sdist and wheel |
| `sbom` | `security` | 14 days | `sbom.cdx.json` (CycloneDX 1.6) |
| `dashboard-screenshot` | `e2e` | 14 days | The dashboard in Professional mode with live alerts |
| `release-<version>` | `release.yml` | 30 days | sdist, wheel, appliance archive, SBOM, `SHA256SUMS` |

Each test job also writes a pass/fail/skip table, with skip reasons and failures, to the run
summary.

## Secrets and permissions

- **CI uses no secrets.** The default token is `contents: read` at the workflow level, and no CI
  job raises it.
- Every checkout uses `persist-credentials: false`, so the token isn't left in `.git/config`.
- All third-party actions are pinned to a full commit SHA. The version is in a trailing comment,
  each SHA was verified against its tag with `git ls-remote`, and Dependabot proposes updates.
  The Gitleaks binary is fetched from its release and checked against a pinned SHA-256.
- Write permissions exist in exactly two places:
  - `pull-requests: write` on the labeler, which never runs PR code;
  - `contents: write` on the release workflow's `draft-release` job, which runs only for tag
    pushes and is bound to the `release` environment.
- The release build does not use the pip cache, so a cache written by an earlier, less trusted
  run cannot influence a release.
- Tests run with no `SENTRYPI_SECRET_KEY`. `SENTRYPI_ENV` defaults to `dev`, which is allowed to
  use the development key. Never add a real key to CI.

### What a repository admin still has to configure

The workflows cannot configure any of this:

1. **Choose one default branch.** It is currently `development`, while release ancestry checks
   and the docs treat `main` as the stable line. CI now runs on both, but branch protection
   should target whichever is the default.
2. **Branch protection / ruleset** for that branch: require a pull request, require the status
   check **`CI result`** (only that one; it covers every matrix cell), and require branches to be
   up to date before merging. Block force pushes and deletion.
3. **Environment `release`** (Settings → Environments): add required reviewers, and restrict
   deployment to tags matching `v*`. If the environment doesn't exist, GitHub creates it
   unprotected on first use. The job then runs without approval, though it still only creates
   a draft.
4. **Tag protection** (a ruleset on `refs/tags/v*`) so only maintainers can create release tags.
5. **Dependabot alerts and security updates** (Settings → Code security).
6. **Actions settings:** require approval for workflows from outside collaborators' forks.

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
python -m pip install -e ".[dev,ml]" "ruff==0.17.7" "mypy==2.4.1"

# hygiene job
python .github/scripts/check_deps.py
python scripts/check_docs_links.py
shellcheck --severity=warning deploy/install.sh scripts/*.sh scripts/lab/*.sh
node --check src/sentrypi/web/static/app.js

# lint job
ruff check .
mypy src

# test job
python -m pytest -ra --junitxml=reports/junit.xml --cov=sentrypi \
  --cov-report=term-missing:skip-covered --cov-fail-under=78
python .github/scripts/junit_report.py reports/junit.xml --max-skips 0   # 4 on Windows
PYTHON=python bash scripts/run_all_scenarios.sh

# package job
python -m pip install "build==1.6.1" "twine==7.0.0"
python -m build --outdir dist .
python -m twine check --strict dist/*
python .github/scripts/check_dist.py dist
python -m venv /tmp/wheel-venv && /tmp/wheel-venv/bin/python -m pip install dist/*.whl
(cd /tmp && /tmp/wheel-venv/bin/python "$OLDPWD/.github/scripts/smoke_installed.py" \
  --config-dir "$OLDPWD/config" --repo "$OLDPWD")

# e2e job (needs Chrome/Chromium)
python -m pip install "playwright==1.66.0"
python scripts/e2e_dashboard_smoke.py --chrome "$(command -v google-chrome)" --screenshot dashboard.png

# security job
python -m pip install "pip-audit==2.10.1" "bandit==1.9.4" "cyclonedx-bom==7.3.0"
python -m pip_audit -r requirements.lock
python -m bandit -c pyproject.toml -r src -ll
gitleaks git --config .gitleaks.toml .        # https://github.com/gitleaks/gitleaks
python -m cyclonedx_py requirements requirements.lock --output-file sbom.cdx.json

# ruleset job (Linux, root)
sudo unshare --net -- nft -c -f deploy/nftables/sentrypi.nft
```

`actionlint` checks the workflow files themselves (and runs `shellcheck` on their inline
scripts when it is installed).

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `skip budget exceeded` | A test started skipping on that platform. The summary lists each skip and its reason. Fix the cause, or raise the budget deliberately in the same PR. |
| `ruff` / `mypy` job red | Any finding fails. Each is annotated in the PR's "Files changed" view. Fix it. Use a per-line `noqa`/`type: ignore` only with a reason. |
| `check_deps.py` fails | A dependency was added to or removed from `pyproject.toml` without regenerating `requirements.lock` (the command is in the lock's header). |
| `pip-audit` fails | A pinned dependency has a published vulnerability. Bump it in `pyproject.toml` if needed, regenerate the lock, and re-run. |
| Bandit fails | A new medium or high finding in `src/`. Fix it. Use `# nosec BXXX` only for a verified false positive, with the justification on the line above. |
| Gitleaks fails | A secret is in a tracked file or in history. Rotate it first, then remove it. History rewriting needs the owner's approval. |
| `Coverage failure: total of X is less than fail-under=78` | A coverage drop, often a test module that stopped being collected. Look at `coverage.xml` / `htmlcov` in the artifact. |
| Installed wheel: `hardware profile not found: .../config/hardware.<profile>.yaml` | The wheel doesn't ship `config/` (see below). The smoke test passes `SENTRYPI_CONFIG_DIR`; a manual run must do the same. |
| `ruleset` job fails | Run `nft -c -f deploy/nftables/sentrypi.nft` locally; the error names the line. If the *negative control* fails, the check itself has stopped proving anything. |
| `CI result` fails but every other job is green | One job was cancelled or skipped (for example, a superseded PR run). Re-run the workflow. |
| Windows-only test failure | Usually path, SQLite file-locking, or socket-family differences. Linux is the deployment target, but a Windows failure is still a real bug in a developer workflow. |
| Scenario regression differs between machines | The time-of-day rules (SR-17/SR-21) read the hour in `Settings.timezone`. The harness pins `UTC`; a custom run must pin a zone too. |

## Releases

The full procedure is in [`../releases/RELEASING.md`](../releases/RELEASING.md). In short:

1. In a PR, set `__version__` in `src/sentrypi/__init__.py` (the single version source;
   `pyproject.toml` reads it) and date the `## [X.Y.Z]` section of `CHANGELOG.md`.
2. Tag the merged commit: `git tag -a vX.Y.Z -m "SentryPi X.Y.Z" && git push origin vX.Y.Z`.
3. `release.yml` then:
   - checks that the tag equals `__version__` and that `CHANGELOG.md` has the section;
   - checks that the commit is on the default branch;
   - re-runs the full CI;
   - builds the sdist, the wheel, `sentrypi-<ver>-appliance.tar.gz` (reproducible with
     `SOURCE_DATE_EPOCH`) and a CycloneDX SBOM, then writes `SHA256SUMS`;
   - after the `release` environment approval, creates a **draft** release. The notes come
     from the changelog. `0.x` and `aN`/`bN`/`rcN` versions are marked as pre-releases.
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

Commit `40d551c` taught the updater to also accept `sentrypi-<ver>-appliance.tar.gz`, with
matching `.sha256` and `.sig` sidecars. Verification still fails closed for releases from
`release.yml`:
- they publish `SHA256SUMS`, not per-file `.sha256` sidecars, so the digest is empty and is
  rejected;
- they carry no `.sig`, so with a pinned key they are rejected as unsigned.

The "any `*.tar.gz`" fallback added in the same commit would have picked the sdist; it was
removed in 0.2.0. **Do not enable OTA until release signing exists.**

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
