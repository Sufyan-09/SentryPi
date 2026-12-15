# Contributing to SentryPi

Thank you for helping. SentryPi is a security appliance that sits inline on someone's
home network, so the bar is **correct, tested and safe** rather than **fast**.

## Ground rules

* **Never weaken a check to get a green run.** That means:
  * don't delete or skip tests, or loosen their assertions;
  * don't edit scenario inputs or expected rules;
  * don't lower `COVERAGE_FLOOR`;
  * don't add `|| true` or `continue-on-error`.

  If a check fails, fix the cause or explain in the PR why the check is wrong.
* **Safety principles are non-negotiable:**
  * no automatic blocking;
  * no firewall, DNS or router change without explicit user confirmation;
  * every remediation is audited and reversible;
  * no active scan of fragile devices;
  * no telemetry, and no new outbound data flow without an opt-in setting and an entry in
    the README's list of outbound requests.
* **Tests must not touch real networks.** Use the mock HAL, fixtures and the `mock_http`
  fixture.

## Setup

```bash
git clone https://github.com/Sufyan-09/SentryPi.git && cd SentryPi
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,ml]"
pip install pre-commit && pre-commit install        # optional; runs ruff, mypy, link check
```

Python 3.11 is the primary version, because Raspberry Pi OS ships it. CI also runs 3.12–3.14 and Windows.

## Before you open a pull request

```bash
ruff check .                        # zero findings
mypy src                            # zero errors
pytest                              # all green; coverage stays at or above 78%
bash scripts/run_all_scenarios.sh   # if you touched detection
python scripts/gen_reference_docs.py  # if you changed routes or settings
python scripts/check_docs_links.py
```

If you changed dependencies in `pyproject.toml`, mirror runtime dependencies in
`requirements.txt` and regenerate `requirements.lock` (the command is in its header).
CI checks all three agree.

## Branches and pull requests

* Branch from the default branch. Name branches by intent: `fix/…`, `feat/…`,
  `security/…`, `ci/…`, `docs/…`, `chore/…`.
* Keep each PR to one logical change. Fill in the PR template: what changed, why, tests
  run, security impact, and how to roll it back.
* The **`CI result`** check must be green. Don't merge your own PR without review.
* Use clear commit messages: the first line under about 72 characters, then a body
  explaining *why*. Reference requirement IDs (`FR-…`, `T-…`) where they apply.
* User-visible changes get a line in `CHANGELOG.md` under the unreleased version.

## Code layout and conventions

* See [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md).
* Only `hal/` may import `subprocess`, Scapy, or read `/sys`, `/proc` or `/dev`. A test
  enforces this.
* New API routes are private by default. Add a route to `PUBLIC_ROUTES` only with a
  reason. Technical fields must be filtered in Layman mode.
* Settings go in `src/sentrypi/settings.py` with a comment, and are off by default for
  any integration.

## Reporting bugs and security issues

* Bugs and feature requests go to GitHub issues (templates provided).
* **Security vulnerabilities must not go in public issues.** See [`SECURITY.md`](SECURITY.md).
