# Releasing SentryPi

## Versioning rules

SentryPi follows [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`, with
optional `aN`, `bN` or `rcN` pre-release suffixes.

| Change | Bump (while `0.x`) | Bump (from `1.0.0`) |
|---|---|---|
| Bug fix, no behaviour change for users | PATCH | PATCH |
| New backward-compatible feature | MINOR | MINOR |
| Breaking change: API, configuration, database schema without a migration, CLI | MINOR (call it out in the changelog) | MAJOR |

`1.0.0` should not be tagged until the hardware validation plan
(`docs/testing/HARDWARE_VALIDATION_PLAN.md`) has been executed on a Raspberry Pi 5 and
release signing exists.

The version lives in **one place**: `__version__` in `src/sentrypi/__init__.py`.
`pyproject.toml` reads it (`dynamic = ["version"]`). CI's `check_dist.py` and the release
workflow both enforce this.

## Cutting a release

1. Make sure CI on the default branch is green. Check the **`CI result`** check for the
   exact commit you will tag.
2. In a pull request:
   * set `__version__ = "X.Y.Z"` in `src/sentrypi/__init__.py`;
   * in `CHANGELOG.md`, turn `## [X.Y.Z] - Unreleased` into `## [X.Y.Z] - YYYY-MM-DD`,
     and start a new `Unreleased` section if you want one.

   Merge the PR after review.
3. Tag the merge commit and push the tag:
   ```bash
   git switch development && git pull     # or whichever branch is the default
   git tag -a vX.Y.Z -m "SentryPi X.Y.Z"
   git push origin vX.Y.Z
   ```
4. `release.yml` then:
   * checks that the tag equals `__version__`, that `CHANGELOG.md` has a `## [X.Y.Z]`
     section, and that the tagged commit is on the default branch;
   * re-runs the full CI;
   * builds the sdist, the wheel and `sentrypi-X.Y.Z-appliance.tar.gz` (`git archive` of
     the tag), plus a CycloneDX SBOM, then `SHA256SUMS`;
   * waits for approval on the `release` environment, if reviewers are configured;
   * creates a **draft** GitHub Release with those assets. The notes come from the
     changelog section. `0.x` and pre-release versions are marked as pre-releases.
5. A maintainer reviews the draft, checks the assets, and publishes it. **Nothing is
   published or deployed automatically.**

## Validating release artifacts

```bash
gh release download vX.Y.Z --repo Sufyan-09/SentryPi --dir sentrypi-X.Y.Z
cd sentrypi-X.Y.Z
sha256sum -c SHA256SUMS          # every line must say OK
python -m pip install twine && python -m twine check --strict sentrypi-X.Y.Z*.whl sentrypi-X.Y.Z.tar.gz
```

`SHA256SUMS` protects against corruption in transfer, but **not** against a compromised
release, because the checksums are published next to the files. **Releases are not
signed yet.** Until signing is in place:

* install releases only by hand, after review;
* do not point the OTA updater at them. It refuses unsigned releases when a signing key is
  pinned, and accepts a bare digest only when no key is pinned (a development path).

## Installing a release on the appliance

Follow "Manual deployment" in [`../development/CI_CD.md`](../development/CI_CD.md#manual-deployment).
In short: verify, stop the services, back up code and data, unpack the appliance archive,
run `deploy/install.sh`, and check `/api/v1/health`.

## Rolling back

1. Stop the services: `sudo systemctl stop sentrypi sentrypi-helper`.
2. Restore the previous code tree (the manual-deployment procedure keeps a copy), and
   re-run `deploy/install.sh` from it.
3. If the new version **migrated the database**, restore the data backup taken before the
   upgrade. Migrations are forward-only; an older build refuses a newer schema rather than
   corrupting it.
4. Start the services and check `/api/v1/health` and `/api/v1/remediation/audit-verify`.

## Known limitations

* No artifact signing (GPG/Sigstore) and no build-provenance attestations. On a private
  repository, attestations need a paid GitHub plan.
* The appliance archive is a source tree; dependencies are installed from PyPI on the
  device by `deploy/install.sh`.
* No release has been validated on Raspberry Pi hardware.
