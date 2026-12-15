"""M18 — OTA update checking (FR-27).

The release check is the one place where a mistake means the appliance installs
something the maintainers never signed, so the interesting assertions are the
negative ones: an unsigned release must be *rejected* when a signing key is pinned,
and the ``sha256`` we carry forward must be the digest itself rather than the URL of
a ``.sha256`` sidecar file (which is what the release API actually returns).
"""

from __future__ import annotations

import hashlib

ARCHIVE = b"pretend tarball"
DIGEST = hashlib.sha256(ARCHIVE).hexdigest()
RELEASES_URL = "https://api.github.com/repos/example/sentrypi/releases/latest"
ARCHIVE_URL = "https://example.test/sentrypi.tar.gz"

RELEASE_PAYLOAD = {
    "tag_name": "v0.2.0",
    "body": "Fixes and improvements",
    "published_at": "2023-11-01T00:00:00Z",
    "assets": [
        {"name": "sentrypi.tar.gz", "browser_download_url": ARCHIVE_URL},
        {
            "name": "sentrypi.tar.gz.sha256",
            "browser_download_url": f"{ARCHIVE_URL}.sha256",
        },
    ],
}


def _updater(repos, tmp_path, mock_http, *, public_key_path=None):
    from sentrypi.services.ota.updater import OtaUpdater

    return OtaUpdater(
        ota_repo=repos.ota,
        data_dir=tmp_path,
        releases_url=RELEASES_URL,
        public_key_path=public_key_path,
        current_version="0.1.0",
        session=mock_http,
    )


def test_the_release_digest_is_a_digest_not_the_url_of_the_digest_file(repos, tmp_path, mock_http):
    mock_http.queue("api.github.com", type(mock_http.default)(200, dict(RELEASE_PAYLOAD)))
    mock_http.queue(
        "sentrypi.tar.gz.sha256",
        type(mock_http.default)(200, {}, text=f"{DIGEST}  sentrypi.tar.gz\n"),
    )

    release = _updater(repos, tmp_path, mock_http).check()

    assert release is not None
    assert release.sha256 == DIGEST
    assert "://" not in release.sha256, "the field must be a hash, not a URL"
    assert release.url == ARCHIVE_URL


def test_an_unsigned_release_is_rejected_when_a_signing_key_is_configured(
    repos, tmp_path, mock_http
):
    key = tmp_path / "release-public.gpg"
    key.write_bytes(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n")
    mock_http.queue("example.test", type(mock_http.default)(200, {}, text=ARCHIVE.decode()))
    updater = _updater(repos, tmp_path, mock_http, public_key_path=key)

    from sentrypi.services.ota.updater import ReleaseInfo

    report = updater.apply(
        ReleaseInfo(version="9.9.9", url=ARCHIVE_URL, sha256=DIGEST), dry_run=True
    )

    assert report.ok is False, "an unsigned release must never be accepted with a key pinned"
    assert "unsigned" in report.error
    history = repos.ota.history(limit=1)
    assert history and history[0]["status"] == "rejected"


def test_digest_only_still_works_when_no_key_is_pinned(repos, tmp_path, mock_http):
    """The development path stays available — but it is reported as unsigned."""
    mock_http.queue("example.test", type(mock_http.default)(200, {}, text=ARCHIVE.decode()))
    updater = _updater(repos, tmp_path, mock_http)

    from sentrypi.services.ota.updater import ReleaseInfo

    report = updater.apply(
        ReleaseInfo(version="0.2.0", url=ARCHIVE_URL, sha256=DIGEST), dry_run=True
    )

    assert report.ok is True
    assert report.checks == {"signature": False, "sha256": True}


def test_a_release_whose_digest_does_not_match_is_rejected(repos, tmp_path, mock_http):
    mock_http.queue("example.test", type(mock_http.default)(200, {}, text=ARCHIVE.decode()))
    updater = _updater(repos, tmp_path, mock_http)

    from sentrypi.services.ota.updater import ReleaseInfo

    report = updater.apply(
        ReleaseInfo(version="0.2.0", url=ARCHIVE_URL, sha256="0" * 64), dry_run=True
    )

    assert report.ok is False
    assert "digest mismatch" in report.error


def _payload(*names: str) -> dict:
    return {
        **RELEASE_PAYLOAD,
        "assets": [{"name": n, "browser_download_url": f"https://example.test/{n}"} for n in names],
    }


def test_the_appliance_named_asset_is_preferred_with_its_own_sidecars(repos, tmp_path, mock_http):
    name = "sentrypi-0.2.0-appliance.tar.gz"
    mock_http.queue(
        "api.github.com",
        type(mock_http.default)(200, _payload("sentrypi.tar.gz", name, f"{name}.sha256", f"{name}.sig")),
    )
    mock_http.queue(f"{name}.sha256", type(mock_http.default)(200, {}, text=f"{DIGEST}  {name}\n"))
    release = _updater(repos, tmp_path, mock_http).check()
    assert release is not None
    assert release.url.endswith(name)
    assert release.signature.endswith(f"{name}.sig")
    assert release.sha256 == DIGEST


def test_the_python_sdist_is_never_treated_as_an_appliance_image(repos, tmp_path, mock_http):
    """Regression: an 'any *.tar.gz' fallback would have picked the sdist."""
    mock_http.queue(
        "api.github.com",
        type(mock_http.default)(200, _payload("sentrypi-0.2.0.tar.gz", "sentrypi-0.2.0-py3-none-any.whl",
                                              "SHA256SUMS")),
    )
    assert _updater(repos, tmp_path, mock_http).check() is None
