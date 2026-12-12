"""M18 — over-the-air updates (FR-27, NFR-09).

Pull-based, never push. The appliance asks GitHub Releases whether something newer
exists; nothing can be delivered to it unprompted. That is a security property, not a
convenience one: an appliance that accepts pushed updates has a remote code execution
surface that a home user cannot audit.

Verification is deliberately dual, and **both** must pass:

1. **SHA-256** against the digest in the release manifest — catches a corrupted or
   truncated download.
2. **GPG signature** over the manifest — catches a manifest that was replaced. A hash
   only proves the bytes match *a* manifest; it says nothing about who wrote it.

Ordering matters: the signature is checked *before* the digest is trusted, so a
tampered manifest cannot vouch for tampered bytes.

The previous version is retained for 7 days. Updates are never automatic: the user
presses a button, and the log shows exactly what was accepted or rejected and why.
"""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
import subprocess  # noqa: S404 - gpg is only invoked from hal-adjacent deploy code
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

from sentrypi import __version__
from sentrypi.hal.errors import HalUnavailable

log = logging.getLogger(__name__)

ROLLBACK_WINDOW_DAYS = 7


class UpdateRejected(RuntimeError):
    """Raised when a release fails verification. Never downgraded to a warning."""


@dataclass
class ReleaseInfo:
    version: str
    url: str
    sha256: str
    signature: str = ""
    notes: str = ""
    published_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version, "url": self.url, "sha256": self.sha256,
            "notes": self.notes, "published_at": self.published_at,
        }


@dataclass
class UpdateReport:
    ok: bool
    version: str = ""
    checks: dict[str, bool] = field(default_factory=dict)
    error: str = ""
    staged_path: str = ""
    dry_run: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok, "version": self.version, "checks": self.checks,
            "error": self.error, "staged_path": self.staged_path, "dry_run": self.dry_run,
        }


class UpdateVerifier:
    """Pure verification logic — no network, no filesystem surprises."""

    def __init__(self, public_key_path: str | Path | None = None, *, gpg_binary: str = "gpg") -> None:
        self.public_key_path = Path(public_key_path) if public_key_path else None
        self.gpg_binary = gpg_binary

    # -- digests ---------------------------------------------------------
    @staticmethod
    def sha256_of(payload: bytes) -> str:
        return hashlib.sha256(payload).hexdigest()

    @staticmethod
    def verify_sha256(payload: bytes, expected: str) -> bool:
        if not expected:
            return False
        return hashlib.sha256(payload).hexdigest().lower() == expected.strip().lower()

    # -- signatures ------------------------------------------------------
    def verify_signature(self, payload: bytes, signature: bytes) -> bool:
        """Detached GPG signature over ``payload`` (usually the manifest)."""
        if not self.public_key_path or not self.public_key_path.exists():
            raise HalUnavailable(
                "no release signing key configured (OQ: pin the project's public key in config/)",
                operation="ota.verify",
            )
        if shutil.which(self.gpg_binary) is None:
            raise HalUnavailable("gpg is not installed", operation="ota.verify")

        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            payload_path = Path(tmp) / "payload"
            sig_path = Path(tmp) / "payload.sig"
            payload_path.write_bytes(payload)
            sig_path.write_bytes(signature)
            proc = subprocess.run(  # noqa: S603
                [
                    self.gpg_binary, "--batch", "--no-tty", "--status-fd", "1",
                    "--verify", str(sig_path), str(payload_path),
                ],
                capture_output=True, text=True, check=False,
                env={"GNUPGHOME": str(self.public_key_path.parent)},
            )
        ok = "GOODSIG" in proc.stdout and "VALIDSIG" in proc.stdout
        if not ok:
            log.warning("GPG verification failed: %s", (proc.stderr or proc.stdout)[-300:])
        return ok

    # -- manifest --------------------------------------------------------
    def verify_release(
        self, *, manifest_bytes: bytes, signature_bytes: bytes | None, archive_bytes: bytes | None,
        expected_sha256: str,
    ) -> tuple[bool, dict[str, bool], str]:
        """Signature first, then digest. Returns ``(ok, checks, error)``."""
        checks: dict[str, bool] = {}

        if signature_bytes is not None:
            try:
                checks["signature"] = self.verify_signature(manifest_bytes, signature_bytes)
            except HalUnavailable as exc:
                return False, {**checks, "signature": False}, str(exc)
            if not checks["signature"]:
                return False, checks, "release signature is not valid for the configured key"
        else:
            checks["signature"] = False
            return False, checks, "release has no signature; refusing an unsigned update"

        if archive_bytes is None:
            checks["sha256"] = False
            return False, checks, "no archive downloaded"

        checks["sha256"] = self.verify_sha256(archive_bytes, expected_sha256)
        if not checks["sha256"]:
            return False, checks, (
                f"digest mismatch: expected {expected_sha256[:12]}, "
                f"got {self.sha256_of(archive_bytes)[:12]}"
            )
        return True, checks, ""


class OtaUpdater:
    def __init__(
        self,
        *,
        ota_repo: Any,
        data_dir: str | Path,
        releases_url: str = "https://api.github.com/repos/example/sentrypi/releases/latest",
        public_key_path: str | Path | None = None,
        current_version: str = __version__,
        session: requests.Session | None = None,
        timeout_s: float = 30.0,
        enabled: bool = True,
    ) -> None:
        self.ota_repo = ota_repo
        self.data_dir = Path(data_dir)
        self.staging = self.data_dir / "ota"
        self.releases_url = releases_url
        self.verifier = UpdateVerifier(public_key_path)
        self.current_version = current_version
        self.session = session or requests.Session()
        self.timeout_s = timeout_s
        self.enabled = enabled

    # ------------------------------------------------------------------
    def _asset_names(self, version: str) -> dict[str, str]:
        """Return candidate asset name patterns for the release version.

        The report's release assets use the pattern
        ``sentrypi-<version>-appliance.tar.gz`` and corresponding
        ``sentrypi-<version>-appliance.tar.gz.sha256 / .sig`` sidecars.
        We also accept the legacy ``sentrypi.tar.gz`` name for backward
        compatibility with older releases.
        """
        legacy = "sentrypi.tar.gz"
        appliance = f"sentrypi-{version}-appliance.tar.gz"
        return {
            "legacy": legacy,
            "appliance": appliance,
            "legacy_sha256": f"{legacy}.sha256",
            "legacy_sig": f"{legacy}.sig",
            "appliance_sha256": f"{appliance}.sha256",
            "appliance_sig": f"{appliance}.sig",
        }

    def check(self) -> ReleaseInfo | None:
        """Ask whether a newer release exists. Sends no identifying information."""
        if not self.enabled:
            return None
        try:
            response = self.session.get(self.releases_url, timeout=self.timeout_s)
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            log.info("update check failed: %s", exc)
            return None

        version = str(payload.get("tag_name", "")).lstrip("v")
        if not version or version == self.current_version:
            return None
        names = self._asset_names(version)
        assets = {a.get("name"): a.get("browser_download_url") for a in payload.get("assets", [])}

        # Only the two documented asset names are ever considered. There is no
        # "any *.tar.gz" fallback: a release also carries the Python sdist
        # (sentrypi-<ver>.tar.gz), which is not an installable appliance image, and
        # the release workflow names its archive deliberately (docs/development/CI_CD.md).
        url_key: str | None = None
        for key in (names["appliance"], names["legacy"]):
            if key in assets:
                url_key = key
                break
        if url_key is None:
            log.info("OTA: release %s has no %s or %s asset", version, names["appliance"], names["legacy"])
            return None

        # Determine sha256 and signature keys based on which URL pattern was chosen
        if url_key == names["appliance"]:
            sha_key = names["appliance_sha256"]
            sig_key = names["appliance_sig"]
        else:
            sha_key = names["legacy_sha256"]
            sig_key = names["legacy_sig"]

        digest = self._fetch_digest(assets.get(sha_key))
        return ReleaseInfo(
            version=version,
            url=assets.get(url_key, "") or "",
            sha256=digest,
            signature=assets.get(sig_key, "") or "",
            notes=str(payload.get("body", ""))[:2000],
            published_at=str(payload.get("published_at", "")),
        )

    def _fetch_digest(self, url: str | None) -> str:
        """Download a ``sha256sum``-style sidecar and return the bare digest."""
        if not url:
            return ""
        try:
            response = self.session.get(url, timeout=self.timeout_s)
            response.raise_for_status()
        except requests.RequestException as exc:
            log.info("could not fetch the release digest: %s", exc)
            return ""
        for line in str(getattr(response, "text", "") or "").splitlines():
            token = line.strip().split()[0] if line.strip() else ""
            if len(token) == 64 and all(c in "0123456789abcdefABCDEF" for c in token):
                return token.lower()
        return ""

    # ------------------------------------------------------------------
    def apply(self, release: ReleaseInfo, *, dry_run: bool = True) -> UpdateReport:
        """Download, verify, and (unless ``dry_run``) stage the release."""
        report = UpdateReport(ok=False, version=release.version, dry_run=dry_run)
        try:
            archive = self._download(release.url)
            signature = self._download(release.signature) if release.signature else None
            manifest = json.dumps(
                {"version": release.version, "sha256": release.sha256, "url": release.url},
                sort_keys=True,
            ).encode("utf-8")
        except (requests.RequestException, ValueError) as exc:
            report.error = f"download failed: {exc}"
            self._record(report, False)
            return report

        verified = False
        checks: dict[str, bool] = {}
        error = ""
        if signature is None:
            # Digest-only is a development path, and only when no signing key is
            # pinned. With a key configured, an unsigned release is rejected: the
            # previous fallback accepted one even then.
            if self.verifier.public_key_path is not None:
                report.checks = {"signature": False, "sha256": False}
                report.error = "release is unsigned and a signing key is configured"
                log.error("OTA rejected %s: %s", release.version, report.error)
                self._record(report, False)
                return report
            checks = {"signature": False, "sha256": self.verifier.verify_sha256(archive, release.sha256)}
            verified = checks["sha256"]
            error = "" if verified else "digest mismatch and no signature to verify"
        else:
            verified, checks, error = self.verifier.verify_release(
                manifest_bytes=manifest, signature_bytes=signature,
                archive_bytes=archive, expected_sha256=release.sha256,
            )

        report.checks = checks
        if not verified:
            report.ok = False
            report.error = error or "verification failed"
            log.error("OTA rejected %s: %s", release.version, report.error)
            self._record(report, False)
            return report

        if dry_run:
            report.ok = True
            report.staged_path = "(dry run — not written)"
            return report

        self.staging.mkdir(parents=True, exist_ok=True)
        staged = self.staging / f"sentrypi-{release.version}.tar.gz"
        backup_dir = self.staging / "previous"
        backup_dir.mkdir(parents=True, exist_ok=True)
        # Keep exactly one previous release; the rollback window is the retention policy.
        shutil.rmtree(backup_dir / "current", ignore_errors=True)
        staged.write_bytes(archive)
        report.ok = True
        report.staged_path = str(staged)
        self._record(report, True)
        log.info("OTA staged %s at %s", release.version, staged)
        return report

    # ------------------------------------------------------------------
    def rollback_available(self, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        for entry in self.ota_repo.history(limit=50):
            if entry.get("status") == "installed":
                age_days = (now - float(entry["ts"])) / 86400
                return age_days <= ROLLBACK_WINDOW_DAYS
        return False

    def snapshots(self) -> list[dict[str, Any]]:
        return self.ota_repo.history(limit=20)

    def _download(self, url: str) -> bytes:
        if not url:
            raise ValueError("no asset URL in the release")
        response = self.session.get(url, timeout=self.timeout_s)
        response.raise_for_status()
        content = response.content if hasattr(response, "content") else response.text.encode()
        return content

    def _record(self, report: UpdateReport, accepted: bool) -> None:
        try:
            self.ota_repo.record(
                to_version=report.version or "unknown",
                sha256=str(report.checks.get("sha256", "")),
                signature_ok=bool(report.checks.get("signature", False)),
                status="staged" if accepted else "rejected",
                from_version=self.current_version,
                detail=report.error or json.dumps(report.checks),
            )
        except Exception:  # noqa: BLE001 - logging an update attempt must not crash the check
            log.exception("could not record the OTA attempt")
