"""Structural checks on built distributions (and the appliance source archive).

Verifies versions agree, the dashboard/migrations/entry point are packaged, and that no
secrets or runtime data were swept into an artifact.
"""

from __future__ import annotations

import argparse
import re
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[2]

WHEEL_REQUIRED = [
    "sentrypi/__init__.py",
    "sentrypi/app.py",
    "sentrypi/web/static/index.html",
    "sentrypi/web/static/app.js",
    "sentrypi/web/static/landing.html",
    "sentrypi/web/static/landing/scene.mjs",
    "sentrypi/web/static/vendor/three.module.min.mjs",
    "sentrypi/web/static/vendor/lenis.mjs",
    "sentrypi/web/static/fonts/Archivo-var.woff2",
    "sentrypi/web/static/icons.svg",
    "sentrypi/web/static/css/tokens.css",
    "sentrypi/storage/migrations/001_initial.sql",
]
SDIST_REQUIRED = ["pyproject.toml", "PKG-INFO", "src/sentrypi/__init__.py", "LICENSE"]
APPLIANCE_REQUIRED = [
    "pyproject.toml",
    "deploy/install.sh",
    "deploy/sentrypi_helper.py",
    "deploy/systemd/sentrypi.service",
    "deploy/systemd/sentrypi-helper.service",
    "deploy/nftables/sentrypi.nft",
    "config/static_rules.yaml",
    "src/sentrypi/__init__.py",
]
FORBIDDEN = re.compile(
    r"(^|/)\.env$|(^|/)\.env\.local$|\.(pem|key|db|db-wal|db-shm|sqlite3?)$"
    r"|(^|/)\.audit_keys/|(^|/)data/|(^|/)\.git/|(^|/)\.venv/"
)

errors: list[str] = []


def fail(msg: str) -> None:
    errors.append(msg)
    print(f"::error::{msg}")


def project_version() -> str:
    """The version from its single source, sentrypi.__version__ (pyproject is dynamic)."""
    with (ROOT / "pyproject.toml").open("rb") as fh:
        project = tomllib.load(fh)["project"]
    if "version" in project or "version" not in project.get("dynamic", []):
        fail("pyproject.toml must declare `dynamic = [\"version\"]` and no static version")
    init = (ROOT / "src" / "sentrypi" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', init, re.M)
    if not match:
        fail("sentrypi.__version__ is missing")
        return "0"
    version = match[1]
    if not re.fullmatch(r"\d+\.\d+\.\d+((a|b|rc)\d+)?", version):
        fail(f"sentrypi.__version__ {version!r} is not MAJOR.MINOR.PATCH[aN|bN|rcN]")
    return version


def check_members(label: str, names: list[str], required: list[str], strip_prefix: bool) -> None:
    rel = names
    if strip_prefix:
        rel = [str(PurePosixPath(*PurePosixPath(n).parts[1:])) for n in names if "/" in n]
    present = set(rel)
    for item in required:
        if item not in present:
            fail(f"{label}: missing {item}")
    for name in rel:
        if FORBIDDEN.search(name):
            fail(f"{label}: contains forbidden file {name}")


def check_wheel(path: Path, version: str) -> None:
    with zipfile.ZipFile(path) as zf:
        bad = zf.testzip()
        if bad:
            fail(f"{path.name}: corrupt member {bad}")
        names = zf.namelist()
        check_members(path.name, names, WHEEL_REQUIRED, strip_prefix=False)
        dist_info = f"sentrypi-{version}.dist-info"
        meta = zf.read(f"{dist_info}/METADATA").decode()
        if not re.search(rf"^Version: {re.escape(version)}\s*$", meta, re.M):
            fail(f"{path.name}: METADATA version does not match {version}")
        eps = zf.read(f"{dist_info}/entry_points.txt").decode()
        if not re.search(r"^sentrypi\s*=\s*sentrypi\.app:main\s*$", eps, re.M):
            fail(f"{path.name}: console script 'sentrypi = sentrypi.app:main' not declared")
    print(f"ok  {path.name} ({len(names)} members)")


def check_tar(path: Path, required: list[str]) -> None:
    with tarfile.open(path, "r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            if m.name.startswith("/") or ".." in PurePosixPath(m.name).parts:
                fail(f"{path.name}: unsafe member path {m.name}")
        names = [m.name for m in members if m.isfile()]
    check_members(path.name, names, required, strip_prefix=True)
    print(f"ok  {path.name} ({len(names)} files)")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("dist", type=Path)
    parser.add_argument("--appliance-archive", type=Path)
    args = parser.parse_args()

    version = project_version()
    wheels = sorted(args.dist.glob("sentrypi-*.whl"))
    sdists = sorted(args.dist.glob("sentrypi-*.tar.gz"))
    if [w.name for w in wheels] != [f"sentrypi-{version}-py3-none-any.whl"]:
        fail(f"expected exactly one wheel for {version}, found {[w.name for w in wheels]}")
    if [s.name for s in sdists] != [f"sentrypi-{version}.tar.gz"]:
        fail(f"expected exactly one sdist for {version}, found {[s.name for s in sdists]}")
    for wheel in wheels:
        check_wheel(wheel, version)
    for sdist in sdists:
        check_tar(sdist, SDIST_REQUIRED)
    if args.appliance_archive:
        check_tar(args.appliance_archive, APPLIANCE_REQUIRED)

    if errors:
        print(f"{len(errors)} distribution problem(s)")
        return 1
    print(f"distributions for sentrypi {version} are structurally valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
