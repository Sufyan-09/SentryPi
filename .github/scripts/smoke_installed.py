"""Smoke-test a *non-editable* install of sentrypi.

Run with the interpreter of a clean venv that has the wheel installed, from a directory
outside the repository, so nothing can be imported from ``src/`` by accident.

The wheel does not ship ``config/`` (Settings defaults to a repo-relative path), so the
repository's config directory is passed in explicitly via SENTRYPI_CONFIG_DIR.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from importlib import metadata, resources
from pathlib import Path


def step(msg: str) -> None:
    print(f"==> {msg}", flush=True)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(url: str) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:  # noqa: S310 - loopback only
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config-dir", type=Path, required=True)
    parser.add_argument("--repo", type=Path, required=True)
    args = parser.parse_args()

    import sentrypi

    step(f"imported sentrypi {sentrypi.__version__} from {sentrypi.__file__}")
    if Path(sentrypi.__file__).resolve().is_relative_to(args.repo.resolve()):
        raise SystemExit("sentrypi was imported from the repository, not the installed wheel")

    step("console entry point resolves")
    eps = [ep for ep in metadata.entry_points(group="console_scripts") if ep.name == "sentrypi"]
    assert len(eps) == 1 and eps[0].value == "sentrypi.app:main", eps
    from sentrypi.app import main as app_main

    assert eps[0].load() is app_main

    step("packaged dashboard and migrations are present")
    pkg = resources.files("sentrypi")
    for rel in ("web/static/index.html", "web/static/app.js", "web/static/landing.html", "storage/migrations/001_initial.sql"):
        assert pkg.joinpath(rel).is_file(), rel

    bindir = Path(sys.executable).parent
    exe = shutil.which("sentrypi", path=str(bindir))
    assert exe, f"sentrypi console script not found in {bindir}"

    # Windows can hold the SQLite -shm file briefly after the server exits.
    with tempfile.TemporaryDirectory(prefix="sentrypi-smoke-", ignore_cleanup_errors=True) as tmp:
        env = {
            **os.environ,
            "SENTRYPI_CONFIG_DIR": str(args.config_dir.resolve()),
            "SENTRYPI_DATA_DIR": tmp,
            "SENTRYPI_DB_PATH": str(Path(tmp) / "sentrypi.db"),
            "SENTRYPI_ENV": "dev",
            "SENTRYPI_HAL": "mock",
            "SENTRYPI_CACHE_BACKEND": "memory",
            "SENTRYPI_LLM_MODE": "template",
            "PYTHONIOENCODING": "utf-8",
        }

        step("sentrypi --help")
        out = subprocess.run([exe, "--help"], env=env, capture_output=True, text=True, check=True)
        assert "SentryPi appliance server" in out.stdout, out.stdout

        step("python -m sentrypi.settings (configuration validates)")
        subprocess.run([sys.executable, "-m", "sentrypi.settings"], env=env, cwd=tmp, check=True)

        step("python -m sentrypi.sim.runner bulb_exfil (headless detection)")
        out = subprocess.run(
            [sys.executable, "-m", "sentrypi.sim.runner", "bulb_exfil"],
            env=env,
            cwd=tmp,
            capture_output=True,
            text=True,
            check=True,
        )
        result = json.loads(out.stdout)
        print(json.dumps(result)[:400])
        assert "SR-01" in json.dumps(result), "bulb_exfil must raise SR-01"

        port = free_port()
        step(f"start the server on 127.0.0.1:{port} and probe it")
        log_path = Path(tmp) / "server.log"
        with log_path.open("w", encoding="utf-8") as log:
            # Not via the console-script launcher: on Windows it spawns a child process
            # that terminate() would orphan. The launcher itself is covered by --help above.
            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "sentrypi.app",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--password",
                    f"Smoke-{secrets.token_urlsafe(12)}!",
                ],
                env=env,
                cwd=tmp,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                deadline = time.time() + 60
                status, body = 0, b""
                while time.time() < deadline:
                    if proc.poll() is not None:
                        break
                    try:
                        status, body = get(f"http://127.0.0.1:{port}/api/v1/health")
                        if status == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.5)
                if status != 200:
                    print(log_path.read_text(encoding="utf-8")[-4000:])
                    raise SystemExit(f"server never became healthy (last status {status})")
                health = json.loads(body)
                assert health.get("status") == "ok", health
                print(f"health: {health}")

                status, body = get(f"http://127.0.0.1:{port}/")
                assert status == 200 and b"<html" in body.lower(), status

                status, _ = get(f"http://127.0.0.1:{port}/api/v1/devices")
                assert status == 401, f"unauthenticated /devices returned {status}, expected 401"
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()

    step("installed-package smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
