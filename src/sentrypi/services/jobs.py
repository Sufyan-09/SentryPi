"""Background jobs started from the tick loop.

The tick runs every second and must never wait on the network: a blocklist download
can take 30 s on a bad link, and a vulnerability scan of a household takes minutes.
``BackgroundJob`` runs one such job at a time on a daemon thread. Asking it to start
while the previous run is still going does nothing, so a slow job is never stacked
on top of itself.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)


class OneAtATime:
    """The one place for active scans: manual, nightly and port scans never overlap.

    Two scans at once would send a device twice what either was allowed to, and a small
    appliance cannot spare the memory for two Nmap processes.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.holder: str | None = None
        #: What is probed now: (device id, address, whether the 02:00 scan does it).
        self.target: tuple[str, str, bool] | None = None

    def take(self, name: str, *, wait_s: float = 0) -> bool:
        taken = self._lock.acquire(timeout=wait_s) if wait_s > 0 else self._lock.acquire(blocking=False)
        if taken:
            self.holder = name
        return taken

    def give_back(self) -> None:
        self.holder = self.target = None
        self._lock.release()  # not bound to the thread that took it: a port scan ends in its own


class BackgroundJob:
    def __init__(self, name: str) -> None:
        self.name = name
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.runs = 0
        self.last_error: str | None = None

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    def start(self, fn: Callable[..., Any], *args: Any) -> bool:
        """Run ``fn(*args)`` in the background. False if a run is already going."""
        with self._lock:
            if self.running:
                log.info("job %s still running; not starting another", self.name)
                return False
            self._thread = threading.Thread(
                target=self._run, args=(fn, args), name=f"sentrypi-{self.name}", daemon=True
            )
            self._thread.start()
            return True

    def _run(self, fn: Callable[..., Any], args: tuple[Any, ...]) -> None:
        try:
            fn(*args)
            self.last_error = None
        except Exception as exc:  # noqa: BLE001 - a job must never kill the process
            self.last_error = f"{type(exc).__name__}: {exc}"
            log.exception("job %s failed", self.name)
        finally:
            self.runs += 1

    def join(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def report(self) -> dict[str, Any]:
        return {"running": self.running, "runs": self.runs, "last_error": self.last_error}
