"""Stage 19B: one failing log reader must not take the others, or packet capture, with it.

The four adapters (Suricata, Snort, Zeek, the DNS filter) read logs that other programs write.
Those programs, their folders and their permissions change at any time. An :class:`Engine`
wraps one adapter: whatever it raises is noted and stays with it, and an adapter that could
not start is tried again once a minute, so no restart of SentryPi is needed.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)

RETRY_S = 60.0
#: Unread bytes that do not get less for this long: reading does not work.
STALLED_S = 60.0


class Engine:
    """One adapter, what is wanted of it, and what went wrong with it."""

    def __init__(self, name: str, adapter: Any, wanted: Callable[[], bool]) -> None:
        self.name, self.adapter = name, adapter
        #: Whether the owner switched it on. The adapter itself may call that "disabled" while
        #: its log is missing.
        self.wanted = wanted
        self.fault: str | None = None
        self._listen = False  # wanted now: there is consent
        self._started = False
        self._cut_off = False  # it did not stop when told to, so nothing it reads is used
        self._tried = 0.0
        self._behind_since: float | None = None
        self._position: Any = None

    def start(self, now: float) -> None:
        self._listen, self._cut_off = True, False
        self._try(now)

    def _try(self, now: float) -> None:
        self._tried = now
        try:
            self._started = bool(self.adapter.start())
            self.fault = None
        except Exception as exc:  # noqa: BLE001 - it stays with this engine
            self._started = False
            self._failed("could not start reading", exc)

    def stop(self) -> bool:
        """Stop reading. False when the adapter did not let go; it is not polled either way."""
        self._listen = self._started = False
        self._behind_since = None
        try:
            self.adapter.stop()
        except Exception as exc:  # noqa: BLE001 - the others must be stopped too
            self._failed("could not stop reading", exc)
            self._cut_off = True
            return False
        self._cut_off = False
        return True

    def poll(self, now: float) -> int:
        if self._cut_off:
            return 0
        if self._listen and not self._started and self.wanted() and abs(now - self._tried) >= RETRY_S:
            self._try(now)
        try:
            found = int(self.adapter.poll(now=now))
        except Exception as exc:  # noqa: BLE001 - it stays with this engine
            self._failed("could not read", exc)
            return 0
        if self._started:
            self.fault = None
        self._watch_backlog()
        return found

    def status(self) -> Any:
        try:
            return self.adapter.status()
        except Exception as exc:  # noqa: BLE001 - a status page must not fail because of it
            self._failed("could not look at", exc)
            return self.adapter.stats

    def _watch_backlog(self) -> None:
        tailers: list[Any] = getattr(self.adapter, "tailers", list)()
        behind = [tailer for tailer in tailers if tailer.unread() > tailer.partial]
        position = [tailer.position for tailer in tailers]
        if not behind:
            self._behind_since = None
        elif self._behind_since is None or position != self._position:
            self._behind_since = time.monotonic()
        self._position = position

    @property
    def stalled(self) -> bool:
        """There is something to read, and reading does not get any further."""
        return self._behind_since is not None and time.monotonic() - self._behind_since > STALLED_S

    def _failed(self, what: str, exc: Exception) -> None:
        text = f"{self.name}: SentryPi {what} its log: {exc}"
        if text != self.fault:  # once, not every second
            log.error(text, exc_info=exc)
        self.fault = text
        stats = getattr(self.adapter, "stats", None)
        if stats is not None:
            stats.errors += 1
            stats.last_error = text
