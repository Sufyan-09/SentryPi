"""Injectable clock (M01).

Two reasons this exists rather than calling ``time.time()`` everywhere:

* The 24 h / 48 h / 72 h grace policy and the 30-day retention window are pure
  time logic. Tests must be able to move time by three days instantly instead of
  sleeping (file 04: "never ``sleep`` in unit tests").
* ``SENTRYPI_TIME_SCALE`` compresses a week of hourly snapshots into minutes so
  the Isolation Forest can be demonstrated on a laptop (file 02 §11).
"""

from __future__ import annotations

import time as _time
from datetime import datetime, timezone


class Clock:
    """Real wall clock, optionally accelerated by ``time_scale``."""

    def __init__(self, time_scale: float = 1.0, epoch: float | None = None) -> None:
        if time_scale <= 0:
            raise ValueError("time_scale must be > 0")
        self.time_scale = float(time_scale)
        self._epoch = _time.time() if epoch is None else float(epoch)
        self._monotonic_origin = _time.monotonic()

    def now(self) -> float:
        """Unix timestamp, scaled."""
        elapsed = _time.monotonic() - self._monotonic_origin
        return self._epoch + elapsed * self.time_scale

    def now_dt(self) -> datetime:
        return datetime.fromtimestamp(self.now(), tz=timezone.utc)

    def local_hour(self) -> int:
        """Hour of day in local time — drives the time-boxed rules SR-17/SR-21."""
        return datetime.fromtimestamp(self.now()).hour

    def iso(self, ts: float | None = None) -> str:
        return datetime.fromtimestamp(self.now() if ts is None else ts, tz=timezone.utc).isoformat()


class FrozenClock(Clock):
    """Deterministic clock for tests and replay: advances only when told to."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        super().__init__(time_scale=1.0, epoch=start)
        self._frozen = float(start)
        self.time_scale = 0.0  # neutralise parent drift; we override now() anyway

    def now(self) -> float:
        return self._frozen

    def advance(self, seconds: float) -> float:
        self._frozen += float(seconds)
        return self._frozen
