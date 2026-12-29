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
from datetime import UTC, datetime, tzinfo


def resolve_timezone(name: str | None) -> tzinfo | None:
    """Turn an IANA zone name into a ``tzinfo``; ``None``/empty means system local time.

    ``"UTC"`` is special-cased so it works without the ``tzdata`` package (Windows has
    no system zone database for :mod:`zoneinfo`).
    """
    if not name:
        return None
    if name.upper() in {"UTC", "Z", "ETC/UTC"}:
        return UTC
    from zoneinfo import ZoneInfo

    return ZoneInfo(name)


def local_hour(ts: float, tz: tzinfo | None = None) -> int:
    """Hour of day for ``ts`` in ``tz`` (system local time when ``tz`` is ``None``).

    The time-boxed rules (SR-17/SR-21) and the 02:00 scan window depend on this. Making
    the zone explicit is what lets a scenario replay give the same answer on every
    machine; leaving it ``None`` keeps an appliance on its own local time.
    """
    return datetime.fromtimestamp(ts, tz=tz).hour


class Clock:
    """Real wall clock, optionally accelerated by ``time_scale``.

    Unaccelerated, it *is* the system clock, also when that is corrected (NTP after boot, a
    virtual machine that was suspended). The kernel stamps captured packets with the system
    clock, so a clock that kept its own count would place every packet in the past or the
    future after a correction, and the rules would not find them in their windows. The price
    is that ``now()`` can go back; ``Application`` handles that in ``_follow_clock``.
    """

    def __init__(
        self, time_scale: float = 1.0, epoch: float | None = None, *, tz: tzinfo | None = None
    ) -> None:
        if time_scale <= 0:
            raise ValueError("time_scale must be > 0")
        self.time_scale = float(time_scale)
        self._epoch = _time.time() if epoch is None else float(epoch)
        self._monotonic_origin = _time.monotonic()
        self._follows_system = epoch is None and self.time_scale == 1.0
        self.tz = tz

    def now(self) -> float:
        """Unix timestamp, scaled."""
        if self._follows_system:
            return _time.time()
        elapsed = _time.monotonic() - self._monotonic_origin
        return self._epoch + elapsed * self.time_scale

    def now_dt(self) -> datetime:
        return datetime.fromtimestamp(self.now(), tz=UTC)

    def local_hour(self) -> int:
        """Hour of day in local time — drives the time-boxed rules SR-17/SR-21."""
        return local_hour(self.now(), self.tz)

    def iso(self, ts: float | None = None) -> str:
        return datetime.fromtimestamp(self.now() if ts is None else ts, tz=UTC).isoformat()


class FrozenClock(Clock):
    """Deterministic clock for tests and replay: advances only when told to."""

    def __init__(self, start: float = 1_700_000_000.0, *, tz: tzinfo | None = None) -> None:
        super().__init__(time_scale=1.0, epoch=start, tz=tz)
        self._frozen = float(start)
        self.time_scale = 0.0  # neutralise parent drift; we override now() anyway

    def now(self) -> float:
        return self._frozen

    def advance(self, seconds: float) -> float:
        self._frozen += float(seconds)
        return self._frozen
