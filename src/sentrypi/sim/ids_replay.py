"""Simulated Snort feed for mock hardware: real recorded Snort 3 alerts, replayed.

On a laptop or in a demo there is no Snort and no attack traffic, so the SOC view
would stay empty. This feed appends lines to a Snort ``alert_json`` file now and then,
and the normal :class:`~sentrypi.services.snort.adapter.SnortAdapter` follows that
file exactly as it follows a real Snort's log. Everything after the file (parsing,
the pipeline, MITRE and category enrichment, notifications, the SOC view) is the
production code path.

The lines come from ``config/snort/sim/recorded_alerts.jsonl``, written by running
the real Snort on each rule's attack pcap (``scripts/record_snort_alerts.py``). The
feed changes only what a replay must change:

* the time (``seconds`` and ``timestamp``) becomes the simulated clock's now;
* the recording's home addresses (192.168.1.20 and .30) become the addresses of
  devices SentryPi knows, so alerts land on real device rows;
* ``iface`` says ``simulated``, and the SOC sensor list says so too.

It runs only when ``SENTRYPI_SIM_IDS`` is on, which is the default for the mock
hardware layer started from the command line and never possible with lab or real
hardware (see :func:`sentrypi.app.create_app`).
"""

from __future__ import annotations

import json
import logging
import random
import time
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

RECORDED_HOME = ("192.168.1.20", "192.168.1.30")
# Some attacks come in a burst of alerts (a scan, a brute force), most alone.
BURST_SIDS = {1000010: 3, 1000011: 3, 1000012: 4, 1000013: 4, 1000020: 5, 1000021: 3}


def load_recorded(path: Path) -> list[dict[str, Any]]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def snort_timestamp(ts: float) -> str:
    """Snort's own ``YY/MM/DD-HH:MM:SS.uuuuuu`` layout (local time, as Snort writes it)."""
    whole = int(ts)
    return time.strftime("%y/%m/%d-%H:%M:%S", time.localtime(whole)) + f".{int((ts - whole) * 1e6):06d}"


class SimulatedSnortFeed:
    """Appends recorded Snort alerts to ``out`` at random intervals of simulated time.

    ``mean_interval_s`` is the average simulated time between attacks; the first one
    comes after ``first_after_s`` so the dashboard has something to show quickly.
    """

    def __init__(
        self,
        recorded: Path,
        out: Path,
        devices: Any = None,
        *,
        seed: int | None = None,
        mean_interval_s: float = 600.0,
        first_after_s: float = 90.0,
        max_bytes: int = 2_000_000,
    ) -> None:
        self.records = load_recorded(recorded)
        self.out = out
        self.devices = devices
        self.mean_interval_s = mean_interval_s
        self.first_after_s = first_after_s
        self.max_bytes = max_bytes
        self.rng = random.Random(seed)
        self.written = 0
        self._next: float | None = None
        out.parent.mkdir(parents=True, exist_ok=True)
        out.touch(exist_ok=True)

    def tick(self, now: float) -> int:
        """Write any attack that is due by ``now``; returns the number of lines written."""
        if not self.records:
            return 0
        if self._next is None:
            self._next = now + self.first_after_s
        lines: list[str] = []
        while now >= self._next:
            lines.extend(self._attack(self._next))
            self._next += self.rng.expovariate(1.0 / self.mean_interval_s)
        if lines:
            self._rotate_if_large()
            with self.out.open("a", encoding="utf-8") as fh:
                fh.write("".join(line + "\n" for line in lines))
            self.written += len(lines)
        return len(lines)

    # ------------------------------------------------------------------ internals
    def _rotate_if_large(self) -> None:
        """Keep the replay log small, rotating it the way logrotate rotates Snort's."""
        try:
            if self.out.stat().st_size > self.max_bytes:
                self.out.replace(self.out.with_name(self.out.name + ".1"))
        except OSError:
            return

    def _home_addresses(self) -> list[str]:
        if self.devices is None:
            return []
        try:
            return [d.ip for d in self.devices.list(limit=200) if getattr(d, "ip", None)]
        except Exception:  # noqa: BLE001 - a busy database must not stop the tick
            log.debug("simulated IDS feed could not list devices", exc_info=True)
            return []

    def _attack(self, ts: float) -> list[str]:
        record = self.rng.choice(self.records)
        homes = self._home_addresses()
        mapping: dict[str, str] = {}
        if homes:
            first = self.rng.choice(homes)
            others = [h for h in homes if h != first] or [first]
            mapping = {RECORDED_HOME[0]: first, RECORDED_HOME[1]: self.rng.choice(others)}
        count = BURST_SIDS.get(int(record.get("sid") or 0), 1)
        return [json.dumps(self._replay(record, ts + i * 0.4, mapping), sort_keys=True) for i in range(count)]

    @staticmethod
    def _replay(record: dict[str, Any], ts: float, mapping: dict[str, str]) -> dict[str, Any]:
        out = dict(record)
        for addr_key, ap_key in (("src_addr", "src_ap"), ("dst_addr", "dst_ap")):
            addr = str(out.get(addr_key) or "")
            if addr in mapping:
                out[addr_key] = mapping[addr]
                ap = str(out.get(ap_key) or "")
                if ap.startswith(addr + ":"):
                    out[ap_key] = mapping[addr] + ap[len(addr):]
        out["seconds"] = int(ts)
        out["timestamp"] = snort_timestamp(ts)
        out["iface"] = "simulated"
        return out
