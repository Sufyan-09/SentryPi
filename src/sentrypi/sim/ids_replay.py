"""Simulated IDS feed for mock hardware: real recorded Suricata alerts and Zeek logs, replayed.

On a laptop or in a demo there is no Suricata and no attack traffic, so the SOC view
would stay empty. This feed appends records to a Suricata ``eve.json`` now and then,
and the normal :class:`~sentrypi.services.suricata.adapter.SuricataAdapter` follows
that file exactly as it follows a real Suricata's. Everything after the file (parsing,
the pipeline, MITRE and category enrichment, notifications, the SOC view) is the
production code path.

The records come from ``config/suricata/sim/recorded_eve.jsonl``, written by running
the real Suricata on each signature's attack capture
(``scripts/record_suricata_alerts.py``). The feed changes only what a replay must:

* the time (``timestamp``, ``flow.start``) becomes the simulated clock's now, and each
  replay gets its own ``flow_id``;
* the recording's home addresses (192.168.1.20 and .30) become the addresses of
  devices SentryPi knows, so alerts land on real device rows;
* ``in_iface`` says ``simulated``, and the SOC sensor list says so too.

With ``zeek_recorded`` and ``zeek_dir`` it also replays Zeek's logs
(``config/zeek/sim/recorded_zeek.jsonl``, from ``scripts/record_zeek_traffic.py``): the
records Zeek wrote for each attack capture go out with that attack's alerts, on the same
addresses and times, and ordinary home traffic goes out every couple of minutes. The
normal :class:`~sentrypi.services.zeek.adapter.ZeekAdapter` follows those files, so an
alert's network evidence in the SOC works in a demo exactly as on the appliance.

It runs only when ``SENTRYPI_SIM_IDS`` is on, which is the default for the mock
hardware layer started from the command line and never possible with lab or real
hardware (see :func:`sentrypi.app.create_app`).
"""

from __future__ import annotations

import json
import logging
import random
from datetime import UTC, datetime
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


def eve_timestamp(ts: float) -> str:
    """Suricata's EVE layout: ``2026-12-20T17:00:01.250000+0000``."""
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


class SimulatedIdsFeed:
    """Appends recorded Suricata alerts to ``out`` at random intervals of simulated time.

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
        zeek_recorded: Path | None = None,
        zeek_dir: Path | None = None,
        background_interval_s: float = 120.0,
    ) -> None:
        self.records = load_recorded(recorded)
        # Zeek records by case: a signature id, or "normal" for ordinary home traffic.
        self.zeek_cases: dict[Any, list[dict[str, Any]]] = {}
        self.zeek_dir = zeek_dir if zeek_recorded is not None else None
        if zeek_recorded is not None and zeek_dir is not None:
            for entry in load_recorded(zeek_recorded):
                self.zeek_cases.setdefault(entry["case"], []).append(entry)
            zeek_dir.mkdir(parents=True, exist_ok=True)
            for name in {e["log"] for entries in self.zeek_cases.values() for e in entries}:
                (zeek_dir / name).touch(exist_ok=True)
        self.background_interval_s = background_interval_s
        self._next_background: float | None = None
        self.zeek_written = 0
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
        zeek: dict[str, list[tuple[float, str]]] = {}
        while now >= self._next:
            lines.extend(self._attack(self._next, zeek))
            self._next += self.rng.expovariate(1.0 / self.mean_interval_s)
        if "normal" in self.zeek_cases:
            if self._next_background is None:
                self._next_background = now
            while now >= self._next_background:
                self._zeek_case("normal", self._next_background, self._mapping(), zeek)
                self._next_background += self.background_interval_s
        if lines:
            self._rotate_if_large(self.out)
            with self.out.open("a", encoding="utf-8") as fh:
                fh.write("".join(line + "\n" for line in lines))
            self.written += len(lines)
        if zeek and self.zeek_dir is not None:
            for name, entries in zeek.items():
                path = self.zeek_dir / name
                self._rotate_if_large(path)
                with path.open("a", encoding="utf-8") as fh:
                    fh.write("".join(line + "\n" for _, line in sorted(entries)))
                self.zeek_written += len(entries)
        return len(lines)

    # ------------------------------------------------------------------ internals
    def _rotate_if_large(self, path: Path) -> None:
        """Keep the replay logs small, rotating them the way logrotate rotates real ones."""
        try:
            if path.stat().st_size > self.max_bytes:
                path.replace(path.with_name(path.name + ".1"))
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

    def _mapping(self) -> dict[str, str]:
        homes = self._home_addresses()
        if not homes:
            return {}
        first = self.rng.choice(homes)
        others = [h for h in homes if h != first] or [first]
        return {RECORDED_HOME[0]: first, RECORDED_HOME[1]: self.rng.choice(others)}

    def _attack(self, ts: float, zeek: dict[str, list[tuple[float, str]]]) -> list[str]:
        record = self.rng.choice(self.records)
        mapping = self._mapping()
        sid = int(record.get("alert", {}).get("signature_id") or 0)
        count = BURST_SIDS.get(sid, 1)
        flow_id = self.rng.randrange(10**14, 10**15)
        self._zeek_case(sid, ts, mapping, zeek)
        return [json.dumps(self._replay(record, ts + i * 0.4, mapping, flow_id + i), sort_keys=True)
                for i in range(count)]

    def _zeek_case(self, case: Any, ts: float, mapping: dict[str, str],
                   zeek: dict[str, list[tuple[float, str]]]) -> None:
        """Queue Zeek's records of one capture, moved to ``ts`` and the mapped addresses."""
        entries = self.zeek_cases.get(case)
        if not entries:
            return
        start = min(float(e["record"].get("ts") or 0) for e in entries)
        uids: dict[str, str] = {}
        for entry in entries:
            out = json.loads(json.dumps(entry["record"]))  # deep copy
            out["ts"] = round(ts + float(out.get("ts") or start) - start, 6)
            for key in ("id.orig_h", "id.resp_h"):
                if out.get(key) in mapping:
                    out[key] = mapping[out[key]]
            if out.get("uid"):
                # Records of one connection share a uid; a replay gets fresh ones.
                old = str(out["uid"])
                out["uid"] = uids.setdefault(old, "C" + "".join(
                    self.rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
                    for _ in range(17)))
            zeek.setdefault(entry["log"], []).append((out["ts"], json.dumps(out, sort_keys=True)))

    @staticmethod
    def _replay(record: dict[str, Any], ts: float, mapping: dict[str, str], flow_id: int) -> dict[str, Any]:
        out = json.loads(json.dumps(record))  # deep copy
        for holder in (out, out.get("flow") or {}):
            for key in ("src_ip", "dest_ip"):
                if holder.get(key) in mapping:
                    holder[key] = mapping[holder[key]]
        out["timestamp"] = eve_timestamp(ts)
        if isinstance(out.get("flow"), dict):
            out["flow"]["start"] = eve_timestamp(ts)
        out["flow_id"] = flow_id
        out["in_iface"] = "simulated"
        return out


SimulatedSnortFeed = SimulatedIdsFeed  # the first version replayed Snort's alert_json
