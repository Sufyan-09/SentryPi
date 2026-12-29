"""Live per-device traffic counters (M04): packets, bytes, protocols and ports since start.

Kept in memory, updated in the packet pass that already runs, and bounded per device, so
they cost a Raspberry Pi a few dictionary updates per record and no database write. The
15-minute snapshots in ``metric_snapshots`` remain the history; this is what is happening now.

A packet between two home devices counts for both: sent by one, received by the other.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from sentrypi.hal.interfaces import PacketMeta

MAX_DEVICES = 2000
#: Services listed per device. Later ones are counted together as "other".
MAX_SERVICES = 40
BUCKET_S = 5.0
RECENT_S = 60.0

ServiceKey = tuple[str, int | None, str]


@dataclass(slots=True)
class _Counter:
    packets_out: int = 0
    packets_in: int = 0
    bytes_out: int = 0
    bytes_in: int = 0
    last_sent_ts: float | None = None
    last_received_ts: float | None = None
    protocols: dict[str, int] = field(default_factory=dict)
    #: (protocol, port, role) -> [packets, bytes]
    services: dict[ServiceKey, list[int]] = field(default_factory=dict)
    recent: deque[list[float]] = field(default_factory=deque)  # [bucket start, packets, bytes]


def _service_port(meta: PacketMeta) -> tuple[int | None, bool]:
    """The port that names the service, and whether it is the receiver's.

    The lower port is the service: clients use high, short-lived ones.
    """
    if meta.sport is None or meta.dport is None:
        return None, True
    return (meta.dport, True) if meta.dport <= meta.sport else (meta.sport, False)


class DeviceTraffic:
    """Written by the tick thread, read by the API."""

    def __init__(self) -> None:
        self._devices: dict[str, _Counter] = {}
        self._lock = threading.Lock()
        self.records = 0
        self.packets = 0
        self.bytes = 0

    def observe(self, meta: PacketMeta, sender: str | None, receiver: str | None) -> None:
        port, at_receiver = _service_port(meta)
        with self._lock:
            self.records += 1
            self.packets += meta.packets
            self.bytes += meta.length
            for device_id, sent in ((sender, True), (receiver, False)):
                counter = self._counter(device_id)
                if counter is None:
                    continue
                if sent:
                    counter.packets_out += meta.packets
                    counter.bytes_out += meta.length
                    counter.last_sent_ts = max(counter.last_sent_ts or 0.0, meta.ts)
                else:
                    counter.packets_in += meta.packets
                    counter.bytes_in += meta.length
                    counter.last_received_ts = max(counter.last_received_ts or 0.0, meta.ts)
                counter.protocols[meta.proto] = counter.protocols.get(meta.proto, 0) + meta.packets
                if port is not None:
                    role = "client" if sent == at_receiver else "server"
                    self._count_service(counter, (meta.proto, port, role), meta)
                bucket = meta.ts - meta.ts % BUCKET_S
                if not counter.recent or counter.recent[-1][0] < bucket:
                    counter.recent.append([bucket, 0, 0])
                    while counter.recent[0][0] < bucket - RECENT_S:
                        counter.recent.popleft()
                counter.recent[-1][1] += meta.packets
                counter.recent[-1][2] += meta.length

    def _counter(self, device_id: str | None) -> _Counter | None:
        if device_id is None:
            return None
        counter = self._devices.get(device_id)
        if counter is None and len(self._devices) < MAX_DEVICES:
            counter = self._devices[device_id] = _Counter()
        return counter

    @staticmethod
    def _count_service(counter: _Counter, key: ServiceKey, meta: PacketMeta) -> None:
        entry = counter.services.get(key)
        if entry is None:
            if len(counter.services) >= MAX_SERVICES:
                key = ("other", None, "")
            entry = counter.services.setdefault(key, [0, 0])
        entry[0] += meta.packets
        entry[1] += meta.length

    def totals(self) -> dict[str, int]:
        with self._lock:
            return {"records": self.records, "packets": self.packets, "bytes": self.bytes,
                    "devices": len(self._devices)}

    def snapshot(self, now: float) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {device_id: self._view(c, now) for device_id, c in self._devices.items()}

    def device(self, device_id: str, now: float) -> dict[str, Any] | None:
        with self._lock:
            counter = self._devices.get(device_id)
            return None if counter is None else self._view(counter, now)

    @staticmethod
    def _view(counter: _Counter, now: float) -> dict[str, Any]:
        recent = [b for b in counter.recent if b[0] >= now - RECENT_S]
        services = sorted(counter.services.items(), key=lambda item: item[1][1], reverse=True)
        return {
            "packets_out": counter.packets_out, "packets_in": counter.packets_in,
            "bytes_out": counter.bytes_out, "bytes_in": counter.bytes_in,
            "last_sent_ts": counter.last_sent_ts, "last_received_ts": counter.last_received_ts,
            "last_minute": {"packets": int(sum(b[1] for b in recent)),
                            "bytes": int(sum(b[2] for b in recent))},
            "protocols": dict(counter.protocols),
            "services": [
                {"proto": proto, "port": port, "role": role, "packets": packets, "bytes": size}
                for (proto, port, role), (packets, size) in services
            ],
        }

    def forget_recent(self) -> None:
        """Empty the last-minute counters, after the clock went back. Totals stay."""
        with self._lock:
            for counter in self._devices.values():
                counter.recent.clear()

    def reset(self) -> None:
        with self._lock:
            self._devices.clear()
            self.records = self.packets = self.bytes = 0
