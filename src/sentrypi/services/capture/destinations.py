"""Where the network's traffic goes: per-destination byte counts for the map (12.1).

Only routable public addresses are kept, so a LAN address never reaches the map or
the GeoIP lookup. The table covers a rolling window (24 h by default) and is capped,
dropping the smallest destinations first, so a scan of the internet by a compromised
device cannot exhaust memory.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any

from sentrypi.hal.interfaces import PacketMeta, is_global_address


@dataclass
class Destination:
    ip: str
    bytes_out: int = 0
    bytes_in: int = 0
    packets: int = 0
    devices: set[str] = field(default_factory=set)
    first_seen: float = 0.0
    last_seen: float = 0.0

    @property
    def total_bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip, "bytes_out": self.bytes_out, "bytes_in": self.bytes_in,
            "bytes": self.total_bytes, "packets": self.packets,
            "devices": sorted(self.devices), "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class DestinationTracker:
    def __init__(self, *, window_s: float = 86400.0, max_entries: int = 5000) -> None:
        self.window_s = window_s
        self.max_entries = max_entries
        self._table: dict[str, Destination] = {}
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def observe(self, meta: PacketMeta, device_id: str | None) -> None:
        """Count one frame (or merged run) against its public peer, whichever direction it went."""
        if meta.is_outbound:
            peer, outbound = meta.dst_ip, True
        else:
            peer, outbound = meta.src_ip, False
        if not peer or not is_global_address(peer):
            return
        size = max(0, int(meta.length))
        with self._lock:
            entry = self._table.get(peer)
            if entry is None:
                entry = Destination(ip=peer, first_seen=meta.ts)
                self._table[peer] = entry
            if outbound:
                entry.bytes_out += size
            else:
                entry.bytes_in += size
            entry.packets += meta.packets
            if device_id:
                entry.devices.add(device_id)
            entry.last_seen = max(entry.last_seen, meta.ts)
            if len(self._table) > self.max_entries * 1.2:
                self._shrink()

    def prune(self, now: float) -> int:
        """Forget destinations not seen inside the window. Returns how many were dropped."""
        cutoff = now - self.window_s
        with self._lock:
            stale = [ip for ip, entry in self._table.items() if entry.last_seen < cutoff]
            for ip in stale:
                del self._table[ip]
            self._shrink()
            self._last_prune = now
        return len(stale)

    def _shrink(self) -> None:
        if len(self._table) <= self.max_entries:
            return
        keep = sorted(self._table.values(), key=lambda e: e.total_bytes, reverse=True)
        self._table = {e.ip: e for e in keep[: self.max_entries]}

    def snapshot(self) -> list[Destination]:
        with self._lock:
            return [
                Destination(
                    ip=e.ip, bytes_out=e.bytes_out, bytes_in=e.bytes_in, packets=e.packets,
                    devices=set(e.devices), first_seen=e.first_seen, last_seen=e.last_seen,
                )
                for e in self._table.values()
            ]

    def __len__(self) -> int:
        return len(self._table)
