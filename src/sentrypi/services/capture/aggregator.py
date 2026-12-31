"""M04 — capture aggregation (FR-11, FR-13).

Turns ``PacketMeta`` into the two things the rest of the system consumes:

* **Observations** — discrete evidence for the rules engine (a DNS query, a contact to
  port 23, a refused connection, an ARP identity conflict).
* **Metric accumulators** — the five per-device features that become a
  ``MetricSnapshot`` on each rollup, and the Isolation Forest's input.

Split deliberately: the rules engine wants events with identity (which port? which
name?), the model wants numbers. Deriving both from one pass keeps the cost of adding
a metric to one line instead of one module.

``EveTailer`` ingests Suricata's ``eve.json``. It tolerates a truncated final line,
which is what happens every time Suricata rotates the file — a tailer that crashes on
that is a tailer that silently stops detecting (REL-04).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import stat
import threading
import time
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from sentrypi.core.events import EV_METRICS_TICK, EventBus
from sentrypi.core.models import MetricSnapshot, Observation
from sentrypi.hal.interfaces import PacketMeta, is_local_address

log = logging.getLogger(__name__)

DNS_DPI_PORTS = {53, 5353}
CLEARTEXT_PORTS = {21, 23, 80, 8080}

#: SR-12 and SR-22 count distinct addresses per hour, so an address is reported once an hour.
CONTACT_WINDOW_S = 3600.0
#: The sender address of an ARP probe: the machine does not have an address yet.
NO_ADDRESS = str(ipaddress.IPv4Address(0))
#: SR-28 looks at UDP packets larger than this.
LARGE_UDP_BYTES = 1400
#: Quiet periods shorter than this are ordinary; SR-31 sets the real threshold.
MIN_SILENCE_S = 3600.0
#: After a quiet period, traffic is summed for this long to decide whether it "spiked".
BURST_WINDOW_S = 300.0
BURST_STEP_BYTES = 1_000_000
#: A connection attempt nobody answered, and an open connection nobody closed, are
#: forgotten after this long without a packet.
SYN_TIMEOUT_S = 60.0
IDLE_TIMEOUT_S = 600.0
#: Bound on tracked connections, so a SYN flood cannot exhaust the Pi's memory.
MAX_FLOWS = 50_000
#: The same bound for one device's UDP and ICMP conversations.
MAX_TALKS = 5_000

FlowKey = tuple[str | None, int | None, str | None, int | None]


@dataclass
class _Accumulator:
    bytes_out: float = 0.0
    bytes_in: float = 0.0
    distinct_contacts: set[str] = field(default_factory=set)
    dns_queries: float = 0.0
    connections: float = 0.0

    def reset(self) -> None:
        self.bytes_out = self.bytes_in = self.dns_queries = self.connections = 0.0
        self.distinct_contacts = set()


@dataclass(slots=True)
class _Flow:
    """One TCP connection, owned by the device that opened it."""

    device_id: str
    last: float
    is_open: bool = False


# SR-20: the former holder of an address being heard with it again within this time after the
# other machine's last claim means that both use it. Later, it can be a new lease.
CONTEST_WINDOW_S = 3600.0
# Frames the former holder had already sent when the other machine claimed its address.
HANDOVER_S = 2.0


@dataclass(slots=True)
class _Claim:
    """Who holds an IP address, by the ARP frames that named it."""

    mac: str
    since: float
    last: float
    #: The holder before, whose loss of the address has been reported, and its last claim.
    replaced: str | None = None
    replaced_last: float = 0.0
    #: Both machines have been seen using the address, and that has been reported.
    contested: bool = False


@dataclass(slots=True)
class _Resumption:
    """A device that started sending again after a quiet period."""

    started: float
    silence_s: float
    sent: float = 0.0
    steps: int = 0


class MetricAggregator:
    """Single pass from frames to observations plus rolling per-device counters."""

    def __init__(self, *, bus: EventBus | None = None, mac_to_device: Any = None) -> None:
        self.bus = bus
        self.mac_to_device = mac_to_device or (lambda mac: None)
        self._acc: dict[str, _Accumulator] = defaultdict(_Accumulator)
        self._last_rollup: dict[str, float] = {}
        self._claims: dict[str, _Claim] = {}
        self._counts: dict[str, int] = defaultdict(int)
        self._contacts: dict[str, dict[str, float]] = defaultdict(dict)
        # Outside conversations that have no handshake (UDP, ICMP): when each was last active.
        self._talks: dict[str, dict[tuple[str, str, int | None], float]] = defaultdict(dict)
        self._flows: dict[FlowKey, _Flow] = {}
        self._open: dict[str, int] = defaultdict(int)
        self._last_sent: dict[str, float] = {}
        self._resumed: dict[str, _Resumption] = {}

    # ------------------------------------------------------------------
    def ingest(self, meta: PacketMeta, *, device_id: str | None = None, now: float | None = None) -> list[Observation]:
        """Convert one frame, or one merged run of frames, into observations. Returns them (the caller fans out)."""
        ts = now if now is not None else meta.ts
        device_id = device_id or self.device_for(meta)
        if not device_id:
            device_id = f"mac:{meta.src_mac}"

        acc = self._acc[device_id]
        out: list[Observation] = []

        # -- ARP: identity conflicts are a L2 attack shape (SR-20)
        if meta.proto == "arp":
            # A probe asks whether an address is free and names 0.0.0.0 as its sender (RFC 5227),
            # so that it claims nothing. Every device sends the same one.
            if meta.src_ip and meta.src_mac and meta.src_ip != NO_ADDRESS:
                out.extend(self._claim(device_id, meta.src_ip, meta.src_mac, ts))
            return out
        out.extend(self._still_used(meta, ts))

        # -- DNS (SR-10, SR-11, SR-15)
        if meta.dns_name:
            acc.dns_queries += 1
            out.append(
                Observation(
                    kind="dns_query",
                    device_id=device_id,
                    ts=ts,
                    fields={"dns_name": meta.dns_name, "dport": meta.dport},
                )
            )
            # SR-10 is a threshold rule on the dns_queries metric, so the metric stream
            # needs a sample too — not just the discrete event.
            out.append(
                Observation(
                    kind="metric", device_id=device_id, ts=ts, metric="dns_queries", value=1.0
                )
            )

        # -- volume (SR-01, SR-02, SR-03, SR-17)
        if meta.is_outbound:
            out.extend(self._after_silence(device_id, meta, ts))
            if meta.proto == "icmp":  # SR-24
                out.append(
                    Observation(kind="metric", device_id=device_id, ts=ts, metric="icmp_packets",
                                value=float(meta.packets))
                )
            elif meta.proto == "udp" and meta.largest_packet > LARGE_UDP_BYTES:  # SR-28
                out.append(
                    Observation(kind="udp_large", device_id=device_id, ts=ts,
                                fields={"dst_ip": meta.dst_ip, "dport": meta.dport})
                )
            acc.bytes_out += meta.length
            out.append(
                Observation(kind="metric", device_id=device_id, ts=ts, metric="bytes_out", value=meta.length)
            )
            if meta.dst_ip and meta.dst_is_external:
                acc.distinct_contacts.add(meta.dst_ip)
                out.append(
                    Observation(
                        kind="external_contact",
                        device_id=device_id,
                        ts=ts,
                        fields={"dst_ip": meta.dst_ip, "dport": meta.dport},
                        count=meta.packets,
                    )
                )
                if meta.proto != "tcp" and self._is_new_talk(device_id, meta, ts):
                    out.append(self._external_connection(device_id, meta, ts))
                if self._is_new_contact(device_id, meta.dst_ip, ts):
                    # SR-12 and SR-22 count distinct contacts; the metric is a *new*
                    # contact, not every packet, or they would fire on packet volume.
                    out.append(
                        Observation(
                            kind="metric",
                            device_id=device_id,
                            ts=ts,
                            metric="distinct_contacts",
                            value=1.0,
                        )
                    )
        else:
            acc.bytes_in += meta.length
            out.append(
                Observation(kind="metric", device_id=device_id, ts=ts, metric="bytes_in", value=meta.length)
            )

        # -- connections and ports
        if meta.proto == "tcp":
            out.extend(self._track_tcp(device_id, meta, ts, acc))

        for obs in out:
            self._counts[obs.kind] += obs.count
        return out

    def _claim(self, device_id: str, ip: str, mac: str, ts: float) -> list[Observation]:
        """SR-20: conflicts that a machine naming ``ip`` as its own gives rise to.

        A conflict is held against the machine that claims an address *after* another one.
        Frames can be read out of order, so "after" goes by their time: a frame read late, in
        which the former holder names the address it still had then, is no new conflict.

        ``contested`` tells two machines using one address from an address that changed hands
        once, which is also what DHCP does: the former holder was heard with it again while
        the claim of the other was at most ``CONTEST_WINDOW_S`` old.
        """
        def conflict(blamed: str, earlier: str, later: str, at: float, contested: bool = False) -> Observation:
            return Observation(kind="arp_conflict", device_id=blamed, ts=at,
                               fields={"ip": ip, "mac_a": earlier, "mac_b": later, "contested": contested})

        held = self._claims.get(ip)
        if held is None:
            self._claims[ip] = _Claim(mac, ts, ts)
            return []
        if ts >= held.last:
            if mac == held.mac:
                held.last = ts
                return []
            back = mac == held.replaced and ts - held.last <= CONTEST_WINDOW_S
            self._claims[ip] = _Claim(mac, ts, ts, held.mac, held.last, back)
            return [conflict(device_id, held.mac, mac, ts, back)]
        holder = self.mac_to_device(held.mac) or f"mac:{held.mac}"
        if mac == held.mac:
            if held.replaced is None:
                held.since = min(held.since, ts)
            elif not held.contested and ts <= held.replaced_last and held.since - held.replaced_last <= CONTEST_WINDOW_S:
                # Read late: it had the address before the other one, and took it back.
                held.contested = True
                return [conflict(holder, held.replaced, held.mac, held.since, True)]
            return []
        if ts >= held.since:  # in between two claims of the holder: both took it from the other
            near = held.last - ts <= CONTEST_WINDOW_S
            found = [conflict(device_id, held.mac, mac, ts, near), conflict(holder, mac, held.mac, held.last, near)]
            held.since, held.replaced, held.replaced_last, held.contested = held.last, mac, ts, near
            return found
        if held.replaced is None:
            held.replaced, held.replaced_last = mac, ts
            return [conflict(holder, mac, held.mac, held.since)]
        if mac == held.replaced:
            held.replaced_last = max(held.replaced_last, ts)
            return []  # it had the address then, and its loss has been reported
        if ts >= held.replaced_last:  # a third machine, between the two
            return [conflict(device_id, held.replaced, mac, ts)]
        before = self.mac_to_device(held.replaced) or f"mac:{held.replaced}"
        return [conflict(before, mac, held.replaced, held.replaced_last)]

    def _still_used(self, meta: PacketMeta, ts: float) -> list[Observation]:
        """SR-20: the former holder still sends from an address that another machine claimed.

        A device that gave its address back stops using it, so this is not a new lease.
        """
        held = self._claims.get(meta.src_ip) if meta.src_ip else None
        if (
            held is None or held.contested or meta.src_mac != held.replaced
            or ts - held.since <= HANDOVER_S or ts - held.last > CONTEST_WINDOW_S
        ):
            return []
        held.contested = True
        return [Observation(
            kind="arp_conflict", device_id=self.mac_to_device(held.mac) or f"mac:{held.mac}", ts=ts,
            fields={"ip": meta.src_ip, "mac_a": meta.src_mac, "mac_b": held.mac, "contested": True},
        )]

    # ------------------------------------------------------------------
    def device_for(self, meta: PacketMeta) -> str | None:
        """The device a frame is about: its sender, or for inbound traffic its receiver.

        An inbound frame carries the router's MAC as its source. Looking that up first
        charged every device's downloads, probes and refusals to the router.
        """
        macs = (meta.src_mac, meta.dst_mac) if meta.is_outbound else (meta.dst_mac, meta.src_mac)
        return self.mac_to_device(macs[0]) or self.mac_to_device(macs[1])

    def _is_new_contact(self, device_id: str, address: str, ts: float) -> bool:
        """True at most once per address in any hour, whatever the rollup interval is."""
        reported = self._contacts[device_id]
        last = reported.get(address)
        if last is not None and ts - last <= CONTACT_WINDOW_S:
            return False
        reported[address] = ts
        return True

    def _is_new_talk(self, device_id: str, meta: PacketMeta, ts: float) -> bool:
        """First packet to this address, protocol and port, or the first after a long pause."""
        talks = self._talks[device_id]
        key = (str(meta.dst_ip), meta.proto, meta.dport)
        last = talks.get(key)
        if last is None and len(talks) >= MAX_TALKS:
            talks.clear()
        talks[key] = ts
        return last is None or ts - last > IDLE_TIMEOUT_S

    @staticmethod
    def _external_connection(device_id: str, meta: PacketMeta, ts: float) -> Observation:
        """SR-08: one per connection the device opened to the internet, however many packets."""
        return Observation(kind="external_connection", device_id=device_id, ts=ts,
                           fields={"dst_ip": meta.dst_ip, "dport": meta.dport, "proto": meta.proto})

    def _after_silence(self, device_id: str, meta: PacketMeta, ts: float) -> list[Observation]:
        """SR-31: report how much a device sends right after a quiet period."""
        last = self._last_sent.get(device_id)
        self._last_sent[device_id] = ts
        if last is not None and ts - last >= MIN_SILENCE_S:
            self._resumed[device_id] = _Resumption(started=ts, silence_s=ts - last)
        burst = self._resumed.get(device_id)
        if burst is None:
            return []
        if ts - burst.started > BURST_WINDOW_S:
            del self._resumed[device_id]
            return []
        burst.sent += meta.length
        steps = int(burst.sent // BURST_STEP_BYTES)
        if steps <= burst.steps:
            return []
        burst.steps = steps
        return [
            Observation(kind="traffic_resumed", device_id=device_id, ts=ts,
                        fields={"silence_s": burst.silence_s, "burst_bytes": burst.sent})
        ]

    def _track_tcp(
        self, device_id: str, meta: PacketMeta, ts: float, acc: _Accumulator
    ) -> list[Observation]:
        """Connection attempts, refusals and open connections.

        A refusal is a RST that *answers* an attempt. RSTs alone say little: browsers
        close healthy connections with them, and a scanned device sends one per probe.
        """
        key: FlowKey = (meta.src_ip, meta.sport, meta.dst_ip, meta.dport)
        if meta.opens_connection:
            if not meta.is_outbound:  # SR-13
                return [
                    Observation(kind="inbound_probe", device_id=device_id, ts=ts,
                                fields={"dport": meta.dport, "src_ip": meta.src_ip})
                ]
            known = self._flows.get(key) if meta.sport is not None else None
            if known is not None and not known.is_open and ts - known.last <= SYN_TIMEOUT_S:
                known.last = ts  # a retransmission, not another attempt
                return []
            if meta.sport is not None:
                self._forget(key)
                if len(self._flows) >= MAX_FLOWS:
                    self._forget(next(iter(self._flows)))
                self._flows[key] = _Flow(device_id, ts)
            acc.connections += 1
            opened = [self._external_connection(device_id, meta, ts)] if meta.dst_is_external else []
            return [
                *opened,
                Observation(
                    kind="port_contact",
                    device_id=device_id,
                    ts=ts,
                    fields={
                        "dport": meta.dport,
                        "dst_ip": meta.dst_ip,
                        "cleartext": meta.dport in CLEARTEXT_PORTS,
                        "external": meta.dst_is_external,
                        "lan": is_local_address(meta.dst_ip),
                    },
                ),
                Observation(kind="metric", device_id=device_id, ts=ts, metric="connections", value=1.0),
            ]

        answered: FlowKey = (meta.dst_ip, meta.dport, meta.src_ip, meta.sport)
        flow = self._flows.get(answered)
        if flow is None:
            flow = self._flows.get(key)
            if flow is not None:
                flow.last = ts
                if meta.has_flag("FIN") or meta.has_flag("RST"):
                    self._forget(key)
            return []

        flow.last = ts
        if meta.has_flag("RST"):
            refused = not flow.is_open
            self._forget(answered)
            if refused:  # SR-18
                return [
                    Observation(kind="connection_refused", device_id=flow.device_id, ts=ts,
                                fields={"dport": meta.sport, "dst_ip": meta.src_ip})
                ]
        elif meta.has_flag("FIN"):
            self._forget(answered)
        elif meta.has_flag("SYN") and not flow.is_open:  # SR-29
            flow.is_open = True
            self._open[flow.device_id] += 1
            return [
                Observation(kind="metric", device_id=flow.device_id, ts=ts, metric="open_connections",
                            value=float(self._open[flow.device_id]))
            ]
        return []

    def _forget(self, key: FlowKey) -> None:
        flow = self._flows.pop(key, None)
        if flow is not None and flow.is_open:
            self._open[flow.device_id] -= 1

    def prune(self, now: float) -> None:
        """Drop connections and contacts too old to matter. Called about once a minute."""
        stale = [
            key for key, flow in self._flows.items()
            if now - flow.last > (IDLE_TIMEOUT_S if flow.is_open else SYN_TIMEOUT_S)
        ]
        for key in stale:
            self._forget(key)
        for device_id, reported in list(self._contacts.items()):
            fresh = {ip: ts for ip, ts in reported.items() if now - ts <= CONTACT_WINDOW_S}
            if fresh:
                self._contacts[device_id] = fresh
            else:
                del self._contacts[device_id]
        for device_id, talks in list(self._talks.items()):
            live = {key: ts for key, ts in talks.items() if now - ts <= IDLE_TIMEOUT_S}
            if live:
                self._talks[device_id] = live
            else:
                del self._talks[device_id]

    # ------------------------------------------------------------------
    def rollup(self, device_id: str, now: float, *, window_s: int = 3600) -> MetricSnapshot | None:
        """Emit a snapshot and reset the counters. ``window_s`` is the sample interval."""
        acc = self._acc.get(device_id)
        if acc is None:
            return None
        last = self._last_rollup.get(device_id)
        if last is not None and (now - last) < window_s * 0.5:
            return None
        snapshot = MetricSnapshot(
            device_id=device_id,
            ts=now,
            bytes_out=acc.bytes_out,
            bytes_in=acc.bytes_in,
            distinct_contacts=float(len(acc.distinct_contacts)),
            dns_queries=acc.dns_queries,
            connections=acc.connections,
        )
        acc.reset()
        self._last_rollup[device_id] = now
        if self.bus is not None:
            self.bus.publish(EV_METRICS_TICK, snapshot.to_dict())
        return snapshot

    def rollup_all(self, now: float, *, window_s: int = 3600) -> list[MetricSnapshot]:
        return [s for dev in list(self._acc) if (s := self.rollup(dev, now, window_s=window_s)) is not None]

    def counters(self) -> dict[str, int]:
        return dict(self._counts)

    def reset(self) -> None:
        self._acc.clear()
        self._last_rollup.clear()
        self._claims.clear()
        self._counts.clear()
        self._contacts.clear()
        self._talks.clear()
        self._flows.clear()
        self._open.clear()
        self._last_sent.clear()
        self._resumed.clear()


class Checkpoints(Protocol):
    """Where a :class:`LineTailer` keeps its place (``SettingsRepo`` fits)."""

    def get(self, key: str, default: Any = None) -> Any: ...

    def set(self, key: str, value: Any) -> None: ...


def log_access(path: str | Path) -> str:
    """``readable``, ``missing``, ``denied`` or ``not a file``. Never raises.

    ``Path.exists`` raises for a folder that may not be searched on some Python versions, and
    says "missing" on others.
    """
    path = Path(path)
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return "not a file"
        with path.open("rb"):
            return "readable"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "denied"


def is_there(path: str | Path) -> bool:
    """Whether something of that name is there and may be looked at. Never raises."""
    try:
        return Path(path).exists()
    except OSError:
        return False


class LineTailer:
    """Follows a line-oriented log file written by another process.

    Only complete (newline-terminated) lines are returned; a partially written last line
    stays in the file for the next poll. Rotation is detected by a new inode, truncation
    by the file shrinking; either restarts reading at the top of the current file. The
    position is counted in bytes on a binary handle, so CRLF endings and invalid UTF-8
    cannot make it drift.

    Where reading starts:

    * With ``checkpoints`` and a saved place younger than ``max_resume_age_s``, it resumes
      exactly where it stopped, so lines written while SentryPi was stopped are read once
      and nothing is replayed. If the file was rotated meanwhile, the rest of the old file
      is read first (see below) and the new file from its top.
    * Otherwise ``from_start=False`` begins at the current end of the file (a missing file
      counts as empty), so a first start does not replay history; ``from_start=True``
      begins at the top.

    When the file is rotated by renaming it within its directory (Snort's
    ``alert_json.txt.<time>``, ``pihole.log.1``, AdGuard's ``querylog.json.1``), the
    renamed file is found by its inode and its unread tail is read before the new file,
    so lines written just before the rotation are not lost. A rotation that moves the
    file to another directory, or truncates it in place (``copytruncate``), can still lose
    the lines written after the last poll.
    """

    #: Most bytes read per poll, so a large backlog is consumed over several ticks.
    max_read = 4 * 1024 * 1024
    #: A saved place older than this is ignored, so a long-stopped appliance does not
    #: flood the operator with stale alerts when it comes back.
    max_resume_age_s = 24 * 3600

    def __init__(
        self,
        path: str | Path,
        *,
        from_start: bool = True,
        checkpoints: Checkpoints | None = None,
        checkpoint_key: str | None = None,
    ) -> None:
        self.path = Path(path)
        self._inode: int | None = None
        self._position = 0
        self._checkpoints = checkpoints
        self._key = checkpoint_key or f"tailer:{self.path}"
        self._saved: tuple[int | None, int] | None = None
        self.resumed = False
        #: Bytes after the last complete line at the last look.
        self.partial = 0
        # The file is there but may not be read yet: what it holds now is older than the start.
        self._skip_existing = False
        if self._resume():
            return
        if not from_start:
            try:
                found = self.path.stat()
            except FileNotFoundError:
                pass
            except OSError:
                self._skip_existing = True
            else:
                self._position, self._inode = found.st_size, found.st_ino

    @property
    def position(self) -> int:
        """Byte offset of the next unread line."""
        return self._position

    def unread(self) -> int:
        """Bytes in the current file that were not read yet, or 0 when that cannot be seen."""
        try:
            return max(0, self.path.stat().st_size - self._position)
        except OSError:
            return 0

    # ------------------------------------------------------------------ checkpoints
    def _resume(self) -> bool:
        if self._checkpoints is None:
            return False
        try:
            saved = self._checkpoints.get(self._key)
        except Exception:  # noqa: BLE001 - a broken store must not stop ingestion
            log.exception("cannot read the saved position of %s", self.path)
            return False
        if not isinstance(saved, dict):
            return False
        try:
            inode = int(saved["inode"]) if saved.get("inode") is not None else None
            position = int(saved["position"])
            saved_at = float(saved["saved_at"])
        except (KeyError, TypeError, ValueError):
            return False
        if position < 0 or not 0 <= time.time() - saved_at <= self.max_resume_age_s:
            return False
        self._inode, self._position = inode, position
        self._saved = (inode, position)
        self.resumed = True
        log.info("%s: resuming at byte %d from the saved position", self.path, position)
        return True

    def _save(self) -> None:
        if self._checkpoints is None or self._saved == (self._inode, self._position):
            return
        try:
            self._checkpoints.set(
                self._key,
                {"inode": self._inode, "position": self._position, "saved_at": time.time()},
            )
        except Exception:  # noqa: BLE001 - a broken store must not stop ingestion
            log.exception("cannot save the position of %s", self.path)
            return
        self._saved = (self._inode, self._position)

    # ------------------------------------------------------------------ reading
    def _rotated_tail(self, inode: int, position: int, device: int) -> tuple[list[str], int]:
        """Unread lines of the file that was rotated away, if it is still in the directory.

        The second value is where to go on in that file, or 0 when all of it was read.
        """
        try:
            candidates = list(self.path.parent.iterdir())
        except OSError as exc:
            log.warning("%s rotated, and what was not read of it cannot be found: %s", self.path, exc)
            return [], 0
        for candidate in candidates:
            if candidate.name == self.path.name:
                continue
            try:
                found = candidate.stat()
            except OSError:
                continue
            if found.st_ino != inode or found.st_dev != device or found.st_size <= position:
                continue
            try:
                with candidate.open("rb") as fh:
                    fh.seek(position)
                    data = fh.read(self.max_read)
            except OSError as exc:
                log.warning("%s rotated, and its last lines cannot be read: %s", self.path, exc)
                return [], 0
            rest = 0
            if position + len(data) < found.st_size and b"\n" in data:
                data = data[:data.rindex(b"\n") + 1]  # more than one poll reads at a time
                rest = position + len(data)
            log.info("%s rotated to %s; read its last %d bytes", self.path, candidate.name, len(data))
            # The rotated file is complete, so a final line without a newline is whole.
            return [
                raw.decode("utf-8", errors="replace").rstrip("\r")
                for raw in data.split(b"\n")
                if raw.strip()
            ], rest
        return [], 0

    def poll_lines(self) -> list[str]:
        """New complete lines (without their line ending), oldest first."""
        try:
            found = self.path.stat()
        except FileNotFoundError:
            self._skip_existing = False
            return []
        lines: list[str] = []
        self.partial = 0
        if self._skip_existing:
            self._inode, self._position, self._skip_existing = found.st_ino, found.st_size, False
        if self._inode is not None and found.st_ino != self._inode:
            lines, rest = self._rotated_tail(self._inode, self._position, found.st_dev)
            if rest:
                self._position = rest
                self._save()
                return lines
            log.info("%s rotated; restarting from the top", self.path)
            self._position = 0
        self._inode = found.st_ino
        if found.st_size < self._position:
            log.info("%s truncated; restarting from the top", self.path)
            self._position = 0
        if found.st_size == self._position:
            self._save()
            return lines

        try:
            with self.path.open("rb") as fh:
                fh.seek(self._position)
                data = fh.read(self.max_read)
        except OSError:
            if not lines:
                raise
            self._save()
            return lines  # the end of the old file; the new one is tried again next time
        end = data.rfind(b"\n")
        self.partial = len(data) - end - 1
        if end < 0:
            if len(data) >= self.max_read:
                # One line longer than max_read: no log writes that; skip past it.
                log.warning("%s: skipping an over-long line at byte %d", self.path, self._position)
                self._position += len(data)
            self._save()
            return lines  # only a partial line so far
        self._position += end + 1
        self._save()
        lines.extend(
            raw.decode("utf-8", errors="replace").rstrip("\r")
            for raw in data[:end].split(b"\n")
        )
        return lines


def parse_json(line: str) -> Any:
    """The JSON value of a log line, or None if it cannot be read.

    Not only ``JSONDecodeError`` means that: a number of thousands of digits and very deep
    nesting raise a plain ``ValueError`` and ``RecursionError``. The tailer's position is
    already saved, so letting one out would lose every other line read with it.
    """
    try:
        return json.loads(line)
    except (ValueError, RecursionError):
        return None


class JsonLineTailer(LineTailer):
    """Follows a JSON-lines log file (see :class:`LineTailer`).

    Malformed lines and non-object JSON are counted in ``malformed`` instead of raised.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        from_start: bool = True,
        checkpoints: Checkpoints | None = None,
        checkpoint_key: str | None = None,
    ) -> None:
        super().__init__(
            path, from_start=from_start, checkpoints=checkpoints, checkpoint_key=checkpoint_key
        )
        self.malformed = 0

    def poll(self) -> list[dict[str, Any]]:
        """Parsed records from new complete lines that :meth:`_keep` accepts."""
        events: list[dict[str, Any]] = []
        for line in self.poll_lines():
            line = line.strip()
            if not line:
                continue
            record = parse_json(line)
            if not isinstance(record, dict):
                self.malformed += 1
                log.debug("skipping malformed line in %s (%d so far)", self.path, self.malformed)
                continue
            if self._keep(record):
                events.append(record)
        return events

    def _keep(self, record: dict[str, Any]) -> bool:
        """Whether a parsed record is returned. Subclasses narrow this."""
        return True

    def stream(self, stop: threading.Event, interval: float = 0.5) -> Iterator[dict[str, Any]]:
        while not stop.is_set():
            yield from self.poll()
            time.sleep(interval)


class EveTailer(JsonLineTailer):
    """Follows Suricata's ``eve.json`` and yields parsed alert records (REL-04)."""

    def _keep(self, record: dict[str, Any]) -> bool:
        return record.get("event_type") == "alert"
