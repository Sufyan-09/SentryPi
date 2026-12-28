"""Live capture on the bridge (M04): kernel ring buffer in, ``PacketMeta`` out.

Three things let this keep up with a busy home network on a Pi:

* **The kernel queues packets, not Python.** Frames land in a shared ring
  (``PACKET_RX_RING``, version 3) and are read a block at a time. One system call per
  packet would hand the interpreter lock to the rules thread each time and wait to get
  it back.
* **Only the headers are decoded**, with ``struct``. Scapy builds an object tree per
  packet, which alone costs more than the time between two packets.
* **Packets of one conversation are merged.** A download is thousands of packets that
  tell the rules the same thing, so they become one ``PacketMeta`` per second carrying
  the packet count and total bytes. Packets the rules look at one by one are never
  merged: TCP connection setup and teardown, DNS and ARP.

Payloads never leave this module (NFR-02). The exception is what a device broadcasts about
itself: ``identity`` reads host names, service types and vendor strings out of DHCP, mDNS
and SSDP. Nothing on the wire is trusted: a malformed frame is counted and skipped.

**Every frame that arrives is accounted for.** Only IPv4 and ARP are analysed. Anything else,
IPv6 above all, is counted as unsupported: a counter that left it out would show a network
as fully covered while half of its traffic went by unread. In packets::

    received    = dropped_kernel + packets
    packets     = malformed + unsupported + dropped_queue + analysed + waiting for the tick
    unsupported = unsupported_ipv6 + unsupported_other
"""

from __future__ import annotations

import contextlib
import ctypes
import logging
import mmap
import select
import socket
import struct
import threading
import time
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path
from typing import Any, NamedTuple

from sentrypi.hal.errors import HalUnavailable
from sentrypi.hal.interfaces import (
    PacketMeta,
    ServiceAnnouncement,
    is_local_address,
    tcp_flag_names,
)
from sentrypi.hal.real.identity import IDENTITY_PORTS, read_identity

log = logging.getLogger(__name__)

# <linux/if_packet.h> and <asm/socket.h>; Python's socket module does not export these.
_SOL_PACKET = 263
_PACKET_ADD_MEMBERSHIP, _PACKET_RX_RING, _PACKET_STATISTICS, _PACKET_VERSION = 1, 5, 6, 10
_PACKET_MR_PROMISC = 1
_TPACKET_V3 = 2
_SO_ATTACH_FILTER = 26
_ETH_P_ALL = 0x0003
_TP_STATUS_KERNEL, _TP_STATUS_USER = 0, 1

BLOCK_SIZE = 1 << 19
BLOCK_COUNT = 64  # 32 MB: several seconds of heavy traffic while the CPU is elsewhere
_FRAME_SIZE = 2048
#: A part-filled block is handed over after this long, so a quiet network is not delayed.
BLOCK_TIMEOUT_MS = 60
#: Bytes kept per frame: all headers plus the longest possible DNS name.
SNAPLEN = 400
#: DHCP, mDNS and SSDP are read in full: they are rare, and names sit anywhere in them.
IDENTITY_SNAPLEN = 1600
#: Frames that are only counted: the addresses and the EtherType are enough.
COUNT_SNAPLEN = 64
#: Pairs of addresses counted per tick for unsupported frames. Later ones only add to the totals.
MAX_PAIRS = 4096

#: Self-descriptions waiting for the tick. Devices repeat them, so a full queue drops the newest.
MAX_IDENTITIES = 1000

#: An interface that delivers nothing for this long is reported as quiet, not as healthy.
QUIET_AFTER_S = 60.0

#: Packets of one conversation are merged for at most this long.
MERGE_S = 1.0
#: How often a missing or failed interface is tried again.
RETRY_S = 2.0

# tpacket_block_desc: status, packets, offset of the first packet, bytes used.
_BLOCK = struct.Struct("=8xIIII")
_STATUS_OFFSET = 8
# tpacket3_hdr: next offset, seconds, nanoseconds, captured length, wire length, status, mac offset.
_PACKET = struct.Struct("=IIIIIIH")
_PORTS = struct.Struct("!HH")

_IPV4, _ARP, _VLAN, _QINQ, _IPV6 = 0x0800, 0x0806, 0x8100, 0x88A8, 0x86DD
_ICMP, _TCP, _UDP = 1, 6, 17
_FIN_SYN_RST = 0x07
_DNS_PORTS = frozenset({53, 5353})
_FLAG_LETTERS = "FSRPAUEC"  # bit 0 upwards

# One conversation in the current second: first timestamp, packets, bytes, largest frame,
# then the fields its packets share.
_Record = list[Any]


@lru_cache(maxsize=4096)
def _mac(raw: bytes) -> str:
    # Upper case, as ``normalise_mac`` stores it: devices are looked up by this text.
    return raw.hex(":").upper()


@lru_cache(maxsize=65536)
def _ip(raw: bytes) -> tuple[str, bool]:
    text = socket.inet_ntoa(raw)
    return text, is_local_address(text)


@lru_cache(maxsize=256)
def _flags(bits: int) -> str:
    return tcp_flag_names("".join(c for i, c in enumerate(_FLAG_LETTERS) if bits >> i & 1))


def _dns_name(data: bytes) -> str | None:
    """The first question's name, or None if there is none or it is malformed."""
    if len(data) < 12 or data[4:6] == b"\0\0":
        return None
    labels: list[bytes] = []
    at = 12
    while at < len(data):
        size = data[at]
        if size == 0:
            return b".".join(labels).decode("utf-8", "replace") or None
        if size > 63 or at - 12 > 255:
            return None
        labels.append(data[at + 1 : at + 1 + size])
        at += 1 + size
    return None


class UnsupportedFrames(NamedTuple):
    """Frames from one address to another that were counted and not read."""

    src_mac: str
    dst_mac: str
    frames: int
    ts: float  # of the last one
    is_ipv6: bool


class PacketMerger:
    """Decodes frames and merges each conversation's packets. Bounded, thread-safe."""

    def __init__(self, max_records: int = 50_000) -> None:
        self.max_records = max_records
        self.packets = 0
        self.dropped = 0
        self.malformed = 0
        self.unsupported_ipv6 = 0
        self.unsupported_ipv6_bytes = 0
        self.unsupported_other = 0
        #: Destination and source address, IPv6 or not -> [frames, last timestamp].
        self._unsupported: dict[tuple[bytes, bool], list[float]] = {}
        self.last_packet_ts: float | None = None
        self._identities: list[ServiceAnnouncement] = []
        self._records: list[_Record] = []
        self._open: dict[bytes, _Record] = {}
        self._lock = threading.Lock()

    def add_block(self, block: bytes) -> None:
        """Decode one ring block (a copy, so the kernel already has the original back)."""
        _status, count, at, _used = _BLOCK.unpack_from(block)
        unpack, open_records = _PACKET.unpack_from, self._open
        with self._lock:
            self.packets += count
            ts = 0.0
            for _ in range(count):
                following, sec, nsec, captured, length, _state, mac = unpack(block, at)
                start = at + mac
                at += following
                ts = sec + nsec * 1e-9
                # Nearly every packet belongs to a conversation already open: untagged
                # IPv4 without options or fragments, TCP data or UDP. Anything else
                # misses here and is decoded in full.
                if captured >= 48 and block[start + 12 : start + 15] == b"\x08\x00\x45":
                    record = open_records.get(
                        block[start : start + 12] + block[start + 23 : start + 24]
                        + block[start + 26 : start + 38]
                    )
                    if (
                        record is not None
                        and ts - record[0] < MERGE_S
                        and not (block[start + 23] == _TCP and block[start + 47] & _FIN_SYN_RST)
                        and not block[start + 20] & 0x3F
                        and not block[start + 21]
                    ):
                        record[1] += 1
                        record[2] += length
                        if length > record[3]:
                            record[3] = length
                        continue
                elif captured >= 14 and block[start + 12 : start + 14] == b"\x86\xdd":
                    # A dual-stack home streams over IPv6, so this has to be cheap as well.
                    self._count_unsupported(block[start : start + 12], ts, length, True)
                    continue
                self._add(block[start : start + captured], ts, length)
            if count:
                self.last_packet_ts = ts

    def add_frame(self, frame: bytes, ts: float, length: int | None = None) -> None:
        with self._lock:
            self.packets += 1
            self.last_packet_ts = ts
            self._add(frame, ts, len(frame) if length is None else length)

    def _add(self, frame: bytes, ts: float, length: int) -> None:
        try:
            decoded = self._decode(frame)
        except (IndexError, struct.error, OSError):
            self.malformed += 1
            return
        if isinstance(decoded, int):
            self._count_unsupported(frame[:12], ts, length, decoded == _IPV6)
            return
        key, shared = decoded
        if shared[4] in ("udp", "dns") and (shared[5] in IDENTITY_PORTS or shared[6] in IDENTITY_PORTS):
            self._identify(frame, shared)
        if key is not None:
            record = self._open.get(key)
            if record is not None and ts - record[0] < MERGE_S:
                record[1] += 1
                record[2] += length
                record[3] = max(record[3], length)
                return
        if len(self._records) >= self.max_records:
            self.dropped += 1
            return
        record = [ts, 1, length, length, shared]
        self._records.append(record)
        if key is not None:
            self._open[key] = record

    def _count_unsupported(self, macs: bytes, ts: float, length: int, is_ipv6: bool) -> None:
        if is_ipv6:
            self.unsupported_ipv6 += 1
            self.unsupported_ipv6_bytes += length
        else:
            self.unsupported_other += 1
        key = (macs, is_ipv6)
        entry = self._unsupported.get(key)
        if entry is not None:
            entry[0] += 1
            entry[1] = ts
        elif len(self._unsupported) < MAX_PAIRS:
            self._unsupported[key] = [1, ts]

    @property
    def unsupported(self) -> int:
        return self.unsupported_ipv6 + self.unsupported_other

    def drain_unsupported(self) -> list[UnsupportedFrames]:
        """Who sent unsupported frames to whom since the last call."""
        with self._lock:
            taken, self._unsupported = self._unsupported, {}
        return [
            UnsupportedFrames(_mac(macs[6:]), _mac(macs[:6]), int(frames), ts, is_ipv6)
            for (macs, is_ipv6), (frames, ts) in taken.items()
        ]

    @staticmethod
    def _decode(frame: bytes) -> tuple[bytes | None, tuple[Any, ...]] | int:
        """(merge key or None, shared fields), or the EtherType of a frame SentryPi does not read."""
        macs = frame[:12]
        at = 12
        kind = int.from_bytes(frame[at : at + 2], "big")
        while kind in (_VLAN, _QINQ):
            at += 4
            kind = int.from_bytes(frame[at : at + 2], "big")
        at += 2
        if len(frame) < at:
            raise IndexError("no EtherType")
        dst_mac, src_mac = _mac(macs[:6]), _mac(macs[6:])

        if kind == _ARP:
            if frame[at : at + 6] != b"\0\x01\x08\0\x06\x04":
                return kind  # not IPv4 over Ethernet
            src, src_local = _ip(frame[at + 14 : at + 18])
            dst, dst_local = _ip(frame[at + 24 : at + 28])
            return None, (src_mac, dst_mac, src, dst, "arp", None, None, src_local or not dst_local, "", None)
        if kind != _IPV4:
            return kind

        header = (frame[at] & 0x0F) * 4
        if frame[at] >> 4 != 4 or header < 20:
            raise IndexError("bad IPv4 header")
        protocol = frame[at + 9]
        src, src_local = _ip(frame[at + 12 : at + 16])
        dst, dst_local = _ip(frame[at + 16 : at + 20])
        # Direction is a property of the addresses, not an assumption: a frame from the
        # LAN to the internet is outbound, one from the internet to the LAN is inbound.
        outbound = src_local or not dst_local
        key: bytes | None = macs + frame[at + 9 : at + 10] + frame[at + 12 : at + 20]
        later_fragment = bool(frame[at + 6] & 0x1F or frame[at + 7])
        body = at + header

        proto, flags = "ip", ""
        sport = dport = name = None
        if later_fragment:
            pass  # only the first fragment carries the ports
        elif protocol == _ICMP:
            proto = "icmp"
        elif protocol in (_TCP, _UDP):
            sport, dport = _PORTS.unpack_from(frame, body)
            assert key is not None
            key += frame[body : body + 4]
            dns = sport in _DNS_PORTS or dport in _DNS_PORTS
            if protocol == _TCP:
                proto = "tcp"
                bits = frame[body + 13]
                flags = _flags(bits)
                if bits & _FIN_SYN_RST:
                    key = None
                if dns:  # DNS over TCP has a two-byte length first
                    name = _dns_name(frame[body + (frame[body + 12] >> 4) * 4 + 2 :])
            else:
                proto = "udp"
                if dns:
                    name = _dns_name(frame[body + 8 :])
            if name:
                proto, key = "dns", None
            elif dns or (protocol == _UDP and (sport in IDENTITY_PORTS or dport in IDENTITY_PORTS)):
                key = None
        return key, (src_mac, dst_mac, src, dst, proto, sport, dport, outbound, flags, name)

    def drain(self, max_records: int) -> list[PacketMeta]:
        """Take up to ``max_records``, oldest first; the rest stays queued."""
        if max_records <= 0:
            return []
        with self._lock:
            taken = self._records[:max_records]
            self._records = self._records[max_records:]
            # A record that was handed over must not grow any more.
            self._open.clear()
        return [
            PacketMeta(
                ts=ts, src_mac=f[0], dst_mac=f[1], src_ip=f[2], dst_ip=f[3], proto=f[4],
                sport=f[5], dport=f[6], length=total, is_outbound=f[7], flags=f[8],
                dns_name=f[9], packets=packets, largest=largest,
            )
            for ts, packets, total, largest, f in taken
        ]

    def _identify(self, frame: bytes, shared: tuple[Any, ...]) -> None:
        if len(self._identities) >= MAX_IDENTITIES:
            return
        try:
            found = read_identity(frame, src_mac=shared[0], src_ip=shared[2],
                                  sport=shared[5], dport=shared[6])
        except (IndexError, struct.error, ValueError):
            return  # the packet itself was fine and is counted; only its contents are not
        self._identities.extend(found)

    def drain_identities(self) -> list[ServiceAnnouncement]:
        with self._lock:
            taken, self._identities = self._identities, []
        return taken

    def __len__(self) -> int:
        return len(self._records)


def _socket_filter() -> tuple[bytes, Any]:
    """Classic BPF: how much of each frame is copied. No frame is left out, so all are counted.

    The first ``SNAPLEN`` bytes of IPv4, ARP and VLAN frames, untagged UDP on an identity
    port in full, and only ``COUNT_SNAPLEN`` bytes of anything else. Jumps are relative to
    the next instruction: "short", "full" and "count" are the last three.
    """
    ports = sorted(IDENTITY_PORTS)
    n = len(ports)
    code = [
        (0x28, 0, 0, 12),                 # EtherType
        (0x15, 4, 0, _IPV4),              # IPv4: look at the ports
        (0x15, 2, 0, _ARP),
        (0x15, 1, 0, _VLAN),
        (0x15, 0, 10 + 2 * n, _QINQ),     # anything else: count
        (0x05, 0, 0, 7 + 2 * n),          # accept, short
        (0x30, 0, 0, 23),                 # IPv4 protocol
        (0x15, 0, 5 + 2 * n, _UDP),       # not UDP: short
        (0x28, 0, 0, 20),                 # fragment offset
        (0x45, 3 + 2 * n, 0, 0x1FFF),     # a later fragment has no ports: short
        (0xB1, 0, 0, 14),                 # X = IPv4 header length
        (0x48, 0, 0, 14),                 # source port
    ]
    code += [(0x15, 2 * n + 1 - i, 0, port) for i, port in enumerate(ports)]
    code += [(0x48, 0, 0, 16)]            # destination port
    code += [(0x15, n - i, 0, port) for i, port in enumerate(ports)]
    code += [(0x06, 0, 0, SNAPLEN), (0x06, 0, 0, IDENTITY_SNAPLEN), (0x06, 0, 0, COUNT_SNAPLEN)]
    program = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *op) for op in code))
    # The buffer is returned too: the kernel reads it through the pointer.
    return struct.pack("@HP", len(code), ctypes.addressof(program)), program


class _Ring:
    """An open capture socket and its memory-mapped ring."""

    def __init__(self, interface: str) -> None:
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
        self._map: mmap.mmap | None = None
        self._next = 0
        try:
            index = socket.if_nametoindex(interface)
            self._sock.setsockopt(_SOL_PACKET, _PACKET_VERSION, _TPACKET_V3)
            size = BLOCK_SIZE * BLOCK_COUNT
            self._sock.setsockopt(
                _SOL_PACKET, _PACKET_RX_RING,
                struct.pack("=7I", BLOCK_SIZE, BLOCK_COUNT, _FRAME_SIZE, size // _FRAME_SIZE,
                            BLOCK_TIMEOUT_MS, 0, 0),
            )
            program, _keep = _socket_filter()
            self._sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, program)
            # Without promiscuous mode a bridge does not show the frames it only forwards.
            self._sock.setsockopt(
                _SOL_PACKET, _PACKET_ADD_MEMBERSHIP,
                struct.pack("=iHH8x", index, _PACKET_MR_PROMISC, 0),
            )
            self._map = mmap.mmap(self._sock.fileno(), size)
            self._sock.bind((interface, _ETH_P_ALL))
        except BaseException:
            self.close()
            raise
        self._poll = select.poll()
        self._poll.register(self._sock, select.POLLIN | select.POLLERR)

    def read_block(self, timeout_s: float) -> bytes | None:
        """The next full block, or None after ``timeout_s``. Raises OSError if the interface failed."""
        assert self._map is not None
        start = self._next * BLOCK_SIZE
        if not _BLOCK.unpack_from(self._map, start)[0] & _TP_STATUS_USER:
            if any(event & select.POLLERR for _fd, event in self._poll.poll(timeout_s * 1000)):
                code = self._sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                raise OSError(code, "capture interface failed")
            if not _BLOCK.unpack_from(self._map, start)[0] & _TP_STATUS_USER:
                return None
        used = _BLOCK.unpack_from(self._map, start)[3]
        block = self._map[start : start + used]
        struct.pack_into("=I", self._map, start + _STATUS_OFFSET, _TP_STATUS_KERNEL)
        self._next = (self._next + 1) % BLOCK_COUNT
        return block

    def new_counts(self) -> tuple[int, int]:
        """Packets that arrived, and how many of them the kernel had no room for, since the last call."""
        packets, drops, _freezes = struct.unpack(
            "=3I", self._sock.getsockopt(_SOL_PACKET, _PACKET_STATISTICS, 12)
        )
        return int(packets), int(drops)  # the kernel's packet count includes the drops

    def close(self) -> None:
        if self._map is not None:
            self._map.close()
        self._sock.close()


class BridgeCapture:
    """The ``PacketSource`` of the appliance: everything crossing the bridge.

    The bridge may not exist yet when SentryPi starts, and is recreated when the operator
    reconfigures it, so the capture thread keeps retrying instead of failing once.
    """

    def __init__(self, interface: str = "br0", max_records: int = 50_000) -> None:
        self.interface = interface
        self.merger = PacketMerger(max_records)
        self.error: str | None = None
        self.last_error: str | None = None
        self.last_error_ts: float | None = None
        self.failures = 0
        self.started_ts: float | None = None
        self._received = 0
        self._kernel_drops = 0
        self._running = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._running

    @property
    def dropped(self) -> int:
        """Packets SentryPi would have analysed, or would have looked at, but lost."""
        return self._kernel_drops + self.merger.dropped

    def status(self) -> dict[str, Any]:
        """Counters since start; the module text says how they add up.

        Cheap: nothing is stored, and the link state is read on request. ``received`` and
        ``dropped_kernel`` are read from the kernel once a second, so they can lag behind.
        """
        return {
            "interface": self.interface,
            "link": self.link_state(),
            "state": self._state(),
            "capturing": self._running and self.error is None,
            "started_ts": self.started_ts,
            "last_packet_ts": self.merger.last_packet_ts,
            "error": self.error,
            "last_error": self.last_error,
            "last_error_ts": self.last_error_ts,
            "failures": self.failures,
            "received": self._received,
            "packets": self.merger.packets,
            "dropped": self.dropped,
            "dropped_kernel": self._kernel_drops,
            "dropped_queue": self.merger.dropped,
            "malformed": self.merger.malformed,
            "unsupported": self.merger.unsupported,
            "unsupported_ipv6": self.merger.unsupported_ipv6,
            "unsupported_ipv6_bytes": self.merger.unsupported_ipv6_bytes,
            "unsupported_other": self.merger.unsupported_other,
            "queued": len(self.merger),
        }

    def _state(self) -> str:
        """``capturing``, ``quiet`` (open, but nothing arrives), ``error`` or ``stopped``."""
        if not self._running:
            return "stopped"
        if self.error is not None:
            return "error"
        since = self.merger.last_packet_ts or self.started_ts or 0.0
        return "quiet" if time.time() - since > QUIET_AFTER_S else "capturing"

    def link_state(self, net: Path = Path("/sys/class/net")) -> str:
        """The kernel's word for the interface: up, down, unknown (some virtual ones), or missing."""
        try:
            return (net / self.interface / "operstate").read_text(encoding="ascii").strip()
        except OSError:
            return "missing"

    def start(self) -> None:
        if not hasattr(socket, "AF_PACKET"):
            raise HalUnavailable("AF_PACKET capture requires Linux", operation="capture.start")
        if self._running:
            return
        self._stop.clear()
        self.started_ts = time.time()
        self._running = True
        self._thread = threading.Thread(target=self._run, name="sentrypi-capture", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            ring = None
            try:
                ring = _Ring(self.interface)
                if self.error is not None:
                    log.info("capture on %s recovered", self.interface)
                self.error = None
                log.info("capture started on %s", self.interface)
                self._read(ring)
            except Exception as exc:  # noqa: BLE001 - capture must outlive any one failure
                message = f"{type(exc).__name__}: {exc}"
                if message != self.error:  # once per cause, not every retry
                    log.warning("no capture on %s, retrying: %s", self.interface, message)
                self.error = self.last_error = message
                self.last_error_ts = time.time()
                self.failures += 1
            finally:
                if ring is not None:
                    ring.close()
            self._stop.wait(RETRY_S)

    def _read(self, ring: _Ring) -> None:
        checked = time.monotonic()
        try:
            while not self._stop.is_set():
                block = ring.read_block(0.5)
                if block is not None:
                    self.merger.add_block(block)
                if time.monotonic() - checked >= 1.0:
                    checked = time.monotonic()
                    self._count(ring)
        finally:
            with contextlib.suppress(OSError):  # must not hide why the ring failed
                self._count(ring)  # the kernel's counters end with the ring

    def _count(self, ring: _Ring) -> None:
        received, drops = ring.new_counts()
        self._received += received
        self._kernel_drops += drops

    def drain(self, max_records: int = 10_000) -> list[PacketMeta]:
        """Non-blocking batch for the tick loop; the queue keeps the overflow."""
        return self.merger.drain(max_records)

    def drain_announcements(self) -> list[ServiceAnnouncement]:
        """What devices said about themselves since the last call."""
        return self.merger.drain_identities()

    def drain_unsupported(self) -> list[UnsupportedFrames]:
        """Who sent frames that are only counted since the last call."""
        return self.merger.drain_unsupported()

    def frames(self) -> Iterator[PacketMeta]:
        while self._running:
            batch = self.drain()
            if not batch:
                time.sleep(0.05)
                continue
            yield from batch
