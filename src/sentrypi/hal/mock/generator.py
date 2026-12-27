"""Mock packet generator — scenarios in, ``PacketMeta`` out (M02 + M20).

**Simulation abstraction, stated explicitly:** the mock does not emit one
``PacketMeta`` per real frame. It emits one *flow sample* per protocol event per
time step, with ``length`` carrying the bytes that event represents. This keeps a
one-hour scenario to a few thousand objects while preserving every quantity the
rules consume (bytes, DNS count, connection count, distinct contacts, ports).
Packet *counts* are therefore not meaningful in mock mode; bytes and events are.
"""

from __future__ import annotations

import itertools
import random
from collections.abc import Iterator

from sentrypi.hal.interfaces import PacketMeta, ServiceAnnouncement
from sentrypi.sim.scenarios import Scenario

DOC_NET_A = "200.0.0."
DOC_NET_B = "200.0.1."
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
NAMES_PER_DEVICE = 12
TUNNEL_LABEL_LEN = 50


class SyntheticTraffic:
    """Deterministic, seekable traffic timeline for a scenario."""

    def __init__(self, scenario: Scenario, step_s: int = 15) -> None:
        self.scenario = scenario
        self.step_s = step_s
        self._rng = scenario.rng()
        self._events: list[tuple[float, PacketMeta]] = []
        self._ports = itertools.cycle(range(32768, 61000))
        self._names: dict[str, list[str]] = {}
        self._build()

    # ------------------------------------------------------------------
    def _build(self) -> None:
        rng = self._rng
        # A device talks to a small, stable set of destinations (a CDN, a vendor cloud,
        # a streaming service). Modelling one fresh random address per packet made an
        # idle home look like a botnet fan-out and fired SR-12 where nothing was wrong.
        pools = {d.key: [self._external_ip(rng) for _ in range(12)] for d in self.scenario.devices}
        for device in self.scenario.devices:
            start = device.first_seen_at_s
            for t in range(start, self.scenario.duration_s, self.step_s):
                rate = device.rate_at(t)
                if rate.silent:
                    continue
                frac = self.step_s / 60.0
                self._events.extend(
                    self._step_events(device, t, rate, frac, rng, pools[device.key])
                )

        for extra in self.scenario.extras:
            self._events.extend(self._extra_events(extra, rng))

        self._events.sort(key=lambda pair: pair[0])

    def _pool(self, pool: list[str], rate) -> list[str]:
        """How many distinct destinations this device uses at this moment."""
        count = max(1, min(len(pool), int(round(rate.distinct_contacts)) or 1))
        return pool[:count]

    def _step_events(self, device, t: int, rate, frac: float, rng: random.Random, pool: list[str]):
        out: list[tuple[float, PacketMeta]] = []
        jitter = rng.random() * self.step_s
        destinations = self._pool(pool, rate)

        # --- volume ---
        if rate.bytes_out > 0:
            out.append(
                (
                    float(t),
                    PacketMeta(
                        ts=float(t) + jitter,
                        src_mac=device.mac,
                        dst_mac="FF:FF:FF:FF:FF:FF",
                        src_ip=device.ip,
                        dst_ip=rng.choice(destinations) if rate.external else "192.168.50.1",
                        proto="tcp",
                        dport=443,
                        length=int(rate.bytes_out * frac),
                        is_outbound=True,
                    ),
                )
            )
        if rate.bytes_in > 0:
            out.append(
                (
                    float(t),
                    PacketMeta(
                        ts=float(t) + jitter,
                        src_mac="AA:BB:CC:DD:EE:01",
                        dst_mac=device.mac,
                        src_ip=rng.choice(destinations) if rate.external else "192.168.50.1",
                        dst_ip=device.ip,
                        proto="tcp",
                        sport=443,
                        length=int(rate.bytes_in * frac),
                        is_outbound=False,
                    ),
                )
            )

        # --- DNS ---
        n_dns = self._poisson(rate.dns_queries * frac, rng)
        for _ in range(n_dns):
            name = self._lookup_name(device.key, rng, rate.dns_label_len)
            out.append(
                (
                    float(t),
                    PacketMeta(
                        ts=float(t) + rng.random() * self.step_s,
                        src_mac=device.mac,
                        dst_mac="AA:BB:CC:DD:EE:01",
                        src_ip=device.ip,
                        dst_ip="192.168.50.1",
                        proto="dns",
                        dport=53,
                        length=90 + len(name),
                        is_outbound=True,
                        dns_name=name,
                    ),
                )
            )

        # --- connections ---
        n_conn = self._poisson(rate.connections * frac, rng)
        ports = tuple(rate.ports) + tuple(rate.bad_ports)
        for _ in range(n_conn):
            refused = rng.random() < rate.refused_ratio
            dport = rng.choice(ports) if ports else 443
            ts = float(t) + rng.random() * self.step_s
            dst_ip = rng.choice(destinations) if rate.external else "192.168.50.1"
            sport = next(self._ports)
            out.append((float(t), self._sent(device, ts, sport, dst_ip, dport, "SYN")))
            out.append(
                (
                    float(t),
                    PacketMeta(
                        ts=ts,
                        src_mac="AA:BB:CC:DD:EE:01",
                        dst_mac=device.mac,
                        src_ip=dst_ip,
                        dst_ip=device.ip,
                        proto="tcp",
                        sport=dport,
                        dport=sport,
                        length=74,
                        is_outbound=not rate.external,
                        flags="RST|ACK" if refused else "SYN|ACK",
                    ),
                )
            )
            if not refused:
                out.append((float(t), self._sent(device, ts, sport, dst_ip, dport, "FIN|ACK")))

        # Distinct contacts: this is where a high fan-out scenario actually shows up.
        # Each sample is a *new* destination, which is exactly what SR-12 counts.
        n_extra = int(max(0.0, (rate.distinct_contacts - n_conn)) * frac)
        for _ in range(min(n_extra, 240)):
            out.append(
                (
                    float(t),
                    self._sent(
                        device,
                        float(t) + rng.random() * self.step_s,
                        next(self._ports),
                        self._external_ip(rng),
                        rng.choice(ports) if ports else 443,
                        "SYN",
                    ),
                )
            )
        return out

    @staticmethod
    def _sent(device, ts: float, sport: int, dst_ip: str, dport: int, flags: str) -> PacketMeta:
        """One small TCP packet from the device."""
        return PacketMeta(
            ts=ts,
            src_mac=device.mac,
            dst_mac="AA:BB:CC:DD:EE:01",
            src_ip=device.ip,
            dst_ip=dst_ip,
            proto="tcp",
            sport=sport,
            dport=dport,
            length=74,
            is_outbound=True,
            flags=flags,
        )

    def _lookup_name(self, key: str, rng: random.Random, label_len: int) -> str:
        """Ordinary devices look up the same few names; a tunnel never repeats one.

        A fresh random name per lookup made a quiet home look like DNS tunnelling (SR-32),
        for the same reason ``_build`` gives each device a stable set of destinations.
        """
        if label_len >= TUNNEL_LABEL_LEN:
            return self._domain(rng, label_len)
        names = self._names.setdefault(key, [])
        if len(names) < NAMES_PER_DEVICE:
            names.append(self._domain(rng, label_len))
            return names[-1]
        return rng.choice(names)

    def _extra_events(self, extra: dict, rng: random.Random) -> list[tuple[float, PacketMeta]]:
        kind = extra.get("kind")
        at = float(extra.get("at_s", 0))
        mac = extra.get("mac")
        if kind == "inbound_probe":
            count = int(extra.get("ports", 20))
            src = extra.get("source_ip", f"{DOC_NET_A}1")
            return [
                (
                    at + i * 0.2,
                    PacketMeta(
                        ts=at + i * 0.2,
                        src_mac="00:00:00:00:00:01",
                        dst_mac=mac or "FF:FF:FF:FF:FF:FF",
                        src_ip=src,
                        dst_ip=extra.get("dst_ip", "192.168.50.41"),
                        proto="tcp",
                        dport=1000 + i,
                        length=60,
                        is_outbound=False,
                        flags="SYN",
                    ),
                )
                for i in range(count)
            ]
        if kind == "arp_conflict":
            target_ip = extra.get("ip", "192.168.50.1")
            mac_a = extra.get("mac_a", "AA:BB:CC:DD:EE:01")
            mac_b = extra.get("mac_b", "AA:BB:CC:DD:EE:02")
            return [
                (
                    at + i,
                    PacketMeta(
                        ts=at + i,
                        src_mac=mac_b if i % 2 else mac_a,
                        dst_mac="FF:FF:FF:FF:FF:FF",
                        src_ip=target_ip,
                        dst_ip=target_ip,
                        proto="arp",
                        length=42,
                        is_outbound=True,
                    ),
                )
                for i in range(6)
            ]
        return []

    # ------------------------------------------------------------------
    @staticmethod
    def _poisson(mean: float, rng: random.Random) -> int:
        if mean <= 0:
            return 0
        if mean < 30:
            # Knuth
            import math

            limit = math.exp(-mean)
            k, p = 0, 1.0
            while True:
                p *= rng.random()
                if p <= limit:
                    return k
                k += 1
        return max(0, int(rng.gauss(mean, mean**0.5)))

    @staticmethod
    def _external_ip(rng: random.Random) -> str:
        """Simulated external addresses (globally routable per Python's ipaddress)
        so simulated destinations never collide with real home-network addresses.
        Two /24s give 508 usable global hosts, enough for the SR-12 fan-out
        threshold (>500 distinct contacts/hour)."""
        net = DOC_NET_A if rng.random() < 0.5 else DOC_NET_B
        return f"{net}{rng.randint(1, 254)}"

    @staticmethod
    def _domain(rng: random.Random, label_len: int) -> str:
        label = "".join(rng.choice(ALPHABET) for _ in range(max(3, label_len)))
        return f"{label}.example.net"

    # ------------------------------------------------------------------
    # ------------------------------------------------------------------
    def announcements(self, now: float) -> list[ServiceAnnouncement]:
        """mDNS/SSDP records the scenario declares (T-DS-02/T-DS-03).

        Emitted once, at the device's first appearance — the same moment a real
        device would announce itself on the bridge.
        """
        out: list[ServiceAnnouncement] = []
        for device in self.scenario.devices:
            if not device.announce or device.first_seen_at_s > now:
                continue
            for service in device.services or ["_http._tcp"]:
                out.append(
                    ServiceAnnouncement(
                        kind="mdns" if service.endswith("._tcp") else "ssdp",
                        mac=device.mac,
                        ip=device.ip,
                        hostname=device.hostname,
                        service=service,
                        model=device.key,
                        raw={"vendor": device.vendor, "class": device.device_class, "key": device.key},
                    )
                )
        return out

    def declared_trust(self) -> dict[str, str]:
        """Devices the scenario says the owner has already accepted."""
        return {d.mac: d.trust for d in self.scenario.devices if d.trust != "new"}

    def declared_vendors(self) -> dict[str, str]:
        return {d.mac: d.vendor for d in self.scenario.devices if d.vendor}

    def declared_classes(self) -> dict[str, str]:
        return {d.mac: d.device_class for d in self.scenario.devices if d.device_class}

    def timeline(self) -> list[tuple[float, PacketMeta]]:
        return self._events

    def until(self, t: float) -> Iterator[PacketMeta]:
        for ts, meta in self._events:
            if ts <= t:
                yield meta
            else:
                break

    def between(self, t0: float, t1: float) -> list[PacketMeta]:
        return [meta for ts, meta in self._events if t0 <= ts < t1]
