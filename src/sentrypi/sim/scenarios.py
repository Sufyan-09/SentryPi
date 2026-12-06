"""M20 — scenario model.

A scenario is a declarative description of what the home network *does* over time.
It is deliberately not a traffic generator: it describes device behaviour in the
same units the rules engine reasons about (bytes/min, DNS/min, port contacts), so a
laptop demo exercises real rules logic rather than a traffic-shaped fiction.

The mock packet source turns these into ``PacketMeta``; capture turns those into
``Observation`` objects; the rest of the pipeline is production code.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from sentrypi.core.ids import normalise_mac

# Ports the security rules care about (SR-04 / SR-14).
SENSITIVE_PORTS = (23, 4444, 6667, 31337)
CLEARTEXT_PORTS = (21, 23, 80, 8080)


@dataclass(slots=True)
class Rate:
    """Per-minute behaviour of one device during one phase."""

    bytes_out: float = 50_000.0
    bytes_in: float = 120_000.0
    dns_queries: float = 2.0
    connections: float = 4.0
    distinct_contacts: float = 3.0
    ports: tuple[int, ...] = (443,)
    bad_ports: tuple[int, ...] = ()
    external: bool = True          # whether contacts leave the LAN
    dns_label_len: int = 12        # for the DNS-tunnelling shape (SR-11)
    refused_ratio: float = 0.0
    silent: bool = False           # the device stops sending entirely

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Rate:
        known = {f for f in cls.__dataclass_fields__ if f != "ports" and f != "bad_ports"}
        kwargs = {k: v for k, v in data.items() if k in known}
        if "ports" in data:
            kwargs["ports"] = tuple(int(p) for p in data["ports"])
        if "bad_ports" in data:
            kwargs["bad_ports"] = tuple(int(p) for p in data["bad_ports"])
        return cls(**kwargs)


@dataclass(slots=True)
class Phase:
    at_s: int
    rate: Rate
    label: str = ""


@dataclass(slots=True)
class DeviceSpec:
    key: str
    mac: str
    ip: str
    hostname: str | None = None
    vendor: str | None = None
    device_class: str = "unknown"
    trust: str = "verified"
    services: list[str] = field(default_factory=list)
    announce: bool = True           # emits mDNS/SSDP at t=0 (M05)
    first_seen_at_s: int = 0
    known: bool = False             # already-reviewed household device; never "new"
    phases: list[Phase] = field(default_factory=list)

    def rate_at(self, t: float) -> Rate:
        """Latest phase whose start is at or before ``t`` (step function)."""
        current = self.phases[0].rate if self.phases else Rate()
        for phase in sorted(self.phases, key=lambda p: p.at_s):
            if t >= phase.at_s:
                current = phase.rate
            else:
                break
        return current


@dataclass(slots=True)
class Scenario:
    name: str
    description: str = ""
    duration_s: int = 3600
    seed: int = 1337
    clock_offset_s: int = 0
    devices: list[DeviceSpec] = field(default_factory=list)
    faults: list[str] = field(default_factory=list)      # e.g. "capture.stall@1800"
    extras: list[dict[str, Any]] = field(default_factory=list)  # arp_conflict, inbound probes

    def device_by_mac(self, mac: str) -> DeviceSpec | None:
        for d in self.devices:
            if d.mac == mac:
                return d
        return None

    def rng(self) -> random.Random:
        return random.Random(self.seed)

    # -- loading ------------------------------------------------------------

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Scenario:
        devices = []
        for raw in data.get("devices", []):
            phases = [
                Phase(
                    at_s=int(p.get("at_s", 0)),
                    rate=Rate.from_dict(p),
                    label=p.get("label", ""),
                )
                for p in raw.get("phases", [{}])
            ]
            if not phases:
                phases = [Phase(0, Rate.from_dict(raw))]
            devices.append(
                DeviceSpec(
                    key=raw["key"],
                    mac=normalise_mac(raw["mac"]),
                    ip=raw["ip"],
                    hostname=raw.get("hostname"),
                    vendor=raw.get("vendor"),
                    device_class=raw.get("device_class", "unknown"),
                    trust=raw.get("trust", "verified"),
                    services=list(raw.get("services", [])),
                    announce=bool(raw.get("announce", True)),
                    known=bool(raw.get("known", False)),
                    first_seen_at_s=int(raw.get("first_seen_at_s", 0)),
                    phases=phases,
                )
            )
        return cls(
            name=data.get("name", "unnamed"),
            description=data.get("description", ""),
            duration_s=int(data.get("duration_s", 3600)),
            seed=int(data.get("seed", 1337)),
            clock_offset_s=int(data.get("clock_offset_s", 0)),
            devices=devices,
            faults=list(data.get("faults", [])),
            extras=list(data.get("extras", [])),
        )

    @classmethod
    def load(cls, path: str | Path) -> Scenario:
        with Path(path).open(encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh) or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "duration_s": self.duration_s,
            "seed": self.seed,
            "faults": self.faults,
            "extras": self.extras,
            "devices": [
                {
                    "key": d.key,
                    "mac": d.mac,
                    "ip": d.ip,
                    "hostname": d.hostname,
                    "vendor": d.vendor,
                    "device_class": d.device_class,
                    "trust": d.trust,
                    "announce": d.announce,
                    "known": d.known,
                    "first_seen_at_s": d.first_seen_at_s,
                    "services": d.services,
                    "phases": [
                        {"at_s": p.at_s, "label": p.label, **vars(p.rate)} for p in d.phases
                    ],
                }
                for d in self.devices
            ],
        }


# ---------------------------------------------------------------------------
# Built-in library — mirrors the scenario list in file 02 §9
# ---------------------------------------------------------------------------

_S = 1  # readability


def builtin_scenarios() -> dict[str, Scenario]:
    """The scenarios named in the blueprint, expressed as data."""
    return {
        s.name: s
        for s in (
            Scenario.from_dict(
                {
                    "name": "quiet_home",
                    "description": "A normal evening. Nothing should alert.",
                    "duration_s": 3600,
                    "devices": [
                        {
                            "key": "tv",
                            "mac": "B8:27:EB:11:22:33",
                            "ip": "192.168.50.11",
                            "hostname": "living-room-tv",
                            "vendor": "Samsung Electronics",
                            "device_class": "tv",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "services": ["_airplay._tcp"],
                            "phases": [{"bytes_out": 40000, "bytes_in": 2_500_000, "dns_queries": 1}],
                        },
                        {
                            "key": "bulb",
                            "mac": "84:0D:8E:AA:BB:CC",
                            "ip": "192.168.50.21",
                            "hostname": "hallway-bulb",
                            "vendor": "Espressif Inc.",
                            "device_class": "iot",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "services": ["_hap._tcp"],
                            "phases": [
                                {"bytes_out": 900, "bytes_in": 1200, "dns_queries": 0.5, "ports": [8883]}
                            ],
                        },
                        {
                            "key": "laptop",
                            "mac": "3C:22:FB:44:55:66",
                            "ip": "192.168.50.31",
                            "hostname": "study-laptop",
                            "vendor": "Apple, Inc.",
                            "device_class": "computer",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [
                                {"bytes_out": 800_000, "bytes_in": 3_000_000, "dns_queries": 6,
                                 "connections": 12}
                            ],
                        },
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "bulb_exfil",
                    "description": "The hallway bulb starts uploading 900 MB an hour (SR-01, SR-17).",
                    "duration_s": 5400,
                    "clock_offset_s": 3600,  # start at 1 AM so SR-17 (overnight bulk) can fire
                    "devices": [
                        {
                            "key": "tv",
                            "mac": "B8:27:EB:11:22:33",
                            "ip": "192.168.50.11",
                            "hostname": "living-room-tv",
                            "vendor": "Samsung Electronics",
                            "device_class": "tv",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [{"bytes_out": 200_000_000, "bytes_in": 2_500_000}],
                        },
                        {
                            "key": "bulb",
                            "mac": "84:0D:8E:AA:BB:CC",
                            "ip": "192.168.50.21",
                            "hostname": "hallway-bulb",
                            "vendor": "Espressif Inc.",
                            "device_class": "iot",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [
                                {"at_s": 0, "label": "normal", "bytes_out": 900, "dns_queries": 0.5},
                                {"at_s": 300, "label": "exfil", "bytes_out": 16_000_000,
                                 "bytes_in": 4_000, "dns_queries": 30,
                                 "distinct_contacts": 6},
                            ],
                        },
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "telnet_probe",
                    "description": "A camera is probed on Telnet and connects to a botnet port (SR-04).",
                    "duration_s": 1800,
                    "extras": [{"kind": "inbound_probe", "mac": "AC:84:C6:01:02:03", "at_s": 120,
                                "ports": 40, "source_ip": "203.0.113.66"}],
                    "devices": [
                        {
                            "key": "camera",
                            "mac": "AC:84:C6:01:02:03",
                            "ip": "192.168.50.41",
                            "hostname": "front-door-camera",
                            "vendor": "TP-LINK TECHNOLOGIES",
                            "device_class": "camera",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "services": ["_rtsp._tcp"],
                            "phases": [
                                {"at_s": 0, "bytes_out": 5_000, "ports": [554, 443]},
                                {"at_s": 300, "label": "beacon", "bytes_out": 5_000,
                                 "bad_ports": list(SENSITIVE_PORTS), "distinct_contacts": 40,
                                 "ports": [554, 443]},
                            ],
                        }
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "dns_tunnel",
                    "description": "Long random DNS labels from a NAS (SR-11, SR-10).",
                    "duration_s": 1800,
                    "devices": [
                        {
                            "key": "nas",
                            "mac": "00:11:32:AA:BB:CC",
                            "ip": "192.168.50.51",
                            "hostname": "backup-nas",
                            "vendor": "Synology Incorporated",
                            "device_class": "nas",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [
                                {"at_s": 0, "bytes_out": 200_000, "dns_queries": 3},
                                {"at_s": 180, "label": "tunnel", "dns_queries": 120,
                                 "dns_label_len": 62, "bytes_out": 200_000},
                            ],
                        }
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "c2_beacon_fanout",
                    "description": "A laptop contacts 800 distinct hosts an hour (SR-12, SR-09).",
                    "duration_s": 3600,
                    "devices": [
                        {
                            "key": "laptop",
                            "mac": "3C:22:FB:44:55:66",
                            "ip": "192.168.50.31",
                            "hostname": "study-laptop",
                            "vendor": "Apple, Inc.",
                            "device_class": "computer",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [
                                {"at_s": 0, "bytes_out": 300_000, "distinct_contacts": 4},
                                {"at_s": 240, "label": "fanout", "bytes_out": 400_000,
                                 "distinct_contacts": 900, "connections": 60,
                                 "refused_ratio": 0.6},
                            ],
                        }
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "new_device_3am",
                    "description": "An unreviewed device joins at 03:00 (SR-05, SR-21).",
                    "duration_s": 1800,
                    "clock_offset_s": 17200,
                    "devices": [
                        {
                            "key": "stranger",
                            "mac": "DE:AD:BE:EF:00:01",
                            "ip": "192.168.50.99",
                            "hostname": None,
                            "vendor": None,
                            "device_class": "unknown",
                            "trust": "unknown",
                            "first_seen_at_s": 60,
                            "phases": [
                                {"bytes_out": 60_000, "bytes_in": 40_000, "distinct_contacts": 60,
                                 "connections": 60}
                            ],
                        }
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "arp_conflict",
                    "description": "Two MACs claim one IP (SR-20).",
                    "duration_s": 600,
                    "extras": [
                        {"kind": "arp_conflict", "at_s": 120, "ip": "192.168.50.1",
                         "mac_a": "AA:BB:CC:DD:EE:01", "mac_b": "AA:BB:CC:DD:EE:02"}
                    ],
                    "devices": [
                        {
                            "key": "router",
                            "mac": "AA:BB:CC:DD:EE:01",
                            "ip": "192.168.50.1",
                            "hostname": "home-router",
                            "vendor": "Netgear",
                            "device_class": "router",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "phases": [{"bytes_out": 10_000, "bytes_in": 10_000}],
                        }
                    ],
                }
            ),
            Scenario.from_dict(
                {
                    "name": "fragile_medical",
                    "description": "A medical device joins; it must never be actively scanned (FR-08).",
                    "duration_s": 1200,
                    "devices": [
                        {
                            "key": "pump",
                            "mac": "70:B3:D5:11:22:33",
                            "ip": "192.168.50.61",
                            "hostname": "insulin-pump",
                            "vendor": None,
                            "device_class": "medical",
                            "known": False,  # not VERIFIED so device_new can fire SR-05/SR-21
                            "services": ["_http._tcp"],
                            "phases": [{"bytes_out": 400, "bytes_in": 600, "ports": [443]}],
                        }
                    ],
                }
            ),
        )
    }


def load_scenario(name_or_path: str | Path, scenario_dir: Path | None = None) -> Scenario:
    """Resolve ``name`` from the built-in library, else from ``scenario_dir``/disk."""
    name = str(name_or_path)
    builtin = builtin_scenarios()
    if name in builtin:
        return builtin[name]
    candidate = Path(name)
    if candidate.exists():
        return Scenario.load(candidate)
    if scenario_dir and (scenario_dir / f"{name}.yaml").exists():
        return Scenario.load(scenario_dir / f"{name}.yaml")
    raise FileNotFoundError(
        f"scenario {name!r} not found. Built-ins: {', '.join(sorted(builtin))}"
    )
