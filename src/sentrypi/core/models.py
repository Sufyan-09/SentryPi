"""Shared domain models (M01/M09/M11).

Deliberately plain dataclasses: they cross every module boundary, so they must not
drag in storage or web dependencies.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity ladder. ``rank`` orders them for notification thresholds (FR-23)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class TrustState(str, Enum):
    """Where a device sits in the 24/48/72 h onboarding policy (FR-06)."""

    NEW = "new"            # inside the 24 h listen-only window
    UNKNOWN = "unknown"    # past 24 h, not yet reviewed
    VERIFIED = "verified"  # owner accepted it
    FRAGILE = "fragile"    # never actively scanned (FR-08 hard guard)
    IGNORED = "ignored"    # owner dismissed it


class DeviceClass(str, Enum):
    UNKNOWN = "unknown"
    PHONE = "phone"
    COMPUTER = "computer"
    TV = "tv"
    CAMERA = "camera"
    SPEAKER = "speaker"
    NAS = "nas"
    ROUTER = "router"
    IOT = "iot"
    MEDICAL = "medical"
    PRINTER = "printer"


@dataclass(slots=True)
class Device:
    device_id: str
    mac: str
    ip: str | None = None
    hostname: str | None = None
    vendor: str | None = None
    model: str | None = None
    device_class: DeviceClass = DeviceClass.UNKNOWN
    trust: TrustState = TrustState.NEW
    fragile: bool = False
    fragile_reason: str | None = None
    first_seen: float = 0.0
    last_seen: float = 0.0
    services: list[str] = field(default_factory=list)
    notes: str | None = None
    labels: list[str] = field(default_factory=list)
    # Set only by the owner; discovery never writes it.
    name: str | None = None
    # Which evidence gave ``device_class`` and why, in words (services/discovery/classify.py).
    class_source: str | None = None
    class_reason: str | None = None

    @property
    def display_name(self) -> str:
        if self.name or self.hostname:
            return self.name or self.hostname or self.mac
        # Several devices often share a maker (every VirtualBox VM does); the end of the
        # address tells them apart.
        return f"{self.vendor} {self.mac[-5:]}" if self.vendor else self.mac

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["device_class"] = self.device_class.value
        d["trust"] = self.trust.value
        d["display_name"] = self.display_name
        return d


@dataclass(slots=True)
class Observation:
    """One unit of evidence fed to the rule engine and the metric aggregator.

    ``kind`` is the discriminator the YAML ``match`` blocks select on. Metric
    observations carry ``metric`` + ``value``; event observations carry ``fields``.
    """

    kind: str
    device_id: str
    ts: float
    metric: str | None = None
    value: float = 0.0
    fields: dict[str, Any] = field(default_factory=dict)
    # How many identical events this stands for (packets merged by live capture).
    count: int = 1

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MetricSnapshot:
    """The 5 hourly per-device metrics used as Isolation Forest features (FR-13)."""

    device_id: str
    ts: float
    bytes_out: float = 0.0
    bytes_in: float = 0.0
    distinct_contacts: float = 0.0
    dns_queries: float = 0.0
    connections: float = 0.0

    FEATURES = ("bytes_out", "bytes_in", "distinct_contacts", "dns_queries", "connections")

    def vector(self) -> list[float]:
        return [float(getattr(self, f)) for f in self.FEATURES]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Alert:
    """The single normalised alert shape every detector produces (M09)."""

    alert_id: str
    ts: float
    severity: Severity
    title: str
    source: str                      # rules | suricata | anomaly | scan | health | system
    device_id: str | None = None
    device_name: str | None = None
    description: str = ""
    rule_id: str | None = None
    mitre: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    translation: str | None = None
    translation_status: str = "pending"   # pending | done | failed | disabled
    acknowledged: bool = False
    dedup_key: str | None = None
    # Lifecycle (blueprint 5.1): new | acknowledged | resolved | dismissed | suppressed.
    status: str = "new"
    status_ts: float | None = None
    status_by: str | None = None
    status_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        # Threat-intel verdict as a plain flag, so Home mode (which never sees the
        # evidence) can still say the other end has a bad reputation.
        intel = (self.evidence or {}).get("threat_intel") or []
        d["known_bad_address"] = any(isinstance(r, dict) and r.get("malicious") for r in intel)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)


ALERT_STATUSES = ("new", "acknowledged", "resolved", "dismissed", "suppressed")
# Statuses still waiting for the owner; the dashboard feed shows these by default.
OPEN_ALERT_STATUSES = ("new", "acknowledged")
# What the owner may set by hand. "suppressed" is only ever set by a mute.
OWNER_ALERT_STATUSES = ("new", "acknowledged", "resolved", "dismissed")


@dataclass(slots=True)
class RemediationAction:
    """A destructive action. Always two-phase: request -> confirm (FR-22)."""

    action_id: str
    action: str            # block_mac | block_ip | rate_limit | dns_block | unblock
    target: str
    device_id: str | None
    requested_ts: float
    requested_by: str
    status: str = "pending"   # pending | confirmed | executed | failed | rolled_back
    confirmed_ts: float | None = None
    executed_ts: float | None = None
    confirm_token: str = ""
    alert_id: str | None = None
    params: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Detection:
    """What a detector returns to the pipeline — an Alert plus its dedup identity."""

    alert: Alert
    dedup_key: str
    # False when the detection says nothing about the device's traffic being abnormal,
    # so the anomaly baseline may keep learning from the period.
    contaminates: bool = True
    # The detector's own cooldown, which it has already applied; None if it has none.
    cooldown_s: int | None = None

    def __post_init__(self) -> None:
        if not self.alert.dedup_key:
            self.alert.dedup_key = self.dedup_key
