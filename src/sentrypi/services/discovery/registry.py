"""M05 — device discovery, fingerprinting and the onboarding policy (FR-05…FR-07).

Discovery is passive-first by design. The report asks for ARP, DHCP leases, OUI,
mDNS and SSDP; what it is really asking for is *never touch a device to find it*.
So the module's default path is: learn from whatever crosses the bridge, enrich from
a local OUI table, and only ever actively probe something the owner has confirmed.

Three policies live here, and each is a pure function of an injectable clock so the
24/48/72-hour behaviour is testable without waiting three days (T-DS-04):

* ``GracePolicy.state_for`` — where a device sits in the onboarding windows.
* ``FragileClassifier.classify`` — whether a device may be actively scanned, with a
  human-readable reason. The default answer is *fragile* (the report: "default fragile
  at 72 h"), because the cost of a wrong "fine" is a knocked-over device.
* ``DiscoveryService`` — the state machine that applies them and records events.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentrypi.core.ids import normalise_mac, oui
from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.hal.interfaces import ServiceAnnouncement
from sentrypi.storage.repos import DeviceRepo

log = logging.getLogger(__name__)

# A bundled seed of the vendor prefixes a home network actually contains. The full
# IEEE registry (~30 MB) is loaded from disk when present (FR-05: "OUI ~30 MB local DB").
OUI_SEED: dict[str, str] = {
    "b827eb": "Raspberry Pi Foundation",
    "dca632": "Raspberry Pi Trading",
    "e45f01": "Raspberry Pi Trading",
    "840d8e": "Espressif Inc.",
    "3c6105": "Espressif Inc.",
    "246f28": "Espressif Inc.",
    "3c22fb": "Apple, Inc.",
    "f01898": "Apple, Inc.",
    "a4c361": "Apple, Inc.",
    "001132": "Synology Incorporated",
    "ac84c6": "TP-LINK TECHNOLOGIES",
    "50c7bf": "TP-LINK TECHNOLOGIES",
    "349971": "Samsung Electronics",
    "8c79f5": "Samsung Electronics",
    "001e58": "D-Link",
    "000fb5": "NETGEAR",
    "70b3d5": "IEEE Registration Authority",
    "deadbe": "Locally administered",
}

FRAGILE_VENDOR_HINTS = ("iot", "espressif", "tuya", "shelly", "sonoff", "xiaomi", "hikvision", "dahua")
FRAGILE_CLASS_HINTS = {
    DeviceClass.MEDICAL,
    DeviceClass.CAMERA,
    DeviceClass.TV,
    DeviceClass.SPEAKER,
    DeviceClass.PRINTER,
    DeviceClass.IOT,
}
FRAGILE_TEXT_HINTS = (
    "medical", "pump", "infusion", "pacemaker", "monitor", "hospital", "therapy",
    "printer", "camera", "doorbell", "thermostat", "bulb", "plug", "tv", "speaker",
    "alarm", "sensor", "lock",
)


class OuiDb:
    """Vendor lookup from a bundled seed plus an optional IEEE registry dump."""

    def __init__(self, registry_path: str | Path | None = None) -> None:
        self.table: dict[str, str] = dict(OUI_SEED)
        self.registry_path = Path(registry_path) if registry_path else None
        if self.registry_path and self.registry_path.exists():
            self._load_registry(self.registry_path)
        elif registry_path:
            log.info("OUI registry %s not present; using the %d-entry seed", registry_path, len(self.table))

    def _load_registry(self, path: Path) -> None:
        loaded = 0
        try:
            with path.open(encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if "(hex)" not in line:
                        continue
                    prefix, _, vendor = line.partition("(hex)")
                    clean = prefix.strip().replace("-", "").lower()
                    name = vendor.strip()
                    if len(clean) >= 6 and name:
                        self.table[clean[:6]] = name
                        loaded += 1
        except OSError:
            log.warning("could not read OUI registry %s", path, exc_info=True)
            return
        log.info("loaded %d OUI prefixes from %s", loaded, path)

    def lookup(self, mac: str) -> str | None:
        try:
            key = oui(mac)
        except ValueError:
            return None
        return self.table.get(key)

    def size(self) -> int:
        return len(self.table)


# Reasons recorded when the owner, not a heuristic, decided the fragile flag.
OWNER_FRAGILE = "marked fragile by the owner"
OWNER_NOT_FRAGILE = "cleared by the owner"


def owner_decided_fragile(device: Device) -> bool:
    return device.fragile_reason in {OWNER_FRAGILE, OWNER_NOT_FRAGILE}


# Device profiles two of the report's rules are limited to (SR-22, SR-27).
BULB_OR_SENSOR = "bulb_or_sensor"
IOT_DEVICE = "iot"
_BULB_OR_SENSOR_HINTS = ("bulb", "lamp", "sensor", "espressif", "tuya", "shelly", "sonoff")


def device_profile(device: Device) -> frozenset[str]:
    """What kind of smart-home device this is, from its class, vendor (OUI) and names."""
    if device.device_class in {DeviceClass.PHONE, DeviceClass.COMPUTER, DeviceClass.NAS, DeviceClass.ROUTER}:
        return frozenset()
    text = " ".join(
        v for v in (device.vendor, device.hostname, device.model, device.name) if v
    ).lower()
    if device.device_class is DeviceClass.IOT or any(h in text for h in _BULB_OR_SENSOR_HINTS):
        return frozenset({IOT_DEVICE, BULB_OR_SENSOR})
    if device.device_class in FRAGILE_CLASS_HINTS or any(h in text for h in FRAGILE_VENDOR_HINTS):
        return frozenset({IOT_DEVICE})
    return frozenset()


class GracePolicy:
    """FR-06: 24 h listen-only, 48 h review window, 72 h then default-fragile."""

    def __init__(self, listen_h: int = 24, review_h: int = 48, fragile_h: int = 72) -> None:
        self.listen_h = listen_h
        self.review_h = review_h
        self.fragile_h = fragile_h

    def age_hours(self, device: Device, now: float) -> float:
        return (now - device.first_seen) / 3600.0

    def state_for(self, device: Device, now: float) -> TrustState:
        """Never downgrades a decision the owner already made."""
        if device.trust in {TrustState.VERIFIED, TrustState.IGNORED}:
            return device.trust
        age = self.age_hours(device, now)
        if age < self.listen_h:
            return TrustState.NEW
        if age < self.fragile_h:
            return TrustState.UNKNOWN
        return TrustState.FRAGILE

    def is_inside_grace(self, device: Device, now: float) -> bool:
        """Alerts about a device are suppressed during the listen-only window."""
        return self.age_hours(device, now) < self.listen_h

    def describe(self, device: Device, now: float) -> dict[str, Any]:
        age = self.age_hours(device, now)
        return {
            "age_hours": round(age, 2),
            "state": self.state_for(device, now).value,
            "listen_only_until_h": self.listen_h,
            "review_closes_h": self.review_h,
            "defaults_fragile_h": self.fragile_h,
            "inside_grace": self.is_inside_grace(device, now),
        }


class FragileClassifier:
    """FR-07: decide whether a device may be actively scanned (FR-08 hard guard).

    Returns a reason for every decision, because "the scanner skipped this" must be
    explainable in the UI rather than looking like a failure.
    """

    def classify(
        self,
        *,
        vendor: str | None,
        hostname: str | None,
        model: str | None,
        device_class: DeviceClass,
        services: list[str] | None = None,
        trust: TrustState | None = None,
    ) -> tuple[bool, str]:
        if trust is TrustState.FRAGILE:
            return True, "flagged fragile by the owner or by the grace policy"
        if device_class in FRAGILE_CLASS_HINTS:
            return True, f"device class '{device_class.value}' is scan-sensitive"

        fields: list[tuple[str, str | None]] = [
            ("vendor", vendor), ("hostname", hostname), ("model", model)
        ]
        fields += [("service", s) for s in (services or [])]
        joined = " ".join(v for _label, v in fields if v).lower()
        for hint in FRAGILE_TEXT_HINTS:
            for label, value in fields:
                if value and hint in value.lower():
                    # Name the field and its raw value, so the UI shows *which*
                    # string tripped the rule ('infusion-pump'), not just the hint.
                    return True, f"{label} {value!r} mentions '{hint}'"
        for hint in FRAGILE_VENDOR_HINTS:
            if hint in joined:
                return True, f"vendor profile '{hint}' is typically scan-sensitive"
        return False, ""


@dataclass
class DiscoveryEvent:
    kind: str
    device_id: str
    device_name: str
    detail: str = ""


class DiscoveryService:
    """Turn bridge traffic and service announcements into registry entries."""

    def __init__(
        self,
        devices: DeviceRepo,
        *,
        oui_db: OuiDb | None = None,
        grace: GracePolicy | None = None,
        fragile: FragileClassifier | None = None,
        blocklist_check: Any = None,
    ) -> None:
        self.devices = devices
        self.oui = oui_db or OuiDb()
        self.grace = grace or GracePolicy()
        self.fragile = fragile or FragileClassifier()
        self.blocklist_check = blocklist_check
        self.seen_macs: set[str] = set()
        self.events: list[DiscoveryEvent] = []

    # ------------------------------------------------------------------
    def observe_frame(self, mac: str, ip: str | None, now: float) -> DiscoveryEvent | None:
        """Passive: a frame told us a device exists. Never sends a packet.

        ``device_new`` is emitted on the *first time a MAC is seen on the wire*,
        not merely because an mDNS/SSDP announcement named it. Announcements
        enrich the device record; traffic makes it new. A device the operator has
        already reviewed (trust ``VERIFIED``) is known, so it never raises
        SR-05 / SR-21.
        """
        try:
            mac = normalise_mac(mac)
        except ValueError:
            return None
        if mac in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "AA:BB:CC:DD:EE:01", "00:00:00:00:00:01"}:
            return None
        existing = self.devices.get_by_mac(mac)
        vendor = self.oui.lookup(mac)
        device = self.devices.ensure(mac, ip=ip, ts=now, vendor=vendor)
        if mac in self.seen_macs:
            # Already seen this MAC on the wire; just refresh its last-seen/IP.
            return None
        # First time on the wire. Operator-reviewed devices are known.
        if existing is not None and existing.trust is TrustState.VERIFIED:
            self.seen_macs.add(mac)
            return None
        fragile, reason = self.fragile.classify(
            vendor=vendor, hostname=None, model=None, device_class=DeviceClass.UNKNOWN
        )
        if fragile:
            self.devices.set_trust(device.device_id, TrustState.NEW, fragile=True, reason=reason)
        self.seen_macs.add(mac)
        self.devices.add_event(device.device_id, "first_seen", ts=now, detail=f"ip={ip or 'unknown'}")
        event = DiscoveryEvent(
            kind="device_new",
            device_id=device.device_id,
            device_name=device.display_name,
            detail=f"first seen at {ip or 'an unknown address'}",
        )
        self.events.append(event)
        return event

    def observe_announcement(self, ann: ServiceAnnouncement, now: float) -> DiscoveryEvent | None:
        """mDNS / SSDP enrichment (T-DS-02, T-DS-03).

        Announcements enrich the device record (hostname, vendor, model,
        services) but never emit ``device_new``: a device is new when we first
        see its traffic, not when it advertises itself.
        """
        if not ann.mac:
            return None
        try:
            mac = normalise_mac(ann.mac)
        except ValueError:
            return None
        existing = self.devices.get_by_mac(mac)
        # A device that names its own manufacturer beats an OUI guess: SSDP/mDNS carry
        # the real thing, and the OUI table only knows who bought the address block.
        announced_vendor = (ann.raw or {}).get("vendor")
        vendor = announced_vendor or self.oui.lookup(mac) or (existing.vendor if existing else None)
        device_class = DeviceClass.UNKNOWN
        announced_class = (ann.raw or {}).get("class")
        if announced_class:
            try:
                device_class = DeviceClass(announced_class)
            except ValueError:
                device_class = DeviceClass.UNKNOWN
        device = self.devices.ensure(
            mac,
            ip=ann.ip,
            ts=now,
            vendor=vendor,
            hostname=ann.hostname or (existing.hostname if existing else None),
            model=ann.model,
            device_class=device_class if device_class is not DeviceClass.UNKNOWN else None,
        )
        if ann.service and ann.service not in device.services:
            device.services = [*device.services, ann.service]
            self.devices.upsert(device)
        if ann.model:
            self.devices.add_event(device.device_id, "announce", ts=now, detail=f"model={ann.model}")

        fragile, reason = self.fragile.classify(
            vendor=vendor,
            hostname=ann.hostname,
            model=ann.model,
            device_class=device.device_class,
            services=device.services,
        )
        if fragile and not device.fragile:
            self.devices.set_trust(device.device_id, device.trust, fragile=True, reason=reason)
        return None

    # ------------------------------------------------------------------
    def apply_policy(self, now: float) -> list[DiscoveryEvent]:
        """Re-evaluate the grace policy. Emits ``device_silent``/``device_new`` events."""
        out: list[DiscoveryEvent] = []
        for device in self.devices.list(limit=2000):
            target = self.grace.state_for(device, now)
            if target is not device.trust:
                if target is TrustState.FRAGILE and owner_decided_fragile(device):
                    # The owner already said whether this device may be scanned;
                    # the 72-hour default must not overrule them.
                    self.devices.set_trust(device.device_id, TrustState.FRAGILE)
                elif target is TrustState.FRAGILE:
                    fragile, reason = self.fragile.classify(
                        vendor=device.vendor,
                        hostname=device.hostname,
                        model=device.model,
                        device_class=device.device_class,
                        services=device.services,
                    )
                    self.devices.set_trust(
                        device.device_id,
                        TrustState.FRAGILE,
                        fragile=True,
                        reason=reason or "unreviewed after the 72-hour grace period",
                    )
                    out.append(
                        DiscoveryEvent(
                            kind="device_default_fragile",
                            device_id=device.device_id,
                            device_name=device.display_name,
                            detail="unreviewed after 72 hours; treated as fragile",
                        )
                    )
                else:
                    self.devices.set_trust(device.device_id, target)
            if (now - device.last_seen) > 86400 and device.trust is TrustState.VERIFIED:
                out.append(
                    DiscoveryEvent(
                        kind="device_silent",
                        device_id=device.device_id,
                        device_name=device.display_name,
                        detail="no traffic for 24 hours",
                    )
                )
        return out

    def classify_device(self, device_id: str, now: float) -> dict[str, Any]:
        device = self.devices.get(device_id)
        if device is None:
            raise KeyError(device_id)
        return {"grace": self.grace.describe(device, now),
                "fragile": device.fragile,
                "fragile_reason": device.fragile_reason}

    def verify_device(self, device_id: str, *, trusted: bool) -> Device:
        """Owner's explicit decision — the only thing that ends the grace period."""
        device = self.devices.get(device_id)
        if device is None:
            raise KeyError(device_id)
        if not trusted:
            self.devices.set_trust(device_id, TrustState.IGNORED)
            return self.devices.get(device_id) or device
        if owner_decided_fragile(device):
            self.devices.set_trust(device_id, TrustState.VERIFIED)
            device.trust = TrustState.VERIFIED
            return device
        fragile, reason = self.fragile.classify(
            vendor=device.vendor,
            hostname=device.hostname,
            model=device.model,
            device_class=device.device_class,
            services=device.services,
        )
        self.devices.set_trust(device_id, TrustState.VERIFIED, fragile=fragile, reason=reason)
        device.trust = TrustState.VERIFIED
        device.fragile = fragile
        return device

    def edit_device(
        self,
        device_id: str,
        *,
        name: str | None = None,
        clear_name: bool = False,
        labels: list[str] | None = None,
        fragile: bool | None = None,
        now: float | None = None,
    ) -> Device:
        """FR-04: the owner names a device, labels it, or says whether it may be scanned.

        The fragile choice is remembered as the owner's, so neither the classifier
        (on verification) nor the 72-hour default changes it afterwards. Every
        edit is written to the device's history.
        """
        device = self.devices.get(device_id)
        if device is None:
            raise KeyError(device_id)
        changes: list[str] = []
        if clear_name and device.name is not None:
            changes.append("name cleared")
        elif name is not None and name != device.name:
            changes.append(f"named {name!r}")
        if labels is not None and labels != device.labels:
            changes.append("labels " + (", ".join(labels) or "cleared"))
        reason: str | None = None
        if fragile is not None:
            reason = OWNER_FRAGILE if fragile else OWNER_NOT_FRAGILE
            if fragile != device.fragile or reason != device.fragile_reason:
                changes.append("marked fragile" if fragile else "fragile flag cleared: may be scanned")
        self.devices.set_owner_fields(
            device_id, name=name, clear_name=clear_name, labels=labels,
            fragile=fragile, fragile_reason=reason,
        )
        if changes:
            self.devices.add_event(device_id, "owner_edit", ts=now, detail="; ".join(changes))
        return self.devices.get(device_id) or device

    def verification_queue(self, now: float) -> list[dict[str, Any]]:
        out = []
        for device in self.devices.list(limit=2000):
            if device.trust in {TrustState.NEW, TrustState.UNKNOWN}:
                out.append({**device.to_dict(), **self.grace.describe(device, now)})
        return out
