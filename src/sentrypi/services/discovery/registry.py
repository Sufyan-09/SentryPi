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

import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentrypi.core.ids import normalise_mac, oui
from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.hal.interfaces import PacketMeta, ServiceAnnouncement, is_local_address
from sentrypi.services.discovery.classify import RoleTracker, Verdict, from_identity, outranks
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
    # Virtual network cards: they name the hypervisor, and say nothing about the device.
    "080027": "VirtualBox (virtual)",
    "0a0027": "VirtualBox (virtual)",
    "000c29": "VMware (virtual)",
    "005056": "VMware (virtual)",
    "525400": "QEMU/KVM (virtual)",
}

# Where Linux distributions install the IEEE registry (Debian: apt install ieee-data).
SYSTEM_OUI_PATHS = (Path("/usr/share/ieee-data/oui.txt"), Path("/var/lib/ieee-data/oui.txt"))

#: ``last_seen`` is kept in memory and written this often, so a busy network costs one
#: small transaction per interval instead of one write per packet.
LAST_SEEN_INTERVAL_S = 15.0
#: An address used by another device this recently is not taken over by an ARP claim alone.
IP_HELD_S = 300.0
SILENT_AFTER_S = 86400.0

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

    def __init__(
        self, registry_path: str | Path | None = None, *, system_paths: tuple[Path, ...] = ()
    ) -> None:
        self.table: dict[str, str] = dict(OUI_SEED)
        self.registry_path = Path(registry_path) if registry_path else None
        installed = next((p for p in (self.registry_path, *system_paths) if p and p.exists()), None)
        if installed:
            self._load_registry(installed)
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
                    if "(virtual)" in OUI_SEED.get(clean[:6], ""):
                        continue  # "PCS Systemtechnik" would not tell anyone it is VirtualBox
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


def _usable_ip(ip: str | None) -> bool:
    """An address a device on this network can have; 0.0.0.0 is an ARP probe or DHCP."""
    if not ip or not is_local_address(ip):
        return False
    address = ipaddress.ip_address(ip)
    return not (address.is_unspecified or address.is_loopback)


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
        self.roles = RoleTracker()
        #: MAC -> time of its last frame, since the last write.
        self._activity: dict[str, float] = {}
        #: MAC -> (address it named in ARP, when), since the last write.
        self._addresses: dict[str, tuple[str, float]] = {}
        self._activity_written = 0.0
        #: Nobody was watching before this, so silence before it means nothing.
        self.watching_since: float | None = None

    # ------------------------------------------------------------------
    def observe_frame(
        self, mac: str, ip: str | None, now: float, *, from_arp: bool = False
    ) -> DiscoveryEvent | None:
        """Passive: a frame told us a device exists. Never sends a packet.

        ``device_new`` is emitted on the *first time a MAC is seen on the wire*,
        not merely because an mDNS/SSDP announcement named it. Announcements
        enrich the device record; traffic makes it new. A device the operator has
        already reviewed (trust ``VERIFIED``) is known, so it never raises
        SR-05 / SR-21.

        ``ip`` is the frame's source address, and is only stored for a device that has none
        yet (``_first_address``). A stored address is changed by ``flush_activity`` alone,
        on ARP evidence.
        """
        try:
            mac = normalise_mac(mac)
        except ValueError:
            return None
        if mac in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00", "AA:BB:CC:DD:EE:01", "00:00:00:00:00:01"}:
            return None
        existing = self.devices.get_by_mac(mac)
        ip = self._first_address(existing, mac, ip, now, from_arp=from_arp)
        vendor = self.oui.lookup(mac)
        device = self.devices.ensure(mac, ip=ip, ts=now, ip_ts=now if from_arp else None, vendor=vendor)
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
        self.apply_class(mac, from_identity(vendor=vendor))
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

    def _first_address(
        self, existing: Device | None, mac: str, ip: str | None, now: float, *, from_arp: bool
    ) -> str | None:
        """The address to give a device that has none, or None.

        ARP names its sender's own address. An IP packet does not: a router puts its MAC on
        every packet it passes on, from the internet or from another local network. So an IP
        packet's source is a placeholder at most, until the device speaks ARP: never for a
        known router, never an address that another device already has.
        """
        if not _usable_ip(ip) or (existing is not None and existing.ip):
            return None
        assert ip is not None
        if from_arp:
            holder = self.devices.holder_of_ip(ip, now - IP_HELD_S)
        elif existing is not None and existing.device_class is DeviceClass.ROUTER:
            return None
        else:
            holder = self.devices.holder_of_ip(ip, 0.0)
        return ip if holder is None or holder == mac else None

    def observe_activity(self, meta: PacketMeta) -> None:
        """Every frame: remember when its sender was last heard, and what it was doing.

        ``last_seen`` is the time of the last frame a device *sent*. Frames sent to it do
        not count: the network keeps talking to a device that has been unplugged.
        """
        mac = meta.src_mac
        if not mac:
            return
        self.observe_sent(mac, meta.ts)
        # Only ARP says which address a device uses. An IP packet's source may belong to a
        # device behind the sender, when that is a router.
        if meta.proto == "arp" and meta.src_ip and _usable_ip(meta.src_ip):
            named = self._addresses.get(mac)
            if named is None or meta.ts >= named[1]:  # frames can arrive out of order
                self._addresses[mac] = (meta.src_ip, meta.ts)
        for role_mac, verdict in self.roles.observe(meta):
            self.apply_class(role_mac, verdict)

    def observe_sent(self, mac: str, ts: float) -> None:
        """A frame that is counted but not read, such as IPv6: its sender is still there.

        It moves ``last_seen`` of a known device. It says too little to register a new one.
        """
        self._activity[mac] = max(self._activity.get(mac, ts), ts)

    def flush_activity(self, now: float, *, force: bool = False) -> int:
        """Write pending ``last_seen`` and addresses, at most every ``LAST_SEEN_INTERVAL_S``."""
        if not self._activity or (not force and 0 <= now - self._activity_written < LAST_SEEN_INTERVAL_S):
            return 0
        self._activity_written = now
        pending, self._activity = self._activity, {}
        addresses, self._addresses = self._addresses, {}
        # In the order they were claimed: a device that moved away frees its address for the
        # next one, also when both happened since the last write.
        for mac, (ip, ts) in sorted(addresses.items(), key=lambda item: item[1][1]):
            holder = self.devices.holder_of_ip(ip, ts - IP_HELD_S)
            if holder is None or holder == mac:  # else a conflict, which SR-20 reports
                self.devices.record_activity([(mac, ts, ip)])
        self.devices.record_activity([(mac, ts, None) for mac, ts in pending.items()])
        return len(pending)

    def clock_went_back(self, now: float) -> None:
        """Times later than ``now`` came from a wrong clock and prove nothing about order."""
        self._addresses = {mac: (ip, min(ts, now)) for mac, (ip, ts) in self._addresses.items()}
        self.devices.forget_future_addresses(now)

    def apply_class(self, mac: str, verdict: Verdict | None) -> bool:
        """Give a device its class when the evidence is better than what it has."""
        if verdict is None:
            return False
        device = self.devices.get_by_mac(mac)
        if device is None or not outranks(verdict, device):
            return False
        self.devices.set_class(
            device.device_id, verdict.device_class, source=verdict.source, reason=verdict.reason
        )
        fragile, reason = self.fragile.classify(
            vendor=device.vendor, hostname=device.hostname, model=device.model,
            device_class=verdict.device_class, services=device.services,
        )
        if fragile and not device.fragile and not owner_decided_fragile(device):
            self.devices.set_trust(device.device_id, device.trust, fragile=True, reason=reason)
        return True

    def register_appliance(self, macs: set[str], hostname: str | None) -> list[str]:
        """Name this SentryPi in the registry, if it has been seen. Returns its device ids.

        It stays an ordinary device for every rule: a compromised appliance must show.
        """
        ids: list[str] = []
        for mac in macs:
            device = self.devices.get_by_mac(mac)
            if device is None:
                continue
            ids.append(device.device_id)
            if hostname and device.hostname != hostname:
                device.hostname = hostname
                self.devices.upsert(device)
            self.apply_class(mac, Verdict(DeviceClass.COMPUTER, "appliance", "it is this SentryPi"))
        return ids

    def observe_announcement(self, ann: ServiceAnnouncement, now: float) -> DiscoveryEvent | None:
        """mDNS / SSDP / DHCP enrichment (T-DS-02, T-DS-03).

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
            ip_ts=now,
            vendor=vendor,
            hostname=ann.hostname or (existing.hostname if existing else None),
            model=ann.model,
            device_class=device_class if device_class is not DeviceClass.UNKNOWN else None,
        )
        if ann.service and ann.service not in device.services:
            device.services = [*device.services, ann.service]
            self.devices.upsert(device)
        if ann.model and (existing is None or existing.model != ann.model):
            self.devices.add_event(device.device_id, "announce", ts=now, detail=f"model={ann.model}")
        if device_class is DeviceClass.UNKNOWN:
            self.apply_class(mac, from_identity(
                vendor=device.vendor, hostname=device.hostname, model=device.model,
                services=device.services, vendor_class=(ann.raw or {}).get("vendor_class"),
            ))
            device = self.devices.get_by_mac(mac) or device

        fragile, reason = self.fragile.classify(
            vendor=vendor,
            hostname=ann.hostname,
            model=ann.model,
            device_class=device.device_class,
            services=device.services,
        )
        if fragile and not device.fragile and not owner_decided_fragile(device):
            self.devices.set_trust(device.device_id, device.trust, fragile=True, reason=reason)
        return None

    # ------------------------------------------------------------------
    def apply_policy(self, now: float) -> list[DiscoveryEvent]:
        """Re-evaluate the grace policy. Emits ``device_silent``/``device_new`` events."""
        out: list[DiscoveryEvent] = []
        if self.watching_since is None:
            self.watching_since = now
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
            heard = max(device.last_seen, self.watching_since)
            if (now - heard) > SILENT_AFTER_S and device.trust is TrustState.VERIFIED:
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
