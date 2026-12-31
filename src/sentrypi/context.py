"""Application wiring.

One place that constructs every component and one place that decides what a "tick"
means. Everything else is a module that does not know what it is plugged into, which
is what makes the same objects usable from a pytest, from the simulation runner, and
from the Flask process.

The tick order is the specification:

1. capture  → frames become observations
2. discovery→ new MACs become devices (and emit ``device_new``/``device_silent``)
3. rules    → observations are evaluated into detections
4. metrics  → rollups are stored and scored by the Isolation Forest
5. policy   → the 24/48/72 h grace state machine advances
6. health   → thermals, disk, throttling

Steps 1–4 must stay in that order: the contamination guard (step 3) has to run before
the Isolation Forest scores the same window (step 4).
"""

from __future__ import annotations

import logging
import sqlite3
import threading
from dataclasses import dataclass, field, replace
from datetime import datetime
from pathlib import Path
from typing import Any

from sentrypi.clock import Clock, resolve_timezone
from sentrypi.core.events import (
    EV_ALERT_NEW,
    EV_ALERT_SUMMARY,
    EV_ALERT_UPDATED,
    EV_DEVICE_UPDATED,
    EV_SYSTEM,
    EventBus,
)
from sentrypi.core.ids import new_id, stable_id
from sentrypi.core.models import (
    OPEN_ALERT_STATUSES,
    Device,
    DeviceClass,
    MetricSnapshot,
    Observation,
    TrustState,
)
from sentrypi.hal import HalBundle, load_hal
from sentrypi.hal.interfaces import PacketMeta, is_local_address
from sentrypi.hal.passive import NoBridge
from sentrypi.release import RuntimeNote, identify
from sentrypi.services.alerts.mitre import MitreMapper
from sentrypi.services.alerts.pipeline import AlertPipeline
from sentrypi.services.anomaly.service import AnomalyService
from sentrypi.services.backup import (
    BackupError,
    BackupService,
    RestoreResult,
    upgrade,
    without_the_past,
)
from sentrypi.services.bridge.manager import (
    BRIDGE_RULESET_PATH,
    BridgeManager,
    BridgeReport,
    BridgeState,
)
from sentrypi.services.capture.aggregator import MetricAggregator
from sentrypi.services.capture.destinations import DestinationTracker
from sentrypi.services.capture.traffic import DeviceTraffic
from sentrypi.services.capture.visibility import Visibility
from sentrypi.services.discovery.registry import (
    SYSTEM_OUI_PATHS,
    DiscoveryService,
    GracePolicy,
    OuiDb,
    device_profile,
)
from sentrypi.services.dns_security.adapter import DnsSecurityAdapter
from sentrypi.services.engines import Engine
from sentrypi.services.feeds.manager import BlocklistManager, GeoIpResolver, RefreshReport
from sentrypi.services.geomap import simulated_country
from sentrypi.services.health.monitor import HealthMonitor
from sentrypi.services.jobs import BackgroundJob, OneAtATime
from sentrypi.services.llm.templates import APPLIANCE_ROLE
from sentrypi.services.llm.worker import LlmWorker, build_backend
from sentrypi.services.monitoring.adapter import MonitoringAdapter
from sentrypi.services.nmap import NmapAdapter, PortScanRuns, hal_scanner, parse_scan_networks
from sentrypi.services.notify.ntfy import QueuedNotifier, build_notifier
from sentrypi.services.onboarding.consent import ConsentLog, ConsentNotice
from sentrypi.services.onboarding.permits import STORE_ERRORS, NotStored, Permits
from sentrypi.services.overview import ProblemWatch
from sentrypi.services.remediation.safeguards import TargetGuard, parse_targets
from sentrypi.services.remediation.service import RemediationService
from sentrypi.services.rules.engine import RuleEngine, load_rules
from sentrypi.services.snort.adapter import SnortAdapter
from sentrypi.services.soc.catalog import DetectionCatalog
from sentrypi.services.soc.engine_state import KINDS, EngineWatch
from sentrypi.services.suricata.adapter import SuricataAdapter
from sentrypi.services.threatintel import ThreatIntelEnricher, ThreatIntelManager
from sentrypi.services.vulnscan.permission import ScanPermissions
from sentrypi.services.vulnscan.scanner import (
    CveClient,
    ScanReport,
    ScanScheduler,
    VulnerabilityScanner,
)
from sentrypi.services.zeek.adapter import ZeekAdapter
from sentrypi.settings import Settings
from sentrypi.sim.ids_replay import SimulatedIdsFeed
from sentrypi.storage.cache import build_cache
from sentrypi.storage.db import Database
from sentrypi.storage.repos import (
    AlertMuteRepo,
    AlertRepo,
    CveRepo,
    DeviceRepo,
    MetricRepo,
    NetworkEventRepo,
    OtaRepo,
    PendingActionRepo,
    RemediationRepo,
    SessionRepo,
    SettingsRepo,
    UserRepo,
)
from sentrypi.storage.retention import RetentionJob

log = logging.getLogger(__name__)


class OperationBusy(RuntimeError):
    """The same kind of operation is running already."""


class OperationRefused(RuntimeError):
    """The operation is not allowed now; the message says why."""


# Capture is intentionally batched: a tick that tries to process an unbounded
# backlog stops being a tick. Overflow stays queued in the driver (and is counted
# there) rather than being dropped silently by the application.
# The scripted timeline of the simulator is replayed in small batches.
PACKETS_PER_TICK = 500
# Live capture hands over merged packets: one record per conversation per second.
CAPTURE_RECORDS_PER_TICK = 10_000
# Everything else is counted, not read. The console and the API say so.
ANALYSED_PROTOCOLS = ("IPv4", "ARP")
PASSIVE_NO_BLOCKING = (
    "SentryPi is only listening here (passive placement), so it cannot block traffic. "
    "Block the device on your router instead."
)
# How long the 02:00 scan waits for one that somebody started.
NIGHTLY_SCAN_WAITS_S = 3600
# How often the tick asks whether a blocklist is due. The refresh itself is daily.
FEED_CHECK_S = 300
# A clock that goes back further than this was set, not trimmed: rule windows start again.
CLOCK_STEP_S = 30.0
# A live tick comes every second. After a gap this long nobody was listening in between.
CLOCK_GAP_S = 300.0


@dataclass
class TickReport:
    packets: int = 0
    new_devices: int = 0
    observations: int = 0
    detections: int = 0
    stored_alerts: int = 0
    snapshots: int = 0
    trained: list[str] = field(default_factory=list)
    health_alerts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "packets": self.packets, "new_devices": self.new_devices,
            "observations": self.observations, "detections": self.detections,
            "stored_alerts": self.stored_alerts, "snapshots": self.snapshots,
            "trained": list(self.trained), "health_alerts": self.health_alerts,
        }


class Application:
    """The assembled appliance."""

    # Attached after construction by ``create_app`` (auth / runner) and by the live
    # tick loop. Declared here so type checkers see them without this module having
    # to import the API or simulation layers, which import it right back.
    auth: Any
    runner: Any
    tick_thread: Any
    pipeline: AlertPipeline

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Clock | None = None,
        scenario: Any = None,
        hal: HalBundle | None = None,
        notify: bool = True,
    ) -> None:
        self.settings = settings
        self.clock = clock or Clock(time_scale=settings.time_scale)
        self.bus = EventBus()
        self.stopping = threading.Event()

        # --- storage ---------------------------------------------------
        self.db = Database(settings.db_path)
        # Database backups (None when the database lives only in memory, as in tests).
        self.backups: BackupService | None = None
        if str(settings.db_path) != ":memory:":
            self.backups = BackupService(
                self.db,
                settings.backup_dir or settings.data_dir / "backups",
                retention_days=settings.backup_retention_days,
            )
        try:
            self.schema_version = upgrade(self.db, self.backups)
        except BaseException:
            self.db.close()
            raise
        self.cache = build_cache(settings.cache_backend, settings.redis_url)
        self.devices = DeviceRepo(self.db)
        self.metrics = MetricRepo(self.db)
        self.alerts = AlertRepo(self.db)
        self.alert_mutes = AlertMuteRepo(self.db)
        self.pending = PendingActionRepo(self.db)
        self.audit = RemediationRepo(self.db)
        self.sessions = SessionRepo(self.db)
        self.users = UserRepo(self.db)
        self.settings_repo = SettingsRepo(self.db)
        self.cve_repo = CveRepo(self.db)
        self.ota_repo = OtaRepo(self.db)
        self.retention = RetentionJob(
            self.db,
            retention_days=settings.retention_days,
            warn_pct=settings.disk_warn_pct,
            prune_pct=settings.disk_prune_pct,
            network_retention_days=settings.zeek_retention_days,
        )

        # --- hardware --------------------------------------------------
        self.hal = hal or load_hal(settings, scenario)
        if settings.topology == "passive":
            # Not merely refused further up: no code path can reach the kernel or the helper.
            self.hal = replace(self.hal, bridge=NoBridge())
        self.bridge = BridgeManager(
            self.hal.bridge,
            self.hal.watchdog,
            wan_if=self.hal.profile.get("bridge", {}).get("wan_if", "eth0"),
            lan_if=self.hal.profile.get("bridge", {}).get("lan_if", "eth1"),
            watchdog_s=settings.bridge_watchdog_s,
            on_event=lambda event, payload: self.bus.publish(
                event if event.startswith("bridge") else EV_SYSTEM, payload
            ),
            simulated=self.hal.mode == "mock",
        )

        # --- detection -------------------------------------------------
        self.oui = OuiDb(settings.config_dir / "oui.txt", system_paths=SYSTEM_OUI_PATHS)
        self.discovery = DiscoveryService(self.devices, oui_db=self.oui)
        self.mitre = MitreMapper(settings.config_dir / "mitre_map.yaml")
        self.tz = resolve_timezone(settings.timezone)
        self.rules = RuleEngine(
            load_rules(settings.config_dir / "static_rules.yaml"),
            metric_repo=self.metrics,
            trust_lookup=self._trust_of,
            device_name_lookup=self._name_of,
            profile_lookup=self._profile_of,
            tz=self.tz,
            last_alert=lambda key, after, until: self.alerts.last_ts(key, after=after, until=until),
        )
        self.mitre.verify_coverage(
            [s.id for s in self.rules.specs],
            {s.id: list(s.mitre) for s in self.rules.specs},
        )
        self.soc_catalog = DetectionCatalog.load(
            self.rules, settings.config_dir / "suricata" / "rules" / "sentrypi.rules"
        )
        self.aggregator = MetricAggregator(bus=self.bus, mac_to_device=self._device_id_for_mac)
        self.anomaly = AnomalyService(
            self.metrics,
            self.devices,
            model_dir=settings.data_dir / "models",
            enabled=settings.anomaly_detection_enabled,
            settings_repo=self.settings_repo,
            min_clean_snapshots=settings.anomaly_min_clean_snapshots,
            min_days=settings.anomaly_min_days,
            contamination_abort_pct=settings.anomaly_contamination_abort_pct,
            extension_days=settings.anomaly_extension_days,
            on_notice=lambda alert: self.pipeline.submit(
                _as_detection(alert), now=alert.ts or self.clock.now()
            ),
        )

        # --- translation and notification ------------------------------
        self.serial = self._serial()
        backend = build_backend(settings.llm_mode, settings.llm_model_path)
        self.llm = LlmWorker(
            backend=backend,
            prompt_path=settings.config_dir / "translation.md",
            on_translated=self._on_translated,
            enabled=settings.llm_enabled,
        )
        self.notifier = (
            QueuedNotifier(build_notifier(settings, settings_repo=self.settings_repo))
            if notify
            else _NullNotifier()
        )

        # --- pipeline --------------------------------------------------
        self.pipeline = AlertPipeline(
            alerts=self.alerts,
            devices=self.devices,
            bus=self.bus,
            mitre=self.mitre,
            anomaly=self.anomaly,
            translator=self.llm,
            notifier=self.notifier,
            mutes=self.alert_mutes,
            catalog=self.soc_catalog,
        )

        # --- optional Snort IDS -----------------------------------------
        # Log followers save their place in app_settings, so a restart resumes where it
        # stopped: nothing written while SentryPi was down is skipped or replayed.
        self.snort = SnortAdapter(
            settings, pipeline=self.pipeline, devices=self.devices, checkpoints=self.settings_repo
        )

        # --- optional Suricata IDS (reads eve.json) -----------------------
        # On mock hardware the simulated feed writes recorded real Suricata alerts into
        # a local eve.json and the same adapter follows it (sentrypi.sim.ids_replay).
        self.sim_ids: SimulatedIdsFeed | None = None
        suricata_settings: Any = settings
        zeek_settings: Any = settings
        if settings.sim_ids:
            if settings.hal != "mock":
                raise ValueError("SENTRYPI_SIM_IDS is only allowed with HAL=mock")
            sim_log = settings.data_dir / "sim" / "suricata" / "eve.json"
            sim_zeek = settings.data_dir / "sim" / "zeek"
            self.sim_ids = SimulatedIdsFeed(
                settings.config_dir / "suricata" / "sim" / "recorded_eve.jsonl",
                sim_log,
                self.devices,
                zeek_recorded=settings.config_dir / "zeek" / "sim" / "recorded_zeek.jsonl",
                zeek_dir=sim_zeek,
            )
            suricata_settings = settings.model_copy(
                update={"suricata_enabled": True, "suricata_eve_log": str(sim_log)}
            )
            zeek_settings = settings.model_copy(
                update={"zeek_enabled": True, "zeek_log_dir": str(sim_zeek)}
            )
        self.suricata = SuricataAdapter(
            suricata_settings, pipeline=self.pipeline, checkpoints=self.settings_repo
        )

        # --- optional Zeek protocol visibility ---------------------------
        self.network_events = NetworkEventRepo(self.db)
        self.zeek = ZeekAdapter(
            zeek_settings, pipeline=self.pipeline, devices=self.devices,
            checkpoints=self.settings_repo, network=self.network_events,
        )

        # --- optional threat intelligence --------------------------------
        # Off unless a provider is enabled with an API key. New alerts that name a
        # public address are looked up on a background thread and annotated.
        self.threat_intel = ThreatIntelManager(settings, pipeline=self.pipeline)
        self.threat_enricher = ThreatIntelEnricher(
            self.threat_intel, self.alerts, self.bus, cache=self.cache,
            daily_limit=settings.threat_intel_daily_limit, clock=self.clock.now,
        )

        # --- optional DNS security visibility ----------------------------
        self.dns_security = DnsSecurityAdapter(
            settings, pipeline=self.pipeline, checkpoints=self.settings_repo
        )

        # Each of the four behind a wrapper: what goes wrong with one stays with it.
        self.engines = (
            Engine("Snort", self.snort, lambda: self.snort.enabled),
            Engine("Suricata", self.suricata, lambda: self.suricata.enabled),
            Engine("Zeek", self.zeek, lambda: bool(self.zeek.settings.zeek_enabled)),
            Engine("DNS filter", self.dns_security, lambda: bool(self.dns_security.settings.dns_security_enabled)),
        )

        self.engine_watch = EngineWatch(self.hal.health, settings)

        # --- optional monitoring -----------------------------------------
        self.monitoring = MonitoringAdapter(settings, pipeline=self.pipeline)

        # --- operations -------------------------------------------------
        self.feeds = BlocklistManager(
            data_dir=settings.data_dir / "feeds",
            fixtures_dir=settings.config_dir / "feed_fixtures",
        )
        self.geoip = GeoIpResolver(
            mmdb_path=settings.data_dir / "GeoLite2-Country.mmdb", cache=self.cache
        )
        if self.hal.mode == "mock" and self.geoip.reader is None:
            # Simulated traffic goes to simulated places; the map labels it as such.
            self.geoip.simulated_country = simulated_country
        self.destinations = DestinationTracker()
        self.traffic = DeviceTraffic()
        self.visibility = Visibility()
        # This machine's own devices in the registry: its traffic is captured too.
        self.own_macs: set[str] = set()
        self.appliance_ids: set[str] = set()
        self.health = HealthMonitor(
            self.hal.health, disk_warn_pct=settings.disk_warn_pct, disk_prune_pct=settings.disk_prune_pct
        )
        scan_networks = parse_scan_networks(settings.scan_networks)
        self.scanner = VulnerabilityScanner(
            self.hal.scanner,
            cve_client=CveClient(cache=self.cache, api_key=settings.nvd_api_key),
            cve_repo=self.cve_repo,
            networks=scan_networks,
            guard=self._vulnerability_scan_refusal,
        )
        self.scan_scheduler = ScanScheduler(self.scanner, tz=self.tz)
        #: Held by whichever scan is running now, of any kind.
        self.scan_slot = OneAtATime()
        self._bridge_switch = threading.Lock()
        # On-demand port scans of one device, confirmed by the owner (M06).
        self.port_scans = PortScanRuns(
            NmapAdapter(
                self.devices, pipeline=self.pipeline, scanner=hal_scanner(self.hal.scanner),
                networks=scan_networks,
            ),
            audit=self.audit,
            ready=self.scan_blocked_reason,
            authorize=self._port_scan_refusal,
            clock=self.clock.now,
            slot=self.scan_slot,
        )
        # Next to the database, because they belong to it.
        self.permits = Permits(
            settings.db_path.parent / "permits" if settings.db_path != Path(":memory:") else None)
        self.consent = ConsentLog(self.settings_repo, self.audit, self.permits)
        #: What consent does not contain: the permission to probe one device (vulnscan/permission.py).
        self.scan_permissions = ScanPermissions(self.settings_repo, self.audit, self.permits)
        self.hal.scanner.stop_when = self._scan_must_stop
        self.consent_notice = ConsentNotice(settings.consent_file or settings.data_dir / "consent.json")
        #: A withdrawal (by whom, when) that the database has not taken yet. It counts already.
        self._unsaved_withdrawal: tuple[str, float] | None = None
        #: Why its permit could not be removed. With an unsaved withdrawal, a restart would find both.
        self._permit_problem: str | None = None
        #: Why a withdrawal could not be stored if it came now. Nobody listens until that is solved.
        self._unprovable: str | None = None
        #: Why the answer cannot be read, or None. Without an answer nobody listens.
        self.consent_problem: str | None = None
        #: What did not stop when it was told to.
        self.not_stopped: list[str] = []
        self.target_guard = TargetGuard(
            self.devices,
            own=lambda: {*self.hal.identity.own_macs(), *self.hal.identity.own_ips()},
            gateways=self.hal.identity.gateway_ips,
            listed=parse_targets(settings.protected_targets),
        )
        self.remediation = RemediationService(
            bridge=self.bridge,
            pending=self.pending,
            audit=self.audit,
            devices=self.devices,
            alerts=self.alerts,
            unavailable=PASSIVE_NO_BLOCKING if settings.topology == "passive" else None,
            guard=self.target_guard,
            ready=self._no_enforcement,
            owner=self._holder_of,
            moved=self._no_longer,
        )

        self.grace = GracePolicy(
            settings.grace_listen_h, settings.grace_review_h, settings.grace_fragile_h
        )
        self.discovery.grace = self.grace

        self.release = identify()
        self.runtime_note = RuntimeNote(settings.data_dir) if self.backups is not None else None
        self._packet_cursor: int = 0
        self._time_origin: float | None = None
        # MAC -> device_id. The tick looks this up for every frame; without the
        # cache that was two or three SQL queries per packet.
        self._mac_cache: dict[str, str] = {}
        self._announced: set[str] = set()
        # MACs whose first wire sighting has already been submitted to discovery,
        # so device_new fires once per device regardless of whether an mDNS/SSDP
        # announcement already created its record.
        self._traffic_seen: set[str] = set()
        self._trust_seeded = False
        self._last_policy = 0.0
        self._last_health = 0.0
        self._last_train = 0.0
        self._last_retention = 0.0
        self._last_feed_check: float | None = None
        self._reported_drops = 0
        self._capture_failures = 0
        self._visibility_state = ""
        self._feeds_changed = threading.Event()
        self.feed_job = BackgroundJob("feed-refresh")
        self.scan_job = BackgroundJob("nightly-scan")
        self.backup_job = BackgroundJob("daily-backup")
        self._last_backup_check: float | None = None
        self.last_scheduled_backup: dict[str, Any] | None = None
        self.last_scheduled_scan: dict[str, Any] | None = None
        self._last_tick: float | None = None
        self.problems = ProblemWatch()
        self._counts_changed = threading.Event()
        for event in (EV_ALERT_NEW, EV_ALERT_UPDATED):
            self.bus.subscribe(event, lambda _event, _payload: self._counts_changed.set())
        self._booted = False
        self._stored_try = 0.0
        self._proof_try = 0.0
        self._permission_try = 0.0
        self._stop_try = 0.0
        self._listening = False
        self._round = threading.RLock()  # one processing round, or one change of consent

    # ------------------------------------------------------------------
    # lookups used by the rules engine
    # ------------------------------------------------------------------
    def _trust_of(self, device_id: str) -> str:
        device = self.devices.get(device_id)
        return device.trust.value if device else "unknown"

    def _name_of(self, device_id: str) -> str | None:
        device = self.devices.get(device_id)
        return device.display_name if device else None

    def _profile_of(self, device_id: str) -> frozenset[str]:
        device = self.devices.get(device_id)
        return device_profile(device) if device else frozenset()

    def _device_id_for_mac(self, mac: str) -> str | None:
        if not mac:
            return None
        cached = self._mac_cache.get(mac)
        if cached is not None:
            return cached
        device = self.devices.get_by_mac(mac)
        if device is None:
            return None
        self._mac_cache[mac] = device.device_id
        return device.device_id

    def _is_protected(self, ip: str) -> bool:
        """Whether an address belongs to this appliance, the gateway or the owner's list."""
        try:
            return self.target_guard("block_ip", ip) is not None
        except ValueError:
            return False

    def _no_enforcement(self, action: str, params: dict[str, Any]) -> str | None:
        """Why a block would have no effect right now, or None. A website block needs no bridge."""
        rate = getattr(self.hal.bridge, "RATE", None)
        if action == "rate_limit" and rate is not None and params.get("kbps") != rate:
            return f"Only {rate} kbytes/second can be applied on this SentryPi"
        found = self.bridge.enforcement()
        return found["reason"] if found["state"] == "none" and action != "dns_block" else None

    def _serial(self) -> str:
        try:
            return self.hal.identity.serial()
        except Exception:  # noqa: BLE001
            return "DEV000000000000"

    def _on_translated(self, alert_id: str, text: str, status: str) -> None:
        self.pipeline.attach_translation(alert_id, text, status)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def start(self, *, activate_bridge: bool = False) -> None:
        self.feeds.load_cached("tor_exit")
        self.feeds.load_cached("firehol_level1")
        self.feeds.load_cached("domain_blocklist")
        self.rules.load_blocklists(self.feeds.for_rules())
        for device in self.devices.list(limit=5000):
            self._mac_cache[device.mac] = device.device_id
            if self.is_live:
                # Met before this start: its next frame must not raise "a new device joined".
                self.discovery.seen_macs.add(device.mac)
            # Persisted models were previously written but never restored, so a
            # restart silently retrained everything from scratch.
            self.anomaly.load_existing(device.device_id)
        # Seed scenario devices declared as already-reviewed ("known") so their
        # first announcement or frame does not emit a spurious ``device_new``.
        # Quiet-home devices are known household devices; only genuinely new
        # hardware should raise SR-05 / SR-21. Duck-typed to the mock bundle so
        # context stays free of mock-specific imports.
        self._seed_known_devices()
        self._find_self()
        self.llm.start()
        if activate_bridge and self.settings.topology == "passive":
            log.warning("not activating the bridge: SENTRYPI_TOPOLOGY=passive only listens")
        elif activate_bridge:
            report = self.bridge.activate(ruleset_path=BRIDGE_RULESET_PATH)
            log.info("bridge activation: %s", report.to_dict())
        self.remediation.reconcile(self.clock.now())
        self._settle_consent(self.clock.now())
        self._prove_consent()
        allowed = self.monitoring_allowed()
        self._tell_engines()
        if allowed:
            self._start_listening()
        else:
            log.warning("not monitoring: nobody has confirmed consent for this network in the console yet")
        self.monitoring.start()
        self.threat_enricher.start()
        self._booted = True
        log.info("this is SentryPi %s, release %s (%s)", self.release["version"],
                 self.release["release_id"] or "unknown", self.release["source"])
        if self.runtime_note is not None:
            self.runtime_note.write(schema=self.schema_version, db_path=self.settings.db_path)

    # -- consent (report 6.17) -----------------------------------------------
    def monitoring_allowed(self) -> bool:
        """Whether SentryPi may listen: consent is given, or there is no real network to listen to.

        A scripted scenario shows nobody's traffic, so it plays without an answer. After a
        withdrawal it stops as well, so that the console never says one thing and does another.
        An answer that cannot be read is no answer, and neither is one that could not be taken back.
        """
        if self._unsaved_withdrawal is not None or self._unprovable is not None:
            return False
        try:
            allowed = self.consent.given() or (not self.is_live and not self.consent.withdrawn())
        except STORE_ERRORS as exc:
            if self.consent_problem is None:
                log.error("cannot read whether there is consent, so nothing is monitored: %s", exc)
            self.consent_problem = str(exc)
            return False
        self.consent_problem = None
        return allowed

    def give_consent(self, *, actor: str) -> bool:
        with self._round:
            now = self.clock.now()
            if self._unsaved_withdrawal is not None:
                self.consent.withdraw(actor=self._unsaved_withdrawal[0], now=self._unsaved_withdrawal[1])
                self._unsaved_withdrawal = None  # stored, and older than the answer that follows
            changed = self.consent.give(actor=actor, now=now)
            self._permit_problem = self._unprovable = None
            if self._booted:
                self._follow_consent()
        self._tell_consent()
        return changed

    def withdraw_consent(self, *, actor: str) -> bool:
        """Stop listening. When this returns, nothing here reads the network or the engines' logs.

        That also holds when the answer cannot be stored: :class:`NotStored` is raised after
        everything stopped, says whether a restart could bring the consent back, and storing it is
        tried again every minute. Suricata, Snort and Zeek are programs of their own, which
        :meth:`engines_capturing` tells about.
        """
        with self._round:
            now = self.clock.now()
            waiting = self._unsaved_withdrawal
            self._unsaved_withdrawal = waiting or (actor, now)  # counts from here on
            # Two places, of which one is enough: a restart needs both to go on monitoring.
            self._drop_permit()
            changed, failed = True, None
            try:
                changed = self.consent.withdraw(actor=self._unsaved_withdrawal[0], now=self._unsaved_withdrawal[1])
                self._unsaved_withdrawal = None
            except STORE_ERRORS as exc:
                failed = exc
                self._stored_try = now
                log.error("the withdrawal of consent counts, but could not be stored: %s", exc)
            changed = changed or waiting is not None
            if changed:
                self._end_scan_permissions(actor)
            if self._booted:
                self._follow_consent()
        self._tell_consent()
        if failed is not None:
            raise NotStored(str(failed), survives_restart=self._permit_problem is None) from failed
        return changed

    def _end_scan_permissions(self, actor: str) -> None:
        """Nobody may probe devices of a network that may not be listened to."""
        self._permission_try = self.clock.now()
        self.scan_permissions.withdraw_all(actor=actor, now=self.clock.now())

    def _drop_permit(self) -> None:
        try:
            self.consent.drop_permit()
            self._permit_problem = None
        except OSError as exc:
            self._permit_problem = str(exc)
            log.error("the permit of the consent could not be removed: %s", exc)

    def _settle_consent(self, now: float) -> None:
        """A recorded consent without its permit has ended, whatever the database says."""
        if self._unsaved_withdrawal is not None:
            return
        try:
            if self.consent.settle(now=now):
                self._end_scan_permissions("system")
                log.error("the recorded consent was not confirmed by its permit, so it does not count: "
                          "it was withdrawn and not stored, or this is an older database")
        except STORE_ERRORS as exc:
            if self.consent_problem is None:
                log.error("the recorded consent could not be checked: %s", exc)

    def _prove_consent(self) -> None:
        """Before listening: could a withdrawal be stored at all? If not, nobody listens.

        Otherwise a disk that fails for good would let every restart find the earlier answer.
        """
        self._proof_try = self.clock.now()
        problem = None
        try:
            if self.consent.given():
                self.consent.renew_permit()
        except OSError as exc:
            problem = str(exc)
        except sqlite3.Error:
            pass  # monitoring_allowed says so
        if problem and problem != self._unprovable:
            log.error("not monitoring: a withdrawal of consent could not be stored: %s", problem)
        self._unprovable = problem

    def consent_state(self) -> dict[str, Any]:
        """For the status page: what counts, and what is wrong with how it is stored."""
        problem, survives = None, True
        if self._unsaved_withdrawal is not None:
            survives = self._permit_problem is None
            problem = ("The withdrawal of consent counts, but the database has not taken it yet. SentryPi tries "
                       "every minute. ") + (
                "A restart does not bring the consent back." if survives else
                "Nothing could be stored, so a restart might find the earlier consent. Do not restart SentryPi "
                "before this message is gone. If you must, stop its service and delete the file "
                f"{self.permits.folder}/monitoring first.")
        elif self._unprovable is not None:
            problem = ("SentryPi does not monitor, because it could not store a withdrawal of consent: "
                       f"{self._unprovable}. Check the disk and the rights on {self.permits.folder}.")
        elif self.consent_problem is not None:
            problem = f"The consent cannot be read, so nothing is monitored: {self.consent_problem}"
        elif self.consent_notice.problem and self.engines_capturing():
            problem = ("The detection engines could not be told about the consent: "
                       f"{self.consent_notice.problem}. Check them by hand.")
        return {"given": self.consent_given(), "monitoring_allowed": self.monitoring_allowed(),
                "problem": problem, "survives_restart": survives}

    def engines_capturing(self) -> list[str]:
        """Engines that are seen running by themselves, whatever SentryPi does with their logs."""
        if self.sim_ids is not None:
            return []
        return [kind.title for name, kind in KINDS.items() if self.engine_watch.look(name)["process"]]

    def _store_withdrawal(self, now: float) -> None:
        """Try again to store a withdrawal, in both places."""
        if self.scan_permissions.unsaved and abs(now - self._permission_try) >= 60:
            self._permission_try = now
            self.scan_permissions.retry(now)
        if (self._unsaved_withdrawal is None and self._permit_problem is None) or abs(now - self._stored_try) < 60:
            return
        self._stored_try = now
        if self._permit_problem is not None:
            self._drop_permit()
        if self._unsaved_withdrawal is None:
            return
        actor, when = self._unsaved_withdrawal
        try:
            self.consent.withdraw(actor=actor, now=when)
        except STORE_ERRORS:
            return
        self._unsaved_withdrawal = None
        log.warning("the withdrawal of consent is stored now")

    def consent_given(self) -> bool:
        """Whether there is an answer that counts now. False when it cannot be read."""
        if self._unsaved_withdrawal is not None or self._unprovable is not None:
            return False
        try:
            return self.consent.given()
        except STORE_ERRORS:
            return False

    def _tell_engines(self) -> None:
        """Say it to programs outside this process (deploy/engines/consent_guard.py)."""
        if self.settings.db_path != Path(":memory:"):
            self.consent_notice.write(given=self.consent_given(), now=self.clock.now())

    def _tell_consent(self) -> None:
        self.bus.publish(EV_SYSTEM, {"capture": self.capture_status(), "consent": self.consent_given()})

    def _follow_consent(self) -> None:
        """Start or stop listening when the answer has changed. Caller holds the round lock."""
        if self._unprovable is not None and abs(self.clock.now() - self._proof_try) >= 60:
            self._prove_consent()
        allowed = self.monitoring_allowed()
        if not allowed:
            self._settle_consent(self.clock.now())
        self._tell_engines()
        if allowed and not self._listening:
            # What the engines wrote before the answer was not agreed to: begin at the end.
            for key in self.settings_repo.all():
                if key.startswith("tailer:"):
                    self.settings_repo.set(key, None)
            self._skip_scripted()
            self._start_listening()
            log.info("monitoring started: consent is recorded")
        elif self._listening and not allowed:
            self._stop_listening()
            log.warning("monitoring stopped: there is no consent for this network")
        elif self.not_stopped and not allowed and abs(self.clock.now() - self._stop_try) >= 60:
            self._stop_listening()

    def _start_listening(self) -> None:
        # Noted first: whatever fails from here on, a withdrawal finds something to stop.
        self._listening, self.not_stopped = True, []
        self.hal.packet_source.start()
        for engine in self.engines:
            engine.start(self.clock.now())

    def _stop_listening(self) -> None:
        source, self.not_stopped = self.hal.packet_source, []
        try:
            source.stop()
        except Exception:  # noqa: BLE001 - the engines must be stopped too
            log.exception("packet capture did not stop")
            self.not_stopped.append("Packet capture")
        self.not_stopped += [engine.name for engine in self.engines if not engine.stop()]
        # Frames that arrived and were not analysed yet are dropped, and half-counted windows
        # cannot raise an alert later.
        drain = getattr(source, "drain", None)
        while callable(drain) and drain(CAPTURE_RECORDS_PER_TICK):
            pass
        for name in ("drain_announcements", "drain_unsupported"):
            rest = getattr(source, name, None)
            if callable(rest):
                rest()
        self.aggregator.reset()
        self.rules.forget_windows()
        self._listening = False
        self._stop_try = self.clock.now()

    def _skip_scripted(self) -> None:
        """A scenario goes on while nobody listens; its frames of that time are not made up for."""
        traffic = getattr(self.hal.packet_source, "traffic", None)
        if traffic is None or self._time_origin is None:
            return
        elapsed = self.clock.now() - self._time_origin
        timeline = traffic.timeline()
        while self._packet_cursor < len(timeline) and timeline[self._packet_cursor][0] <= elapsed:
            self._packet_cursor += 1

    def _find_self(self) -> None:
        """Recognise this appliance among the devices it sees, by its interfaces' MACs."""
        identity = self.hal.identity
        self.own_macs = identity.own_macs()
        self.appliance_ids = set(
            self.discovery.register_appliance(self.own_macs, identity.hostname())
        )

    def _seed_known_devices(self) -> None:
        """Register scenario devices declared as already-reviewed so they never
        emit ``device_new`` on first announcement or frame.

        The scenario is reached through the mock packet source's traffic object
        (duck-typed); lab and real bundles have no scripted scenario, so this is
        a no-op there.
        """
        source = self.hal.packet_source
        traffic = getattr(source, "traffic", None)
        scenario = getattr(traffic, "scenario", None) if traffic is not None else None
        if scenario is None:
            return
        for spec in getattr(scenario, "devices", []):
            if not getattr(spec, "known", False):
                continue
            device_id = stable_id(spec.mac)
            self.devices.upsert(
                Device(
                    device_id=device_id,
                    mac=spec.mac,
                    ip=spec.ip,
                    hostname=spec.hostname,
                    vendor=spec.vendor,
                    device_class=DeviceClass(spec.device_class),
                    trust=TrustState.VERIFIED,
                    first_seen=self.clock.now(),
                    last_seen=self.clock.now(),
                    services=list(spec.services or []),
                )
            )
            self._mac_cache[spec.mac] = device_id

    def stop(self) -> None:
        if self.stopping.is_set():
            return
        self.stopping.set()
        # First whatever still ticks: it reads and writes the database that closes below.
        ticking = getattr(self, "tick_thread", None)
        if ticking is not None and ticking is not threading.current_thread():
            ticking.join(timeout=10)
        runner = getattr(self, "runner", None)
        if runner is not None:
            runner.stop()
            if runner.is_alive() and runner is not threading.current_thread():
                runner.join(timeout=10)
        # Let a running refresh or scan finish its current step before the database
        # closes under it. Both threads are daemons, so this cannot hang shutdown.
        self.feed_job.join(timeout=5)
        self.scan_job.join(timeout=5)
        self.backup_job.join(timeout=30)
        self.port_scans.join(timeout=5)
        self.threat_enricher.stop()
        self.hal.packet_source.stop()
        self.llm.stop()
        for engine in self.engines:
            engine.stop()
        self.monitoring.stop()
        try:
            self.discovery.flush_activity(self.clock.now(), force=True)
        except sqlite3.Error as exc:  # the rest must end all the same
            log.error("the last activity of the devices could not be stored: %s", exc)
        stop_notifier = getattr(self.notifier, "stop", None)
        if callable(stop_notifier):
            stop_notifier()
        self.db.close()
        if self.runtime_note is not None:
            self.runtime_note.remove()

    # ------------------------------------------------------------------
    # the tick
    # ------------------------------------------------------------------
    def tick(self, now: float | None = None, *, packets: list[PacketMeta] | None = None) -> TickReport:
        # Withdrawing consent takes the same lock, so no round is still reading when it returns.
        with self._round:
            return self._tick(now, packets=packets)

    def _tick(self, now: float | None, *, packets: list[PacketMeta] | None) -> TickReport:
        now = now if now is not None else self.clock.now()
        report = TickReport()
        if self._booted:  # first: nothing that fails below may keep it from being looked at
            self._store_withdrawal(now)
            self._follow_consent()
        self._follow_clock(now)

        # 1. capture
        paused = self._booted and not self.monitoring_allowed()
        frames = [] if paused else packets if packets is not None else self._drain(now)
        report.packets = len(frames)
        observations: list[Observation] = []
        if not paused:
            observations.extend(self._emit_announcements(now))
        for meta in frames:
            # First wire sighting of a source MAC: ask discovery whether it is a
            # new device. Announcements enrich the record but do not mark a MAC as
            # seen on the wire, so a device that was only announced still raises
            # device_new when its first frame arrives.
            if meta.src_mac and meta.src_mac not in self._traffic_seen:
                self._traffic_seen.add(meta.src_mac)
                event = self.discovery.observe_frame(
                    meta.src_mac, meta.src_ip, meta.ts, from_arp=meta.proto == "arp"
                )
                if event is not None:
                    report.new_devices += 1
                    observations.append(
                        Observation(kind="device_new", device_id=event.device_id, ts=meta.ts,
                                    fields={"detail": event.detail})
                    )
                if meta.src_mac in self.own_macs:
                    self._find_self()
            self.discovery.observe_activity(meta)
            self.traffic.observe(meta, *self._endpoints(meta))
            self.visibility.observe(meta.src_mac, meta.dst_mac, meta.packets, meta.ts, self.own_macs)
            device_id = self.aggregator.device_for(meta)
            observations.extend(self.aggregator.ingest(meta, device_id=device_id, now=meta.ts))
            self.destinations.observe(meta, device_id)

        self._observe_unsupported(now)
        self.discovery.flush_activity(now)

        # 2. policy events become observations too. The 24/48/72 h state machine is
        # measured in hours: running it on every one-second tick meant a full
        # device scan 86,400 times a day for no benefit.
        if now - self._last_policy >= 60:
            self._last_policy = now
            self.aggregator.prune(now)
            for event in self.discovery.apply_policy(now):
                observations.append(
                    Observation(kind=event.kind, device_id=event.device_id, ts=now,
                                fields={"detail": event.detail})
                )
                self.bus.publish(
                    EV_DEVICE_UPDATED, {"device_id": event.device_id, "event": event.kind}
                )

        # 3. rules
        for obs in observations:
            if obs.kind == "arp_conflict":  # SR-20 is never "only a new lease" for these
                obs.fields["protected"] = self._is_protected(str(obs.fields["ip"]))
            self.rules.observe(obs)
        report.observations = len(observations)
        detections = self.rules.evaluate(now)
        report.detections = len(detections)
        for detection in detections:
            if detection.alert.device_id in self.appliance_ids:
                # Still raised: a compromised appliance must show. Only said plainly.
                detection.alert.evidence["device_role"] = APPLIANCE_ROLE
            if self.pipeline.submit(detection, now=detection.alert.ts or now) is not None:
                report.stored_alerts += 1
        for device_id, rule_id in self.rules.ongoing:
            self.anomaly.note_hit(device_id, now, rule_id)

        # 3b. Snort IDS (optional) — detection-only, flows through the same
        # pipeline as rule and anomaly detections.
        snort, suricata, zeek, dns = self.engines
        report.detections += snort.poll(now)

        # 3b'. Suricata IDS, the signature engine — eve.json alert records, detection-only.
        if self.sim_ids is not None:
            self.sim_ids.tick(now)
        report.detections += suricata.poll(now)

        # 3c. Zeek IDS (optional) — protocol-level detection, flows through the same
        # pipeline as rule and anomaly detections.
        report.detections += zeek.poll(now)

        # 3d. DNS security (optional) — DNS query observation, flows through same pipeline.
        report.detections += dns.poll(now)

        for name, engine in (("suricata", suricata), ("snort", snort), ("zeek", zeek), ("dns", dns)):
            self.problems.note(name, engine.status(), now)

        # 3e. Monitoring (optional) — host/service health metrics, flows through pipeline.
        mon_submitted = self.monitoring.poll(now=now)
        report.detections += mon_submitted

        # 4. metrics + anomaly
        if not paused:
            self._train_and_score(now, report)

        # 5. housekeeping
        if now - self._last_health > 60:
            self._last_health = now
            self._report_capture_drops()
            if self.is_live:
                self._find_self()  # an adapter that was added or changed is not a stranger
            snapshot = self.health.check(now)
            for detection in snapshot.alerts:
                if self.pipeline.submit(detection, now=now) is not None:
                    report.health_alerts += 1
            self.bus.publish(EV_SYSTEM, {"health": snapshot.reading, "capture": self.capture_status(),
                                         "self_protection": snapshot.self_protection})
            self._counts_changed.set()  # alerts also leave the 24-hour count by getting old

        self._scheduled_jobs(now)

        if now - self._last_retention > 3600:
            self._last_retention = now
            self.destinations.prune(now)
            self.retention.run(now, disk_used_pct=self.health.reading_disk())

        if self.anomaly.enabled and not paused and now - self._last_train > 900:
            self._last_train = now
            for device in self.devices.list():
                if self.anomaly.maybe_train(device.device_id, now).get("trained"):
                    report.trained.append(device.device_id)

        # Last, so one event covers everything this tick raised. A console that is told the
        # counts does not have to ask for them, however many alerts arrive.
        if self._counts_changed.is_set():
            self._counts_changed.clear()
            self.bus.publish(EV_ALERT_SUMMARY, self.alert_summary(now))
        return report

    @property
    def last_tick(self) -> float | None:
        """When the last processing round began, or None before the first."""
        return self._last_tick

    def alert_summary(self, now: float | None = None) -> dict[str, Any]:
        """The severity counts the console shows, pushed and on request alike."""
        now = self.clock.now() if now is None else now
        return {
            "now": now,
            "open": self.alerts.counts_by_severity(statuses=OPEN_ALERT_STATUSES),
            "unread": self.alerts.counts_by_severity(statuses=("new",)),
            "last_24h": self.alerts.counts_by_severity(now - 86400),
            "last_7d": self.alerts.counts_by_severity(now - 7 * 86400),
        }

    # ------------------------------------------------------------------
    # the clock
    # ------------------------------------------------------------------
    def _follow_clock(self, now: float) -> None:
        """Notice that the system clock was corrected, or that the machine was suspended."""
        previous, self._last_tick = self._last_tick, now
        if previous is None:
            self.discovery.clock_went_back(now)  # it may have, while SentryPi was stopped
            return
        if now < previous:
            # "An hour since the last run" must not become "when the clock is there again".
            self._last_policy = min(self._last_policy, now)
            self._last_health = min(self._last_health, now)
            self._last_train = min(self._last_train, now)
            self._last_retention = min(self._last_retention, now)
            if self._last_feed_check is not None:
                self._last_feed_check = min(self._last_feed_check, now)
            if self._last_backup_check is not None:
                self._last_backup_check = min(self._last_backup_check, now)
        if previous - now > CLOCK_STEP_S:
            log.warning("the system clock went back by %.0f s; counting windows start again", previous - now)
            self.rules.forget_windows()
            self.aggregator.reset()
            self.traffic.forget_recent()
            self.visibility.restart(now)
            self.discovery.watching_since = now
            self.discovery.clock_went_back(now)
        elif now - previous > CLOCK_GAP_S and self.is_live:
            log.warning("nothing was watched for %.0f s (suspended, or the clock was set)", now - previous)
            # Nobody listened in between, so nobody was silent.
            self.visibility.restart(now)
            self.discovery.watching_since = now

    @property
    def is_live(self) -> bool:
        """Packets come from a network, not from a scripted scenario."""
        return getattr(self.hal.packet_source, "traffic", None) is None

    # ------------------------------------------------------------------
    # scheduled background jobs
    # ------------------------------------------------------------------
    def _scheduled_jobs(self, now: float) -> None:
        """Start the daily feed refresh and the 02:00 scan; apply finished refreshes.

        Both jobs run on background threads so the tick never waits on the network
        or on Nmap. Both are off in dev unless enabled (see ``Settings``).
        """
        if self._feeds_changed.is_set():
            self._feeds_changed.clear()
            self.rules.load_blocklists(self.feeds.for_rules())
        if self.settings.feeds_auto_refresh_on and (
            self._last_feed_check is None or now - self._last_feed_check >= FEED_CHECK_S
        ):
            self._last_feed_check = now
            if self.feeds.due(now):
                self.feed_job.start(self._refresh_feeds, now)
        if self.settings.scan_schedule_on and self.scan_scheduler.due(now):
            self.scan_job.start(self._scheduled_scan, now)
        if self.backups is not None and self.settings.backup_schedule_on and (
            self._last_backup_check is None or now - self._last_backup_check >= FEED_CHECK_S
        ):
            self._last_backup_check = now
            if self.backup_due(now):
                self.backup_job.start(self._scheduled_backup, now)

    # ------------------------------------------------------------------
    # backups
    # ------------------------------------------------------------------
    def backup_due(self, now: float) -> bool:
        """True once per local day, at or after ``backup_hour``.

        Unlike the 02:00 scan this catches up: an appliance that was off at 03:00
        still takes that day's backup when it comes back. The day of the last
        scheduled backup is persisted so a restart does not take a second one.
        """
        moment = datetime.fromtimestamp(now, tz=self.tz)
        if moment.hour < self.settings.backup_hour:
            return False
        last = (self.settings_repo.get("backup_schedule", {}) or {}).get("last_day")
        return last != moment.strftime("%Y-%m-%d")

    def _scheduled_backup(self, now: float) -> None:
        assert self.backups is not None
        day = datetime.fromtimestamp(now, tz=self.tz).strftime("%Y-%m-%d")
        result = self.backups.create_backup(notes="scheduled daily backup")
        self.last_scheduled_backup = {
            "ts": now, "ok": result.success, "error": result.error,
            "backup_id": result.metadata.backup_id if result.metadata else None,
        }
        if result.success:
            # Recorded only on success, so a failed run is retried at the next check.
            self.settings_repo.set("backup_schedule", {"last_day": day, "backup_id": self.last_scheduled_backup["backup_id"]})
        else:
            log.error("scheduled backup failed: %s", result.error)

    def restore_backup(self, backup_id: str, *, actor: str, session: str = "") -> RestoreResult:
        """Restore the database and drop in-memory state that described the old one.

        ``session`` is the login that asked for it, the only one that goes on if the backup
        knows it. Consent is today's answer, never the backup's.
        """
        if self.backups is None:
            raise BackupError("backups are not available for an in-memory database")
        metadata = self.backups.get(backup_id)
        if metadata is None:
            raise BackupError(f"no backup named {backup_id}")
        # Wait for scheduled jobs so none writes into the database mid-restore.
        self.backup_job.join(timeout=30)
        with self._round:  # no round may see the consent that the backup holds
            answer, allowed = self.consent.snapshot(), self.scan_permissions.snapshot()

            def prepare(staged: Database) -> None:
                without_the_past(staged, keep_session=session)
                ConsentLog(SettingsRepo(staged), RemediationRepo(staged), self.permits).reinstate(answer)
                ScanPermissions(SettingsRepo(staged), RemediationRepo(staged), self.permits).reinstate(allowed)

            result = self.backups.restore(metadata, confirm=True, actor=actor, prepare=prepare)
            if result.success:
                # The records of blocks are older than the active rules.
                self.remediation.reconcile(self.clock.now())
        if result.success:
            self._mac_cache.clear()
            self._traffic_seen.clear()
            for device in self.devices.list(limit=5000):
                self._mac_cache[device.mac] = device.device_id
            self.schema_version = self.db.schema_version()
        return result

    def scan_blocked_reason(self) -> str | None:
        """Why active scanning is not allowed right now (FR-16), or None."""
        if not self.consent_given():
            return ("Confirm that you own this network, or that everybody concerned agreed, "
                    "before scanning devices")
        return None

    def allow_scans(self, device: Device, *, actor: str, days: int, nightly: bool) -> dict[str, Any]:
        """Record the permission to probe one device. ``OperationRefused`` says why not."""
        with self._round:  # no withdrawal of the consent in between
            refusal = self.scan_blocked_reason() or (
                f"This device is never scanned: {device.fragile_reason or 'fragile'}" if device.fragile else None)
            if refusal:
                raise OperationRefused(refusal)
            return self.scan_permissions.give(device, actor=actor, days=days, nightly=nightly, now=self.clock.now())

    def _port_scan_refusal(self, device_id: str, ip: str) -> str | None:
        """Why this device may not be probed at this address now, or None."""
        device = self.devices.get(device_id)
        if device is None:
            return "this device is no longer registered"
        return self.scan_permissions.refusal(device, self.clock.now()) or self._stale_target(device_id, ip)

    def _scan_must_stop(self, ip: str) -> str | None:
        """Asked by the scanner before and while it runs. Not being able to tell means stop."""
        if self.stopping.is_set():
            return "SentryPi is stopping"
        target = self.scan_slot.target
        if target is None or target[1] != ip:
            return "nobody asked for this scan"
        try:
            blocked = self.scan_blocked_reason()
            device = self.devices.get(target[0])
            if blocked or device is None:
                return blocked or "this device is no longer registered"
            return (self.scan_permissions.refusal(device, self.clock.now(), scheduled=target[2])
                    or self._stale_target(device.device_id, ip))
        except Exception as exc:  # noqa: BLE001 - whatever it is, the scan is not known to be allowed
            log.exception("cannot tell whether the scan may go on")
            return f"it cannot be told whether the scan is still allowed ({type(exc).__name__})"

    def _stale_target(self, device_id: str, ip: str) -> str | None:
        """Why a scan of ``ip`` might reach another device than ``device_id``, or None."""
        device = self.devices.get(device_id)
        if device is None:
            return "this device is no longer registered"
        if device.ip != ip:
            return f"its address changed from {ip} to {device.ip or 'none'}"
        for other in self.devices.sharing_ip(device):
            if other.last_seen >= device.last_seen:
                return f"{ip} is also recorded for {other.display_name}, which may be using it now"
        return None

    def _holder_of(self, action: str, target: str) -> str | None:
        """The device that this address belongs to now, or None (an address on the internet)."""
        mac = target if action == "block_mac" else self.devices.holder_of_ip(target, 0)
        device = self.devices.get_by_mac(mac) if mac else None
        return device.device_id if device else None

    def _no_longer(self, action: str, target: str, device_id: str) -> str | None:
        """Why blocking ``target`` would not hit ``device_id``, or None."""
        if action != "block_mac":
            if not self.monitoring_allowed():
                # Consent is not what permits a block. But who has an address now is known only
                # from listening, and the block must not hit whoever got it since.
                return (f"SentryPi is not monitoring, so it cannot tell whether {target} still belongs to this "
                        "device. Block the device itself instead of its address")
            return self._stale_target(device_id, target)
        device = self.devices.get(device_id)
        if device is None:
            return "this device is no longer registered"
        return None if device.mac == target else f"{target} is not the address of {device.display_name}"

    # ------------------------------------------------------------------
    # operations that somebody asks for
    # ------------------------------------------------------------------
    def _record(self, action: str, status: str, *, actor: str, action_id: str, target: str = "",
                **fields: Any) -> None:
        self.audit.append(action_id=action_id, action=action, target=target, actor=actor, status=status,
                          ts=self.clock.now(), **fields)

    def record_operation(self, action: str, status: str, *, actor: str, **fields: Any) -> None:
        """One line in the activity log for something that is over already."""
        self._record(action, status, actor=actor, action_id=new_id("op-"), **fields)

    def run_scan(self, devices: list[Device], *, actor: str, wait_s: float = 0,
                 scheduled: bool = False) -> list[ScanReport]:
        """The vulnerability scan, for whoever asks for it. One at a time, and written down.

        The scanner judges every device again. The first line of the log comes before the first
        packet: a scan that cannot be recorded does not begin.
        """
        if not self.scan_slot.take("vulnerability scan", wait_s=wait_s):
            raise OperationBusy("Another scan is still running; try again when it finishes")
        try:
            blocked = self.scan_blocked_reason()  # it may have waited
            one = devices[0] if len(devices) == 1 else None
            about: dict[str, Any] = {
                "action_id": new_id("sc-"), "target": (one.ip or "") if one else "",
                "device_id": one.device_id if one else None, "params": {"devices": len(devices)},
            }
            if blocked:
                self._record("vulnerability_scan", "refused", actor=actor, error=blocked, **about)
                raise OperationRefused(blocked)
            self._record("vulnerability_scan", "requested", actor=actor, **about)
            reports = []
            for device in devices:
                now = self.clock.now()
                self.scan_slot.target = (device.device_id, device.ip or "", scheduled)
                try:
                    report = self.scanner.scan_device(device, now=now)
                    if report.scanned and not self._vulnerability_scan_refusal(device, now):
                        for detection in self.scanner.detections_for(report, device, now=now):
                            self.pipeline.submit(detection, now=now)
                except Exception as exc:  # noqa: BLE001 - one device must not stop the others
                    log.exception("scan of %s failed", device.display_name)
                    report = ScanReport(device_id=device.device_id, scanned=False, status="failed",
                                        skipped_reason=f"{type(exc).__name__}: {exc}")
                reports.append(report)
            done = sum(r.scanned for r in reports)
            none = bool(reports) and not done
            seen = {r.status for r in reports}
            status = next((s for s in ("failed", "cancelled") if s in seen), "refused") if none else "completed"
            stopped = sum(r.status == "cancelled" for r in reports)
            self._record(
                "vulnerability_scan", status, actor=actor,
                result=f"{done} of {len(reports)} device(s) scanned, {sum(len(r.findings) for r in reports)} finding(s)"
                       + (f", {stopped} cancelled" if stopped else ""),
                error=reports[0].skipped_reason if none else None, **about,
            )
            return reports
        finally:
            self.scan_slot.give_back()

    def switch_bridge(self, on: bool, *, actor: str) -> tuple[BridgeReport | None, str | None]:
        """Put the appliance into the traffic's path or take it out. Returns (report, error)."""
        action = "bridge_activate" if on else "bridge_deactivate"
        if not self._bridge_switch.acquire(blocking=False):
            raise OperationBusy("The bridge is being switched already")
        try:
            action_id = new_id("br-")
            self._record(action, "requested", actor=actor, action_id=action_id)
            if on:
                report = self.bridge.activate(ruleset_path=BRIDGE_RULESET_PATH)
                error = None if report.state is BridgeState.ACTIVE else "; ".join(report.errors) or report.state.value
            else:
                report, error = None, self.bridge.deactivate()
            self._record(action, "completed" if error is None else "failed", actor=actor, action_id=action_id,
                         error=error)
            if error is None and not on:
                self.remediation.reconcile(self.clock.now())  # its rules went with it
            return report, error
        finally:
            self._bridge_switch.release()

    def refresh_feeds(self, *, actor: str) -> list[RefreshReport]:
        """Fetch every block list now, because somebody asked."""
        reports = self.feeds.refresh_due(self.clock.now(), force=True)
        with self._round:  # the rules are read by the processing rounds
            self.rules.load_blocklists(self.feeds.for_rules())
        failed = [f"{r.name}: {r.error}" for r in reports if not r.ok]
        self.record_operation(
            "feeds_refresh", "failed" if reports and len(failed) == len(reports) else "completed", actor=actor,
            result=f"{len(reports) - len(failed)} of {len(reports)} list(s) refreshed", error="; ".join(failed) or None)
        return reports

    def _scan_ineligible(self, device: Device, now: float) -> str | None:
        """Why the vulnerability scan leaves this device out, or None (blueprint 9.1)."""
        if device.fragile:
            return device.fragile_reason or "fragile"
        if device.trust is TrustState.IGNORED:
            return "ignored by the owner"
        if self.grace.is_inside_grace(device, now):
            return "still in the listen-only period"
        if not device.ip:
            return "no IP address"
        return None

    def _vulnerability_scan_refusal(self, device: Device, now: float) -> str | None:
        """The policy the scanner checks before every scan, nightly or asked for."""
        target = self.scan_slot.target
        scheduled = target is not None and target[2]
        return (
            self.scan_blocked_reason()
            or self.scan_permissions.refusal(self.devices.get(device.device_id) or device, now, scheduled=scheduled)
            or self._stale_target(device.device_id, device.ip or "")
            or self._scan_ineligible(self.devices.get(device.device_id) or device, now)
        )

    def _refresh_feeds(self, now: float) -> None:
        reports = self.feeds.refresh_due(now)
        if any(r.ok for r in reports):
            # The tick thread hands the new lists to the rules engine, so the engine
            # is only ever touched from one thread.
            self._feeds_changed.set()
        for r in reports:
            if not r.ok:
                log.warning("scheduled refresh of %s failed: %s", r.name, r.error)

    def scan_candidates(self, now: float) -> tuple[list[Device], dict[str, str]]:
        """Devices the nightly scan may touch, and why each other device is left out.

        Blueprint 9.1: past the 24-hour listen-only window, not fragile, not ignored
        by the owner, and with a permission that includes the nightly scan. The scanner's own
        fragile guard still applies on top of this.
        """
        eligible: list[Device] = []
        skipped: dict[str, str] = {}
        for device in self.devices.list(limit=5000):
            reason = (self._scan_ineligible(device, now)
                      or self.scan_permissions.refusal(device, now, scheduled=True))
            if reason is None:
                eligible.append(device)
            else:
                skipped[device.device_id] = reason
        return eligible, skipped

    def _scheduled_scan(self, now: float) -> None:
        if self.scan_blocked_reason():
            # FR-16: no active scanning of a network nobody has claimed.
            log.info("nightly scan skipped: ownership consent has not been recorded")
            self.last_scheduled_scan = {"ts": now, "skipped": "consent not recorded"}
            return
        eligible, skipped = self.scan_candidates(now)
        if not eligible:
            log.info("nightly scan skipped: no device may be scanned")
            self.last_scheduled_scan = {"ts": now, "scanned": 0, "findings": 0, "skipped": skipped, "errors": {}}
            return
        scanned = findings = 0
        errors: dict[str, str] = {}
        try:
            reports = self.run_scan(eligible, actor="system", wait_s=NIGHTLY_SCAN_WAITS_S, scheduled=True)
        except (OperationBusy, OperationRefused) as exc:
            log.info("nightly scan skipped: %s", exc)
            self.last_scheduled_scan = {"ts": now, "skipped": str(exc)}
            return
        for report in reports:
            if report.status == "failed":
                errors[report.device_id] = report.skipped_reason
            elif not report.scanned:
                skipped[report.device_id] = report.skipped_reason or "not scanned"
            else:
                scanned += 1
                findings += len(report.findings)
        self.last_scheduled_scan = {
            "ts": now, "scanned": scanned, "findings": findings,
            "skipped": skipped, "errors": errors,
        }
        log.info("nightly scan: %d scanned, %d findings, %d skipped, %d errors",
                 scanned, findings, len(skipped), len(errors))

    def _train_and_score(self, now: float, report: TickReport) -> None:
        snapshots: list[MetricSnapshot] = []
        for device in self.devices.list():
            snapshot = self.aggregator.rollup(device.device_id, now, window_s=900)
            if snapshot is None:
                continue
            self.metrics.upsert(snapshot)
            self.anomaly.on_snapshot(snapshot)
            snapshots.append(snapshot)
        report.snapshots = len(snapshots)
        for snapshot in snapshots:
            detection = self.anomaly.score(snapshot, now)
            if detection is not None:
                report.detections += 1
                if self.pipeline.submit(detection, now=now) is not None:
                    report.stored_alerts += 1

    def _drain(self, now: float) -> list[PacketMeta]:
        """Take the next batch of frames, bounded per tick.

        Two sources, one contract: the mock replays a scripted timeline against the
        simulated clock, while the real/lab source hands over what its capture
        buffer already holds. Previously only the mock path existed, so on a Pi
        every captured frame sat in the driver's queue forever.
        """
        source = self.hal.packet_source
        if not source.running:
            return []
        traffic = getattr(source, "traffic", None)
        if traffic is None:
            drain = getattr(source, "drain", None)
            return list(drain(CAPTURE_RECORDS_PER_TICK)) if callable(drain) else []
        timeline = traffic.timeline()
        if not timeline:
            return []
        if self._time_origin is None:
            self._time_origin = now
        elapsed = now - self._time_origin
        batch: list[PacketMeta] = []
        while self._packet_cursor < len(timeline) and len(batch) < PACKETS_PER_TICK:
            ts, meta = timeline[self._packet_cursor]
            if ts > elapsed:
                break
            # Re-stamp frames onto the wall clock so observations sort with everything else.
            batch.append(
                PacketMeta(
                    ts=self._time_origin + meta.ts,
                    src_mac=meta.src_mac,
                    dst_mac=meta.dst_mac,
                    src_ip=meta.src_ip,
                    dst_ip=meta.dst_ip,
                    proto=meta.proto,
                    sport=meta.sport,
                    dport=meta.dport,
                    length=meta.length,
                    is_outbound=meta.is_outbound,
                    flags=meta.flags,
                    dns_name=meta.dns_name,
                )
            )
            self._packet_cursor += 1
        return batch

    def _endpoints(self, meta: PacketMeta) -> tuple[str | None, str | None]:
        """The home devices that sent and received a frame.

        On traffic to and from the internet the other MAC is the router's, which only
        passed it on; group addresses belong to nobody.
        """
        sender = self._device_id_for_mac(meta.src_mac) if is_local_address(meta.src_ip) else None
        group = not meta.dst_mac or int(meta.dst_mac[:2], 16) & 1
        receiver = (
            None if group or not is_local_address(meta.dst_ip) else self._device_id_for_mac(meta.dst_mac)
        )
        return sender, receiver

    def _observe_unsupported(self, now: float) -> None:
        """Frames the driver only counted: who sent them, and that they were heard at all."""
        source = self.hal.packet_source
        failures = getattr(source, "failures", 0)
        if failures != self._capture_failures:
            self._capture_failures = failures
            self.visibility.restart(now)  # what was heard before the gap is old news
        drain = getattr(source, "drain_unsupported", None)
        if not callable(drain):
            return
        for seen in drain():
            self.discovery.observe_sent(seen.src_mac, seen.ts)
            if seen.is_ipv6:  # a switch's own frames (spanning tree) say nothing about devices
                self.visibility.observe(seen.src_mac, seen.dst_mac, seen.frames, seen.ts, self.own_macs)

    def _report_capture_drops(self) -> None:
        dropped = int(getattr(self.hal.packet_source, "dropped", 0))
        if dropped > self._reported_drops:
            log.warning("capture could not keep up: %d packets not analysed since the last check",
                        dropped - self._reported_drops)
        self._reported_drops = dropped
        visibility = self.capture_status()["visibility"]
        if visibility["state"] != self._visibility_state:
            self._visibility_state = visibility["state"]
            log.log(logging.WARNING if visibility["state"] == "limited" else logging.INFO,
                    "capture visibility: %s", visibility["title"])

    def capture_status(self) -> dict[str, Any]:
        source = self.hal.packet_source
        report = getattr(source, "status", None)
        status = report() if callable(report) else {
            "capturing": source.running, "state": "capturing" if source.running else "stopped",
        }
        if not self.monitoring_allowed():
            status = {**status, "capturing": False, "state": "consent_required"}
        # "analysed" is what reached the rules; the driver's "packets" may still be queued.
        totals = self.traffic.totals()
        return {**status, "simulated": not self.is_live,
                "analysed": totals["packets"], "analysed_records": totals["records"],
                "analysed_bytes": totals["bytes"],
                "analysed_protocols": list(ANALYSED_PROTOCOLS),
                "visibility": self.visibility.report(
                    self.clock.now(), capturing=bool(status["capturing"]),
                    simulated=not self.is_live, own_known=bool(self.own_macs))}

    def rewind(self, new_origin: float | None = None) -> None:
        """Restart the scripted timeline (the runner loops scenarios)."""
        self._packet_cursor = 0
        self._time_origin = new_origin
        self._last_policy = 0.0
        self._announced.clear()
        self.aggregator.reset()
        self.traffic.reset()
        self.discovery.roles.reset()

    def _emit_announcements(self, now: float) -> list[Observation]:
        """mDNS/SSDP enrichment plus the scenario's declared onboarding state.

        Returns observations (``device_new`` for newly announced devices) so the
        caller can fold them into the tick's observation list. Timestamps use the
        tick's wall clock so rule windows line up with ``evaluate(now)``.
        """
        source = self.hal.packet_source
        live = getattr(source, "drain_announcements", None)
        if callable(live):
            for ann in live():
                self.discovery.observe_announcement(ann, now)
            return []
        if not hasattr(source, "announcements") or self._time_origin is None:
            return []
        elapsed = now - self._time_origin
        observations: list[Observation] = []
        for ann in source.announcements(elapsed):
            key = f"{ann.mac}|{ann.service}"
            if key in self._announced:
                continue
            self._announced.add(key)
            event = self.discovery.observe_announcement(ann, now)
            if event is not None:
                observations.append(
                    Observation(kind="device_new", device_id=event.device_id, ts=now,
                                fields={"detail": event.detail})
                )

        if self._trust_seeded:
            return observations
        declared = getattr(source, "declared_trust", None)
        if not callable(declared):
            self._trust_seeded = True
            return observations
        mapping = declared()
        if not mapping:
            return observations
        self._trust_seeded = True
        from sentrypi.core.models import TrustState

        for mac, trust in mapping.items():
            device = self.devices.get_by_mac(mac)
            if device is None:
                continue
            try:
                self.devices.set_trust(device.device_id, TrustState(trust))
            except ValueError:
                log.debug("scenario declared unknown trust %r for %s", trust, mac)
        return observations

    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            "now": self.clock.now(),  # the appliance clock; ahead of wall time in simulation
            "env": self.settings.env,
            "hal": self.hal.mode,
            "topology": self.settings.topology,
            "schema_version": self.schema_version,
            "release": dict(self.release),
            "cache": self.cache.backend_name(),
            "llm": self.llm.report(),
            "rules": {"count": len(self.rules.specs), "inert": dict(self.rules.skipped),
                      "blocklists": self.rules.available_blocklists()},
            "bridge": self.bridge.status(),
            "capture": self.capture_status(),
            "consent": self.consent_state(),
            "hal_capabilities": self.hal.describe()["capabilities"],
            "devices": self.devices.count(),
            "alerts": self.alerts.count(),
            "anomaly": self.anomaly.summary(),
            "anomaly_detection_enabled": self.anomaly.enabled,
            "health": self.health.summary(),
            "feeds": self.feeds.summary(),
            "cve": self.scanner.cve.stats(),
            "geoip": self.geoip.privacy_report(),
            "counts": self.db.table_counts(),
            "audit": self.remediation.verify_audit(),
            "snort": self.snort.status(),
            "suricata": self.suricata.status(),
            "zeek": self.zeek.status(),
            "dns_security": self.dns_security.status(),
            "monitoring": self.monitoring.status(),
            "threat_intel": self.threat_enricher.status(),
        }


class _NullNotifier:
    def __init__(self) -> None:
        self.suppressed: list[str] = []

    def stop(self) -> None:
        return

    def send_alert(self, alert: Any) -> bool:
        self.suppressed.append(alert.alert_id)
        return False

    def available(self) -> bool:
        return False


def _as_detection(alert: Any) -> Any:
    from sentrypi.core.models import Detection

    alert.dedup_key = alert.dedup_key or f"notice|{alert.rule_id}|{alert.device_id}"
    return Detection(alert=alert, dedup_key=alert.dedup_key)
