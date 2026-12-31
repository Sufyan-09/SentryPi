"""M01 — configuration and environment (FR-all).

Loads ``.env`` + ``config/hardware.<profile>.yaml`` and validates everything with
Pydantic. The app refuses to start on invalid configuration with a clear message
(T-CF-01) rather than failing later in a service thread.
"""

from __future__ import annotations

import dataclasses
import functools
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Validated runtime configuration. Every field maps to ``SENTRYPI_<NAME>``."""

    model_config = SettingsConfigDict(
        env_prefix="SENTRYPI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "prod"] = "dev"
    hal: Literal["mock", "lab", "real"] = "mock"
    # Where SentryPi sits. "passive" = it only listens on a mirror port or a shared segment:
    # traffic does not pass through it, so it cannot block, and losing it breaks nothing.
    topology: Literal["behind_router", "downstream_of_router", "passive"] = "behind_router"
    # Interface to capture on, such as "enp0s8". Unset = the hardware profile's bridge.
    # Required when topology=passive on real hardware, where there is no bridge.
    capture_interface: str | None = None
    # HAL=lab only: replay a scripted scenario instead of capturing real traffic.
    lab_replay: bool = False

    data_dir: Path = Path("./data")
    db_path: Path = Path("./data/sentrypi.db")
    # Tells programs outside SentryPi whether there is consent to monitor, such as
    # deploy/engines/consent_guard.py. Default: <data_dir>/consent.json. The units set
    # /run/sentrypi-consent/consent.json, which users of the engines can reach.
    consent_file: Path | None = None
    config_dir: Path = REPO_ROOT / "config"

    cache_backend: Literal["auto", "memory", "redis"] = "auto"
    redis_url: str = "redis://localhost:6379/0"

    secret_key: str = "change-me-dev-only"
    jwt_access_min: int = 15
    idle_timeout_min: int = 15  # OQ-05: middleware, not Flask-Limiter

    bridge_watchdog_s: int = 90
    grace_listen_h: int = 24
    grace_review_h: int = 48
    grace_fragile_h: int = 72

    # Phone alerts for high and critical alerts, through ntfy_base. None = on when env=prod.
    notify_enabled: bool | None = None
    ntfy_base: str = "https://ntfy.sh"
    ntfy_topic_prefix: str = "sentrypi"
    # Random topic secret generated at first boot and persisted so the ntfy topic
    # is unpredictable (T-NT-04). Empty means "generate on first use".
    ntfy_topic_secret: str = ""
    whatsapp_enabled: bool = False
    whatsapp_token: str = ""
    whatsapp_phone_id: str = ""
    whatsapp_to: str = ""

    nvd_api_key: str = ""

    # Scheduled jobs that reach the internet or scan the LAN. None means "on when
    # env=prod, off in dev", so tests and simulations never download blocklists or
    # scan anything unless they ask to.
    # feeds_auto_refresh: download the Tor, FireHOL and Hagezi lists daily (and at
    #   startup when none are cached). Rules SR-06, SR-07 and SR-15 need them.
    # scan_schedule_enabled: the 02:00 vulnerability scan of eligible devices.
    feeds_auto_refresh: bool | None = None
    scan_schedule_enabled: bool | None = None
    # Networks that may be actively scanned, such as "10.10.10.0/24" (comma separated).
    #   Empty = any private LAN address of a discovered device. It can only narrow that.
    scan_networks: str = ""
    # Addresses that must never be blocked or slowed down, besides this appliance and the
    #   gateway it finds: MAC or IPv4, comma separated, such as "10.10.10.1".
    protected_targets: str = ""
    # backup_schedule_enabled: a daily database backup after backup_hour (local time),
    #   kept for backup_retention_days. Set SENTRYPI_BACKUP_KEY to encrypt backups.
    backup_schedule_enabled: bool | None = None
    backup_hour: int = 3
    backup_retention_days: int = 14
    backup_dir: Path | None = None  # default: <data_dir>/backups

    llm_enabled: bool = True
    llm_mode: Literal["template", "llama"] = "template"
    llm_model_path: Path = Path("./data/models/qwen2.5-1.5b-instruct-q4_k_m.gguf")

    time_scale: float = 1.0
    retention_days: int = 30
    disk_warn_pct: int = 80
    disk_prune_pct: int = 90
    log_level: str = "INFO"

    # Isolation Forest anomaly detection: training, loading saved models and scoring. Off unless
    # switched on; read at start. The other anomaly_* values matter only when it is on.
    anomaly_detection_enabled: bool = False
    # Anomaly detection (OQ-09 defaults, tunable)
    anomaly_min_clean_snapshots: int = 500
    anomaly_min_days: int = 7
    anomaly_contamination_abort_pct: float = 30.0
    anomaly_extension_days: int = 3
    anomaly_contamination: float = 0.05

    # Not part of the appliance config: overridden by tests.
    hal_profile: str | None = None

    # --- Snort 3 optional IDS integration (M34 / FR-11) ---
    # Snort 3 runs as its own systemd unit (deploy/snort/README.md). SentryPi never
    # starts it and only follows snort_alert_log; when disabled the adapter is a no-op.
    # The other snort_* values start nothing: they describe the installation and are shown in
    # /api/v1/status. SentryPi asks the program for its version, and systemd about the service. Resource limits live in the unit.
    snort_enabled: bool = False
    snort_binary: str = "/usr/local/bin/snort"
    snort_service: str = "snort"
    snort_config: str = "/usr/local/etc/snort/snort.lua"
    snort_rules_dir: str = "/usr/local/etc/snort/rules"
    snort_alert_log: str = "/var/log/snort/alert_json.txt"
    snort_interface: str | None = None        # e.g. "br0"; informational
    snort_daq: str = "afpacket"
    snort_daq_dir: str | None = None
    snort_cpu_quota: str = "50%"              # informational; set CPUQuota in the unit
    snort_memory_max: str = "512M"            # informational; set MemoryMax in the unit
    # Mock hardware only: replay alerts recorded from a real Snort 3 into a local
    # alert log (sentrypi.sim.ids_replay), so the SOC view has data without Snort.
    # The command line turns it on for HAL=mock unless SENTRYPI_SIM_IDS=0.
    sim_ids: bool | None = None

    # --- Suricata optional IDS integration (M35 / FR-11) ---
    # Suricata runs as an independent, operator-managed process; SentryPi only reads
    # its eve.json (event_type "alert" records). When disabled the adapter is a no-op.
    suricata_enabled: bool = False
    suricata_eve_log: str = "/var/log/suricata/eve.json"
    # SentryPi never starts Suricata. It asks this program for its version, and systemd for
    # the state of this service, to say whether Suricata works.
    suricata_binary: str = "suricata"
    suricata_service: str = "suricata"
    suricata_config: str = "/etc/suricata/suricata.yaml"
    suricata_interface: str | None = None        # e.g. "br0"; None = use config file
    # Where Suricata loads rules from (default-rule-path in config/suricata/sentrypi.yaml):
    # the SOC checks that the installed sentrypi.rules matches SentryPi's copy there.
    suricata_rules_dir: str = "/var/lib/suricata/rules"

    # --- Zeek protocol-level network visibility (optional sidecar) ---
    # Zeek writes JSON logs (conn.log, dns.log, http.log, ssl.log, files.log) when
    # config/zeek/sentrypi.zeek turns on JSON logs. SentryPi tails these files: notices
    # become alerts, conn/dns/http/ssl become network events. Disabled by default.
    zeek_enabled: bool = False
    zeek_log_dir: str = "/opt/zeek/logs/current"   # default Zeek install log dir
    zeek_binary: str = "/opt/zeek/bin/zeek"        # asked for its version only
    zeek_service: str = "zeek"
    zeek_log_files: list[str] = dataclasses.field(
        # notice.log becomes alerts; the others become the SOC's network events.
        default_factory=lambda: ["notice.log", "conn.log", "dns.log", "http.log", "ssl.log"]
    )
    # Network events (Zeek conn/dns/http/ssl records) are many; keep them for a week.
    zeek_retention_days: int = 7
    zeek_poll_interval_s: float = 5.0

    # --- Threat intelligence connectors (optional, opt-in) ---
    # Each connector is disabled by default. When enabled, SentryPi sends
    # observables (public IPs, domains) to the external service. Private/LAN
    # addresses are never sent (NFR-02).
    crowdsec_enabled: bool = False
    crowdsec_api_url: str = "https://api.crowdsec.net/v1"
    crowdsec_api_key: str = ""

    otx_enabled: bool = False
    otx_api_key: str = ""                          # AlienVault OTX API key
    otx_api_url: str = "https://otx.alienvault.com/api/v1"

    abuseipdb_enabled: bool = False
    abuseipdb_api_key: str = ""                    # AbuseIPDB API key
    abuseipdb_api_url: str = "https://api.abuseipdb.com/api/v2"
    # Most provider lookups per UTC day across all providers (alert enrichment).
    threat_intel_daily_limit: int = 500

    # --- DNS security sidecar (optional) ---
    # Pi-hole or AdGuard Home query log ingestion. Only one should be enabled.
    dns_security_enabled: bool = False
    dns_security_provider: Literal["pihole", "adguard"] | None = None
    dns_security_log_path: str = "/var/log/pihole/pihole.log"   # or AdGuard query log

    # --- Operational monitoring (optional sidecar) ---
    # Netdata or Uptime Kuma for host/service health. These are external services;
    # SentryPi only scrapes their status endpoints.
    monitoring_enabled: bool = False
    monitoring_provider: Literal["netdata", "uptime_kuma"] | None = None
    monitoring_api_url: str = "http://localhost:19999"   # Netdata default
    monitoring_api_key: str = ""

    # --- Production / security hardening (Phase 2) ---

    # Run in production mode: refuses the Werkzeug development server and
    # enforces stricter defaults. Set SENTRYPI_ENV=prod (already required to
    # set a real secret_key) plus this flag to opt into production serving.
    production: bool = False

    # Session cookie settings. When True, the session JWT is carried in an
    # HttpOnly cookie instead of (or in addition to) the Authorization header,
    # preventing JavaScript access and reducing XSS token-theft impact.
    session_cookie_name: str = "sentrypi_session"
    session_cookie_secure: bool = False        # True behind HTTPS (set via SENTRYPI_SESSION_COOKIE_SECURE=1)
    session_cookie_samesite: str = "lax"       # "lax" | "strict" | "none"
    session_cookie_path: str = "/"
    session_cookie_domain: str | None = None

    # CSRF protection for cookie-authenticated state-changing requests.
    csrf_enabled: bool = False                 # enabled automatically when session cookies are used
    csrf_token_name: str = "sentrypi_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    csrf_secret_key: str = ""                  # derived from secret_key if empty

    # SSE ticket authentication. Instead of sending the long-lived JWT in the
    # SSE query string (?token=...), the browser obtains a short-lived,
    # single-use ticket from /api/v1/auth/sse-ticket and sends it as
    # ?sse_ticket=. Tickets bind to the session and expire quickly.
    sse_ticket_enabled: bool = False           # opt-in; when True, ?token= is deprecated for SSE
    sse_ticket_ttl_s: int = 300                # tickets expire after 5 minutes
    sse_ticket_max_uses: int = 1               # single-use by default

    # Trusted proxies for rate limiting and forwarded headers. When the app runs
    # behind Caddy/nginx, X-Forwarded-For from these IPs is trusted for the
    # client IP. Empty = trust no proxies (use direct connection only).
    trusted_proxies: list[str] = dataclasses.field(default_factory=list)

    # TOTP encryption at rest. When set, TOTP secrets are encrypted with
    # Fernet (authenticated encryption) before storage. The key must be a
    # URL-safe base64-encoded 32-byte value (Fernet format). Generate with
    # ``python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"``.
    totp_encryption_key: str = ""

    # Zone for the time-of-day rules (SR-17/SR-21) and the 02:00 scan window, as an
    # IANA name such as "Asia/Karachi" or "UTC". Unset = the host's local time, which is
    # what an appliance wants; simulations pin it so a replay is machine-independent.
    timezone: str | None = None

    @property
    def feeds_auto_refresh_on(self) -> bool:
        return self.env == "prod" if self.feeds_auto_refresh is None else self.feeds_auto_refresh

    @property
    def notify_on(self) -> bool:
        return self.env == "prod" if self.notify_enabled is None else self.notify_enabled

    @property
    def scan_schedule_on(self) -> bool:
        return self.env == "prod" if self.scan_schedule_enabled is None else self.scan_schedule_enabled

    @property
    def backup_schedule_on(self) -> bool:
        return self.env == "prod" if self.backup_schedule_enabled is None else self.backup_schedule_enabled

    @field_validator("scan_networks")
    @classmethod
    def _valid_scan_networks(cls, v: str) -> str:
        from sentrypi.services.nmap import parse_scan_networks

        parse_scan_networks(v)
        return v

    @field_validator("protected_targets")
    @classmethod
    def _valid_protected_targets(cls, v: str) -> str:
        from sentrypi.services.remediation.safeguards import parse_targets

        parse_targets(v)
        return v

    @field_validator("backup_hour")
    @classmethod
    def _valid_hour(cls, v: int) -> int:
        if not 0 <= v <= 23:
            raise ValueError("backup_hour must be between 0 and 23")
        return v

    @field_validator("timezone")
    @classmethod
    def _valid_timezone(cls, v: str | None) -> str | None:
        if not v:
            return None
        from sentrypi.clock import resolve_timezone

        try:
            resolve_timezone(v)
        except Exception as exc:  # ZoneInfoNotFoundError, ValueError
            raise ValueError(f"unknown timezone {v!r}") from exc
        return v

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v.upper() not in allowed:
            raise ValueError(f"log_level must be one of {sorted(allowed)}")
        return v.upper()

    @model_validator(mode="after")
    def _check_grace_order(self) -> Settings:
        if not (self.grace_listen_h <= self.grace_review_h <= self.grace_fragile_h):
            raise ValueError(
                "grace windows must satisfy listen <= review <= fragile "
                f"(got {self.grace_listen_h}/{self.grace_review_h}/{self.grace_fragile_h})"
            )
        if not (0 <= self.disk_warn_pct < self.disk_prune_pct <= 100):
            raise ValueError("require 0 <= disk_warn_pct < disk_prune_pct <= 100")
        if self.topology == "passive" and self.hal == "real" and not self.capture_interface:
            raise ValueError(
                "SENTRYPI_CAPTURE_INTERFACE must name the interface to listen on when "
                "SENTRYPI_TOPOLOGY=passive (list them with: ip -br link)"
            )
        if self.env == "prod" and self.secret_key.startswith("change-me"):
            raise ValueError("SENTRYPI_SECRET_KEY must be set to a real value when env=prod")

        # Production-mode validations
        if self.production:
            if not self.session_cookie_secure:
                raise ValueError(
                    "SENTRYPI_SESSION_COOKIE_SECURE must be 1 in production mode "
                    "(cookies must be Secure over HTTPS)"
                )
            if self.session_cookie_samesite not in {"lax", "strict", "none"}:
                raise ValueError(
                    f"SENTRYPI_SESSION_COOKIE_SAMESITE must be 'lax', 'strict' or 'none', "
                    f"got {self.session_cookie_samesite!r}"
                )
            if self.csrf_enabled and not self.csrf_secret_key:
                raise ValueError(
                    "SENTRYPI_CSRF_SECRET_KEY must be set when CSRF is enabled"
                )

        # CSRF secret derivation
        if self.csrf_enabled and not self.csrf_secret_key:
            object.__setattr__(self, "csrf_secret_key", self.secret_key)

        return self

    def ensure_dirs(self) -> None:
        for sub in ("models", "scenarios", "pcaps", "logs"):
            (self.data_dir / sub).mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def hardware_profile(self) -> dict[str, Any]:
        """Load ``config/hardware.<profile>.yaml``; defaults to the HAL mode name."""
        name = self.hal_profile or ("dev" if self.hal in {"mock", "lab"} else "pi5")
        path = self.config_dir / f"hardware.{name}.yaml"
        if not path.exists():
            raise FileNotFoundError(f"hardware profile not found: {path}")
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton."""
    settings = Settings()
    settings.ensure_dirs()
    return settings


def reset_settings_cache() -> None:
    """Test hook: drop the singleton so the next call re-reads the environment."""
    get_settings.cache_clear()


def main() -> int:
    """``python -m sentrypi.settings`` — validate config and print a summary."""
    try:
        s = get_settings()
    except Exception as exc:  # noqa: BLE001 - surfaced verbatim to the operator
        print(f"[FATAL] invalid SentryPi configuration:\n  {exc}")
        print("Fix .env (see .env.example) and retry. The appliance will not start.")
        return 2
    profile = s.hardware_profile()
    print(f"SentryPi {os.environ.get('SENTRYPI_ENV', s.env)}")
    print(f"  hal={s.hal} profile={profile.get('profile')} topology={s.topology}")
    print(f"  db={s.db_path} cache={s.cache_backend} llm={s.llm_mode}")
    print(f"  grace={s.grace_listen_h}/{s.grace_review_h}/{s.grace_fragile_h} h")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
