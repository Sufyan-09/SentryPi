"""M18 — optional operational monitoring (Netdata / Uptime Kuma).

Scrapes metrics from external monitoring sidecars and surfaces them through
SentryPi's health/observability surface. Does not modify any monitoring
configuration; only reads public metrics endpoints.

Disabled by default. Enable with ``SENTRYPI_MONITORING_ENABLED=1`` and point
``SENTRYPI_MONITORING_API_URL`` at the Netdata or Uptime Kuma API endpoint.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

DEFAULT_SEVERITY = Severity.INFO


@dataclass(slots=True)
class MonitoringStatus:
    """Read-only status of the monitoring adapter."""

    enabled: bool = False
    running: bool = False
    provider: str | None = None
    api_url: str = ""
    scrapes: int = 0
    metrics_collected: int = 0
    submitted: int = 0
    skipped: int = 0
    errors: int = 0
    last_error: str | None = ""


class MonitoringAdapter:
    """Scrape metrics from Netdata or Uptime Kuma and surface them as SentryPi
    health/detection events.

    Netdata exposes per-metric JSON at ``/api/v1/data``. Uptime Kuma exposes
    monitor status at ``/api/monitor-status``. Both are read-only endpoints
    that SentryPi queries without modifying any configuration.
    """

    def __init__(
        self,
        settings: Any,
        pipeline: Any = None,
    ) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self._running = False
        self.stats = MonitoringStatus()

    @property
    def enabled(self) -> bool:
        return bool(
            getattr(self.settings, "monitoring_enabled", False)
            and getattr(self.settings, "monitoring_api_url", "")
        )

    def start(self) -> bool:
        if not self.enabled:
            log.info(
                "Monitoring adapter disabled (monitoring_enabled=False or no API URL)"
            )
            return False
        if self._running:
            return True

        api_url = self.settings.monitoring_api_url
        provider = getattr(self.settings, "monitoring_provider", None) or "unknown"
        self._running = True
        self.stats.enabled = True
        self.stats.running = True
        self.stats.api_url = api_url
        self.stats.provider = provider
        log.info("Monitoring adapter ready (provider=%s, url=%s)", provider, api_url)
        return True

    def stop(self) -> None:
        self._running = False
        self.stats.running = False
        log.info("Monitoring adapter stopped")

    def poll(self, now: float | None = None) -> int:
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0

        api_url = self.settings.monitoring_api_url
        provider = getattr(self.settings, "monitoring_provider", None) or "netdata"

        try:
            metrics = self._scrape(api_url, provider)
        except Exception as exc:  # noqa: BLE001
            log.warning("monitoring scrape failed: %s", exc)
            self.stats.errors += 1
            self.stats.last_error = str(exc)
            return 0

        for metric in metrics:
            self.stats.metrics_collected += 1
            try:
                detection = self._normalize(metric)
            except Exception:  # noqa: BLE001
                log.exception("failed to normalize monitoring metric")
                self.stats.errors += 1
                continue
            if detection is None:
                self.stats.skipped += 1
                continue
            if self.pipeline is not None:
                try:
                    stored = self.pipeline.submit(detection, now=now)
                except Exception:  # noqa: BLE001
                    log.exception(
                        "pipeline rejected monitoring metric %s", detection.alert.alert_id
                    )
                    self.stats.errors += 1
                    continue
                if stored is not None:
                    self.stats.submitted += 1
                    submitted += 1
                else:
                    self.stats.skipped += 1
            else:
                submitted += 1
        return submitted

    def status(self) -> MonitoringStatus:
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        return self.stats

    # ------------------------------------------------------------------
    # scraping
    # ------------------------------------------------------------------
    def _scrape(self, api_url: str, provider: str) -> list[dict[str, Any]]:
        """Scrape metrics from the monitoring provider."""
        try:
            import requests  # noqa: PLC0415 - deferred import for optional dep
        except ImportError:
            log.warning("requests not installed; monitoring disabled")
            return []

        try:
            resp = requests.get(api_url, timeout=10)
            resp.raise_for_status()
        except requests.RequestException as exc:
            log.warning("monitoring scrape failed: %s", exc)
            self.stats.last_error = str(exc)
            return []

        if provider == "netdata":
            return self._scrape_netdata(resp.json())
        elif provider == "uptime_kuma":
            return self._scrape_uptime_kuma(resp.json())
        else:
            log.warning("unknown monitoring provider: %s", provider)
            return []

    @staticmethod
    def _scrape_netdata(data: dict[str, Any]) -> list[dict[str, Any]]:
        """Scrape Netdata API v1 data endpoint.

        Netdata returns a nested structure of dimensions/values per chart.
        We extract the most recent value for each chart/dimension.
        """
        metrics: list[dict[str, Any]] = []
        for chart_name, chart in data.items():
            if not isinstance(chart, dict):
                continue
            dimensions = chart.get("dimensions", {})
            for dim_name, dim_data in dimensions.items():
                if not isinstance(dim_data, list) or len(dim_data) < 2:
                    continue
                values = dim_data[1]  # last value array
                if not values:
                    continue
                last_value = values[-1]  # most recent
                metrics.append(
                    {
                        "chart": chart_name,
                        "dimension": dim_name,
                        "value": last_value,
                        "provider": "netdata",
                    }
                )
        return metrics

    @staticmethod
    def _scrape_uptime_kuma(data: dict[str, Any]) -> list[dict[str, Any]]:
        """Scrape Uptime Kuma monitor status endpoint."""
        metrics: list[dict[str, Any]] = []
        monitors = data.get("monitors", [])
        for monitor in monitors:
            if not isinstance(monitor, dict):
                continue
            metrics.append(
                {
                    "chart": "monitor_status",
                    "dimension": monitor.get("name", "unknown"),
                    "value": 1 if monitor.get("active") else 0,
                    "provider": "uptime_kuma",
                    "monitor_id": monitor.get("id"),
                    "url": monitor.get("url"),
                    "type": monitor.get("type"),
                }
            )
        return metrics

    # ------------------------------------------------------------------
    # normalization
    # ------------------------------------------------------------------
    def _normalize(self, metric: dict[str, Any]) -> Detection | None:
        """Convert one monitoring metric into a Detection.

        Only generates an alert when a metric indicates a problem (e.g.,
        monitor is down). Otherwise returns None to avoid alert fatigue.
        """
        chart = metric.get("chart", "")
        dimension = metric.get("dimension", "")
        value = metric.get("value")
        provider = metric.get("provider", "unknown")

        # Determine if this metric indicates a problem.
        # For uptime monitors: value=0 means down.
        if provider == "uptime_kuma" and chart == "monitor_status":
            if value == 1:
                return None  # monitor is up, no alert
            # Monitor is down
            title = f"Monitor down: {dimension}"
            description = f"Monitor '{dimension}' is not responding"
            severity = Severity.HIGH
        else:
            # For other metrics (e.g., Netdata), only alert on error conditions
            # if explicitly configured. Otherwise just record as observation.
            return None

        device_id = None  # monitoring metrics are host-level, not device-level
        dedup_key = f"monitoring|{chart}|{dimension}"

        evidence: dict[str, Any] = {
            "sensor": "monitoring",
            "provider": provider,
            "chart": chart,
            "dimension": dimension,
            "value": value,
        }
        if metric.get("monitor_id"):
            evidence["monitor_id"] = metric["monitor_id"]
        if metric.get("url"):
            evidence["url"] = metric["url"]

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=severity,
            title=title,
            source="monitoring",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)
