"""M18 — optional operational monitoring (Netdata / Uptime Kuma).

Scrapes metrics from external monitoring sidecars and surfaces them through
SentryPi's health/observability surface. Disabled by default.
"""

from sentrypi.services.monitoring.adapter import MonitoringAdapter, MonitoringStatus

__all__ = ["MonitoringAdapter", "MonitoringStatus"]
