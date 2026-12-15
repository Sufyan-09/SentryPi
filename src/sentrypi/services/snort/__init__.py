"""M34 — optional Snort 3 IDS integration.

Snort runs as an independent, optionally-enabled process. SentryPi never
requires Snort to function; when disabled the adapter is a no-op.

The adapter:

* never starts Snort: Snort runs as its own systemd unit
  (``deploy/systemd/snort.service.example``),
* follows Snort's ``alert_json`` file output,
* normalizes each alert into a :class:`~sentrypi.core.models.Detection`,
* hands detections to the :class:`~sentrypi.services.alerts.pipeline.AlertPipeline`,
* degrades gracefully when Snort is not installed or disabled.
"""

from __future__ import annotations

from sentrypi.services.snort.adapter import SnortAdapter, SnortAlert, SnortStatus

__all__ = ["SnortAdapter", "SnortAlert", "SnortStatus"]
