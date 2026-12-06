"""M17 — optional DNS security visibility (Pi-hole / AdGuard Home).

Reads DNS query logs from Pi-hole or AdGuard Home sidecars and normalizes them
into SentryPi detections. Disabled by default.
"""

from sentrypi.services.dns_security.adapter import DnsSecurityAdapter, DnsSecurityStatus

__all__ = ["DnsSecurityAdapter", "DnsSecurityStatus"]
