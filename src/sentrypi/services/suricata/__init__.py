"""Optional Suricata IDS ingestion (reads eve.json; never controls Suricata)."""

from sentrypi.services.suricata.adapter import SuricataAdapter, SuricataStatus

__all__ = ["SuricataAdapter", "SuricataStatus"]
