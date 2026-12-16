"""The network map: outbound destinations grouped by country (blueprint 12.1, 12.2).

Countries come from the **local** GeoLite2 database only. The map never sends a
destination address to an online lookup service: the list of places a household's
devices talk to is exactly the kind of data that must stay on the appliance.
Without a GeoLite2 file, traffic is shown as "location unknown" rather than guessed.

On the mock HAL the simulated destinations are given simulated countries, labelled
as such, so the dashboard and its tests have something real to draw.
"""

from __future__ import annotations

import csv
import hashlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from sentrypi.services.capture.destinations import Destination

COUNTRIES_CSV = Path(__file__).with_name("countries.csv")
TOP_DESTINATIONS = 25

# Countries handed out to simulated destinations on the mock HAL.
SIMULATED_COUNTRIES = ("US", "DE", "NL", "IE", "GB", "SG", "JP", "FR", "CA", "SE")


@lru_cache(maxsize=1)
def country_table() -> dict[str, dict[str, Any]]:
    """ISO code -> {name, lat, lon}."""
    lines = [
        line for line in COUNTRIES_CSV.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    table: dict[str, dict[str, Any]] = {}
    for row in csv.DictReader(lines):
        table[row["code"]] = {
            "name": row["name"], "lat": float(row["lat"]), "lon": float(row["lon"]),
        }
    return table


def simulated_country(ip: str) -> str:
    """A stable, made-up country for a simulated address (mock HAL only)."""
    digest = hashlib.sha256(ip.encode()).digest()
    return SIMULATED_COUNTRIES[digest[0] % len(SIMULATED_COUNTRIES)]


def build_map(
    destinations: list[Destination],
    country_of: Any,
    *,
    mode: str,
    source: str,
    device_names: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Group destinations by country.

    ``country_of(ip)`` returns an ISO code or None and must not go online.
    ``source`` says where countries came from: geolite2, simulated or none.
    Home (layman) mode gets countries only; Pro mode also gets the busiest
    destination addresses and which devices talked to them.
    """
    table = country_table()
    countries: dict[str, dict[str, Any]] = {}
    unknown_bytes = unknown_count = 0
    unknown_devices: set[str] = set()
    located: list[tuple[Destination, str | None]] = []
    total = 0
    for dest in destinations:
        code = country_of(dest.ip)
        info = table.get(code) if code else None
        located.append((dest, code if info else None))
        total += dest.total_bytes
        if info is None:
            unknown_bytes += dest.total_bytes
            unknown_count += 1
            unknown_devices |= dest.devices
            continue
        bucket = countries.setdefault(code, {
            "code": code, "name": info["name"], "lat": info["lat"], "lon": info["lon"],
            "bytes": 0, "destinations": 0, "devices": set(),
        })
        bucket["bytes"] += dest.total_bytes
        bucket["destinations"] += 1
        bucket["devices"] |= dest.devices

    ordered = sorted(countries.values(), key=lambda c: c["bytes"], reverse=True)
    for bucket in ordered:
        bucket["device_count"] = len(bucket.pop("devices"))
    result: dict[str, Any] = {
        "countries": ordered,
        "unknown": {
            "bytes": unknown_bytes, "destinations": unknown_count,
            "device_count": len(unknown_devices),
        },
        "total_bytes": total,
        "source": source,
    }
    if mode == "pro":
        names = device_names or {}
        top = sorted(located, key=lambda pair: pair[0].total_bytes, reverse=True)[:TOP_DESTINATIONS]
        result["top_destinations"] = [
            {
                "ip": dest.ip, "country": code, "bytes": dest.total_bytes,
                "bytes_out": dest.bytes_out, "bytes_in": dest.bytes_in,
                "devices": sorted(names.get(d, d) for d in dest.devices),
                "last_seen": dest.last_seen,
            }
            for dest, code in top
        ]
    return result
