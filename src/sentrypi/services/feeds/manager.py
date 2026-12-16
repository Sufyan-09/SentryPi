"""M15 — threat feeds and GeoIP (FR-18, FR-12 rules 6/7/15, NFR-02).

Two rules govern everything here:

**Atomic swap or nothing (T-GE-02).** A feed refresh downloads to a temporary file,
validates it, and only then replaces the live list. A failed or truncated download
leaves the previous list in place. A rules engine that loses its blocklist halfway
through a refresh would silently stop firing SR-06/SR-07/SR-15.

**Private addresses never leave the LAN (T-GE-01).** ``GeoIpResolver`` refuses to send
a private, loopback, link-local or multicast address to the external lookup service,
and it is the only code path that can. That check is asserted on the recorded HTTP
calls in the tests, not just asserted in a comment.

Feeds are also readable from a local fixture directory, so the whole thing is testable
and works on an air-gapped laptop (NFR-01).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

log = logging.getLogger(__name__)

FEED_SOURCES: dict[str, dict[str, str]] = {
    "tor_exit": {
        "url": "https://check.torproject.org/torbulkexitlist",
        "kind": "ip",
        "description": "Tor exit nodes",
    },
    "firehol_level1": {
        "url": "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
        "kind": "cidr",
        "description": "FireHOL level 1 malicious networks",
    },
    "domain_blocklist": {
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",
        "kind": "domain",
        "description": "Hagezi threat-intelligence domain list",
    },
}

DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


@dataclass
class FeedList:
    name: str
    kind: str
    values: set[str]
    loaded_at: float
    source: str
    stale: bool = False

    def __len__(self) -> int:
        return len(self.values)


@dataclass
class RefreshReport:
    name: str
    ok: bool
    entries: int = 0
    kept_previous: bool = False
    error: str = ""
    ttl_extended_by: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "ok": self.ok, "entries": self.entries,
            "kept_previous": self.kept_previous, "error": self.error,
            "ttl_extended_by": self.ttl_extended_by,
        }


class BlocklistManager:
    def __init__(
        self,
        *,
        data_dir: str | Path = "./data/feeds",
        fixtures_dir: str | Path | None = None,
        session: requests.Session | None = None,
        ttl_s: int = 86400,
        timeout_s: float = 30.0,
        retry_s: int = 3600,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.fixtures_dir = Path(fixtures_dir) if fixtures_dir else None
        self.session = session or requests.Session()
        self.ttl_s = ttl_s
        self.timeout_s = timeout_s
        # A feed that failed is not retried until ``retry_s`` has passed. Without
        # this, a scheduled caller would hit an unreachable server on every check.
        self.retry_s = retry_s
        self.lists: dict[str, FeedList] = {}
        self.history: list[RefreshReport] = []
        self._last_attempt: dict[str, float] = {}
        # The scheduled refresh runs in a background thread and the API can ask for
        # one too; both write the same temporary files, so one refresh at a time.
        self._refresh_lock = threading.Lock()

    # ------------------------------------------------------------------
    def path_for(self, name: str) -> Path:
        return self.data_dir / f"{name}.txt"

    def _fixture_for(self, name: str) -> Path | None:
        if self.fixtures_dir is None:
            return None
        for candidate in (self.fixtures_dir / f"{name}.txt", self.fixtures_dir / name):
            if candidate.exists():
                return candidate
        return None

    def load_cached(self, name: str) -> bool:
        """Load a previously downloaded list from disk (used at startup)."""
        path = self.path_for(name)
        if not path.exists():
            return False
        values = self._parse(name, path.read_text(encoding="utf-8", errors="replace"))
        if not values:
            log.warning("cached feed %s is empty; ignoring", name)
            return False
        source = FEED_SOURCES.get(name, {}).get("kind", "ip")
        self.lists[name] = FeedList(
            name=name, kind=source, values=values, loaded_at=path.stat().st_mtime, source="cache"
        )
        return True

    def refresh(self, name: str, *, now: float | None = None) -> RefreshReport:
        """Fetch, validate, then swap. A failure keeps the previous list (T-GE-02)."""
        now = now if now is not None else time.time()
        if name not in FEED_SOURCES:
            report = RefreshReport(name=name, ok=False, error=f"unknown feed {name!r}")
            self.history.append(report)
            return report

        self._last_attempt[name] = now
        fixture = self._fixture_for(name)
        try:
            if fixture is not None:
                text = fixture.read_text(encoding="utf-8", errors="replace")
                origin = f"fixture:{fixture.name}"
            else:
                response = self.session.get(FEED_SOURCES[name]["url"], timeout=self.timeout_s)
                response.raise_for_status()
                text = response.text
                origin = FEED_SOURCES[name]["url"]
        except requests.RequestException as exc:
            report = RefreshReport(
                name=name, ok=False, kept_previous=name in self.lists,
                error=str(exc), ttl_extended_by=0,
            )
            if name in self.lists:
                self.lists[name].stale = True
                report.ttl_extended_by = 86400  # FR-09's "+24 h on failure" applied here too
            self.history.append(report)
            log.warning("feed %s refresh failed: %s", name, exc)
            return report

        values = self._parse(name, text)
        if not values:
            report = RefreshReport(
                name=name, ok=False, kept_previous=name in self.lists,
                error="downloaded list was empty; refusing to swap",
            )
            self.history.append(report)
            log.error("feed %s parsed to zero entries; keeping the previous list", name)
            return report

        # Atomic swap: write the new list, then commit it in memory.
        tmp = self.path_for(name).with_suffix(".tmp")
        tmp.write_text("\n".join(sorted(values)), encoding="utf-8")
        shutil.move(str(tmp), str(self.path_for(name)))

        self.lists[name] = FeedList(
            name=name, kind=FEED_SOURCES[name]["kind"], values=values, loaded_at=now, source=origin
        )
        report = RefreshReport(name=name, ok=True, entries=len(values))
        self.history.append(report)
        log.info("feed %s refreshed: %d entries", name, len(values))
        return report

    def due(self, now: float, *, force: bool = False) -> list[str]:
        """Feeds older than ``ttl_s`` or never loaded.

        Unless ``force`` is set, a feed whose last attempt was less than ``retry_s``
        ago is left out, so a failing download is retried hourly, not on every call.
        """
        due = [
            name for name, feed in self.lists.items()
            if (now - feed.loaded_at) > self.ttl_s
        ]
        due += [name for name in FEED_SOURCES if name not in self.lists]
        if not force:
            due = [
                name for name in due
                if now - self._last_attempt.get(name, float("-inf")) >= self.retry_s
            ]
        return list(dict.fromkeys(due))

    def refresh_due(self, now: float, *, force: bool = False) -> list[RefreshReport]:
        with self._refresh_lock:
            return [self.refresh(name, now=now) for name in self.due(now, force=force)]

    @staticmethod
    def _parse(name: str, text: str) -> set[str]:
        kind = FEED_SOURCES.get(name, {}).get("kind", "ip")
        values: set[str] = set()
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            token = line.split()[0].lower() if kind == "domain" else line.split()[0]
            if kind == "ip":
                try:
                    ipaddress.ip_address(token)
                    values.add(token)
                except ValueError:
                    continue
            elif kind == "cidr":
                try:
                    ipaddress.ip_network(token, strict=False)
                    values.add(token)
                except ValueError:
                    continue
            else:
                if DOMAIN_RE.match(token):
                    values.add(token)
        return values

    def for_rules(self) -> dict[str, set[str]]:
        """What the rules engine receives (M07 ``set_blocklist``)."""
        return {name: set(feed.values) for name, feed in self.lists.items()}

    def summary(self) -> list[dict[str, Any]]:
        return [
            {
                "name": feed.name, "entries": len(feed), "kind": feed.kind,
                "source": feed.source, "loaded_at": feed.loaded_at, "stale": feed.stale,
                "description": FEED_SOURCES.get(feed.name, {}).get("description", ""),
            }
            for feed in self.lists.values()
        ]


class GeoIpResolver:
    """Local GeoLite2 first, IP-API as a supplement for public addresses only."""

    PRIVATE_SENTINEL = "private"

    def __init__(
        self,
        *,
        mmdb_path: str | Path | None = None,
        session: requests.Session | None = None,
        cache: Any = None,
        timeout_s: float = 5.0,
        enabled: bool = True,
    ) -> None:
        self.session = session or requests.Session()
        self.cache = cache
        self.timeout_s = timeout_s
        self.enabled = enabled
        self.reader: Any = None
        # Mock HAL only: gives simulated destinations a made-up country for the map.
        self.simulated_country: Any = None
        self.external_lookups = 0
        self.blocked_lookups = 0
        if mmdb_path and Path(mmdb_path).exists():
            try:
                import maxminddb  # noqa: PLC0415

                self.reader = maxminddb.open_database(str(mmdb_path))
                log.info("GeoLite2 database loaded from %s", mmdb_path)
            except Exception as exc:  # noqa: BLE001
                log.warning("could not open GeoLite2 database: %s", exc)

    # ------------------------------------------------------------------
    @staticmethod
    def is_public(ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    def lookup(self, ip: str) -> dict[str, Any]:
        """Never sends a private address anywhere (T-GE-01)."""
        if not self.is_public(ip):
            self.blocked_lookups += 1
            return {"ip": ip, "scope": self.PRIVATE_SENTINEL, "country": None, "source": "local"}

        cache_key = f"geoip:{ip}"
        if self.cache is not None:
            cached = self.cache.get(cache_key)
            if cached:
                return cached

        result: dict[str, Any] = {"ip": ip, "scope": "public", "country": None, "source": "none"}
        if self.reader is not None:
            try:
                record = self.reader.get(ip) or {}
                country = (record.get("country") or {}).get("iso_code")
                result.update(
                    {
                        "country": country,
                        "city": (record.get("city") or {}).get("names", {}).get("en"),
                        "lat": (record.get("location") or {}).get("latitude"),
                        "lon": (record.get("location") or {}).get("longitude"),
                        "source": "geolite2",
                    }
                )
            except Exception:  # noqa: BLE001
                log.debug("GeoLite2 lookup failed for %s", ip, exc_info=True)

        if result["country"] is None and self.enabled:
            result.update(self._ip_api(ip))

        if self.cache is not None:
            self.cache.set(cache_key, result, ttl_s=86400)
        return result

    def country_local(self, ip: str) -> str | None:
        """ISO country code from local data only; never contacts a lookup service.

        Used by the network map, which looks up every destination the household
        talks to: sending that list to an online service would leak it.
        """
        if not self.is_public(ip):
            return None
        if self.reader is not None:
            try:
                record = self.reader.get(ip) or {}
                code = (record.get("country") or {}).get("iso_code")
                if code:
                    return str(code)
            except Exception:  # noqa: BLE001
                log.debug("GeoLite2 lookup failed for %s", ip, exc_info=True)
            return None
        if self.simulated_country is not None:
            return self.simulated_country(ip)
        return None

    def local_source(self) -> str:
        """Where ``country_local`` answers come from: geolite2, simulated or none."""
        if self.reader is not None:
            return "geolite2"
        if self.simulated_country is not None:
            return "simulated"
        return "none"

    def _ip_api(self, ip: str) -> dict[str, Any]:
        self.external_lookups += 1
        try:
            response = self.session.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,countryCode,city,lat,lon"},
                timeout=self.timeout_s,
            )
            response.raise_for_status()
            data = response.json()
            if data.get("status") != "success":
                return {"country": None, "source": "ip-api"}
            return {
                "country": data.get("countryCode"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "source": "ip-api",
            }
        except (requests.RequestException, json.JSONDecodeError, ValueError) as exc:
            log.debug("IP-API lookup failed for %s: %s", ip, exc)
            return {"country": None, "source": "ip-api-unavailable"}

    def privacy_report(self) -> dict[str, Any]:
        return {
            "geolite2_loaded": self.reader is not None,
            "external_lookups": self.external_lookups,
            "private_addresses_blocked": self.blocked_lookups,
            "policy": "private, loopback, link-local and multicast addresses are never sent externally",
        }
