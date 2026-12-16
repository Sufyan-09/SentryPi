"""Network map: destination tracking and the by-country view (blueprint 12.1, 12.2)."""

from __future__ import annotations

from sentrypi.hal.interfaces import PacketMeta
from sentrypi.services.capture.destinations import DestinationTracker
from sentrypi.services.feeds.manager import GeoIpResolver
from sentrypi.services.geomap import build_map, country_table, simulated_country

NOW = 1_700_000_000.0


def frame(dst: str, length: int = 1000, *, outbound: bool = True, ts: float = NOW) -> PacketMeta:
    if outbound:
        return PacketMeta(ts=ts, src_mac="aa", dst_mac="bb", src_ip="192.168.1.10", dst_ip=dst,
                          length=length, is_outbound=True)
    return PacketMeta(ts=ts, src_mac="bb", dst_mac="aa", src_ip=dst, dst_ip="192.168.1.10",
                      length=length, is_outbound=False)


class TestTracker:
    def test_counts_both_directions_against_the_public_peer(self):
        t = DestinationTracker()
        t.observe(frame("8.8.8.8", 100), "dev-1")
        t.observe(frame("8.8.8.8", 40, outbound=False), "dev-2")
        (dest,) = t.snapshot()
        assert (dest.ip, dest.bytes_out, dest.bytes_in, dest.devices) == (
            "8.8.8.8", 100, 40, {"dev-1", "dev-2"}
        )

    def test_lan_and_reserved_addresses_are_never_kept(self):
        t = DestinationTracker()
        for ip in ("192.168.1.1", "10.0.0.5", "100.64.0.1", "203.0.113.7", "224.0.0.251", None):
            t.observe(frame(ip), "dev-1")  # type: ignore[arg-type]
        assert len(t) == 0

    def test_old_destinations_age_out(self):
        t = DestinationTracker(window_s=3600)
        t.observe(frame("8.8.8.8", ts=NOW), None)
        t.observe(frame("1.1.1.1", ts=NOW + 3000), None)
        assert t.prune(NOW + 3700) == 1
        assert [d.ip for d in t.snapshot()] == ["1.1.1.1"]

    def test_the_table_is_capped_keeping_the_busiest(self):
        t = DestinationTracker(max_entries=2)
        t.observe(frame("8.8.8.8", 10), None)
        t.observe(frame("1.1.1.1", 500), None)
        t.observe(frame("9.9.9.9", 300), None)
        t.prune(NOW)
        assert {d.ip for d in t.snapshot()} == {"1.1.1.1", "9.9.9.9"}


class TestBuildMap:
    def _dests(self):
        t = DestinationTracker()
        t.observe(frame("8.8.8.8", 300), "dev-1")
        t.observe(frame("8.8.4.4", 100), "dev-2")
        t.observe(frame("1.1.1.1", 50), "dev-1")
        t.observe(frame("9.9.9.9", 25), "dev-1")
        return t.snapshot()

    def _country(self, ip):
        return {"8.8.8.8": "US", "8.8.4.4": "US", "1.1.1.1": "AU"}.get(ip)

    def test_groups_by_country_busiest_first(self):
        data = build_map(self._dests(), self._country, mode="pro", source="geolite2")
        assert [c["code"] for c in data["countries"]] == ["US", "AU"]
        us = data["countries"][0]
        assert (us["bytes"], us["destinations"], us["device_count"], us["name"]) == (
            400, 2, 2, "United States"
        )
        assert data["unknown"] == {"bytes": 25, "destinations": 1, "device_count": 1}
        assert data["total_bytes"] == 475

    def test_home_mode_never_gets_addresses(self):
        data = build_map(self._dests(), self._country, mode="layman", source="geolite2")
        assert "top_destinations" not in data
        assert "8.8.8.8" not in str(data)

    def test_pro_mode_gets_the_busiest_addresses_with_device_names(self):
        data = build_map(self._dests(), self._country, mode="pro", source="geolite2",
                         device_names={"dev-1": "Laptop"})
        top = data["top_destinations"][0]
        assert (top["ip"], top["country"], top["devices"]) == ("8.8.8.8", "US", ["Laptop"])

    def test_an_unknown_iso_code_counts_as_unknown(self):
        data = build_map(self._dests(), lambda ip: "ZZ", mode="pro", source="geolite2")
        assert data["countries"] == [] and data["unknown"]["destinations"] == 4

    def test_every_simulated_country_has_a_centroid(self):
        table = country_table()
        assert len(table) > 200
        assert simulated_country("200.0.0.1") in table
        assert simulated_country("200.0.0.1") == simulated_country("200.0.0.1")


class TestLocalLookup:
    def test_country_local_never_goes_online(self, mock_http):
        geo = GeoIpResolver(session=mock_http)
        assert geo.country_local("8.8.8.8") is None
        assert geo.local_source() == "none"
        assert mock_http.requests == []

    def test_simulation_is_used_only_without_a_database(self, mock_http):
        geo = GeoIpResolver(session=mock_http)
        geo.simulated_country = simulated_country
        assert geo.country_local("8.8.8.8") in country_table()
        assert geo.country_local("192.168.1.4") is None
        assert geo.local_source() == "simulated"
        assert mock_http.requests == []
