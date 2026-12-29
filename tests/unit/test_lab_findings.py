"""Regressions found by running SentryPi on a passive interface in a live lab (2026-12-28).

Each class is one finding: ``last_seen`` that never moved, an Overview summary that went
stale, invisible capture losses, SR-08 counting packets, devices that stayed "unknown", and
a deployment that listens without being in the traffic's path. Packets go through
``Application.tick`` as the capture driver would deliver them.
"""

from __future__ import annotations

import pytest
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.core.models import Alert, Severity
from sentrypi.hal.interfaces import PacketMeta
from sentrypi.services.capture.traffic import MAX_SERVICES, DeviceTraffic
from sentrypi.services.discovery.registry import LAST_SEEN_INTERVAL_S, OuiDb
from sentrypi.settings import Settings

T0 = 1_700_000_000.0
CAMERA, ROUTER, BROKER, SELF = (f"08:00:27:AA:AA:{n}" for n in ("11", "01", "20", "50"))
CAMERA_IP, ROUTER_IP, BROKER_IP, SELF_IP = (f"10.10.10.{n}" for n in (11, 1, 20, 50))
OUTSIDE = "8.8.8.8"  # documentation ranges count as local addresses


def packet(ts, src=CAMERA, dst=ROUTER, src_ip=CAMERA_IP, dst_ip=OUTSIDE, **kw):
    fields = {"proto": "tcp", "sport": 50000, "dport": 443, "flags": "ACK", "length": 100,
              "is_outbound": True, **kw}
    return PacketMeta(ts=ts, src_mac=src, dst_mac=dst, src_ip=src_ip, dst_ip=dst_ip, **fields)


def arp(ts, mac, ip):
    return packet(ts, src=mac, dst="FF:FF:FF:FF:FF:FF", src_ip=ip, dst_ip="10.10.10.254",
                  proto="arp", sport=None, dport=None, flags="")


@pytest.fixture
def app(settings):
    """An appliance with no scenario: every packet is one the test sends."""
    application = Application(settings, clock=FrozenClock(start=T0), notify=False)
    yield application
    application.stop()


class TestLastSeen:
    def test_it_advances_within_the_interval_and_first_seen_stays(self, app):
        for second in range(0, 121):
            app.tick(T0 + second, packets=[packet(T0 + second)])
            device = app.devices.get_by_mac(CAMERA)
            assert device.first_seen == T0
            assert T0 + second - device.last_seen <= LAST_SEEN_INTERVAL_S

    def test_writes_are_batched(self, app, monkeypatch):
        written = []
        record = app.devices.record_activity
        monkeypatch.setattr(app.devices, "record_activity", lambda rows: (written.append(len(rows)), record(rows)))
        for second in range(60):
            app.tick(T0 + second, packets=[packet(T0 + second + i / 1000) for i in range(100)])
        assert len(written) <= 60 / LAST_SEEN_INTERVAL_S + 1, "one write per interval, not per packet"

    def test_a_device_that_only_receives_does_not_look_alive(self, app):
        app.tick(T0, packets=[packet(T0), packet(T0, src=ROUTER, dst=CAMERA, src_ip=ROUTER_IP, dst_ip=CAMERA_IP)])
        for minute in range(1, 11):
            ts = T0 + minute * 60
            app.tick(ts, packets=[packet(ts, src=ROUTER, dst=CAMERA, src_ip=ROUTER_IP, dst_ip=CAMERA_IP)])
        assert app.devices.get_by_mac(CAMERA).last_seen == T0
        assert app.devices.get_by_mac(ROUTER).last_seen == T0 + 600

    def test_it_survives_a_restart(self, app, settings):
        app.tick(T0, packets=[packet(T0)])
        app.tick(T0 + 5, packets=[packet(T0 + 5)])  # still waiting for the next write
        app.stop()
        again = Application(settings, clock=FrozenClock(start=T0 + 10), notify=False)
        try:
            device = again.devices.get_by_mac(CAMERA)
            assert (device.first_seen, device.last_seen) == (T0, T0 + 5)
            again.tick(T0 + 100, packets=[packet(T0 + 100)])
            device = again.devices.get_by_mac(CAMERA)
            assert (device.first_seen, device.last_seen) == (T0, T0 + 100)
        finally:
            again.stop()

    def test_an_old_packet_never_moves_it_back(self, app):
        app.tick(T0 + 100, packets=[packet(T0 + 100)])
        app.tick(T0 + 200, packets=[packet(T0 + 50)])
        assert app.devices.get_by_mac(CAMERA).last_seen == T0 + 100

    def test_the_router_does_not_get_a_web_servers_address(self, app):
        reply = packet(T0, src=ROUTER, dst=CAMERA, src_ip=OUTSIDE, dst_ip=CAMERA_IP, is_outbound=False)
        app.tick(T0, packets=[reply])
        assert app.devices.get_by_mac(ROUTER).ip is None
        app.tick(T0 + 20, packets=[arp(T0 + 20, ROUTER, ROUTER_IP)])
        assert app.devices.get_by_mac(ROUTER).ip == ROUTER_IP

    def test_a_new_lease_is_learned_but_a_spoofed_address_is_not(self, app):
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP), arp(T0, BROKER, BROKER_IP)])
        app.tick(T0 + 20, packets=[arp(T0 + 20, CAMERA, "10.10.10.99")])
        assert app.devices.get_by_mac(CAMERA).ip == "10.10.10.99"
        app.tick(T0 + 40, packets=[arp(T0 + 40, CAMERA, BROKER_IP)])
        assert app.devices.get_by_mac(CAMERA).ip == "10.10.10.99", "the broker still uses that address"

    def test_a_verified_device_that_keeps_sending_is_not_called_silent(self, app):
        app.tick(T0, packets=[packet(T0)])
        app.discovery.verify_device(app.devices.get_by_mac(CAMERA).device_id, trusted=True)
        for hour in range(1, 30):
            app.tick(T0 + hour * 3600, packets=[packet(T0 + hour * 3600)])
        assert not [a for a in app.alerts.list(limit=200) if a.rule_id == "SR-16"]


class TestSeveritySummary:
    def test_overview_and_soc_count_the_same_alerts(self, app):
        from sentrypi.services.soc.stats import SocStats

        for i, severity in enumerate(("low", "medium", "high", "high", "critical")):
            for age, day in ((i, "today"), (3 * 86400, "older")):
                app.alerts.insert(Alert(alert_id=f"{day}-{i}", ts=T0 - age - i, severity=Severity(severity),
                                     title="t", source="rule", rule_id="SR-01"))
        app.alerts.set_status("today-2", "resolved", ts=T0, actor="owner")
        summary = app.alerts.counts_by_severity(T0 - 86400)
        assert summary == {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 0}
        assert SocStats(app.alerts).overview(T0, "24h")["by_severity"] == summary
        still_open = app.alerts.counts_by_severity(T0 - 86400, statuses=("new", "acknowledged"))
        assert still_open["high"] == 1


    def test_a_burst_is_one_event_with_the_same_counts_as_the_api(self, app):
        app.tick(T0)
        pushed = []
        app.bus.subscribe("alert.summary", lambda _event, counts: pushed.append(counts))
        macs = [f"02:00:00:00:01:{i:02X}" for i in range(20)]
        app.tick(T0 + 1, packets=[arp(T0 + 1, mac, f"10.10.10.{100 + i}") for i, mac in enumerate(macs)])
        assert len(pushed) == 1 and pushed[0] == app.alert_summary(T0 + 1)
        assert pushed[0]["last_24h"]["info"] == 20
        app.tick(T0 + 2)
        assert len(pushed) == 1, "nothing changed"
        app.bus.publish("alert.updated", {})
        app.tick(T0 + 3)
        assert len(pushed) == 2, "somebody resolved one"


class TestTrafficCounters:
    def test_a_local_packet_counts_for_both_devices(self, app):
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP), arp(T0, BROKER, BROKER_IP)])
        app.tick(T0 + 1, packets=[packet(T0 + 1, dst=BROKER, dst_ip=BROKER_IP, dport=1883, packets=4, length=400)])
        camera, broker = (app.traffic.device(app.devices.get_by_mac(m).device_id, T0 + 1) for m in (CAMERA, BROKER))
        assert (camera["packets_out"], camera["bytes_out"], camera["packets_in"]) == (5, 500, 0)
        assert (broker["packets_in"], broker["bytes_in"]) == (4, 400)
        assert {"proto": "tcp", "port": 1883, "role": "client", "packets": 4, "bytes": 400} in camera["services"]
        assert {"proto": "tcp", "port": 1883, "role": "server", "packets": 4, "bytes": 400} in broker["services"]
        assert camera["protocols"] == {"arp": 1, "tcp": 4}

    def test_internet_traffic_is_not_counted_for_the_router(self, app):
        app.tick(T0, packets=[arp(T0, ROUTER, ROUTER_IP), packet(T0, packets=50, length=5000)])
        router = app.traffic.device(app.devices.get_by_mac(ROUTER).device_id, T0)
        assert router["packets_in"] == 0

    def test_the_last_minute_empties_and_the_total_stays(self):
        traffic = DeviceTraffic()
        traffic.observe(packet(T0), "a", None)
        assert traffic.device("a", T0 + 1)["last_minute"] == {"packets": 1, "bytes": 100}
        later = traffic.device("a", T0 + 120)
        assert later["last_minute"] == {"packets": 0, "bytes": 0} and later["packets_out"] == 1

    def test_a_port_scan_cannot_grow_it_without_limit(self):
        traffic = DeviceTraffic()
        for port in range(1, 5000):
            traffic.observe(packet(T0, sport=60000, dport=port), "scanner", None)
        services = traffic.device("scanner", T0)["services"]
        assert len(services) == MAX_SERVICES + 1
        assert sum(s["packets"] for s in services) == 4999


class TestSr08:
    """More than 50 outside connections in an hour by an unreviewed device."""

    @staticmethod
    def hits(app):
        return [a for a in app.alerts.list(limit=200) if a.rule_id == "SR-08"]

    def test_one_download_is_one_connection(self, app):
        app.tick(T0, packets=[packet(T0, flags="SYN"), packet(T0, packets=5000, length=5_000_000),
                              packet(T0, src=ROUTER, dst=CAMERA, src_ip=OUTSIDE, dst_ip=CAMERA_IP,
                                     sport=443, dport=50000, packets=5000, is_outbound=False)])
        assert self.hits(app) == []

    def test_many_connections_still_alert_and_say_where_to(self, app):
        app.tick(T0, packets=[packet(T0 + i / 10, sport=40000 + i, flags="SYN") for i in range(51)])
        (alert,) = self.hits(app)
        assert alert.evidence["destinations"][0] == {"dst_ip": OUTSIDE, "dst_port": 443, "count": 51}
        assert alert.evidence["direction"] == "outbound"

    def test_connections_from_the_internet_do_not_count(self, app):
        app.tick(T0, packets=[packet(T0, flags="SYN"), *(
            packet(T0 + i / 10, src=ROUTER, dst=CAMERA, src_ip=OUTSIDE, dst_ip=CAMERA_IP,
                   sport=40000 + i, dport=80, flags="SYN", is_outbound=False) for i in range(60))])
        assert self.hits(app) == []

    def test_a_steady_udp_stream_is_one_connection(self, app):
        for minute in range(60):
            ts = T0 + minute * 60
            app.tick(ts, packets=[packet(ts, proto="udp", dport=123, flags="")])
        assert self.hits(app) == []

    def test_sentrypis_own_traffic_is_labelled_not_ignored(self, app, monkeypatch):
        monkeypatch.setattr(app.hal.identity, "own_macs", lambda: {SELF})
        monkeypatch.setattr(app.hal.identity, "hostname", lambda: "sentrypi")
        app._find_self()  # noqa: SLF001 - what start() does
        app.tick(T0, packets=[packet(T0 + i / 10, src=SELF, src_ip=SELF_IP, sport=40000 + i, flags="SYN")
                              for i in range(51)])
        (alert,) = self.hits(app)
        assert alert.evidence["device_role"] == "monitoring_appliance"
        assert app.devices.get_by_mac(SELF).display_name == "sentrypi"
        assert app.devices.get_by_mac(SELF).trust.value != "verified", "nobody reviewed it"


class TestIdentification:
    def classify(self, app, *packets):
        app.tick(T0, packets=[arp(T0, CAMERA, CAMERA_IP), arp(T0, ROUTER, ROUTER_IP), *packets])
        return app.devices.get_by_mac(CAMERA), app.devices.get_by_mac(ROUTER)

    def test_the_router_is_known_by_what_it_carries(self, app):
        _, router = self.classify(app, packet(T0, packets=10), packet(
            T0, src=ROUTER, dst=CAMERA, src_ip=OUTSIDE, dst_ip=CAMERA_IP, packets=10, is_outbound=False))
        assert (router.device_class.value, router.class_source) == ("router", "gateway")
        assert "internet" in router.class_reason

    def test_faked_public_addresses_do_not_make_a_router(self, app):
        camera, _ = self.classify(app, packet(T0, src_ip=OUTSIDE, dst_ip=ROUTER_IP, packets=500, is_outbound=False))
        assert camera.device_class.value == "unknown"

    def test_a_video_server_is_a_camera(self, app):
        camera, _ = self.classify(app, packet(T0, dst_ip=ROUTER_IP, sport=554, dport=40000, packets=10))
        assert (camera.device_class.value, camera.class_source) == ("camera", "port")

    def test_a_port_scan_names_nobody(self, app):
        scan = [packet(T0, dst_ip=ROUTER_IP, dport=1883, sport=40000 + i, flags="SYN") for i in range(50)]
        refused = packet(T0, src=ROUTER, dst=CAMERA, src_ip=ROUTER_IP, dst_ip=CAMERA_IP,
                         sport=554, dport=40000, flags="RST|ACK", packets=50)
        assert {d.device_class.value for d in self.classify(app, *scan, refused)} == {"unknown"}

    def test_better_evidence_wins_and_weaker_does_not_undo_it(self, app):
        from sentrypi.services.discovery.classify import from_identity

        self.classify(app)
        assert app.discovery.apply_class(CAMERA, from_identity(vendor="Espressif Inc."))
        assert app.discovery.apply_class(CAMERA, from_identity(hostname="front-door-camera"))
        assert not app.discovery.apply_class(CAMERA, from_identity(vendor="Espressif Inc."))
        assert app.devices.get_by_mac(CAMERA).device_class.value == "camera"

    def test_plain_names_stay_unknown(self):
        from sentrypi.services.discovery.classify import from_identity

        for name in ("ubuntu", "debian-vm", "localhost", "campus", "catview", "lab-node-3"):
            assert from_identity(vendor="VirtualBox (virtual)", hostname=name) is None, name

    def test_a_virtual_card_says_so_instead_of_naming_a_manufacturer(self, app):
        camera, _ = self.classify(app)
        assert camera.vendor == "VirtualBox (virtual)"
        assert camera.display_name == "VirtualBox (virtual) AA:11"

    def test_an_installed_ieee_registry_is_used(self, tmp_path):
        registry = tmp_path / "oui.txt"
        registry.write_text("28-CD-C1   (hex)\t\tRaspberry Pi Trading Ltd\n08-00-27   (hex)\t\tPCS Systemtechnik\n")
        table = OuiDb(tmp_path / "absent.txt", system_paths=(registry,))
        assert table.lookup("28:CD:C1:00:00:01") == "Raspberry Pi Trading Ltd"
        assert table.lookup(CAMERA) == "VirtualBox (virtual)"


class TestAnnouncementsSpeakOnlyForTheirSender:
    """Frames go through the real decoder, on an appliance that listens to an interface."""

    INTRUDER, INTRUDER_IP = "08:00:27:AA:AA:66", "10.10.10.66"

    @pytest.fixture
    def app(self, settings):
        live = settings.model_copy(update={"hal": "real", "topology": "passive", "capture_interface": "lo"})
        application = Application(live, clock=FrozenClock(start=T0), notify=False)
        self.hear(application, T0, *(self.arp(m, ip) for m, ip in (
            (CAMERA, CAMERA_IP), (BROKER, BROKER_IP), (self.INTRUDER, self.INTRUDER_IP))))
        yield application
        application.stop()

    @staticmethod
    def hear(app, ts, *frames):
        merger = app.hal.packet_source.merger
        for frame in frames:
            merger.add_frame(bytes(frame), ts)
        app.tick(ts, packets=merger.drain(1000))

    @staticmethod
    def arp(mac, ip):
        return Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(hwsrc=mac, psrc=ip, pdst="10.10.10.254")

    @staticmethod
    def dhcp(sender, client, hostname):
        return (Ether(src=sender, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
                / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex(client.replace(":", "")))
                / DHCP(options=[("message-type", 3), ("hostname", hostname), "end"]))

    def test_a_dhcp_message_cannot_refresh_or_rename_a_silent_device(self, app):
        before = app.devices.get_by_mac(CAMERA)
        self.hear(app, T0 + 3600, self.dhcp(self.INTRUDER, CAMERA, b"laptop"))
        self.hear(app, T0 + 3620, self.arp(self.INTRUDER, self.INTRUDER_IP))
        assert app.devices.get_by_mac(CAMERA) == before
        assert app.devices.get_by_mac(self.INTRUDER).last_seen == T0 + 3620

    def test_a_dhcp_message_cannot_invent_a_device(self, app):
        self.hear(app, T0 + 20, self.dhcp(self.INTRUDER, "02:00:00:00:00:99", b"ghost"))
        assert app.devices.get_by_mac("02:00:00:00:00:99") is None
        assert app.devices.count() == 3

    def test_a_device_still_names_itself(self, app):
        self.hear(app, T0 + 20, self.dhcp(CAMERA, CAMERA, b"front-door-camera"))
        camera = app.devices.get_by_mac(CAMERA)
        assert (camera.hostname, camera.device_class.value, camera.ip) == ("front-door-camera", "camera", CAMERA_IP)

    @pytest.mark.parametrize("protocol", ["ssdp", "mdns"])
    def test_an_announcement_cannot_take_another_devices_address(self, app, protocol):
        if protocol == "ssdp":
            body = UDP(sport=1900, dport=1900) / Raw(
                b"NOTIFY * HTTP/1.1\r\nNTS: ssdp:alive\r\nNT: urn:schemas-upnp-org:device:Printer:1\r\n\r\n")
        else:
            body = UDP(sport=5353, dport=5353) / DNS(qr=1, qd=[], an=[
                DNSRR(rrname="_ipp._tcp.local", type="PTR", rdata="Office._ipp._tcp.local"),
                DNSRR(rrname="office.local", type="A", rdata=BROKER_IP)])
        group = "239.255.255.250" if protocol == "ssdp" else "224.0.0.251"
        self.hear(app, T0 + 20, Ether(src=self.INTRUDER, dst="01:00:5e:00:00:fb")
                  / IP(src=BROKER_IP, dst=group) / body)
        intruder = app.devices.get_by_mac(self.INTRUDER)
        assert intruder.device_class.value == "printer", "the announcement itself was read"
        assert (intruder.ip, app.devices.get_by_mac(BROKER).ip) == (self.INTRUDER_IP, BROKER_IP)


class TestPassivePlacement:
    def test_it_needs_an_interface(self):
        with pytest.raises(ValueError, match="SENTRYPI_CAPTURE_INTERFACE"):
            Settings(hal="real", topology="passive")
        assert Settings(hal="real", topology="passive", capture_interface="enp0s8").capture_interface == "enp0s8"

    def test_a_block_is_refused_because_it_would_do_nothing(self, settings):
        from sentrypi.services.remediation.service import RemediationError

        app = Application(settings.model_copy(update={"topology": "passive"}),
                          clock=FrozenClock(start=T0), notify=False)
        try:
            with pytest.raises(RemediationError, match="only listening"):
                app.remediation.request(action="block_mac", target=CAMERA, actor="owner")
            assert app.remediation.describe_availability()["actions"] == []
        finally:
            app.stop()

    def test_no_request_reaches_the_kernel_or_the_helper(self, settings, monkeypatch):
        """Also not an action left over from when this appliance was in the traffic's path."""
        from sentrypi.app import create_app
        from sentrypi.hal.real.drivers import PrivilegedHelperClient

        def helper(_self, verb, **_params):
            raise AssertionError(f"the helper was asked for {verb}")

        monkeypatch.setattr(PrivilegedHelperClient, "call", helper)
        before = Application(settings, clock=FrozenClock(start=T0), notify=False)
        left = before.remediation.request(action="block_mac", target=CAMERA, actor="admin")
        done = before.remediation.request(action="block_mac", target=BROKER, actor="admin")
        before.pending.set_status(done.action_id, "executed")
        before.stop()

        live = settings.model_copy(update={"hal": "real", "topology": "passive", "capture_interface": "lo"})
        monkeypatch.setattr("sentrypi.app._start_live_loop", lambda _ctx: None)
        monkeypatch.setattr("sentrypi.hal.real.capture.BridgeCapture.start", lambda _self: None)
        flask_app = create_app(live, initial_password="First-Password-123", activate_bridge=True, notify=False)
        ctx = flask_app.extensions["sentrypi"]
        try:
            client = flask_app.test_client()

            def post(path, headers=None, **body):
                return client.post(f"/api/v1/{path}", json=body, headers=headers or {})

            post("auth/login", username="admin", password="First-Password-123")
            csrf = {"X-CSRF-Token": client.get_cookie("sentrypi_csrf").value}
            post("auth/change-password", csrf, current="First-Password-123", new="Second-Password-456")
            csrf = {"X-CSRF-Token": client.get_cookie("sentrypi_csrf").value}
            answers = {
                "activate": post("bridge/activate", csrf), "deactivate": post("bridge/deactivate", csrf),
                "request": post("remediation/request", csrf, action="block_mac", target=CAMERA),
                "confirm": post("remediation/confirm", csrf, action_id=left.action_id, confirm_token=left.confirm_token),
                "rollback": post("remediation/rollback", csrf, action_id=done.action_id),
            }
            assert {k: r.status_code for k, r in answers.items()} == {
                "activate": 409, "deactivate": 409, "request": 400, "confirm": 400, "rollback": 400}
            assert "listening" in answers["confirm"].get_json()["error"]["message"]
            assert client.get("/api/v1/bridge").get_json()["exists"] is False
            assert client.get("/api/v1/status").status_code == 200
            ctx.tick(T0 + 100, packets=[arp(T0 + 100, CAMERA, CAMERA_IP)])
        finally:
            ctx.stop()

    def test_the_example_configuration_is_valid_and_keeps_to_itself(self, monkeypatch):
        import os
        from pathlib import Path

        example = Path(__file__).resolve().parents[2] / "deploy" / "passive.env.example"
        for name in [n for n in os.environ if n.startswith("SENTRYPI_")]:
            monkeypatch.delenv(name)
        with pytest.raises(ValueError, match="CAPTURE_INTERFACE"):
            Settings(_env_file=example)
        with pytest.raises(ValueError, match="SECRET_KEY"):
            Settings(_env_file=example, capture_interface="eth1")
        live = Settings(_env_file=example, capture_interface="eth1", secret_key="k" * 40)
        assert (live.hal, live.env, live.topology) == ("real", "prod", "passive")
        on = {name for name, value in live.model_dump().items() if name.endswith("_enabled") and value}
        assert on == {"backup_schedule_enabled", "llm_enabled"} and live.llm_mode == "template"
        assert not (live.notify_on or live.scan_schedule_on or live.feeds_auto_refresh_on)
        known = {f"SENTRYPI_{name.upper()}" for name in Settings.model_fields} | {"SENTRYPI_HOST"}
        used = {line.split("=")[0] for line in example.read_text().splitlines() if line.startswith("SENTRYPI_")}
        assert used <= known, "an unknown variable would be ignored without a word"

    def test_the_passive_unit_has_one_privilege(self):
        from pathlib import Path

        unit = (Path(__file__).resolve().parents[2] / "deploy/systemd/sentrypi-passive.service").read_text()
        lines = [line for line in unit.splitlines() if not line.startswith("#")]
        assert [line for line in lines if "CAP_" in line] == [
            "AmbientCapabilities=CAP_NET_RAW", "CapabilityBoundingSet=CAP_NET_RAW"]
        assert not [line for line in lines if line.startswith("Requires=")]
        assert "User=sentrypi" in lines

    def test_a_machine_without_a_temperature_sensor_still_watches_its_disk(self, tmp_path):
        from sentrypi.hal.real.drivers import PiHealth
        from sentrypi.services.health.monitor import HealthMonitor

        sensorless = PiHealth({"health": {"thermal_zone": str(tmp_path / "none")}}, data_dir=str(tmp_path))
        snapshot = HealthMonitor(sensorless, disk_warn_pct=0.0, disk_prune_pct=100.0).check(T0)
        assert snapshot.reading["cpu_temp_c"] is None
        assert [d.alert.severity.value for d in snapshot.alerts] == ["medium"]


class TestNoSimulatedData:
    @pytest.mark.parametrize("hal", ["real", "lab"])
    def test_real_hardware_and_lab_mode_listen_to_an_interface(self, settings, hal):
        from sentrypi.hal import load_hal

        live = settings.model_copy(update={"hal": hal, "capture_interface": "enp0s8"})
        source = load_hal(live, scenario="bulb_exfil").packet_source
        assert source.interface == "enp0s8"
        assert not hasattr(source, "traffic"), "a scripted scenario must not reach a live console"

    def test_a_simulation_says_so(self, application):
        assert application.capture_status()["simulated"] is True
