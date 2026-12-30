"""Stage 16B corrections seen from the API, and together with the Stage 16A safeguards."""

from __future__ import annotations

import dataclasses
from collections import defaultdict
from datetime import UTC

import pytest
from tests.integration.test_scan_and_remediation_security import (  # noqa: F401 - fixture reuse
    CAMERA,
    CAMERA_IP,
    _appliance,
    box,
)
from tests.unit.test_alert_cooldown import CASES, COOLDOWNS, NIGHT, Baseline

from sentrypi.hal.interfaces import PacketMeta

NEW_IP = "192.168.1.60"


@pytest.fixture
def happens(box, monkeypatch):  # noqa: F811
    """Meet a rule's condition at a time; returns the alert times the API then lists, by rule."""
    rules = box.ctx.rules
    monkeypatch.setattr(rules, "metric_repo", Baseline())
    monkeypatch.setattr(rules, "tz", UTC)
    rules.load_blocklists({"firehol_level1": {"203.0.113.9"}})
    rules.forget_windows()
    assert box.post("settings/mode", mode="pro").status_code == 200

    def go(rule_id, after):
        for obs in CASES[rule_id]:
            rules.observe(dataclasses.replace(obs, ts=NIGHT + after))
        for detection in rules.evaluate(NIGHT + after):
            box.ctx.pipeline.submit(detection, now=NIGHT + after)
        listed = defaultdict(list)
        for alert in box.client.get("/api/v1/alerts?limit=200").get_json():
            listed[alert["rule_id"]].insert(0, alert["ts"] - NIGHT)
        return listed

    yield go
    box.post("settings/mode", mode="layman")
    rules.forget_windows()


@pytest.mark.parametrize("rule_id", [
    "SR-04", "SR-05", "SR-07", "SR-13", "SR-18", "SR-19", "SR-21", "SR-24", "SR-28",
])
def test_one_api_record_per_alert_the_engine_raises(happens, rule_id):
    """OBS-12B3A-01, the nine rules in the register: before, at and after expiry."""
    wait = COOLDOWNS[rule_id]
    assert happens(rule_id, 0)[rule_id] == [0]
    assert happens(rule_id, wait - 1)[rule_id] == [0]
    assert happens(rule_id, wait)[rule_id] == [0, wait]
    assert happens(rule_id, 2 * wait + 1)[rule_id] == [0, wait, 2 * wait + 1]


def test_a_new_device_at_night_gives_both_alerts_and_both_repeat(happens):
    for after, expected in ((0, [0]), (599, [0]), (600, [0, 600])):
        listed = happens("SR-21", after)
        assert (listed["SR-05"], listed["SR-21"]) == (expected, expected)


def arp(ts, ip):
    return PacketMeta(ts=ts, src_mac=CAMERA, dst_mac="FF:FF:FF:FF:FF:FF", src_ip=ip, dst_ip="192.168.1.1", proto="arp")


class TestScansFollowTheAddress:
    """DEF-12B4-01 with Stage 16A's check that a scan still reaches the device it was meant for."""

    @staticmethod
    def hear(box, *claims):  # noqa: F811
        now = box.ctx.clock.now()
        for age, ip in claims:
            box.ctx.discovery.observe_activity(arp(now - age, ip))
            box.ctx.discovery.flush_activity(now, force=True)

    def test_an_old_frame_does_not_send_the_scan_to_the_old_address(self, box):  # noqa: F811
        box.consent()
        device = box.device(seen=300)
        self.hear(box, (30, NEW_IP), (200, CAMERA_IP))
        report = box.post("scan/run", device_id=device.device_id).get_json()["reports"][0]
        assert report["status"] == "completed" and box.scans == [NEW_IP]

    def test_a_port_scan_asked_for_before_the_move_is_refused(self, box):  # noqa: F811
        device = box.device(seen=300)
        assert box.ctx._stale_target(device.device_id, CAMERA_IP) is None
        self.hear(box, (30, NEW_IP), (200, CAMERA_IP))
        assert "its address changed" in box.ctx._stale_target(device.device_id, CAMERA_IP)
        assert box.ctx._stale_target(device.device_id, NEW_IP) is None

    def test_an_address_another_device_took_over_is_not_scanned(self, box):  # noqa: F811
        box.consent()
        old = box.device(seen=3600)
        box.device("AA:00:00:00:00:02", CAMERA_IP, seen=60)
        report = box.post("scan/run", device_id=old.device_id).get_json()["reports"][0]
        assert report["status"] == "refused" and box.scans == []


def test_the_status_reports_refused_suricata_records(box):  # noqa: F811
    assert box.client.get("/api/v1/status").get_json()["suricata"]["rejected"] == 0
