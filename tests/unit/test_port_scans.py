"""On-demand port scans: request, owner confirmation, background run, audit (M06)."""

from __future__ import annotations

import pytest

from sentrypi.core.models import Device, DeviceClass, TrustState
from sentrypi.services.nmap import (
    NmapAdapter,
    PortScanRefused,
    PortScanRuns,
    hal_scanner,
)


class Devices:
    def __init__(self, *devices: Device) -> None:
        self._devices = list(devices)

    def list(self, limit: int = 5000):
        return self._devices[:limit]


class Audit:
    def __init__(self) -> None:
        self.rows: list[dict] = []

    def append(self, **row):
        self.rows.append(row)
        return "hash"


class Clock:
    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def _device(**kwargs) -> Device:
    base = dict(device_id="dev-nas", mac="aa:bb:cc:00:00:01", ip="192.168.1.40", hostname="study-nas",
                vendor="Synology", device_class=DeviceClass.NAS, trust=TrustState.VERIFIED)
    base.update(kwargs)
    return Device(**base)


def _scanner(calls: list):
    def scan(ip, ports):
        calls.append((ip, list(ports)))
        return {"state": "up", "ports": [{"port": 80, "proto": "tcp", "service": "http", "product": "nginx", "version": "1.2"}]}
    return scan


def _runs(device: Device | None = None, *, scanner=None, ready=lambda: None, calls=None):
    device = device or _device()
    calls = calls if calls is not None else []
    audit = Audit()
    clock = Clock()
    adapter = NmapAdapter(Devices(device), scanner=scanner or _scanner(calls))
    return PortScanRuns(adapter, audit=audit, ready=ready, clock=clock), audit, clock


def _finish(runs: PortScanRuns) -> None:
    runs.join(timeout=5)
    assert not runs.running


class TestFlow:
    def test_request_confirm_run_and_audit(self):
        calls: list = []
        runs, audit, _clock = _runs(calls=calls)
        request = runs.request(_device(), [443, 80, 80], actor="admin")
        assert request["status"] == "awaiting_confirmation" and request["ports"] == [80, 443]
        assert calls == []  # nothing runs before the owner confirms

        started = runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")
        assert started["status"] == "running" and "confirm_token" not in started
        _finish(runs)

        done = runs.get(request["scan_id"])
        assert done["status"] == "done" and calls == [("192.168.1.40", [80, 443])]
        assert done["open_ports"] == [{"port": 80, "proto": "tcp", "service": "http", "product": "nginx", "version": "1.2"}]
        assert "confirm_token" not in done
        assert [r["status"] for r in audit.rows] == ["requested", "completed"]
        assert all((r["action"], r["device_id"], r["target"]) == ("port_scan", "dev-nas", "192.168.1.40") for r in audit.rows)

    def test_a_token_works_once(self):
        runs, _audit, _clock = _runs()
        request = runs.request(_device(), None, actor="admin")
        runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")
        _finish(runs)
        with pytest.raises(PortScanRefused):
            runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")

    def test_a_wrong_token_is_refused(self):
        runs, _audit, _clock = _runs()
        request = runs.request(_device(), None, actor="admin")
        with pytest.raises(PortScanRefused):
            runs.confirm(request["scan_id"], "guess", actor="admin")
        assert _audit.rows[-1]["status"] == "rejected"
        assert runs.get(request["scan_id"])["status"] == "awaiting_confirmation"

    def test_an_unconfirmed_request_expires(self):
        runs, _audit, clock = _runs()
        request = runs.request(_device(), None, actor="admin")
        clock.now += 301
        assert runs.get(request["scan_id"])["status"] == "expired"
        with pytest.raises(PortScanRefused):
            runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")

    def test_a_scanner_failure_is_recorded_not_raised(self):
        def broken(ip, ports):
            raise RuntimeError("nmap missing")

        runs, audit, _clock = _runs(scanner=broken)
        request = runs.request(_device(), None, actor="admin")
        runs.confirm(request["scan_id"], request["confirm_token"], actor="admin")
        _finish(runs)
        assert runs.get(request["scan_id"])["status"] == "failed"
        assert [r["status"] for r in audit.rows] == ["requested", "failed"]


class TestRefusals:
    def test_not_before_ownership_consent(self):
        runs, _audit, _clock = _runs(ready=lambda: "Confirm that you own this network first")
        with pytest.raises(PortScanRefused, match="own this network"):
            runs.request(_device(), None, actor="admin")

    def test_fragile_devices_are_refused(self):
        device = _device(fragile=True, fragile_reason="medical device")
        runs, _audit, _clock = _runs(device)
        with pytest.raises(PortScanRefused, match="medical device"):
            runs.request(device, None, actor="admin")

    def test_a_device_without_an_address_is_refused(self):
        device = _device(ip=None)
        runs, _audit, _clock = _runs(device)
        with pytest.raises(PortScanRefused, match="no IP address"):
            runs.request(device, None, actor="admin")

    def test_a_public_address_is_refused(self):
        device = _device(ip="8.8.8.8")
        runs, _audit, _clock = _runs(device)
        with pytest.raises(PortScanRefused, match="not a private LAN address"):
            runs.request(device, None, actor="admin")


def test_hal_scanner_keeps_only_the_requested_ports():
    class Hal:
        def syn_scan(self, ip, ports, timeout_s=30):
            return {"host": ip, "state": "up", "services": [{"port": 23}, {"port": 80}, {"port": 443}]}

    result = hal_scanner(Hal())("192.168.1.2", [80, 22])
    assert result == {"state": "up", "ports": [{"port": 80}], "fingerprint": {}}
