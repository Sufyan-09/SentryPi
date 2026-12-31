"""The switch of the Isolation Forest (limitation 41): off unless set, and off means no model is touched.

Every refusal is measured against the same appliance with the switch on, where the same recorded week
does train a model and the same round does raise IF-01. So nothing passes for want of data.
"""

from __future__ import annotations

import json
import random

import pytest
from pydantic import ValidationError
from tests.integration.test_consent import boot  # noqa: F401 - fixture reuse
from tests.integration.test_session_mode import PASSWORD, Browser
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, T0, arp, packet

from sentrypi.app import create_app
from sentrypi.core.models import MetricSnapshot
from sentrypi.services.anomaly import service as anomaly
from sentrypi.settings import Settings

ENV = "SENTRYPI_ANOMALY_DETECTION_ENABLED"
IP = "192.168.1.50"
ROWS, STEP = 600, 1200.0  # more than 500 clean snapshots over more than 7 days: the shipped limits
START = T0 + ROWS * STEP


class TestSetting:
    @pytest.mark.parametrize(("value", "enabled"), [
        (None, False), ("false", False), ("0", False), ("off", False), ("FALSE", False),
        ("true", True), ("1", True), ("on", True)])
    def test_it_is_off_unless_switched_on(self, monkeypatch, value, enabled):
        monkeypatch.delenv(ENV, raising=False)
        if value is not None:
            monkeypatch.setenv(ENV, value)
        assert Settings(_env_file=None).anomaly_detection_enabled is enabled

    @pytest.mark.parametrize("value", ["", "maybe", "2"])
    def test_an_unclear_value_does_not_start(self, monkeypatch, value):
        monkeypatch.setenv(ENV, value)
        with pytest.raises(ValidationError):
            Settings(_env_file=None)

    def test_a_service_made_without_the_switch_is_off(self, repos, tmp_path):
        service = anomaly.AnomalyService(repos.metrics, repos.devices, model_dir=tmp_path / "m")
        assert not service.enabled and not (tmp_path / "m").exists()


@pytest.fixture
def calls(monkeypatch):
    """Counts what really reaches a model, whoever asks for it."""
    seen = {"build": 0, "fit": 0, "score": 0, "load": 0, "save": 0}

    def count(name, function):
        def wrapper(*args, **kwargs):
            seen[name] += 1
            return function(*args, **kwargs)
        return wrapper

    for name in ("build", "load", "save"):
        monkeypatch.setattr(anomaly, f"{name}_model", count(name, getattr(anomaly, f"{name}_model")))
    forest = anomaly.build_model("pure").__class__
    for name in ("fit", "score"):
        monkeypatch.setattr(forest, name, count(name, getattr(forest, name)))
    monkeypatch.setattr(anomaly.AnomalyService, "_calibrate", lambda *_: 0.0)  # every snapshot is unusual
    seen["build"] = 0
    return seen


@pytest.fixture
def home(boot):  # noqa: F811
    """An appliance that has recorded a clean week of one camera."""
    def start(at=START, **changes):
        app = boot(at, **changes)
        app.anomaly.backend = "pure"  # the one that is written to disk
        app.give_consent(actor="owner")
        if app.devices.get_by_mac(CAMERA) is None:
            device = app.devices.ensure(CAMERA)
            rng = random.Random(7)  # noqa: S311
            for i in range(ROWS):
                w = rng.uniform(0.8, 1.2)
                app.metrics.upsert(MetricSnapshot(device.device_id, at - (ROWS - i) * STEP, bytes_out=1000 * w,
                                                  bytes_in=2000 * w, distinct_contacts=3, dns_queries=5 * w, connections=9 * w))
            clean = app.metrics.clean_snapshots(device.device_id)
            assert len(clean) >= app.anomaly.min_clean == 500
            assert (clean[-1].ts - clean[0].ts) / 86400 > app.anomaly.min_days == 7
        return app
    return start


def rounds(app, start, hours=2):
    """Traffic and processing long enough for several snapshots, trainings and scorings."""
    trained = []
    for minute in range(0, hours * 60, 5):
        now = start + minute * 60
        app.hal.packet_source.arrive(arp(now, CAMERA, IP), packet(now + 1, CAMERA, IP, dst=LAPTOP, dst_ip="192.168.1.60"))
        trained += app.tick(now + 2).trained
    return trained


def learned(app):
    return [a for a in app.alerts.list(limit=200) if a.source == "anomaly"]


def files(app):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in sorted(app.anomaly.model_dir.glob("*"))}


class TestExecution:
    def test_switched_on_the_same_week_trains_scores_and_alerts(self, home, calls):
        app = home(anomaly_detection_enabled=True)
        assert rounds(app, START)
        assert calls["fit"] and calls["save"] and calls["score"]
        assert learned(app) and files(app)

    @pytest.mark.parametrize("changes", [{}, {"anomaly_detection_enabled": False}])
    def test_switched_off_nothing_reaches_a_model(self, home, calls, changes):
        app = home(**changes)
        before = files(app)
        assert rounds(app, START) == []
        assert set(calls.values()) == {0}
        assert not learned(app) and files(app) == before and app.anomaly.states == {}

    def test_asking_the_service_directly_is_refused_too(self, home, calls):
        app = home()
        device_id = app.devices.get_by_mac(CAMERA).device_id
        assert app.anomaly.maybe_train(device_id, START) == {
            "device_id": device_id, "trained": False, "reason": "anomaly detection is disabled"}
        assert app.anomaly.load_existing(device_id) is False
        assert app.anomaly.score(app.metrics.clean_snapshots(device_id)[-1], START) is None
        # Even a model that is already in memory, and one that waits to be trained again.
        state = app.anomaly.states[device_id] = anomaly.DeviceModelState(device_id, model=object(), retrain_queued=True)
        assert app.anomaly.score(app.metrics.clean_snapshots(device_id)[-1], START) is None
        rounds(app, START)
        assert set(calls.values()) == {0} and state.retrain_queued

    def test_an_earlier_model_is_neither_used_nor_changed_and_comes_back(self, home, calls):
        app = home(anomaly_detection_enabled=True)
        rounds(app, START)
        artifacts, alerts = files(app), {a.alert_id for a in learned(app)}
        rows = app.metrics.clean_count(app.devices.get_by_mac(CAMERA).device_id)
        assert artifacts and alerts
        for name in calls:
            calls[name] = 0
        at = START
        for _ in range(2):  # and it stays off over a second restart
            at += 4 * 3600
            app = home(at)
            assert not rounds(app, at)
        assert set(calls.values()) == {0}
        assert files(app) == artifacts
        assert {a.alert_id for a in learned(app)} == alerts, "earlier alerts stay, and no new one joins them"
        assert app.metrics.clean_count(app.devices.get_by_mac(CAMERA).device_id) > rows, "recording goes on"
        app = home(at + 4 * 3600, anomaly_detection_enabled=True)
        assert calls["load"] == 1 and app.anomaly.summary()[0]["ready"]

    def test_a_damaged_model_raises_no_notice(self, home, calls):
        app = home()
        device_id = app.devices.get_by_mac(CAMERA).device_id
        app.anomaly.model_dir.mkdir(parents=True, exist_ok=True)
        app.anomaly.model_path(device_id).write_text("{}")
        app = home(START + 60)
        assert not learned(app) and calls["load"] == 0


class TestTheRestGoesOn:
    def test_rules_metrics_and_accounting(self, home):
        app = home()
        device = app.devices.get_by_mac(CAMERA)
        rounds(app, START)
        assert app.metrics.all_snapshots(device.device_id)[-1].ts > START
        assert app.traffic.device(device.device_id, START + 7200)
        now = START + 7300
        app.hal.packet_source.arrive(*[packet(now + i / 10, CAMERA, IP, dst=LAPTOP, dst_ip="203.0.113.7", dport=23, flags="SYN") for i in range(5)])
        app.tick(now + 1)
        hit = next(a for a in app.alerts.list(limit=50) if a.rule_id == "SR-04")
        assert hit.source == "rules" and hit.mitre
        # SR-03 compares with clean rows, so the marking of flagged periods must not stop.
        app.tick(now + 1000)
        assert app.metrics.contaminated_fraction(device.device_id) > 0
        assert len(app.rules.specs) == 32

    def test_suricata_alerts_arrive(self, home, tmp_path):
        eve = tmp_path / "eve.json"
        eve.touch()
        app = home(suricata_enabled=True, suricata_eve_log=str(eve))
        app.tick(START + 1)
        with eve.open("a") as log:
            log.write(json.dumps({
                "timestamp": "2026-12-30T05:00:00.000000+0000", "event_type": "alert", "proto": "TCP",
                "src_ip": IP, "src_port": 4000, "dest_ip": "203.0.113.7", "dest_port": 23,
                "alert": {"signature_id": 1000001, "gid": 1, "rev": 1, "signature": "test", "category": "", "severity": 1}}) + "\n")
        app.tick(START + 2)
        assert [a.source for a in app.alerts.list(limit=50)].count("suricata") == 1

    def test_consent_still_decides(self, home, calls):
        app = home(anomaly_detection_enabled=True)
        app.withdraw_consent(actor="owner")
        assert rounds(app, START) == [] and set(calls.values()) == {0}, "the switch is no consent"
        app = home(START + 9000)
        app.withdraw_consent(actor="owner")
        assert not app.hal.packet_source.running and app.scan_blocked_reason()


@pytest.mark.parametrize(("enabled", "state"), [(False, "disabled"), (True, "learning")])
def test_the_api_says_which_it_is(settings, enabled, state):
    app = create_app(settings.model_copy(update={"anomaly_detection_enabled": enabled}),
                     initial_password=PASSWORD, notify=False, simulate=False)
    ctx = app.extensions["sentrypi"]
    try:
        ctx.db.execute("UPDATE users SET must_change = 0")
        browser = Browser(app)
        browser.sign_in()
        for mode in ("layman", "pro"):
            assert browser.choose(mode).status_code == 200
            rows = {r["id"]: r for r in browser.client.get("/api/v1/services").get_json()["services"]}
            assert rows["anomaly"]["state"] == state and rows["rules"]["state"] != "disabled"
        assert browser.client.get("/api/v1/status").get_json()["anomaly_detection_enabled"] is enabled
        sensors = {s["id"]: s for s in browser.client.get("/api/v1/soc/overview").get_json()["sensors"]}
        assert (sensors["anomaly"]["state"] == "off") is not enabled
        assert not [r for r in app.url_map.iter_rules() if "anomaly" in r.rule or "train" in r.rule], "no manual way in"
    finally:
        ctx.stop()


def test_switched_off_no_learning_library_is_even_loaded(tmp_path, config_dir):
    """In a process of its own: the start, a round, the backup and the status import none."""
    import subprocess
    import sys

    code = (
        "import sys\nfrom pathlib import Path\nfrom sentrypi.context import Application\nfrom sentrypi.settings import Settings\n"
        "d, c = Path(sys.argv[1]), Path(sys.argv[2])\n"
        "a = Application(Settings(data_dir=d, db_path=d / 's.db', env='dev', hal='mock', cache_backend='memory',\n"
        "    llm_mode='template', config_dir=c, secret_key='k' * 40), notify=False)\n"
        "a.start(); a.give_consent(actor='o'); a.tick(); a.backups.create_backup(); a.status(); a.stop()\n"
        "print(sorted({m.split('.')[0] for m in sys.modules} & {'sklearn', 'joblib', 'torch', 'onnxruntime', 'transformers'}))\n")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path), str(config_dir)],  # noqa: S603
                          capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout.strip().endswith("[]") and done.returncode == 0, done.stdout + done.stderr
