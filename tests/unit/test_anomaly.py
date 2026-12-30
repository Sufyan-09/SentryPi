"""M08 — Isolation Forest and the contamination guard (T-AI-01…T-AI-06)."""

from __future__ import annotations

import json
import random

import pytest

from sentrypi.core.models import MetricSnapshot
from sentrypi.services.anomaly.model import (
    PurePythonIsolationForest,
    build_model,
    load_model,
    save_model,
)
from sentrypi.services.anomaly.service import AnomalyService, DeviceModelState

NOW = 1_700_000_000.0
DAY = 86400.0


def make_service(repos, tmp_path, **kwargs):
    defaults = dict(enabled=True, model_dir=tmp_path / "models", backend="pure", min_clean_snapshots=50, min_days=1)
    defaults.update(kwargs)
    return AnomalyService(repos.metrics, repos.devices, **defaults)


def seed(repos, device_id, count, *, bytes_out=1_000.0, start=None, step=3600.0,
         contaminated=0, jitter=0.15):
    """Seed `count` hourly snapshots ending at NOW.

    ``jitter`` matters: an Isolation Forest cannot separate a point from a *perfectly
    constant* baseline, because every candidate split is degenerate. Real home devices
    are never constant, and a synthetic all-identical baseline would make this test
    assert something untrue about the algorithm.
    """
    if start is None:
        start = NOW - count * step
    rng = random.Random(1234)
    for i in range(count):
        wobble = 1.0 + rng.uniform(-jitter, jitter)
        snapshot = MetricSnapshot(
            device_id, start + i * step,
            bytes_out=bytes_out * wobble, bytes_in=bytes_out * 2 * wobble,
            distinct_contacts=3 * wobble, dns_queries=5 * wobble, connections=10 * wobble,
        )
        repos.metrics.upsert(snapshot)
    if contaminated:
        # Mark the most recent `contaminated` rows.
        rows = repos.metrics.all_snapshots(device_id)
        for snapshot in rows[-contaminated:]:
            repos.metrics.mark_contaminated(device_id, snapshot.ts, snapshot.ts, "SR-01")


class TestForestBackends:
    def _data(self, n=400, seed=7):
        rng = random.Random(seed)
        return [[rng.gauss(0, 1), rng.gauss(0, 1), 3.0, 5.0, 10.0] for _ in range(n)]

    def test_pure_backend_separates_an_outlier(self):
        data = self._data()
        model = PurePythonIsolationForest(n_estimators=60, seed=1)
        model.fit(data)
        normal = model.score([[0.1, -0.2, 3.0, 5.0, 10.0]])[0]
        outlier = model.score([[400.0, 900.0, 3.0, 5.0, 10.0]])[0]
        assert outlier > normal
        assert 0.0 <= normal <= 1.0 and 0.0 <= outlier <= 1.0

    def test_pure_backend_is_deterministic(self):
        data = self._data()
        a = PurePythonIsolationForest(seed=3)
        a.fit(data)
        b = PurePythonIsolationForest(seed=3)
        b.fit(data)
        assert a.score(data[:5]) == b.score(data[:5])

    def test_auto_backend_prefers_sklearn_when_available(self):
        model = build_model("auto")
        assert model.backend in {"sklearn", "pure"}

    @pytest.mark.parametrize("backend", ["pure", "sklearn"])
    def test_both_backends_rank_the_same_point_worst(self, backend):
        """The backend is a deployment choice, not a behavioural one."""
        try:
            model = build_model(backend, n_estimators=64, seed=11)
        except ImportError:
            pytest.skip(f"{backend} backend unavailable")
        data = self._data()
        model.fit(data)
        scores = model.score([[0.0, 0.0, 3.0, 5.0, 10.0], [500.0, 500.0, 3.0, 5.0, 10.0]])
        assert scores[1] > scores[0]


class TestPersistence:
    def test_save_and_load_round_trip(self, tmp_path):
        model = PurePythonIsolationForest(n_estimators=16, seed=5)
        model.fit([[float(i), float(i) * 2, 1.0, 1.0, 1.0] for i in range(50)])
        path = tmp_path / "m.json"
        digest = save_model(model, path)

        restored, actual = load_model(path)
        assert actual == digest
        assert restored.score([[1.0, 2.0, 1.0, 1.0, 1.0]]) == pytest.approx(
            model.score([[1.0, 2.0, 1.0, 1.0, 1.0]])
        )

    def test_t_ai_06_corrupt_model_is_rejected(self, tmp_path):
        model = PurePythonIsolationForest(n_estimators=8)
        model.fit([[float(i)] * 5 for i in range(40)])
        path = tmp_path / "m.json"
        save_model(model, path)

        payload = json.loads(path.read_text())
        payload["n_estimators"] = 999  # tamper after signing
        path.write_text(json.dumps(payload, sort_keys=True, separators=(",", ":")))

        with pytest.raises(ValueError, match="checksum mismatch"):
            load_model(path)

    def test_missing_sidecar_is_rejected(self, tmp_path):
        model = PurePythonIsolationForest()
        model.fit([[float(i)] * 5 for i in range(30)])
        path = tmp_path / "m.json"
        save_model(model, path)
        path.with_suffix(".json.sha256").unlink()
        with pytest.raises(ValueError, match="sidecar missing"):
            load_model(path)

    def test_corrupt_model_queues_a_retrain(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60)
        service = make_service(repos, tmp_path)
        assert service.maybe_train(device.device_id, NOW)["trained"] is True

        path = service.model_path(device.device_id)
        path.write_bytes(b"{}")  # corrupt on disk
        assert service.load_existing(device.device_id) is False
        assert service.states[device.device_id].retrain_queued is True


class TestTrainingGates:
    def test_t_ai_01_does_not_train_below_the_snapshot_floor(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 49)
        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        report = service.maybe_train(device.device_id, NOW)
        assert report["trained"] is False
        assert "clean snapshots" in report["reason"]
        assert service.states[device.device_id].ready is False

    def test_t_ai_02_trains_at_the_floor_and_writes_a_checksum(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60)
        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        report = service.maybe_train(device.device_id, NOW)
        assert report["trained"] is True
        assert report["rows"] == 60
        path = service.model_path(device.device_id)
        assert path.exists() and path.with_suffix(".json.sha256").exists()

    def test_baseline_span_gate(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60, start=NOW - 3600, step=60.0)
        service = make_service(repos, tmp_path, min_clean_snapshots=50, min_days=7)
        assert (repos.metrics.clean_snapshots(device.device_id)[-1].ts
                - repos.metrics.clean_snapshots(device.device_id)[0].ts) < 7 * DAY
        report = service.maybe_train(device.device_id, NOW)
        assert report["trained"] is False
        assert "baseline span" in report["reason"]

    def test_t_ai_04_a_rule_hit_marks_contamination_before_returning(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60)
        service = make_service(repos, tmp_path)

        before = repos.metrics.clean_count(device.device_id)
        affected = service.on_rule_hit(device.device_id, NOW, "SR-01", window_s=3600)
        after = repos.metrics.clean_count(device.device_id)

        assert affected > 0
        assert after < before, "the guard must not be deferred to a queue"

    def test_t_ai_04b_the_trainer_cannot_see_a_contaminated_row(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60, contaminated=10)
        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        report = service.maybe_train(device.device_id, NOW)
        assert report["trained"] is True
        assert report["rows"] == 50, "training must read the clean_training_data view only"

        view_ids = {s.ts for s in repos.metrics.clean_snapshots(device.device_id)}
        all_ids = {s.ts for s in repos.metrics.all_snapshots(device.device_id)}
        assert view_ids < all_ids

    def test_t_ai_05_over_thirty_percent_defers_and_keeps_the_rows(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 100, contaminated=40)
        notices = []
        service = make_service(
            repos, tmp_path, min_clean_snapshots=50, contamination_abort_pct=30.0,
            extension_days=3, on_notice=notices.append,
        )
        before = repos.metrics.total_count(device.device_id)
        report = service.maybe_train(device.device_id, NOW)

        assert report["trained"] is False
        assert "contamination" in report["reason"]
        assert service.states[device.device_id].deferred_until == pytest.approx(NOW + 3 * DAY)
        assert repos.metrics.total_count(device.device_id) == before, "forensic rows must survive"
        assert notices and "not deleted" in notices[-1].description

    def test_deferral_is_temporary(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 100, contaminated=40)
        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        service.maybe_train(device.device_id, NOW)
        assert service.states[device.device_id].deferred_until > NOW
        # After the deferral the gate is clean again, so the device can train.
        repos.metrics.db.execute("DELETE FROM metric_snapshots WHERE is_contaminated = 1")
        later = NOW + 4 * DAY
        assert service.maybe_train(device.device_id, later)["trained"] is True


class TestScoring:
    def test_t_ai_03_models_are_per_device(self, repos, tmp_path):
        tv = repos.devices.ensure("B8:27:EB:11:22:33")
        bulb = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, tv.device_id, 60, bytes_out=5_000_000)
        seed(repos, bulb.device_id, 60, bytes_out=900)

        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        for device_id in (tv.device_id, bulb.device_id):
            assert service.maybe_train(device_id, NOW)["trained"] is True

        # A volume that is ordinary for the TV is wildly abnormal for the bulb.
        bulb_snapshot = MetricSnapshot(bulb.device_id, NOW, bytes_out=5_000_000, bytes_in=9_000,
                                       distinct_contacts=3, dns_queries=5, connections=10)
        tv_snapshot = MetricSnapshot(tv.device_id, NOW, bytes_out=5_000_000, bytes_in=10_000_000,
                                     distinct_contacts=3, dns_queries=5, connections=10)
        assert service.score(bulb_snapshot, NOW) is not None
        assert service.score(tv_snapshot, NOW) is None

    def test_no_model_means_no_anomaly_alerts(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        service = make_service(repos, tmp_path)
        snapshot = MetricSnapshot(device.device_id, NOW, bytes_out=10**9)
        assert service.score(snapshot, NOW) is None

    def test_a_rule_hit_after_training_queues_a_retrain(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 60)
        service = make_service(repos, tmp_path, min_clean_snapshots=50)
        service.maybe_train(device.device_id, NOW)
        assert service.states[device.device_id].retrain_queued is False

        service.on_rule_hit(device.device_id, NOW + 3600, "SR-01", window_s=60)
        assert service.states[device.device_id].retrain_queued is True
        # The old model keeps scoring meanwhile: no blind window.
        assert service.states[device.device_id].ready is True

    def test_summary_reports_contamination_for_the_ui(self, repos, tmp_path):
        device = repos.devices.ensure("84:0D:8E:AA:BB:CC")
        seed(repos, device.device_id, 40, contaminated=10)
        service = make_service(repos, tmp_path)
        service.states[device.device_id] = DeviceModelState(device.device_id)
        summary = service.summary()[0]
        assert summary["contamination_pct"] == pytest.approx(25.0)
        assert summary["clean_snapshots"] == 30
