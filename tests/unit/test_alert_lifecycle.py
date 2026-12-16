"""Alert lifecycle and owner mutes (blueprint 5.1, 8.3).

An alert can be acknowledged, resolved, dismissed or reopened, and every change is
recorded. Dismissing can also mute the same kind of alert from the same device for a
while: those alerts are still stored as evidence, but arrive closed and notify nobody.
"""

from __future__ import annotations

import pytest

from sentrypi.core.events import EventBus
from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.services.alerts.pipeline import AlertPipeline
from sentrypi.storage.repos import AlertMuteRepo

NOW = 1_700_000_000.0


def alert(alert_id: str = "al-1", **kwargs) -> Alert:
    base = dict(
        alert_id=alert_id, ts=NOW, severity=Severity.HIGH, title="Outbound volume high",
        source="rules", device_id="dev-1", device_name="hallway-bulb", rule_id="SR-01",
        dedup_key=f"k-{alert_id}",
    )
    base.update(kwargs)
    return Alert(**base)


class RecordingNotifier:
    def __init__(self) -> None:
        self.sent: list[Alert] = []

    def send_alert(self, a: Alert) -> bool:
        self.sent.append(a)
        return True


@pytest.fixture
def mutes(db):
    return AlertMuteRepo(db)


@pytest.fixture
def pipeline(repos, mutes):
    notifier = RecordingNotifier()
    pipe = AlertPipeline(
        alerts=repos.alerts, devices=repos.devices, bus=EventBus(), notifier=notifier, mutes=mutes
    )
    return pipe, notifier


class TestStatus:
    def test_a_new_alert_is_open(self, repos):
        repos.alerts.insert(alert())
        stored = repos.alerts.get("al-1")
        assert stored.status == "new" and stored.acknowledged is False

    def test_resolve_records_who_when_and_why(self, repos):
        repos.alerts.insert(alert())
        repos.alerts.set_status("al-1", "resolved", actor="admin", note="patched", ts=NOW + 5)
        stored = repos.alerts.get("al-1")
        assert (stored.status, stored.status_by, stored.status_note, stored.status_ts) == (
            "resolved", "admin", "patched", NOW + 5
        )
        assert stored.acknowledged is True
        assert repos.alerts.history("al-1") == [
            {"ts": NOW + 5, "actor": "admin", "action": "resolved", "detail": "patched"}
        ]

    def test_reopen_makes_it_open_again(self, repos):
        repos.alerts.insert(alert())
        repos.alerts.set_status("al-1", "dismissed", actor="admin")
        repos.alerts.set_status("al-1", "new", actor="admin")
        assert repos.alerts.get("al-1").acknowledged is False
        assert [h["action"] for h in repos.alerts.history("al-1")] == ["new", "dismissed"]

    def test_acknowledge_goes_through_the_same_path(self, repos):
        repos.alerts.insert(alert())
        repos.alerts.acknowledge("al-1", actor="admin", ts=NOW)
        assert repos.alerts.get("al-1").status == "acknowledged"
        assert repos.alerts.history("al-1")[0]["action"] == "acknowledged"

    def test_an_unknown_status_is_refused(self, repos):
        repos.alerts.insert(alert())
        with pytest.raises(ValueError):
            repos.alerts.set_status("al-1", "deleted", actor="admin")

    def test_lists_filter_by_status(self, repos):
        for i, status in enumerate(["new", "acknowledged", "resolved", "dismissed"]):
            repos.alerts.insert(alert(f"al-{i}", ts=NOW + i))
            if status != "new":
                repos.alerts.set_status(f"al-{i}", status, actor="admin")
        open_ids = {a.alert_id for a in repos.alerts.list(statuses=("new", "acknowledged"))}
        assert open_ids == {"al-0", "al-1"}
        assert len(repos.alerts.list()) == 4

    def test_retention_purges_history_with_its_alert(self, repos, db):
        repos.alerts.insert(alert(ts=NOW))
        repos.alerts.set_status("al-1", "resolved", actor="admin", ts=NOW)
        repos.alerts.purge_before(NOW + 1)
        assert db.scalar("SELECT COUNT(*) FROM alert_history") == 0


class TestMutes:
    def _mute(self, mutes, **kwargs):
        base = dict(source="rules", rule_id="SR-01", device_id="dev-1", created_ts=NOW,
                    expires_ts=NOW + 3600, created_by="admin")
        base.update(kwargs)
        return mutes.add(**base)

    def test_a_muted_alert_is_stored_closed_and_not_notified(self, pipeline, mutes, repos):
        pipe, notifier = pipeline
        self._mute(mutes)
        stored = pipe.submit(Detection(alert=alert(), dedup_key="k"), now=NOW + 10)
        assert stored is not None
        row = repos.alerts.get("al-1")
        assert row.status == "suppressed" and row.status_by == "admin"
        assert notifier.sent == []
        assert pipe.stats["suppressed"] == 1
        assert repos.alerts.history("al-1")[0]["action"] == "suppressed"

    def test_a_mute_only_matches_its_rule_and_device(self, pipeline, mutes, repos):
        pipe, notifier = pipeline
        self._mute(mutes)
        pipe.submit(Detection(alert=alert("al-2", rule_id="SR-04"), dedup_key="a"), now=NOW)
        pipe.submit(Detection(alert=alert("al-3", device_id="dev-2"), dedup_key="b"), now=NOW)
        assert repos.alerts.get("al-2").status == "new"
        assert repos.alerts.get("al-3").status == "new"
        assert len(notifier.sent) == 2

    def test_a_mute_expires(self, pipeline, mutes, repos):
        pipe, notifier = pipeline
        self._mute(mutes)
        pipe.submit(Detection(alert=alert(ts=NOW + 3601), dedup_key="k"), now=NOW + 3601)
        assert repos.alerts.get("al-1").status == "new"
        assert len(notifier.sent) == 1

    def test_a_lifted_mute_stops_matching(self, pipeline, mutes, repos):
        pipe, _notifier = pipeline
        mute = self._mute(mutes)
        assert mutes.lift(mute["mute_id"], actor="admin", ts=NOW + 1) is True
        assert mutes.lift(mute["mute_id"], actor="admin", ts=NOW + 2) is False
        pipe.submit(Detection(alert=alert(), dedup_key="k"), now=NOW + 10)
        assert repos.alerts.get("al-1").status == "new"
        assert mutes.active(NOW + 10) == []

    def test_a_device_less_mute_matches_device_less_alerts(self, mutes):
        self._mute(mutes, source="health", rule_id="HEALTH-01", device_id=None)
        assert mutes.match(source="health", rule_id="HEALTH-01", device_id=None, now=NOW) is not None
        assert mutes.match(source="health", rule_id="HEALTH-01", device_id="dev-1", now=NOW) is None

    def test_an_alert_without_a_rule_is_never_muted(self, mutes):
        assert mutes.match(source="rules", rule_id=None, device_id="dev-1", now=NOW) is None
