"""DEV-16B-06: a Suricata signature is its generator and its id together."""

from __future__ import annotations

import logging

import pytest
from tests.unit.test_eve_contract import DROP, read, record  # noqa: F401 - fixture reuse
from tests.unit.test_suricata_adapter import (  # noqa: F401 - fixture reuse
    eve,
    pipeline,
    suricata_settings,
)


def by(gid, **changes):
    return record(alert__gid=gid, **changes)


def test_the_same_id_from_two_generators_is_two_alerts(read):  # noqa: F811
    """One packet: same flow, same time, so also the stored rows must not replace each other."""
    alerts, status = read(by(1), by(3), by(1), by(3))
    assert {a.rule_id for a in alerts} == {"1:2019401", "3:2019401"} and len({a.alert_id for a in alerts}) == 2
    assert (status.submitted, status.deduplicated, status.rejected) == (2, 2, 0)


def test_two_ids_of_one_generator_are_two_alerts(read):  # noqa: F811
    alerts, _ = read(by(3), by(3, alert__signature_id=5))
    assert {a.rule_id for a in alerts} == {"3:2019401", "3:5"}


@pytest.mark.parametrize("gid", [DROP, None, "1"])
def test_a_missing_generator_is_generator_1(read, gid):  # noqa: F811
    alerts, status = read(by(1), by(gid))
    assert [a.rule_id for a in alerts] == ["1:2019401"] and status.deduplicated == 1


def test_an_alert_stored_before_the_correction_still_counts(read, repos):  # noqa: F811
    """Generator 1 keeps the key and row id that existing databases hold."""
    alerts, _ = read(by(1))
    assert alerts[0].dedup_key == "suricata|2019401|192.168.1.50"
    assert alerts[0].alert_id == "suri-2019401-1001-1797069600000000"


@pytest.mark.parametrize("gid", ["x", -1, True, 1.5, {}])
def test_an_unusable_generator_is_refused_and_can_be_seen(read, caplog, gid):  # noqa: F811
    with caplog.at_level(logging.WARNING):
        alerts, status = read(by(gid), by(1))
    assert len(alerts) == 1 and status.rejected == 1 and "gid" in status.last_error
    assert any("incomplete Suricata alert" in r.getMessage() for r in caplog.records)
