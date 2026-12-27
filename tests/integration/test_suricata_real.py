"""Suricata end to end: the real Suricata binary, SentryPi's include file and rules, the adapter.

Suricata is SentryPi's signature engine. Each SentryPi signature must fire on the packet
capture built for it (``attack_pcaps.RULE_CASES``) and on nothing else, ordinary home
traffic must fire none, and the EVE records Suricata writes must become the expected
SentryPi alerts. Fixture-only tests cannot show that the rules, the config and the parser
agree with Suricata itself.

Marked ``suricata``, so the default run deselects it. Run with ``pytest -m suricata``
after installing Suricata 7 (``apt install suricata``; deploy/suricata/README.md).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.integration.attack_pcaps import PKT_TIME, RULE_CASES, normal_home_traffic, write_pcap

from sentrypi.core.models import Severity
from sentrypi.services.soc.catalog import parse_signature_rules

ROOT = Path(__file__).resolve().parents[2]
SURICATA = shutil.which("suricata")
STOCK_CONFIG = Path(os.environ.get("SENTRYPI_SURICATA_YAML", "/etc/suricata/suricata.yaml"))
RULES = ROOT / "config" / "suricata" / "rules" / "sentrypi.rules"

pytestmark = [
    pytest.mark.suricata,
    pytest.mark.skipif(SURICATA is None, reason="Suricata is not installed"),
]


@pytest.fixture
def rule_dir(tmp_path: Path) -> Path:
    if not STOCK_CONFIG.exists():
        pytest.skip(f"stock {STOCK_CONFIG} not found")
    rules = tmp_path / "rules"
    rules.mkdir()
    shutil.copy(RULES, rules / "sentrypi.rules")
    # Emerging Threats goes here on the appliance (suricata-update). With -T Suricata
    # refuses a missing rule file, so setup-suricata.sh always leaves one, as here.
    (rules / "suricata.rules").write_text("")
    return rules


def run_suricata(rule_dir: Path, *args: str) -> subprocess.CompletedProcess[str]:
    assert SURICATA is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [SURICATA, "-c", str(STOCK_CONFIG), "--include", str(ROOT / "config" / "suricata" / "sentrypi.yaml"),
         "--set", f"default-rule-path={rule_dir}", "-k", "none", "--runmode", "single", *args],
        capture_output=True, text=True, timeout=180, env={**os.environ, "TZ": "UTC"}, check=False,
    )


def _eve(rule_dir: Path, tmp_path: Path, packets: list[bytes], step: float) -> list[dict]:
    pcap = tmp_path / "case.pcap"
    write_pcap(pcap, packets, step=step)
    logdir = tmp_path / "log"
    logdir.mkdir(exist_ok=True)
    result = run_suricata(rule_dir, "-r", str(pcap), "-l", str(logdir))
    assert result.returncode == 0, result.stdout + result.stderr
    eve = logdir / "eve.json"
    if not eve.exists():
        return []
    return [json.loads(x) for x in eve.read_text().splitlines() if x.strip()]


def test_config_validates(rule_dir: Path, tmp_path: Path):
    result = run_suricata(rule_dir, "-T", "-l", str(tmp_path))
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "successfully loaded" in output
    assert "W: detect" not in output, output  # a rule Suricata had to adjust or skip


def test_every_sentrypi_rule_has_a_case():
    assert {r.sid for r in parse_signature_rules(RULES)} == set(RULE_CASES)


@pytest.mark.parametrize("sid", sorted(RULE_CASES))
def test_rule_fires_on_its_attack(rule_dir: Path, tmp_path: Path, sid: int):
    packets, step = RULE_CASES[sid]
    fired = {e["alert"]["signature_id"] for e in _eve(rule_dir, tmp_path, packets, step) if e.get("event_type") == "alert"}
    assert fired == {sid}, f"expected only {sid}, got {sorted(fired)}"


def test_normal_home_traffic_fires_nothing(rule_dir: Path, tmp_path: Path):
    alerts = [e for e in _eve(rule_dir, tmp_path, normal_home_traffic(), 0.05) if e.get("event_type") == "alert"]
    assert alerts == []


def test_eve_alerts_reach_sentrypi(rule_dir: Path, tmp_path: Path, application):
    packets, step = RULE_CASES[1000030]  # Log4Shell
    records = [e for e in _eve(rule_dir, tmp_path, packets, step) if e.get("event_type") == "alert"]
    assert len(records) == 1
    alert = application.pipeline.handle_suricata(records[0], now=PKT_TIME + 10)
    assert alert is not None
    assert alert.title == "SENTRYPI Log4Shell exploit attempt (jndi lookup)"
    assert alert.rule_id == "1:1000030"
    assert alert.severity is Severity.CRITICAL  # priority:1
    assert PKT_TIME <= alert.ts <= PKT_TIME + 1  # the capture time, not the time it was read
    assert alert.mitre == ["T1190"]
    assert alert.evidence["soc_category"] == "exploitation"
    assert alert.evidence["classification"] == "Attempted Administrator Privilege Gain"
