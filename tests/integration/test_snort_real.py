"""Snort 3 end to end: the real Snort binary, SentryPi's Snort config and rules, the adapter.

Snort reads a small pcap built here (a home device opening Telnet to the internet, and a
DNS lookup of a .onion name), writes ``alert_json.txt`` with the fields chosen in
``config/snort/sentrypi.lua``, and the adapter must turn each line into the expected
alert. This is the check that the config, the rules and the parser agree with each other
and with Snort itself, which fixture-only tests cannot show.

Marked ``snort``, so the default run deselects it, like the ``lab`` and ``pi`` tests.
Run it with ``pytest -m snort`` after ``deploy/snort/build-snort3.sh``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.integration.attack_pcaps import (
    PKT_TIME,
    RULE_CASES,
    normal_home_traffic,
    tcp_syn,
    udp_dns_query,
    write_pcap,
)

from sentrypi.core.models import Severity
from sentrypi.services.snort.adapter import SnortAdapter

ROOT = Path(__file__).resolve().parents[2]
SNORT = shutil.which("snort") or ("/usr/local/bin/snort" if Path("/usr/local/bin/snort").exists() else None)
# SENTRYPI_SNORT_ETC names the stock config directory of a Snort built under another
# prefix (CI builds into the home directory).
STOCK_CONFIG_DIRS = [
    Path(p) for p in (os.environ.get("SENTRYPI_SNORT_ETC"), "/usr/local/etc/snort", "/etc/snort") if p
]

pytestmark = [
    pytest.mark.snort,
    pytest.mark.skipif(SNORT is None, reason="Snort 3 is not installed"),
]

# --------------------------------------------------------------------------- test
@pytest.fixture
def snort_conf(tmp_path: Path) -> Path:
    """The stock Snort config files with SentryPi's tweak and rules beside them."""
    stock = next((d for d in STOCK_CONFIG_DIRS if (d / "snort.lua").exists()), None)
    if stock is None:
        pytest.skip("stock snort.lua not found")
    conf = tmp_path / "etc"
    conf.mkdir()
    for path in stock.iterdir():  # snort.lua includes the defaults and file_magic.rules
        if path.is_file() and path.suffix in {".lua", ".rules"}:
            shutil.copy(path, conf / path.name)
    shutil.copy(ROOT / "config" / "snort" / "sentrypi.lua", conf / "sentrypi.lua")
    rules = conf / "rules"
    rules.mkdir()
    shutil.copy(ROOT / "config" / "snort" / "rules" / "sentrypi.rules", rules / "sentrypi.rules")
    return conf


def run_snort(conf: Path, *args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    assert SNORT is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [SNORT, "-c", str(conf / "snort.lua"), "--tweaks", "sentrypi", "-k", "none", "-q", *args],
        capture_output=True, text=True, timeout=120, env={**os.environ, **env}, check=False,
    )


def test_config_validates(snort_conf: Path):
    result = run_snort(snort_conf, "-T", env={"SENTRYPI_RULE_DIR": str(snort_conf / "rules")})
    assert result.returncode == 0, result.stdout + result.stderr


def test_snort_alerts_reach_sentrypi(snort_conf: Path, tmp_path: Path):
    pcap = tmp_path / "home.pcap"
    write_pcap(pcap, [
        tcp_syn("192.168.1.50", 51000, "203.0.113.9", 23),       # sid 1000001
        udp_dns_query("192.168.1.51", 40000, "192.168.1.1", "abcdefghijklmnop.onion"),  # 1000003
        tcp_syn("192.168.1.52", 51001, "93.184.216.34", 443),    # nothing
    ])
    logdir = tmp_path / "log"
    logdir.mkdir()
    alert_log = logdir / "alert_json.txt"
    alert_log.touch()

    class S:
        snort_enabled = True
        snort_binary = SNORT
        snort_config = str(snort_conf / "snort.lua")
        snort_alert_log = str(alert_log)
        snort_interface = None

    class P:
        def __init__(self) -> None:
            self.submitted: list = []

        def submit(self, detection, *, now=None):
            self.submitted.append(detection)
            return detection

    pipeline = P()
    adapter = SnortAdapter(S(), pipeline=pipeline)
    assert adapter.start()

    result = run_snort(
        snort_conf, "-r", str(pcap), "-l", str(logdir),
        env={"SENTRYPI_RULE_DIR": str(snort_conf / "rules"), "TZ": "UTC"},
    )
    assert result.returncode == 0, result.stdout + result.stderr

    assert adapter.poll(now=0.0) == 2, alert_log.read_text()
    telnet, onion = sorted((d.alert for d in pipeline.submitted), key=lambda a: a.rule_id or "")

    assert telnet.title == "SENTRYPI Telnet connection attempt from a home device"
    assert telnet.rule_id == "1:1000001"
    assert telnet.severity is Severity.CRITICAL  # classtype attempted-admin, priority 1
    assert telnet.ts == PKT_TIME + 0.25
    assert telnet.evidence["src_ip"] == "192.168.1.50"
    assert telnet.evidence["dst_ip"] == "203.0.113.9"
    assert telnet.evidence["dst_port"] == 23

    assert onion.title == "SENTRYPI DNS lookup of a Tor .onion name"
    assert onion.rule_id == "1:1000003"
    assert onion.severity is Severity.MEDIUM  # rule sets priority:3
    assert onion.ts == PKT_TIME + 1.25
    assert onion.evidence["src_ip"] == "192.168.1.51"


def _sids_fired(snort_conf: Path, tmp_path: Path, packets: list[bytes], step: float) -> list[int]:
    import json

    pcap = tmp_path / "case.pcap"
    write_pcap(pcap, packets, step=step)
    logdir = tmp_path / "caselog"
    logdir.mkdir(exist_ok=True)
    result = run_snort(
        snort_conf, "-r", str(pcap), "-l", str(logdir),
        env={"SENTRYPI_RULE_DIR": str(snort_conf / "rules"), "TZ": "UTC"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    log_file = logdir / "alert_json.txt"
    if not log_file.exists():
        return []
    return [int(json.loads(line)["sid"]) for line in log_file.read_text().splitlines() if line.strip()]


def test_every_sentrypi_rule_has_a_case():
    from sentrypi.services.soc.catalog import parse_snort_rules

    sids = {r.sid for r in parse_snort_rules(ROOT / "config" / "snort" / "rules" / "sentrypi.rules")}
    assert sids == set(RULE_CASES)


@pytest.mark.parametrize("sid", sorted(RULE_CASES))
def test_rule_fires_on_its_attack(snort_conf: Path, tmp_path: Path, sid: int):
    packets, step = RULE_CASES[sid]
    fired = _sids_fired(snort_conf, tmp_path, packets, step)
    assert set(fired) == {sid}, f"expected only {sid}, got {fired}"


def test_normal_home_traffic_fires_nothing(snort_conf: Path, tmp_path: Path):
    packets = normal_home_traffic()
    assert _sids_fired(snort_conf, tmp_path, packets, 0.05) == []
