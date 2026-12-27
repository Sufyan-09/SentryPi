"""Zeek end to end: the real Zeek binary, SentryPi's site policy, the adapter, network events.

Zeek is SentryPi's record of traffic. Its conn, dns, http and ssl logs must become network
events the SOC can search and show beside an alert, and its notices must become alerts.
Fixture-only tests cannot show that SentryPi's policy loads in Zeek and that the parser
agrees with what Zeek really writes.

Marked ``zeek``, so the default run deselects it. Run with ``pytest -m zeek`` after
installing Zeek 6 or newer (deploy/zeek/README.md).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest
from tests.integration.attack_pcaps import (
    HOME,
    HOME2,
    OUT,
    PKT_TIME,
    RULE_CASES,
    normal_home_traffic,
    write_pcap,
)

from sentrypi.services.zeek.adapter import ZeekAdapter
from sentrypi.storage.db import Database
from sentrypi.storage.repos import NetworkEventRepo

ROOT = Path(__file__).resolve().parents[2]
ZEEK = shutil.which("zeek")
POLICY = ROOT / "config" / "zeek" / "sentrypi.zeek"
LOGS = ["notice.log", "conn.log", "dns.log", "http.log", "ssl.log"]

pytestmark = [
    pytest.mark.zeek,
    pytest.mark.skipif(ZEEK is None, reason="Zeek is not installed"),
]


def run_zeek(workdir: Path, pcap: Path) -> subprocess.CompletedProcess[str]:
    """Run Zeek on a capture with SentryPi's policy; the logs land in ``workdir``."""
    assert ZEEK is not None
    return subprocess.run(  # noqa: S603 - fixed argv, test only
        [ZEEK, "-C", "-r", str(pcap), str(POLICY)],
        cwd=workdir, capture_output=True, text=True, timeout=180, check=False,
    )


def zeek_logs(tmp_path: Path, packets: list[bytes], step: float = 1.0) -> Path:
    workdir = tmp_path / "zeek"
    workdir.mkdir(exist_ok=True)
    pcap = tmp_path / "traffic.pcap"
    write_pcap(pcap, packets, step=step)
    result = run_zeek(workdir, pcap)
    assert result.returncode == 0, result.stdout + result.stderr
    return workdir


class _Settings:
    def __init__(self, log_dir: Path) -> None:
        self.zeek_enabled = True
        self.zeek_log_dir = str(log_dir)
        self.zeek_log_files = LOGS
        self.zeek_poll_interval_s = 5.0


class _Pipeline:
    def __init__(self) -> None:
        self.submitted: list = []

    def submit(self, detection, *, now=None):
        self.submitted.append(detection)
        return detection


def _ingest(tmp_path: Path, log_dir: Path) -> tuple[NetworkEventRepo, ZeekAdapter, _Pipeline]:
    """Feed Zeek's logs through the adapter as if Zeek had written them while SentryPi ran."""
    live = tmp_path / "live"
    live.mkdir()
    for name in LOGS:
        (live / name).write_text("")
    db = Database(tmp_path / "sentrypi.db")
    db.migrate()
    repo = NetworkEventRepo(db)
    pipeline = _Pipeline()
    adapter = ZeekAdapter(_Settings(live), pipeline=pipeline, network=repo)
    assert adapter.start() is True
    for name in LOGS:
        if (log_dir / name).exists():
            (live / name).write_text((log_dir / name).read_text())
    adapter.poll(now=PKT_TIME + 3600)
    return repo, adapter, pipeline


def test_policy_loads_and_logs_are_json(tmp_path: Path):
    log_dir = zeek_logs(tmp_path, normal_home_traffic())
    conn = (log_dir / "conn.log").read_text().splitlines()
    assert conn, "Zeek wrote no conn.log"
    first = json.loads(conn[0])  # json-logs.zeek is loaded
    assert {"ts", "uid", "id.orig_h", "id.resp_h", "proto"} <= set(first)
    assert first["local_orig"] is True  # Site::local_nets covers the home network


def test_normal_traffic_becomes_network_events(tmp_path: Path):
    log_dir = zeek_logs(tmp_path, normal_home_traffic())
    repo, adapter, pipeline = _ingest(tmp_path, log_dir)
    status = adapter.status()
    assert status.errors == 0 and status.malformed_lines == 0
    assert pipeline.submitted == []  # ordinary traffic is never an alert
    counts = repo.counts_since(0)
    assert {"conn", "dns", "http", "ssl"} <= set(counts), counts
    assert status.network_events == sum(counts.values())
    dns = repo.search(kinds=["dns"])
    assert any("time.example.com" in e["summary"] for e in dns)
    http = repo.search(kinds=["http"], ip=HOME2)
    assert any(e["data"].get("uri") == "/api/status" for e in http)
    for event in repo.search(limit=500):
        assert PKT_TIME <= event["ts"] <= PKT_TIME + 600
        assert event["src_ip"] and event["dst_ip"] and event["uid"]


@pytest.mark.parametrize("sid", sorted(RULE_CASES))
def test_every_attack_capture_leaves_network_evidence(tmp_path: Path, sid: int):
    """What the SOC shows beside each signature alert: Zeek saw the same traffic."""
    packets, step = RULE_CASES[sid]
    log_dir = zeek_logs(tmp_path, packets, step)
    repo, adapter, _ = _ingest(tmp_path, log_dir)
    assert adapter.status().errors == 0
    events = repo.search(ips=[HOME, HOME2], limit=500)
    assert events, f"Zeek recorded nothing for the capture of sid {sid}"


def test_log4shell_request_is_searchable(tmp_path: Path):
    packets, step = RULE_CASES[1000030]
    repo, _, _ = _ingest(tmp_path, zeek_logs(tmp_path, packets, step))
    hits = repo.search(text="jndi", kinds=["http"])
    assert len(hits) == 1
    event = hits[0]
    assert (event["src_ip"], event["dst_ip"], event["dst_port"]) == (OUT, HOME, 8080)
    assert event["data"]["method"] == "GET"
    # The connection carrying the request shares the HTTP record's uid.
    assert {e["kind"] for e in repo.search(uid=event["uid"])} == {"conn", "http"}
