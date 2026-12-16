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
import struct
import subprocess
from pathlib import Path

import pytest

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

PKT_TIME = 1_765_828_801  # 2025-12-15T20:00:01Z


# --------------------------------------------------------------------------- pcap writer
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    def addr(a: str) -> bytes:
        return bytes(int(x) for x in a.split("."))

    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0, addr(src), addr(dst))
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + payload


def _l4_checksum(src: str, dst: str, proto: int, segment: bytes) -> int:
    pseudo = bytes(int(x) for x in src.split(".")) + bytes(int(x) for x in dst.split("."))
    pseudo += struct.pack("!BBH", 0, proto, len(segment))
    return _checksum(pseudo + segment)


def tcp_syn(src: str, sport: int, dst: str, dport: int) -> bytes:
    seg = struct.pack("!HHIIBBHHH", sport, dport, 1000, 0, 5 << 4, 0x02, 64240, 0, 0)
    seg = seg[:16] + struct.pack("!H", _l4_checksum(src, dst, 6, seg)) + seg[18:]
    return _ip(src, dst, 6, seg)


def udp_dns_query(src: str, sport: int, dst: str, name: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    seg = struct.pack("!HHHH", sport, 53, 8 + len(dns), 0) + dns
    seg = seg[:6] + struct.pack("!H", _l4_checksum(src, dst, 17, seg)) + seg[8:]
    return _ip(src, dst, 17, seg)


def write_pcap(path: Path, packets: list[bytes]) -> None:
    eth = bytes.fromhex("020000000001" "020000000002" "0800")
    with path.open("wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, pkt in enumerate(packets):
            frame = eth + pkt
            fh.write(struct.pack("<IIII", PKT_TIME + i, 250_000, len(frame), len(frame)))
            fh.write(frame)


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
