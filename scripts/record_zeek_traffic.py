#!/usr/bin/env python3
"""Record real Zeek logs of each attack capture and of ordinary home traffic.

Writes ``config/zeek/sim/recorded_zeek.jsonl``: one line per Zeek record, as
``{"case": <sid or "normal">, "log": "conn.log", "record": {...}}``. The simulated IDS
feed (``sentrypi.sim.ids_replay``) replays them on mock hardware next to the recorded
Suricata alerts, so the SOC's network activity and an alert's network evidence show
what Zeek really writes. Nothing is hand-written.

Run it again after changing ``tests/integration/attack_pcaps.py`` or
``config/zeek/sentrypi.zeek``:

    python scripts/record_zeek_traffic.py

It needs Zeek 6 or newer on PATH (deploy/zeek/README.md).
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "config" / "zeek" / "sim" / "recorded_zeek.jsonl"
LOGS = ("conn.log", "dns.log", "http.log", "ssl.log", "notice.log")


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from tests.integration import test_zeek_real as real
    from tests.integration.attack_pcaps import RULE_CASES, normal_home_traffic, write_pcap

    if real.ZEEK is None:
        print("Zeek is not installed (deploy/zeek/README.md)", file=sys.stderr)
        return 1
    cases: list[tuple[int | str, list[bytes], float]] = [("normal", normal_home_traffic(), 1.0)]
    cases += [(sid, packets, step) for sid, (packets, step) in sorted(RULE_CASES.items())]
    lines: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for case, packets, step in cases:
            work = Path(tmp) / str(case)
            work.mkdir()
            pcap = work / "traffic.pcap"
            write_pcap(pcap, packets, step=step)
            result = real.run_zeek(work, pcap)
            if result.returncode != 0:
                print(result.stdout + result.stderr, file=sys.stderr)
                return 1
            found = 0
            for name in LOGS:
                path = work / name
                if not path.exists():
                    continue
                for raw in path.read_text().splitlines():
                    if raw.strip():
                        lines.append(json.dumps({"case": case, "log": name, "record": json.loads(raw)},
                                                sort_keys=True))
                        found += 1
            if not found:
                print(f"Zeek recorded nothing for case {case}", file=sys.stderr)
                return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} Zeek records to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
