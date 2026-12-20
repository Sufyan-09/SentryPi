#!/usr/bin/env python3
"""Record one real Suricata alert per SentryPi signature into config/suricata/sim/recorded_eve.jsonl.

The simulated IDS feed (``sentrypi.sim.ids_replay``) replays these EVE records on mock
hardware, so the SOC view shows alerts exactly as Suricata writes them. Each record
comes from running the installed Suricata on the signature's attack capture from
``tests/integration/attack_pcaps.py`` (RULE_CASES); nothing is hand-written.

Run it again after changing ``config/suricata/rules/sentrypi.rules``:

    python scripts/record_suricata_alerts.py

It needs Suricata 7 (``apt install suricata``). ``tests/unit/test_ids_replay.py``
fails when the recording no longer matches the rules.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "config" / "suricata" / "sim" / "recorded_eve.jsonl"
# Fields that describe the recording run, not the attack.
DROP = ("pcap_cnt", "pcap_filename", "host")


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from tests.integration import test_suricata_real as real
    from tests.integration.attack_pcaps import RULE_CASES, write_pcap

    if real.SURICATA is None:
        print("Suricata is not installed (apt install suricata)", file=sys.stderr)
        return 1
    lines: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        rules = work / "rules"
        rules.mkdir()
        shutil.copy(real.RULES, rules / "sentrypi.rules")
        (rules / "suricata.rules").write_text("")
        for sid, (packets, step) in sorted(RULE_CASES.items()):
            run = work / f"run{sid}"
            run.mkdir()
            pcap = run / "attack.pcap"
            write_pcap(pcap, packets, step=step)
            result = real.run_suricata(rules, "-r", str(pcap), "-l", str(run))
            if result.returncode != 0:
                print(result.stdout + result.stderr, file=sys.stderr)
                return 1
            eve = run / "eve.json"
            records = [json.loads(x) for x in eve.read_text().splitlines() if x.strip()] if eve.exists() else []
            mine = [r for r in records if r.get("event_type") == "alert" and r["alert"]["signature_id"] == sid]
            if not mine:
                print(f"sid {sid} did not fire on its capture", file=sys.stderr)
                return 1
            record = {k: v for k, v in mine[0].items() if k not in DROP}
            record["in_iface"] = "recorded"
            lines.append(json.dumps(record, sort_keys=True))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} alerts to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
