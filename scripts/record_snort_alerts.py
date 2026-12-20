#!/usr/bin/env python3
"""Record one real Snort 3 alert per SentryPi rule into config/snort/sim/recorded_alerts.jsonl.

The simulated IDS feed (``sentrypi.sim.ids_replay``) replays these lines on mock
hardware, so the SOC view shows alerts in exactly the format a real Snort writes.
Each line comes from running the installed Snort on the rule's attack pcap from
``tests/integration/test_snort_real.py`` (RULE_CASES); nothing is hand-written.

Run it again after changing ``config/snort/rules/sentrypi.rules``:

    python scripts/record_snort_alerts.py

It needs Snort 3 (``deploy/snort/build-snort3.sh``); a Snort built under another
prefix is found through PATH and SENTRYPI_SNORT_ETC, as in the tests.
``tests/unit/test_ids_replay.py`` fails when the recording no longer matches the rules.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "config" / "snort" / "sim" / "recorded_alerts.jsonl"


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from tests.integration import test_snort_real as cases

    if cases.SNORT is None:
        print("Snort 3 is not installed (see deploy/snort/build-snort3.sh)", file=sys.stderr)
        return 1
    stock = next((d for d in cases.STOCK_CONFIG_DIRS if (d / "snort.lua").exists()), None)
    if stock is None:
        print("stock snort.lua not found; set SENTRYPI_SNORT_ETC", file=sys.stderr)
        return 1
    lines: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        conf = cases.snort_conf.__wrapped__(work)  # type: ignore[attr-defined]
        for sid, (packets, step) in sorted(cases.RULE_CASES.items()):
            run = work / f"run{sid}"
            run.mkdir()
            pcap = run / "attack.pcap"
            cases.write_pcap(pcap, packets, step=step)
            result = cases.run_snort(
                conf, "-r", str(pcap), "-l", str(run), env={"SENTRYPI_RULE_DIR": str(conf / "rules")}
            )
            if result.returncode != 0:
                print(result.stdout + result.stderr, file=sys.stderr)
                return 1
            alerts = [json.loads(x) for x in (run / "alert_json.txt").read_text().splitlines() if x.strip()]
            mine = [a for a in alerts if a.get("sid") == sid]
            if not mine:
                print(f"sid {sid} did not fire on its pcap", file=sys.stderr)
                return 1
            record = dict(mine[0])
            record["iface"] = "recorded"  # the temporary pcap path means nothing later
            lines.append(json.dumps(record, sort_keys=True))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} alerts to {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
