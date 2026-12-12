# SentryPi — Home Network Security Operations Center

A self-hosted appliance that watches your home network, tells you (in plain English)
when something on it starts behaving badly, and lets *you* decide what to do about it.
It runs on a Raspberry Pi 5 (or any Debian box) sitting between your modem and your
router, and it is designed so that a non-specialist can operate it safely:

* **Nothing is blocked without your confirmation.** Remediation is two-phase:
  request → confirm → audit → rollback, and every action is written to an
  append-only audit log.
* **The default view is plain English.** A "Home" mode strips rule IDs, MITRE
  technique codes, CVEs and raw addresses from what you see; a "Professional"
  mode shows the same data with full technical detail. The stripping happens in
  the API, not in CSS (`T-UI-02`).
* **Your addresses never leave the network.** GeoIP-style mapping on the
  dashboard is illustrative; the appliance does not send device data anywhere.

## Quick start (mock appliance on any machine)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt            # + pip install -e ".[ml]" for anomaly detection
cp .env.example .env

PYTHONPATH=src python -m sentrypi.app \
    --scenario bulb_exfil --password 'Your-First-Password!' --port 5000
```

Open <http://127.0.0.1:5000>, sign in as `admin`, and rotate the seeded password
(the appliance forces this at first login, `T-AU-01`). The `bulb_exfil` scenario
will start producing alerts, demonstrating the detection pipeline.

---

[Full Project Report](docs/reports/SENTRYPI_COMPLETE_PROJECT_REPORT.md)