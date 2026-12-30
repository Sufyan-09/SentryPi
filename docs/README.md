# SentryPi documentation

| Area | Document |
|---|---|
| **Start here** | [`../README.md`](../README.md): what SentryPi is, the feature status table, quick start |
| **Current status** | [`STATUS.md`](STATUS.md): what is verified now, gaps, open decisions, the plan, and where things are in the repository |
| Architecture | [`architecture/ARCHITECTURE.md`](architecture/ARCHITECTURE.md): process model, modules, tick, security boundaries, HAL |
| | [`architecture/CAPTURE_AND_TIME.md`](architecture/CAPTURE_AND_TIME.md): what the packet counters, the visibility verdict and device times mean |
| | [`architecture/OPEN_SOURCE_TOOL_ASSESSMENT.md`](architecture/OPEN_SOURCE_TOOL_ASSESSMENT.md): why each external tool was chosen |
| | [`architecture/TOOL_INTEGRATION_AUDIT.md`](architecture/TOOL_INTEGRATION_AUDIT.md): what each tool integration does with real tool output, and the primary IDS recommendation |
| | [`architecture/SOC.md`](architecture/SOC.md): the SOC view and the detection rule set (Snort 3 signatures and behaviour rules), and how to add a rule |
| | [`architecture/AUTHORIZATION.md`](architecture/AUTHORIZATION.md): what each scan, block and other operation needs |
| | [`architecture/IDS_LIFECYCLE.md`](architecture/IDS_LIFECYCLE.md): consent, failure and the states of Suricata, Snort and Zeek |
| | [`architecture/HYBRID_ENFORCEMENT.md`](architecture/HYBRID_ENFORCEMENT.md): what SentryPi can hear and what it can stop, and the proposal for blocking through a router |
| | [`architecture/UPDATE_DESIGN.md`](architecture/UPDATE_DESIGN.md): how updates could become safe; today they are manual |
| Development | [`development/TESTING.md`](development/TESTING.md): running and writing tests, scenario regression |
| | [`development/CI_CD.md`](development/CI_CD.md): every CI gate, running them locally, manual deployment |
| | [`development/API_REFERENCE.md`](development/API_REFERENCE.md): all REST endpoints (generated) |
| | [`development/CONFIGURATION.md`](development/CONFIGURATION.md): all `SENTRYPI_*` settings (generated) |
| | [`development/STAGE19_CHANGE_LOG.md`](development/STAGE19_CHANGE_LOG.md): Stage 19 corrections, the same way |
| | [`development/STAGE16_CHANGE_LOG.md`](development/STAGE16_CHANGE_LOG.md): Stage 16 corrections, finding by finding, with what is still open |
| | [`development/CAPABILITY_MATRIX.md`](development/CAPABILITY_MATRIX.md): every requirement of the report with what exists, what is tested and what is missing |
| Deployment | [`../deploy/README.md`](../deploy/README.md): installer, systemd units, privilege model |
| | [`deployment/CADDY.md`](deployment/CADDY.md): TLS reverse proxy |
| | [`deployment/RELEASES.md`](deployment/RELEASES.md): installing a version, switching to it and going back |
| | [`deployment/BACKUP_AND_RESTORE.md`](deployment/BACKUP_AND_RESTORE.md) and [`deployment/DISASTER_RECOVERY.md`](deployment/DISASTER_RECOVERY.md) |
| Security | [`../SECURITY.md`](../SECURITY.md): reporting, supported versions, security model summary |
| Testing on hardware | [`testing/HARDWARE_VALIDATION_PLAN.md`](testing/HARDWARE_VALIDATION_PLAN.md): Pi 5 procedure (**all UNVERIFIED**) |
| | [`testing/FYP_EXPERIMENTAL_VALIDATION_MATRIX.md`](testing/FYP_EXPERIMENTAL_VALIDATION_MATRIX.md) |
| Releases | [`releases/RELEASING.md`](releases/RELEASING.md): versioning, cutting a release, validating, rolling back. See also [`../CHANGELOG.md`](../CHANGELOG.md) |
| UI design | [`ui/DESIGN_SYSTEM.md`](ui/DESIGN_SYSTEM.md), [`ui/contrast-report.md`](ui/contrast-report.md), [`ui/AUDIT.md`](ui/AUDIT.md) |
| History | [`history/`](history/README.md): earlier reports, roadmaps and session hand-offs. **Superseded**; the index lists which claims are out of date |

## Troubleshooting

| Symptom | What to check |
|---|---|
| Dashboard login loops back to the password screen | The seeded password must be changed first (T-AU-01). Use the change-password screen |
| `SENTRYPI_SECRET_KEY must be set to a real value when env=prod` | Set a long random `SENTRYPI_SECRET_KEY` in `/etc/sentrypi.env` |
| `HAL='real' cannot run in simulation mode` | Start with `--no-simulate`, as the shipped systemd unit does |
| No alerts in mock mode | Start with `--scenario <name>`; `quiet_home` and `fragile_medical` are silent by design |
| Time-of-day rules (SR-17/SR-21) fire at unexpected hours | Set `SENTRYPI_TIMEZONE` (IANA name, such as `Asia/Karachi`); unset means the host's local time |
| Suricata alerts do not appear | `SENTRYPI_SURICATA_ENABLED=1`; `eve-log` enabled with the `alert` type; the path in `SENTRYPI_SURICATA_EVE_LOG` is readable by the `sentrypi` user. Lines already in the file at start are not replayed. See `/api/v1/status` → `suricata` |
| `429 rate_limited` behind a reverse proxy | Set `SENTRYPI_TRUSTED_PROXIES` to the proxy's address so the real client IP is used |
| `hardware profile not found` when running an installed wheel | The wheel does not ship `config/`. Set `SENTRYPI_CONFIG_DIR` |
| Bridge rolled back by itself | The watchdog found the bridge unverified within `SENTRYPI_BRIDGE_WATCHDOG_S`. Check interface names in `config/hardware.pi5.yaml` (`ip -br link`) |
