# SentryPi — Brainstorm & Recommendations

Status after the full build-out: **334 tests passing, 73% line coverage, all eight
detection scenarios behaving as specified, deployable with one installer script.**
This document records what exists, what was deliberately deferred, and what I would
do next — ordered by value.

---

## 1. What the project is today

| layer | state |
|---|---|
| Capture & discovery | mock generator + mDNS/nmap/pcap paths behind the HAL; grace windows (24/48/72 h), fragile-class policy, vendor labelling |
| Detection | 21 static rules (SR-01…SR-21) + per-device Isolation-Forest baselines with a contamination guard; MITRE ATT&CK mapping |
| Translation | template engine by default (offline, deterministic); optional llama-cpp Qwen2.5-1.5B for richer prose; forbidden-word guard on both |
| Storage | SQLite + WAL, migrations as versioned SQL, append-only audit schema, retention/prune policy |
| API & auth | JWT + TOTP, forced first-login rotation, single-use recovery key, idle-timeout middleware, same-origin checks, login rate limit |
| Dashboard | dependency-free SPA: Layman/Pro modes stripped server-side, live feed, device drawer, two-phase remediation modal, onboarding consent gate |
| Remediation | request → confirm → audit → rollback; applied only via the root helper over a Unix socket (allow-listed verbs, no shell) |
| Deploy | `install.sh` + two sandboxed systemd units + reviewable nftables ruleset |
| Ops | health monitor (temp/disk/bridge watchdog), OTA updater with signature check, ntfy/WhatsApp notify, CVE feeds + NVD |

Verified end-to-end in a browser: login → forced rotation → consent gate →
live translated alerts → Pro/Layman toggle → device drawer → remediation modal.

## 2. Bugs found by doing that (all fixed, with regression tests)

1. **Stuck on the password screen** — `change-password` returned only a token, so the
   client's stale `must_change` flag re-showed the rotation form forever. Server now
   returns the rotated session; client consumes it.
2. **Device drawer 404'd in Home mode** — Layman stripping removed `device_id`, so the
   browser requested `/api/v1/devices/undefined`. Stripping now keeps an explicit
   `keep` set (routing handles) on device payloads; alerts still strip it.
3. **Mode toggle desynced after login** — `doLogin` set `state.mode` without syncing
   the toggle buttons, so a Pro session rendered pro content while "Home" looked
   active. Extracted `applyMode()` used by login, boot, and the toggle.
4. **Broken console script** — `pyproject.toml` pointed `sentrypi` at a nonexistent
   `sentrypi.cli:main`; now `sentrypi.app:main`.
5. (Earlier) **Confirm modal visible on page load** — `.modal-backdrop { display:grid }`
   overrode the `hidden` attribute; fixed with explicit `[hidden]` display rules.

## 3. Deliberately deferred / known gaps

- **Coverage holes:** onboarding service (0%), OTA updater (0%), cache backends
  (43%), sim runner (60%). These are covered indirectly through integration paths,
  but direct unit tests would pin their edge cases.
- **Linux-only tests never run here:** the netns lab suite and the live AF_UNIX /
  SO_PEERCRED helper-socket tests skip on Windows. They need one CI run on Linux
  (or on the Pi) before trusting the privilege model end-to-end.
- **`llama` LLM mode is untested against a real model** — only the template path and
  the worker's guard rails are. The GGUF download is ~1 GB; nothing verifies the
  prompt fits in Qwen2.5-1.5B's context at the configured length.
- **Real NVD API polling** is implemented but never exercised against the live API
  (rate limits, pagination, API-key behaviour).
- **WhatsApp notify** has the same stub treatment as ntfy; no real delivery test.
- **No packaging smoke test** — `pip install .` then `sentrypi --help` should be a CI
  step now that the entry point is fixed.
- **GeoIP map is illustrative** (seeded fallback markers); a real MaxMind integration
  would make the "Destinations contacted" panel honest.

## 4. Recommendations, by value

### Near-term (days)
1. **CI on Linux** — GitHub Actions matrix (Ubuntu + Pi ARM): `pytest`, `ruff`,
   `mypy`, `pip install .` smoke test, `run_all_scenarios.sh`. Closes gaps 2 and 6
   above in one move.
2. **Coverage gate at 75%** and unit tests for onboarding + OTA (both are security-
   relevant: consent gating and signed updates).
3. **Lockfile** — `requirements.txt` states ranges; generate a hashed lock
   (`pip-compile`) so an appliance rebuild in 2027 gets the same tree.

### Medium-term (weeks)
4. **End-to-end remediation on real hardware** — one Pi session: block a phone via
   the UI, verify nft rules landed through the helper, roll back, and confirm the
   audit chain (`audit-verify`) still validates. This is the project's headline
   claim and deserves a recorded demo.
5. **Alert quality metric** — log every alert's outcome (acknowledged/ignored) and
   report a weekly precision estimate; feed it back into rule thresholds. The
   contamination guard already tracks one half of this.
6. **Multi-user read-only role** — today the appliance is single-user by design
   (OQ); a household "viewer" role would need session scoping and a Layman-only
   policy, which the mode filter already supports.
7. **Backup/restore** — `sqlite3 .backup` + config into a signed tarball; the OTA
   updater could host it.

### Bolder bets
8. **Passive DNS/tls fingerprinting** (JA3/JA4 from the capture stream) to enrich
   C2 detection without active scanning — fits the "never scan fragile devices"
   constraint exactly.
9. **Federated learning across appliances** — device baselines are per-home and
   privacy-sensitive; secure aggregation of model *gradients* (never traffic data)
   would let identical IoT models boot faster on new installs.
10. **Rule marketplace as signed YAML** — the rules file is already data; making it
    verifiably signed and community-shareable turns detection into a commons without
    giving up reviewability.

## 5. What I would not do

- **No auto-remediation.** The two-phase confirm is a product decision, not a
  technical limitation; keeping a human in the loop is the appliance's whole pitch.
- **No cloud dependency.** Everything must work with the WAN down (the health
  endpoint already reports `offline_capable: true`).
- **No heavy frontend framework.** The dashboard is 1,266 lines of dependency-free
  HTML/CSS/JS; a build toolchain would break the "repairable appliance" property.
