# Security policy

## Reporting a vulnerability

Please **do not** open a public issue. Report privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability
reporting). If that is unavailable, contact the maintainer
([@Sufyan-09](https://github.com/Sufyan-09)) directly and ask for a private channel.

Please include the affected version or commit, the configuration (HAL mode, enabled
integrations), reproduction steps, and the impact you observed. You should receive an
acknowledgement within 7 days. Please allow a reasonable time for a fix before public
disclosure.

## Supported versions

SentryPi is pre-1.0. Only the latest commit on the default branch, and the latest tagged
release once one exists, receive security fixes.

## Security model (summary)

SentryPi runs inline on a home network. Its design assumptions:

* **Least privilege.** The web application runs as an unprivileged user. Only a small,
  systemd-sandboxed root helper may run `ip`/`nft`, and it accepts requests over an
  AF_UNIX socket after checking the peer's UID.
* **Human in the loop.** Blocking and other remediation is two-phase (request → confirm),
  written to an append-only, hash-chained audit log, and reversible. The appliance, its gateway
  and `SENTRYPI_PROTECTED_TARGETS` are refused as targets. Bridge activation is
  protected by a 90-second watchdog rollback.
* **Authentication.**
  * One local account, with the password hashed by bcrypt.
  * The seeded password must be rotated before anything else works.
  * Sessions are JWTs with an idle timeout and an absolute expiry.
  * Optional TOTP, and a single-use recovery key.
  * Login is rate-limited.
  * CSRF is required for cookie-authenticated mutations, and cross-origin mutations are
    refused.
  * Security headers: CSP, `frame-ancestors 'none'`, `nosniff`, `no-store`.
* **Production guards.** `SENTRYPI_ENV=prod` refuses the development secret key.
  Production serving requires secure cookies and a TLS reverse proxy.
* **Data minimisation.** No telemetry. The few outbound requests are listed in the README.
  Notifications never carry a MAC address, IP address or rule ID.
* **Consent.** Without consent in the wording of the report, SentryPi opens no capture socket, reads no log of a
  detection engine and scans nothing, whatever the console or the API is asked. Withdrawing it closes them before
  the answer is sent. A restored backup does not bring an old consent back. Suricata, Snort, Zeek and DNS filters
  are programs of their own, which SentryPi cannot stop.
* **Scanning safety.** Nothing is scanned before ownership consent is recorded, and only private
  LAN addresses of known devices (`SENTRYPI_SCAN_NETWORKS` narrows this). Fragile devices
  (medical, industrial, some IoT) are never actively scanned. The Nmap adapter is LAN-only and requires a separate operator approval for each
  scan.

## What CI checks on every change

* pip-audit over the full locked dependency closure;
* Bandit (medium severity and above);
* Gitleaks over the entire git history;
* zero ruff and mypy findings;
* tests with a coverage floor, including tests for the authentication, CSRF and
  remediation controls.

Details are in `docs/development/CI_CD.md`.

## Known limitations

* Not validated on Raspberry Pi hardware.
* Releases are not signed. Do not use the OTA updater with them.
* `POST /api/v1/bridge/activate` changes host networking (real HAL) with one
  authenticated request. It relies on the watchdog rather than two-phase confirmation.
* The gateway is recognised by this machine's default route or by the traffic it carries. When
  neither is available, name it in `SENTRYPI_PROTECTED_TARGETS`.
* The root helper checks the form of an address, not whether it is protected.
* CodeQL, GitHub secret scanning and push protection are not enabled. They need GitHub
  Advanced Security on this private repository; Gitleaks covers secrets in CI.
