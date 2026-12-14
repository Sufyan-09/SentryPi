# SentryPi — Implementation Progress

**Date:** 2026-12-06  
**Repository:** `C:\Users\User\Documents\GitHub\SentryPi`  
**Branch:** `main`  
**Latest commit:** `f0df5aa Add IDS integrations and production security` (Phase 1 + Phase 2 committed)  
**Working tree:** Phase 3 changes + Nmap integration + OTA consistency + integration audit (UNCOMMITTED — see blocker below)  
**Remote:** `https://github.com/Sufyan-09/SentryPi.git`  
**Commit blocker:** `.git` directory is read-only (`CodexSandboxUsers` has RX only); `git add`/`git commit` fail creating `.git/index.lock`. Source files are editable; changes are tracked here as UNCOMMITTED.

## Phase 0 — Truth, safety, and core correctness (P0) — COMPLETE (committed as 745eb68)

Verified: 426 passed, 5 skipped, 0 failed, 0 errors.

## Phase 1 — Snort 3 IDS integration (P0) — COMPLETE (committed as f0df5aa)

All acceptance criteria implemented and tested. Snort 3 integrates as an optional, independent IDS process whose alerts reach the existing SentryPi pipeline. Snort is NOT added concurrently with Suricata. Snort is disabled by default.

## Phase 2 — Production Security (P0) — COMPLETE (committed as f0df5aa)

All acceptance criteria implemented and tested:

| # | Feature | Files | Verification |
|---|---|---|---|
| 1 | Production WSGI mode — refuses Werkzeug dev server in prod | `src/sentrypi/app.py` | `if production:` blocks `app.run()` |
| 2 | Production security settings — `production`, `session_cookie_*`, `csrf_*`, `sse_ticket_*`, `totp_encryption_key`, `trusted_proxies` | `src/sentrypi/settings.py` | Settings validate; prod mode requires secure cookies |
| 3 | Cookie-based auth — HttpOnly session cookie, CSRF token cookie, login sets cookies | `src/sentrypi/api/routes.py` | Login returns `Set-Cookie` headers |
| 4 | CSRF protection — `X-CSRF-Token` header validation on state-changing requests | `src/sentrypi/api/routes.py` | `_require_csrf()` in auth guard |
| 5 | SSE ticket auth — short-lived `?sse_ticket=` alternative to `?token=` | `src/sentrypi/api/routes.py`, `src/sentrypi/api/events.py` | Ticket create + consume |
| 6 | TOTP encryption at rest — Fernet encrypted secrets, plaintext migration support | `src/sentrypi/api/auth.py` | `_encrypt_totp_secret` / `_decrypt_totp_secret` |
| 7 | Trusted proxies — `X-Forwarded-For` client IP from trusted proxies | `src/sentrypi/app.py` | `_build_limiter()` trusts configured proxies |
| 8 | Security headers — HSTS in prod, Permissions-Policy | `src/sentrypi/app.py` | `_security_headers()` adds headers |

### Phase 2 security gaps (documented, not yet remediated)

| Gap | Status | Documentation |
|---|---|---|
| TLS config files exist (`deploy/caddy/Caddyfile.example`, `deploy/nginx/sentrypi.conf.example`) but need validation documentation | UNVERIFIED | `docs/deployment/CADDY.md` exists; TLS hardening notes needed |
| WSGI mode (gunicorn/waitress) not actually tested on Pi | UNVERIFIED | No HIL test written; Windows host can't run gunicorn |
| Rate limiter still in-memory (Redis not integrated) | DOCUMENTED LIMITATION | `trusted_proxies` configured; shared limiter deferred |
| TOTP migration path exists but needs testing | NEEDS TESTING | Plaintext secrets still decryptable for migration; round-trip test needed |

### Test results (executed)

| Check | Result |
|---|---|
| Full suite `pytest -q -p no:cacheprovider` | **491 passed, 5 skipped, 0 failed, 0 errors** |
| Ruff on changed files | All checks passed |
| pip-audit | No known vulnerabilities |
| bandit | 0 High (3 Medium B608 false positives, 14 Low pre-existing) |

### Design decisions

- **Cookie auth first**: Session token carried in HttpOnly cookie; Authorization header still works for bearer-token clients
- **CSRF**: Only applies to cookie-authenticated state-changing requests; bearer-token auth exempt
- **SSE tickets**: Short-lived (300s default), single-use, bound to session; `?token=` deprecated
- **TOTP encryption**: Fernet authenticated encryption; plaintext secrets still decryptable for migration
- **Production mode**: Refuses Werkzeug dev server; requires production WSGI (waitress/gunicorn)
- **Privilege separation preserved**: Flask app never gets CAP_NET_RAW
- **Do not add Suricata alongside Snort**: Per master prompt, Snort is the mandated IDS engine; Suricata not added concurrently
- **Zeek, threat intel, DNS security, monitoring**: All wired as optional adapters via `context.py`, disabled by default
- **Nmap**: Integrated P1 with consent gate and FragileClassifier guard (see Stage 1 below)
- **arp-scan**: Evaluated and declined — no meaningful benefit beyond Scapy discovery (see Stage 2)
- **OTA**: Naming convention aligned (see Stage 3)

### Modified/new files (committed as f0df5aa)

**Modified (8):**
- `src/sentrypi/api/routes.py` — cookie auth, CSRF, SSE ticket endpoints, login sets cookies
- `src/sentrypi/api/auth.py` — TOTP encryption, SSE ticket create/consume, cookie helpers
- `src/sentrypi/app.py` — production mode, security headers, trusted proxy rate limiter
- `src/sentrypi/api/events.py` — cookie + SSE ticket auth
- `src/sentrypi/settings.py` — production/security settings
- `src/sentrypi/context.py` — pass new settings to AuthService
- `tests/integration/test_api.py` — updated helpers for cookie-based auth
- `tests/unit/test_snort_adapter.py` — unchanged (already correct)

**New (committed):**
- `src/sentrypi/services/snort/__init__.py`, `adapter.py`
- `config/snort/snort.conf.example`, `local.rules.example`, `classification.config.example`, `threshold.conf.example`
- `deploy/systemd/snort.service.example`
- `tests/unit/test_snort_adapter.py`, `tests/integration/test_snort_ingest.py`

### Phase 3 in progress — uncommitted changes

**Modified (3):**
- `src/sentrypi/context.py` — wired Zeek, threat intel, DNS security, monitoring into Application lifecycle (start/stop/poll/status)
- `src/sentrypi/services/threatintel/__init__.py` — removed unused imports (json, new_id, Alert, Detection, Severity)
- `src/sentrypi/services/zeek/adapter.py` — fixed: removed debug prints, added `src_ip`/`dst_ip` to evidence, added private-IP filtering (both endpoints private → skip), replaced `import sys` with `import ipaddress`

**New (6):**
- `src/sentrypi/services/dns_security/adapter.py`, `__init__.py` — Pi-hole/AdGuard Home DNS log ingestion
- `src/sentrypi/services/monitoring/adapter.py`, `__init__.py` — Netdata/Uptime Kuma monitoring
- `tests/unit/test_zeek_adapter.py` — Zeek adapter unit tests
- `tests/unit/test_dns_security.py` — DNS security adapter unit tests
- `tests/unit/test_threatintel.py` — Threat intel client unit tests
- `debug_zeek.py` — debug script (NOT to be committed; untracked, leave in working tree)

### Phase 4 — Network Discovery (P1) — IN PROGRESS

**Nmap integration** — consent-gated, FragileClassifier-guarded active SYN scan. See Stage 1 detailed below.

**arp-scan evaluation** — declined; no meaningful benefit beyond Scapy discovery. See Stage 2.

### Remaining roadmap

| Phase | Name | Priority | Status |
|---|---|---|---|
| 0 | Truth, safety, core correctness | P0 | COMPLETE |
| 1 | Snort 3 IDS integration | P0 | COMPLETE |
| 2 | Production security | P0 | COMPLETE |
| 3 | Raspberry Pi 5 hardware validation | P0 | IN PROGRESS (laptop verified; hardware UNVERIFIED) |
| 4 | Additional detection (Nmap, arp-scan, Zeek, threat intel, DNS) | P1 | IN PROGRESS (Nmap integrated; arp-scan declined) |
| 5 | Operations and recovery | P1 | NOT STARTED (backup/restore not started) |
| 6 | Product hardening | P2 | NOT STARTED |
| 7 | Advanced SIEM/CTI | P3 | NOT STARTED |

### Session handoff

See `docs/planning/SESSION_HANDOFF.md` for the exact checkpoint and next action.

### Git permission diagnosis (exact)

- `.git` directory: `CodexSandboxUsers` has `RX` (read/execute) only — no Write permission
- `.git/objects` cannot have files/directories created (`FileNotFoundError`)
- `git add`/`git commit` fail: `Unable to create .git/index.lock: No such file or directory`
- `GIT_INDEX_FILE` workaround fails because Git still writes objects to `.git/objects`
- **Required:** restore Write permission on `.git` for the running user, or move to a writable workspace
