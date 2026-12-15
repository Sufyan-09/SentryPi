# SentryPi — UI-P00 Code Audit (grounding for doc 08)

**What this is.** Doc 08 (`08_UI_UX_PLAN.md`) is written without access to the repository and
labels almost every UI assumption `[REPORT]`, `[ASSUMED]` or `[GAP]`. This document answers the
12 questions in its §2.2 addendum **from the code**, so `UI-P01` and every later prompt can be
written against facts instead of guesses.

**Method.** Read-only inspection of the working tree plus one executable check of the Layman
filter. No file was modified except the creation of this document. Where the code contradicts
doc 08, the code wins and the contradiction is called out.
**Labels:** `[MET]` = the doc's assumption is true in code · `[PARTIAL]` = true with a caveat ·
`[GAP]` = absent · `[CONTRADICTION]` = the code does the opposite of what the doc/report assumes.
**Baseline:** Windows, Git Bash, `.venv` Python 3.14.2; `334 passed, 4 skipped`; repo at the single
`Initial commit` (everything untracked). See [docs/history/planning/STATUS.md](../history/planning/STATUS.md).

---

## 1. Pre-work checklist (doc 08 §2.1) — status

| Item | State | Evidence |
|---|---|---|
| Commit the current state before any UI work | **NOT DONE — blocking prerequisite** | `git log --oneline` = one `Initial commit` (LICENSE). `git status --short` lists every source path untracked. UI changes cannot be reviewed as diffs until this is done |
| Re-run the suite and record numbers | **Done** | `334 passed, 4 skipped`, 338 collected; scenarios all as expected (`docs/history/planning/STATUS.md` §1) |
| No demo credentials committed | **Mostly clean** | `README.md` shows a placeholder (`admin` / `Your-First-Password!`), not a real secret. One real demo password was printed *in chat* by an earlier session — not in any file |
| Screenshot directories | **Absent** | no `docs/ui/` before now |

**Recommendation:** make the baseline commit (`main`) the first action, on its own, before `UI-P01`.
It is the only item here that blocks reviewability.

---

## 2. The 12 addendum answers

### Q1 — Every `/api/v1` endpoint, method, auth, mode-filtered

**43 HTTP handlers**: 41 in [routes.py:107](../../src/sentrypi/api/routes.py) (`register_routes`) plus 2 in
[events.py:44](../../src/sentrypi/api/events.py) and [events.py:89](../../src/sentrypi/api/events.py).
**Only `GET` and `POST` exist** — [routes.py:172-175](../../src/sentrypi/api/routes.py) defines just `get` and `post`
helpers, so **no `PUT`, `PATCH` or `DELETE` endpoint exists anywhere** `[GAP]`.

**Auth model** ([routes.py:41](../../src/sentrypi/api/routes.py), [routes.py:126](../../src/sentrypi/api/routes.py)): private by default. Exactly four routes are public:
`GET /api/v1/health`, `POST /api/v1/auth/login`, `POST /api/v1/auth/recovery`, `GET /api/v1/onboarding/state`.
Every mutation additionally requires a same-origin `Origin` header ([routes.py:104](../../src/sentrypi/api/routes.py)).
The **two SSE endpoints are on a separate blueprint with no auth wrapper** → unauthenticated
([events.py:44](../../src/sentrypi/api/events.py), deliberately documented there).

**Mode-filtered** (`_filter_for_mode`, [routes.py:79](../../src/sentrypi/api/routes.py)) — only **6** endpoints:
`/rules`, `/mitre`, `/devices`, `/devices/<id>`, `/devices/<id>/verify`, `/devices/queue`, `/alerts`.

| Area | Endpoint | Auth | Mode-filtered |
|---|---|---|---|
| Health | `GET /health` | public | no |
| Auth | `POST /auth/login` (5/min) | public | no |
| | `GET /auth/session` | yes | no |
| | `POST /auth/logout` | yes | no |
| | `POST /auth/change-password` | yes | no |
| | `POST /auth/totp/begin` · `/totp/confirm` · `/totp/disable` | yes | no |
| | `POST /auth/recovery` (5/min) | public | no |
| | `POST /auth/regenerate-recovery-key` | yes | no |
| Status | `GET /status` · `/rules` · `/mitre` | yes | `/rules`,`/mitre` only |
| Devices | `GET /devices` · `/devices/<id>` · `/devices/queue` | yes | **yes** |
| | `POST /devices/<id>/verify` | yes | yes |
| Alerts | `GET /alerts` · `/alerts/summary` | yes | `/alerts` only |
| | `POST /alerts/<id>/acknowledge` | yes | n/a |
| Remediation | `GET /remediation/actions` · `/pending` · `/history` · `/audit-verify` | yes | no |
| | `POST /remediation/request` · `/confirm` · `/rollback` (10/min) | yes | n/a |
| Onboarding | `GET /onboarding/state` | public* | no |
| | `POST /onboarding/consent` · `/complete` | yes | n/a |
| Ops | `GET /bridge` · `POST /bridge/activate` · `/deactivate` | yes | no |
| | `GET /feeds` · `POST /feeds/refresh` | yes | no |
| | `POST /scan/run` (10/min) | yes | n/a |
| | `GET /geoip/<ip>` · `/ota/history` · `/diagnostics` | yes | no |
| | `POST /settings/mode` · `/settings/llm` | yes | n/a |
| Live | `GET /events/stream` (SSE) · `/events/recent` | **none** | no |

\* public but serves *more* content to an authenticated caller.

### Q2 — Alert object, severity enum, lifecycle

Fields ([core/models.py](../../src/sentrypi/core/models.py) `Alert`): `alert_id, ts, severity, title, source,
device_id, device_name, description, rule_id, mitre[], evidence{}, translation, translation_status,
acknowledged, dedup_key`.

- **Severity is FIVE levels**, not four `[CONTRADICTION]`: `info · low · medium · high · critical`
  with a `rank` used for notification thresholds. Doc 08 §5.1 assumes a 4-level scale; a `LOW` label and
  icon are needed.
- **Lifecycle is `acknowledged: bool` only** `[PARTIAL]`. There is a `device_id`-keyed `alerts.list()`,
  a `counts_by_severity`, and `POST /alerts/<id>/acknowledge`, but **no `resolved`, `dismissed`, `expected`
  or `status` field** `[GAP]`. Doc 08's H2 "Resolved" group and H3 "This is expected" have no backend.
- `translation_status ∈ {pending, done, failed, disabled}` — a real "raw alert first, translation later"
  signal, which supports doc 08 H2's shimmer state `[MET]`.

### Q3 — Device object, trust enum, category, rename, `device_id` opacity

Fields: `device_id, mac, ip, hostname, vendor, model, device_class, trust, fragile, fragile_reason,
first_seen, last_seen, services[], notes, labels[]`, plus `display_name` (property = `hostname or vendor or mac`).

- **Trust enum has 5 values** `[PARTIAL]`: `new · unknown · verified · fragile · ignored`. Doc 08's four
  Home labels ("Yours · New · Unknown · Protected") map cleanly, but "ignored" needs a label too.
- **DeviceClass has 11 values**: `unknown, phone, computer, tv, camera, speaker, nas, router, iot, medical, printer`.
- **Rename / category override: `[GAP]`.** The model has `hostname`, `model`, `labels`, `notes`, but **there is
  no endpoint to set any of them** (no PATCH anywhere). Home's "friendly name from discovery, rename optional"
  is not achievable server-side today.
- **`device_id` is NOT opaque** `[CONTRADICTION]`. [core/ids.py:26](../../src/sentrypi/core/ids.py):
  `stable_id(mac) = "dev-" + sha256(mac)[:12]` — an **unsalted, truncated SHA-256 of the MAC**. The MAC space
  is 2^48 and OUI prefixes narrow it to ~2^24, so it is brute-forceable back to a MAC in seconds. It is
  deterministic (survives restart/replay) but it is a *pseudonym of the MAC*, not an opaque handle.
  This matters for the Layman guarantee (see Q8): exposing `device_id` to Home leaks a MAC-equivalent.
  **Server-side fix required before the UI can treat it as a safe handle.**

### Q4 — Pagination, sorting, time-range, search

`[GAP]` — none. `GET /alerts` accepts only `limit` (default 50, capped 500) and `severity`
([routes.py](../../src/sentrypi/api/routes.py) `alerts`). `GET /devices` accepts nothing. There is **no
`offset`/`page`, no `sort`, no `since`/`until`, no text `q`**. doc 08's Pro table (P2) must therefore do
client-side filter/sort over the fetched page, or a new backend prompt is required.

### Q5 — Summary / overall-status endpoint

`[PARTIAL]`. Two partial endpoints:
- `GET /alerts/summary` → `{last_24h, last_7d, pending_translation}` (counts by severity).
- `GET /status` ([context.py:439](../../src/sentrypi/context.py)) → a broad object: `env, hal, topology,
  schema_version, cache, llm, rules, bridge, hal_capabilities, devices, alerts, anomaly, health, feeds,
  cve, geoip, counts, audit`.

There is **no single "is everything OK" boolean or combined state**. Doc 08's Home status hero must be
computed client-side from these, *or* a small server endpoint added so the status text stays server-side
and Layman-safe (recommended — the hero copy is a privacy surface).

### Q6 — Live feed mechanism

`[CONTRADICTION with the Socket.IO plan / MET for SSE]`. The shipped feed is **Server-Sent Events**, not
Socket.IO ([events.py:1-20](../../src/sentrypi/api/events.py) explains why: offline, one-directional, worker-agnostic).
- Endpoint: `GET /api/v1/events/stream`, `text/event-stream`. `GET /api/v1/events/recent?limit=` for backfill.
- Events: `hello, alert.new, alert.translated, device.updated, metrics.tick, system.status, bridge.active,
  bridge.rolled_back, remediation.updated`.
- Interval: **push, with a 15 s heartbeat** (`HEARTBEAT_S`).
- **Reconnect:** the browser `EventSource` auto-reconnects; client also handles `error`/`open`
  ([app.js:175-195](../../src/sentrypi/web/static/app.js)).
- **Cleanup:** the generator unsubscribes every bus listener in a `finally`; client calls `stream.close()`
  on reload and at sign-out ([app.js:732](../../src/sentrypi/web/static/app.js)).
- Socket.IO is still wired (`init_socketio`) but only runs when `SENTRYPI_USE_SOCKETIO=1`.
- SSE is **unauthenticated** (`events.py:44`) — coherent with "read-only, no privileged data beyond a
  filtered `/alerts`", but note the SSE payloads are **not** run through `_filter_for_mode`, so a Layman
  client's live feed can carry `rule_id`/`mitre`/`evidence` that its REST calls would strip
  (`[CONTRADICTION]` — see §3.1).

### Q7 — CSP and packaging of static assets

- **No CSP is set.** There is no `after_request`, no `Content-Security-Policy` header anywhere in the tree
  `[GAP]`. doc 08 §8 relies on "under a same-origin CSP"; there is currently no CSP to be under.
- **Static assets:** Flask serves `web/static/` at the root (`static_url_path=""`, [app.py:84](../../src/sentrypi/app.py)).
  Packaging: `pyproject.toml` includes `web/static/**/*` as package-data, and `deploy/install.sh` `rsync`s
  the whole repo into `/opt/sentrypi` then `pip install -e`. So **new asset types (woff2, svg) will ship**
  as long as they land under `web/static/` — the glob already covers them.

### Q8 — What the Layman filter is, and does it recurse

`[CONTRADICTION]`. `_filter_for_mode` ([routes.py:79](../../src/sentrypi/api/routes.py)) is a **key-name DENY
list** (`PRO_KEYS`, [routes.py:48](../../src/sentrypi/api/routes.py)), **not** an allow list.

- **It recurses** into dicts and lists ✅.
- **It does NOT touch error bodies** — `_error()` ([routes.py:63](../../src/sentrypi/api/routes.py)) bypasses
  filtering entirely. (No technical ids are in error bodies today, but this is unguarded.)
- **It is hardcoded per-endpoint** — only the 6 endpoints in Q1 call it. `/status`, `/diagnostics`,
  `/remediation/history` and the SSE stream are **not** filtered.
- **It leaks network identifiers.** `PRO_KEYS` contains `rule_id`, `mitre`, `evidence`, `device_id`,
  `src_ip`, `dest_ip`, … but **not `mac`, `ip`, `vendor`, `hostname`, `model`, `services`**. Executed proof:

  ```
  LAYMAN device keys: ['device_class','device_id','display_name','first_seen','fragile','grace',
                       'hostname','ip','labels','last_seen','mac','model','notes','recent',
                       'services','trust','vendor']
  LAYMAN alert  keys: ['acknowledged','alert_id','device_name','severity','title','translation']
  ```

  So in Home mode a device payload **still carries its MAC and IP** — the opposite of README's
  "strips … raw addresses" and doc 08 §3.3's data policy. `[CONTRADICTION — real privacy gap]`
- Conversely, `device_id` is stripped from **alerts** in Layman (only device endpoints pass
  `_DEVICE_KEYS`). So a Home alert card has no handle to open its device `[GAP]`.
- Two more unfiltered leaks: `/diagnostics` returns `rules.inert` keyed by **rule id**
  ([rules/engine.py:151](../../src/sentrypi/services/rules/engine.py)), and `/remediation/history` returns audit
  rows whose `target` is a **MAC/IP** (rendered in Home's "Activity log" → "Target" column).

**Net:** the Layman guarantee holds only for the *alert* payload, and only for rule/MITRE/evidence keys.
It does **not** yet hold for device MAC/IP/vendor, diagnostics, or the audit log. §3.1 lists the fixes.

### Q9 — Existing browser-test tooling

`[GAP]`. No Playwright, Selenium, Vitest or axe-core anywhere; `pyproject.toml` `[dev]` extras are pytest,
pytest-cov, fakeredis, freezegun, ruff, mypy. Existing tests assert on **JSON** via the Flask test client
([tests/integration/test_api.py](../../tests/integration/test_api.py)); they do **not** depend on DOM ids
or class names. Consequence: doc 08's `UI-P02` "Layman contract test over every GET endpoint" can be added
as a plain pytest test with no new dependency `[MET for feasibility]`; automated e2e/a11y needs a new
dependency (a decision).

### Q10 — Where the active mode lives

`[MET]`. **Server-side, per user, in the settings store** — `settings_repo` key `mode:{user_id}`,
default `"layman"` ([auth.py:280 `_mode_for`](../../src/sentrypi/api/auth.py), [auth.py:409 `set_mode`](../../src/sentrypi/api/auth.py)).
The session object carries `mode` and `/auth/login` returns `session.to_dict()`. The client:
`applyMode(result.session.mode)` on login/refresh, and stores **only the token** in `localStorage`
([app.js:111,144,736-787](../../src/sentrypi/web/static/app.js)). On 401 it signs out and closes the stream
(`[app.js:731-732](../../src/sentrypi/web/static/app.js)`). Mode **persists** across refresh and logout, and
there is a mutation to change it: `POST /api/v1/settings/mode`. doc 08's "single source of truth = the
server session" is already how it works.

### Q11 — Roles

`[GAP] — single account, no roles`. `GET /health` returns `single_user: true`; `AuthService.bootstrap`
creates exactly one `admin` account (AS-03). **Any** authenticated session may switch mode
(`set_mode` has no role check). So doc 08's "authorized to switch to Pro" today means "is signed in" —
a confirmation dialog is the only sensible control (matches doc 08's recommendation). No multi-user work
is implied unless FYP-2 asks for it.

### Q12 — Remediation actions, payloads, rollback, audit chain

`[MET, with one caveat]`.
- Action types ([remediation/service.py:36](../../src/sentrypi/services/remediation/service.py)): `block_mac, block_ip,
  rate_limit, dns_block, unblock`. **Caveat:** `dns_block` is *listed as supported* and validated as a domain
  ([service.py:272](../../src/sentrypi/services/remediation/service.py)), although doc 07 `DEC-10` says DNS-block is
  deferred — verify it is not merely present-but-inert, and gate it in the UI accordingly.
- `POST /remediation/request` body `{action, target, device_id?, alert_id?, params?}` → **201**
  `{action_id, confirm_token, expires_in_s, action, target, warning}` (token shown once).
- `POST /remediation/confirm` body `{action_id, confirm_token}` → applies; **409** on stale/required.
- `POST /remediation/rollback` body `{action_id}`.
- Audit: `GET /remediation/history?limit=` (append-only rows) and `GET /remediation/audit-verify`
  → `{ok, first_bad_row, entries}` (hash-chain verification). `describe_availability` reports
  `requires_confirmation: true`, `auto_remediation: false`.
- Everything in this area is **not mode-filtered**, so audit `target` (MAC/IP) is visible in Home (see Q8).

---

## 3. Findings doc 08 could not know (added by this audit)

### 3.1 Privacy / Layman gaps — fix server-side before the UI relies on them

1. **Device MAC/IP/vendor leak in Layman mode** (`PRO_KEYS` lacks them). Fix: add `mac, ip, vendor,
   hostname, model, services, notes, labels, fragile_reason` to `PRO_KEYS` — but then `ip`/`vendor` also
   vanish where Pro needs them, so prefer converting `_filter_for_mode` to an **allow list** per payload
   type. Either way it is a backend change with a test.
2. **`device_id` is a reversible pseudonym of the MAC** (Q3). Fix: key it with a per-install secret
   (HMAC) so the handle is not MAC-derivable, or accept the risk explicitly. This is the single highest
   privacy item.
3. **Unfiltered surfaces:** `/diagnostics` (rule ids), `/remediation/history` (MAC/IP), and the **SSE
   stream** (rule/mitre/evidence in `alert.new`). Each needs the same filtering as its REST sibling.
4. **Alerts lose `device_id` in Layman**, so Home cannot link an alert to its device. Add a documented
   "routing handle" for alerts too (as `_DEVICE_KEYS` already does for devices).
5. **Error bodies are never filtered.** Low risk today; guard anyway.

### 3.2 Other structural facts

- **No `PUT/PATCH/DELETE` at all** → no rename, no category override, no alert "resolve", no settings write
  except `settings/mode` and `settings/llm`. Several doc 08 Home/Pro features need a new endpoint.
- **No URL routing**: the client is tab-based (`data-tab`, [index.html:69-72](../../src/sentrypi/web/static/index.html));
  no `location.hash`/`hashchange`. Doc 08 §3.1's hash routes and "back button works" are a new build, and
  the earlier "drawer 404 from a stripped handle" bug lives in this area.
- **No CSP**, no `after_request` — doc 08 §8 assumes one exists.
- **Static bundle is 3 files** (~49 KB) with no build step; fonts/SVG would be new static files (they ship
  via the existing package-data glob).

---

## 4. doc 08 gap register — updated

| ID | doc 08 question | Answer now |
|---|---|---|
| G-1 | Style-guide pictures | still not received (unchanged) |
| G-2 | Endpoint/field names, auth | **answered** — Q1/Q2/Q3 |
| G-3 | Alert lifecycle | **`acknowledged` only**; no resolved/expected → backend change needed |
| G-4 | Rename / category override | **absent** (no PATCH) → backend change needed |
| G-5 | Severity & trust enums | **answered** — 5 severities, 5 trust states, 11 classes |
| G-6 | Is `device_id` opaque? | **No — unsalted MAC hash.** Server-side fix recommended (highest privacy item) |
| G-7 | Pagination/sort/search | **none** — client-side over `limit`, or new endpoint |
| G-8 | Live-update mechanism/cleanup | **SSE**, 15 s heartbeat, auto-reconnect, unsubscribes cleanly |
| G-9 | Overall-status endpoint | **no single one** — `/status` + `/alerts/summary`, or add one (recommended) |
| G-10 | CSP + asset packaging | **no CSP**; assets ship via `web/static/**/*` glob ✅ |
| G-11 | Existing browser tooling | **none**; JSON-level tests only |
| G-12 | Deployment topology (OQ-01) | still open (supervisor decision) |
| G-13 | Single account vs roles | **single account, no roles** — mode switch = "is signed in" |
| G-14 | Recovery-key copy button | open product decision |
| G-15 | Nothing committed | **still true — the blocking prerequisite** |

---

## 5. What this unblocks, and what is still blocked

**Unblocked now:** `UI-P01` (design-system foundation) needs no endpoint knowledge and can proceed —
its safety net (`334 passed, 4 skipped`) is green. `UI-P02`'s mode rules can be written, and its
"Layman contract test over every GET endpoint" is feasible as plain pytest — and §3.1 gives it five
concrete things to assert that the current build would **fail**, which is exactly the regression net
doc 08 wants.

**Still blocked / needs a decision before the affected prompt:**
- the **baseline commit** (prerequisite for any UI branch);
- the **frontend-stack Δ** from `docs/history/planning/STATUS.md` §6.2 — port to Next.js or formally waive the report's mandate;
- **`device_id` opacity** and the Layman allow-list (backend change, §3.1);
- an **alert lifecycle** if Home is to answer "has it been dealt with?";
- **device rename/override** if Home cards are to be user-named;
- whether to add an **e2e/a11y test dependency** (doc 08 `UI-P11`).

## 6. Cannot be verified on this machine

- Input legitimately trusts `[REPORT]` for anything visual: this audit reads **code**, not pixels. No
  browser was driven here; doc 08's screenshots and contrast ratios remain the user's to supply.
- `pip install .` (non-editable) packaging of new assets was reasoned from `pyproject.toml`, not executed.
- The four platform-gated skips (netns lab, AF_UNIX/SO_PEERCRED) are unrelated to the UI and remain skipped.
