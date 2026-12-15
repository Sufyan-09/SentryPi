# SentryPi — UI work handoff report (UI-P00 audit + UI-P01 design system)

**Prepared for:** external review (e.g. Claude).
**Repo:** `Documents/GitHub/SentryPi`
**Date:** 2026-10-10
**Scope of this report:** the two UI tasks completed in this session — the UI-P00 code audit and
the UI-P01 "Neural Midnight" design-system foundation — what changed, how it was verified, what
was not done, and what is open.

---

## 1. How to read this

- Facts are labelled: **[MEASURED]** = a command was run and the output is quoted · **[LIVE]** =
  observed in a real browser against the running app · **[PENDING]** = not done, with the reason.
- Nothing here is asserted from memory of a plan. Where a claim could not be checked in this
  environment it says so instead of claiming a pass.
- The two artifacts this report summarises are on disk and can be read directly:
  `docs/ui/AUDIT.md` (the audit) and `docs/ui/UI-P01-completion-report.md` (the build report).

---

## 2. Project context

**SentryPi** is a Raspberry Pi 5 home-network security appliance (FYP project). It sits between a
modem and a router, discovers devices, detects misbehaviour with 21 static rules plus a per-device
Isolation-Forest baseline, translates alerts into plain English, and offers two-phase, audited
remediation (request → confirm → apply → rollback).

- **Backend:** Python 3.11+ / Flask, SQLite(WAL), REST under `/api/v1`, Server-Sent Events for live
  updates. ~11,000 lines across ~62 files.
- **Frontend:** a **dependency-free** vanilla JS dashboard served straight from Flask — no Node,
  no build step, deliberately offline-first (NFR-01).
- **Test baseline:** **334 passed, 4 skipped** (the 4 are Windows platform-gated: netns lab,
  AF_UNIX, `SO_PEERCRED`).

**Repository state (important):** the repo has **exactly one commit** (`d09060c Initial commit`,
LICENSE only). **Everything else is untracked.** There is no baseline commit, so no change in this
report is reviewable as a git diff. This is called out again in §10.

---

## 3. What was built in this session

Two deliverables, in order:

1. **UI-P00 — a grounding audit** of the existing dashboard and API (`docs/ui/AUDIT.md`). This was
   the required first step of the UI plan, because the plan was written without access to the code
   and labelled most UI assumptions as unverified. The audit answers 12 specific questions from the
   code with file:line evidence, and surfaces problems the plan could not know about.
2. **UI-P01 — the "Neural Midnight" design-system foundation** (appearance-only re-skin). It
   introduces shared design tokens, self-hostable fonts, a component layer, an icon sprite, a living
   style guide and a contrast report — **without changing any behaviour, API or route.**

---

## 4. UI-P00 audit — the findings that matter

Full detail in `docs/ui/AUDIT.md`. Headlines (all **[MEASURED]** from the code):

| # | Finding | Detail |
|---|---|---|
| 1 | **43 HTTP handlers**, but only **`GET` and `POST`** | No `PUT`/`PATCH`/`DELETE` exists anywhere, so device rename, category override and alert "resolve" have no backend |
| 2 | **Five severity levels** | `info · low · medium · high · critical` (the plan assumed four) |
| 3 | **Alert lifecycle is `acknowledged: bool` only** | No resolved/dismissed/expected; only `POST /alerts/<id>/acknowledge` |
| 4 | **`device_id` is not opaque** | `core/ids.py`: `"dev-" + sha256(mac)[:12]` — an unsalted, truncated hash of the MAC, brute-forceable. Deterministic, but MAC-equivalent |
| 5 | **No pagination / sort / time-range / search** | `GET /alerts` takes only `limit` (≤500) and `severity` |
| 6 | **Live feed is Server-Sent Events, not Socket.IO** | `GET /api/v1/events/stream`, 15 s heartbeat, auto-reconnect, clean unsubscribe |
| 7 | **No CSP exists at all** | No `after_request`, no `Content-Security-Policy` header |
| 8 | **Layman mode is a key-name DENY list, and it leaks** | `_filter_for_mode` strips `rule_id/mitre/evidence/device_id` from alerts, but **not `mac, ip, vendor, hostname, services`** on device payloads; `/diagnostics`, `/remediation/history` and the SSE stream are **not filtered at all**. Proven by executing the filter |
| 9 | **Mode is server-side per user** (correct) | Stored as `mode:{user_id}` in the settings table; client syncs via `applyMode()` |
| 10 | **Single account, no roles** | `GET /health` reports `single_user: true`; any session may switch mode |

Findings 4 and 8 are **privacy-relevant and server-side** — they are the highest-priority follow-ups
and are out of scope for the appearance-only UI-P01.

---

## 5. UI-P01 — file-by-file changes

### Created

| Path | What it is | Size |
|---|---|---|
| `src/sentrypi/web/static/css/tokens.css` | Every design token + the density switch | 5,956 B |
| `src/sentrypi/web/static/css/base.css` | Reset, typography, focus ring, `[hidden]` guarantee, utilities, reduced-motion | 2,734 B |
| `src/sentrypi/web/static/css/components.css` | All component styles (migrated from the old `styles.css`, expressed only in tokens) | 16,001 B |
| `src/sentrypi/web/static/icons.svg` | 34-symbol inline-SVG sprite, `stroke="currentColor"` | 6,613 B |
| `tests/integration/test_static_assets.py` | 22 tests guarding the design-system contract | — |
| `docs/ui/styleguide.html` | Standalone living style guide (both densities); opens from the filesystem | — |
| `docs/ui/DESIGN_SYSTEM.md` | Token/component reference, do/don't, font-install steps | — |
| `docs/ui/contrast-report.md` | Measured WCAG ratios for every pair used | — |
| `docs/ui/UI-P01-completion-report.md` | The formal UI-P01 completion report (8-part format) | — |

### Modified

| Path | Change | Risk |
|---|---|---|
| `src/sentrypi/web/static/index.html` | Three stylesheet links (was one `styles.css`); sprite icons for brand mark, tab bar, drawer close; emoji favicon → inline SVG shield | Presentation only |
| `src/sentrypi/web/static/app.js` | `SEVERITY` map now names sprite icons instead of emoji glyphs; added a namespaced `icon()` helper; sparkline stroke token renamed to `--accent-cyan`; toast no longer prints a glyph | Presentation only |

### Deleted

| Path | Reason |
|---|---|
| `src/sentrypi/web/static/styles.css` | Its rules were migrated into `components.css`; no references remain |

### Explicitly NOT touched

`src/sentrypi/api/`, `services/`, `storage/`, `hal/`, `deploy/`, `settings.py`, `app.py`. No API,
route, response shape, auth, session, CSP, mode-logic or remediation behaviour changed.

### Design tokens introduced (the contract)

Surfaces `--bg-void #080D19` · `--bg-navy #0D1524` · `--bg-panel #101A2B` · `--bg-elevated #172338`.
Text `--text-primary #F2F6FF` · `--text-supporting #A6B4C9` · `--text-tertiary #8A98B0`.
Accents `--accent-cyan #48E6E8` (action/focus only) · `--accent-violet #9A82FF` (SentryPi reasoning
only) · `--on-accent #080D19`.
Status `--status-ok #62E6A7` · `--status-warn #FFC66D` · `--status-crit #FF6B81` · `--status-info #A6B4C9`.
Borders `--border-subtle #253249` (decorative only) · `--border-control #66758F` (controls; ≥3:1).
Plus a 4-px spacing scale, radii, one overlay shadow, motion tokens, breakpoints and a z-index scale.
Severity is **colour + a distinct icon shape + a word** — never colour alone.

### Density switch

`body[data-mode]` drives Home vs Pro. The app already writes `data-mode="layman"`; the tokens accept
**both** `"layman"` and `"home"` for Home, so `applyMode()` was **not** changed.

---

## 6. Verification evidence

### Tests [MEASURED]

```text
# before any edit
.venv/Scripts/python.exe -m pytest -q                →  334 passed, 4 skipped in 54.72s

# the new file alone
.venv/Scripts/python.exe -m pytest -q tests/integration/test_static_assets.py
                                                     →  22 passed in 5.88s

# after all edits
.venv/Scripts/python.exe -m pytest -q                →  356 passed, 4 skipped in 63.17s
```

356 = 334 baseline + 22 new. **No existing test was modified, skipped or deleted.**

### Static guards [MEASURED]

```text
hex outside tokens.css (base/components/html/js)      →  none
external URLs in css/html                             →  none
backdrop-filter | filter: blur | infinite             →  none
python -m sentrypi.app --help                         →  usage printed, exit 0
```

### Live browser [LIVE] — server on http://127.0.0.1:5057

- All referenced assets return **200** with correct types (`text/css`, `image/svg+xml`,
  `text/javascript`).
- **Exactly 3 same-origin stylesheets** in the required order.
- **Zero console messages/errors**; modal and drawer are `display:none` on load.
- **No external resource requests** (`performance.getEntriesByType('resource')` filtered to
  non-origin → `[]`).
- **100/100** severity icons render with non-zero boxes.
- Home↔Pro toggle switches `data-mode` and density (16 px/44 px ↔ 14 px/32 px); toggle stays synced.
- **No horizontal scroll at 1440, 390 or 320 px.**

### Contrast [MEASURED]

34 foreground/background pairs computed from the tokens with the WCAG 2.x formula: **33 pass**, 1
intentional exception (`--border-subtle` on panel, 1.35:1 — used only for decorative dividers, never
a control boundary; controls use `--border-control` at 3.74:1 / 3.38:1). No text pair is below target.

---

## 7. Deviations from the UI-P01 prompt

1. **Density attribute:** the prompt said `data-mode="home"|"pro"`; the app writes `"layman"`. The
   tokens accept both rather than changing the client's mode logic.
2. **Icons are original geometry**, not a third-party set (the prompt suggested Lucide/Tabler).
   No external icon licence applies; all 34 symbols were authored for this project.
3. **The never-activated light-theme block** (`[data-theme="light"]`) from the old stylesheet was
   dropped; there is no toggle for it.
4. Extra palette tokens (`--scrim`, map glows, `--sev-critical-text`) were added **in tokens.css** so
   no component file needs a literal colour.

---

## 8. Not done, and why [PENDING]

- **Fonts were not installed.** No network in this environment, and fabricating font files is
  forbidden. There is therefore **no `@font-face`** — the page uses the system fallback stack and makes
  **zero font requests**. The four files to place and the exact CSS block are documented in
  `DESIGN_SYSTEM.md`. This is the **one unmet acceptance item**: "zero external requests" holds,
  "self-hosted fonts present" does not.
- **No screenshots were saved into the repo.** The browser tool captured them but returned no file
  path. Before-shots are impossible anyway (no baseline commit).
- **`prefers-reduced-motion`** was not emulated (no tool); the media query exists and is asserted by
  a test.
- **Screen-reader pass** not run.
- **`pip install .` packaging test** not run; a test asserts the package-data glob covers the new
  asset types instead.
- **Not committed.** Per the prompt ("Do not commit"), nothing was staged.

---

## 9. Open items and recommended next steps

| # | Item | Why it matters |
|---|---|---|
| 1 | **Commit a baseline** | The change is not diffable until there is a baseline commit; the prompt's own precondition |
| 2 | **Install the self-hosted fonts** | Closes the one open UI-P01 acceptance item |
| 3 | **Fix the Layman leak server-side** (audit finding 8) | Home currently renders MACs like `AA:BB:CC:DD:EE:02` in alert names; the new Home screens will faithfully render a leak until fixed |
| 4 | **Make `device_id` opaque** (audit finding 4) | It is a brute-forceable MAC hash |
| 5 | **Add a CSP deliberately** | None exists; later UI work assumes one |
| 6 | **Add the missing endpoints** (rename, category override, alert lifecycle) | Home features depend on them |

---

## 10. Reproducing / reviewing

```bash
# tests
.venv/Scripts/python.exe -m pytest -q                      # 356 passed, 4 skipped
.venv/Scripts/python.exe -m pytest -q tests/integration/test_static_assets.py

# run the appliance and look at it
PYTHONPATH=src .venv/Scripts/python.exe -m sentrypi.app \
    --scenario bulb_exfil --password 'Your-First-Password!' --port 5000
# open http://127.0.0.1:5000  (login admin; first-run forces a password change)

# the style guide alone (no server needed)
# open docs/ui/styleguide.html in a browser
```

**Reviewer note:** because everything is untracked, use `git status --short` to see the files and
read the changed assets directly: `src/sentrypi/web/static/{index.html,app.js,css/*,icons.svg}`.

### Files to review, in priority order

1. `docs/ui/UI-P01-completion-report.md` — the formal completion report.
2. `docs/ui/AUDIT.md` — the audit with file:line evidence.
3. `src/sentrypi/web/static/css/tokens.css` — the token contract.
4. `src/sentrypi/web/static/css/components.css` — the component layer.
5. `src/sentrypi/web/static/app.js` and `index.html` — the two modified client files.
6. `tests/integration/test_static_assets.py` — the safety net.
7. `docs/ui/DESIGN_SYSTEM.md`, `docs/ui/contrast-report.md`, `docs/ui/styleguide.html`.

---

## 11. Honest summary

The re-skin is complete, green (**356 passed, 4 skipped**), and verified live in a browser: it looks
like the intended product, adds no external dependency or request, changes no behaviour, and is
guarded by 22 new tests plus measured contrast. Two things stop it being "done" in the strict sense —
the **fonts are not installed** (documented, pending files), and **nothing is committed**, so the
change is not yet reviewable as a diff. The audit also surfaced two **server-side privacy** problems
(device MAC/IP leaking into Home mode, and a reversible `device_id`) that this appearance-only phase
was not allowed to fix and that should be addressed before the next UI phase builds on top.
