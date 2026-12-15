# UI-P01 completion report — Neural Midnight design-system foundation

## 1. Findings from inspection (§6.1), and discrepancies with the progress report

- **Layout before this phase:** `src/sentrypi/web/static/` held exactly three files —
  `index.html` (7.5 KB), `styles.css` (11.8 KB, single stylesheet at `/styles.css`) and
  `app.js` (30 KB). No build step, no `node_modules`.
- **Styles were one flat file** with hard-coded hex (`#0d1117`, `#58a6ff`, …), a light theme
  block (`[data-theme="light"]`) that was never activated, and inline `style` attributes in a
  few places. No design tokens.
- **Mode attribute:** `applyMode()` already sets `document.body.dataset.mode = mode`, with the
  values `"layman"` / `"pro"` — **not** the `"home"` the prompt assumed. To avoid touching the
  client's mode logic, the tokens accept `home` **and** `layman` for Home density.
- **Content Security Policy: there is none.** No `after_request`, no `Content-Security-Policy`
  header anywhere. The prompt assumed a CSP to work within; there is none to weaken (and none
  was added).
- **Static serving / packaging:** Flask serves `web/static` at the root
  (`static_url_path=""`). `pyproject.toml` ships it via package-data `web/static/**/*` (already
  covers `.css`/`.svg`/`.woff2`), and `deploy/install.sh` rsyncs the tree then `pip install -e`.
  No packaging change was needed.
- **Tests:** all existing tests drive the JSON API via the Flask test client and **none depend
  on DOM ids or class names** — so the re-skin could not silently break them. There is no
  browser/E2E tooling and no axe.
- **Discrepancy with the progress report:** the report said Layman mode strips "rule IDs, MITRE,
  MAC/IP". Live observation contradicts the MAC/IP half (see §5). That is pre-existing backend
  behaviour and **out of scope** for this appearance-only phase (tracked in `docs/ui/AUDIT.md`).

## 2. Files created / modified / deleted

**Created**
- `src/sentrypi/web/static/css/tokens.css`
- `src/sentrypi/web/static/css/base.css`
- `src/sentrypi/web/static/css/components.css`
- `src/sentrypi/web/static/icons.svg` (34 symbols)
- `tests/integration/test_static_assets.py`
- `docs/ui/styleguide.html`
- `docs/ui/DESIGN_SYSTEM.md`
- `docs/ui/contrast-report.md`
- `docs/ui/UI-P01-completion-report.md` (this file)

**Modified**
- `src/sentrypi/web/static/index.html` — three stylesheet links (was one), sprite icons for the
  brand mark, tab bar and drawer close, emoji favicon replaced with an inline SVG shield.
- `src/sentrypi/web/static/app.js` — severity map now names sprite icons instead of emoji glyphs;
  a small `icon()` helper (SVG-namespaced); sparkline stroke token renamed to `--accent-cyan`;
  the toast no longer prints a glyph. **No API, auth, mode-logic or remediation change.**

**Deleted**
- `src/sentrypi/web/static/styles.css` — its rules were migrated into `components.css`; verified
  there are no remaining references.

**Not touched:** any file under `src/sentrypi/api/`, `services/`, `storage/`, `hal/`, `deploy/`
(beyond none), `settings.py`, `app.py`. CSP, routes, response shapes, `applyMode()` logic all
unchanged.

## 3. Baseline and final test results (exact counts)

| Stage | Command | Result |
|---|---|---|
| Baseline (before edits) | `.venv/Scripts/python.exe -m pytest -q` | **334 passed, 4 skipped** in 54.72 s |
| New file alone | `… -m pytest -q tests/integration/test_static_assets.py` | **22 passed** in 5.88 s |
| Final (whole suite) | `.venv/Scripts/python.exe -m pytest -q` | **356 passed, 4 skipped** in 63.17 s |
| CLI smoke | `PYTHONPATH=src … -m sentrypi.app --help` | usage printed, exit 0 |

356 = 334 baseline + 22 new; **no existing test modified, deleted or skipped.** The 4 skips are
the unchanged Windows/platform-gated ones (netns, AF_UNIX, SO_PEERCRED).

## 4. Measured results

- **Stylesheet requests: 3**, in the required order (`tokens` → `base` → `components`), all
  same-origin, confirmed from the live `document.styleSheets`.
- **CSS size: 24.7 KB uncompressed total** (tokens 5,956 B · base 2,734 B · components 16,001 B);
  sprite 6,613 B. Budget was ≤ 80 KB CSS — met with large headroom.
- **Hex outside `tokens.css`: none** (grep over `base.css`, `components.css`, `index.html`,
  `app.js` — output: `none`). `rgba()` also confined to `tokens.css`.
- **External origins: none.** Live browser `performance.getEntriesByType('resource')` filtered to
  non-origin names returned `[]`; grep over the CSS/HTML returns `none`.
- **Forbidden effects: none** (`backdrop-filter`, `filter: blur`, `infinite`) — grep `none`.
- **Contrast (WCAG 2.x, computed from tokens):** 34 pairs measured; **33 pass**, 1 intentional
  exception — `--border-subtle` on panel (1.35:1), which is used only for decorative dividers,
  never as a control boundary (controls use `--border-control` at 3.74:1/3.38:1). Full table in
  [contrast-report.md](../../ui/contrast-report.md); **no text pair is below target.**
- **Icons:** 100/100 rendered severity icons measured with non-zero boxes in the live page.
- **Density switch:** `body[data-mode="pro"]` → 14 px body, `--target-min: 32px`; Home → 16 px,
  44 px. Toggle state stayed in sync (`active = "Professional"`).

## 5. Verification performed vs not performed

**Performed (real evidence)**
- Full suite (356/4) and the new 22 tests.
- Live server on `http://127.0.0.1:5057` (mock HAL, `bulb_exfil`): every referenced asset returns
  200 with the right content type (`text/css`, `image/svg+xml`, `text/javascript`).
- Browser walkthrough: login → dashboard, **zero console messages/errors**, modal and drawer
  `display: none` on load, 3 stylesheets, no external resource requests.
- Home↔Pro toggle: `data-mode` and density both switch; no console errors.
- Responsive: **no horizontal scroll at 1440, 390 and 320 px**; header and tabs wrap; no element
  wider than the viewport at 390 px.
- Guards: no hex outside tokens, no external URLs, no forbidden effects, `--help` works.

**Not performed (and why)**
- **Font files were not installed.** No network in this environment, and fabricating font files is
  forbidden. Consequently there is **no `@font-face`** — the page uses the system fallback stack
  and makes **zero font requests**. The exact files to place and the `@font-face` block are in
  [DESIGN_SYSTEM.md](../../ui/DESIGN_SYSTEM.md). Acceptance criterion 4 is therefore **partly unmet**:
  "zero external requests" holds; "at most four self-hosted font files" is pending the files.
- **Before/after screenshot files were not written to `docs/ui/after/`.** The browser tool captured
  screenshots (login, dashboard, 390 px) but returned no file path, so no PNG could be saved into
  the repo. `docs/ui/after/` was removed rather than left empty and misleading. **Before-shots were
  impossible anyway: there is no baseline commit**, so the pre-change UI cannot be reconstructed
  from git.
- **`prefers-reduced-motion` emulation** was not exercised (no tool for it); the media query is
  present and asserted by a test, but a visual reduced-motion pass was not run.
- **Screen reader** pass not run.
- **Packaging install test** (`pip install .` into a temp venv) not run; the packaging test asserts
  the package-data glob covers the new types and that the files exist. Reported, not faked.

## 6. Deviations from the prompt

1. **Density attribute.** The prompt specified `data-mode="home"|"pro"`. The app writes `"layman"`.
   Rather than change `applyMode()` (a behaviour file), the tokens target
   `[data-mode="layman"]` as Home **and** accept `"home"`. Zero client-mode change.
2. **Icons are original geometry**, not Lucide/Tabler. The prompt suggested an open-licence set;
   the 34 symbols were authored here, so no third-party icon licence applies (documented in
   `DESIGN_SYSTEM.md`). If you prefer a specific set, say so and I will swap them.
3. **`components.css` retains the `[data-theme="light"]`-era rule set minus the light block.** The
   never-activated light theme was dropped (it had no toggle). Noted, not restored.
4. **Token values are exactly as specified**, with extra palette tokens (`--scrim`, map glows,
   `--sev-critical-text`) added so no component needs a literal — permitted by §6.5/§6.7.

## 7. Risks and follow-ups for UI-P02

- **Keep these hooks:** `.mode-toggle button[data-mode]`, `#modal`/`#drawer`+`[hidden]`,
  `.sev-*`, `.glyph` (now contains an `<svg>`), `.trust.*`, `#device-grid`. UI-P02's hash routing
  and mode-switch rules must preserve them or update the tests.
- **Font install is the one open acceptance item** — place the woff2 files, add the `@font-face`
  block, re-run the suite (the asset test will then also confirm no 404).
- **The Layman MAC/IP leak is still visible in Home** (alert device names show MACs like
  `AA:BB:CC:DD:EE:02`, and the map labels use MACs). This is a **backend** privacy gap recorded in
  `docs/ui/AUDIT.md` §3.1; it should be fixed server-side before UI-P02 builds Home's data policy,
  otherwise the new Home screens will faithfully render a leak.
- **No CSP exists.** UI-P02/DESIGN_SYSTEM rely on "under a same-origin CSP"; one should be added
  deliberately (with tests) rather than as a side effect of a UI change.
- **Binary screenshots need a save path** — decide where `docs/ui/after/` PNGs should come from
  (manual capture is fine) so the quality checklist can be attached as evidence.

## 8. Git state

No commit was made (per the prompt). `git log --oneline` = `d09060c Initial commit` (LICENSE only);
`git status --short` lists the entire tree as untracked — **there was no baseline commit**, so
`git diff --stat` shows nothing for these changes. The prompt's precondition ("a baseline commit
exists") was not met when this work started; the change is therefore **not reviewable as a diff**
until that baseline is committed. Files to stage for review: the 4 static assets changed/added
under `src/sentrypi/web/static/`, `tests/integration/test_static_assets.py`, and the 4 docs under
`docs/ui/`.
