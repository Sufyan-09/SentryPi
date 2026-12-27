# SentryPi design system: Graphite and Brass

The visual contract for the landing page and the console. Every colour lives in `tokens.css`;
**no other stylesheet may contain a literal colour** (a test enforces this).

| File (under `src/sentrypi/web/static/`) | Role |
|---|---|
| `css/tokens.css` | every token, the font faces and the density switch |
| `css/base.css` | reset, type, focus, `[hidden]`, utilities, reduced motion |
| `css/components.css` | the console |
| `css/landing.css` | the landing page |
| `dial.js` | the 24-hour dial on the Overview |
| `landing/landing.mjs`, `landing/scene.mjs` | landing page scroll and its 3D scene |
| `icons.svg` | the icon sprite |

See also [styleguide.html](styleguide.html) (open it from the filesystem) and the
[contrast report](contrast-report.md).

## Principles

1. **Brass belongs to the owner.** It marks what you can act on, where you are, and the present
   moment. It is never an alert colour, and alert colours are never decoration.
2. **One thing at a time.** The console opens one alert in full, the most pressing, and lists the
   rest as single lines. Depth sits behind a click: the drawer, *Show more*, the SOC sub-views.
3. **Lines before boxes.** Rows are separated by space and a hairline. A panel surface is kept for
   the one thing that needs attention.
4. **Never colour alone.** Each severity has an icon shape and a word as well.
5. **Honest motion.** Only `opacity`, `transform` and clip paths move, and
   `prefers-reduced-motion: reduce` turns motion off. Nothing in the console loops.
6. **Offline by construction.** Fonts and libraries are vendored. No CDN and no external request.

## Pages

| Path | Shows |
|---|---|
| `/` | the landing page, or a redirect to `/console` when the browser has a session cookie |
| `/welcome` | the landing page, signed in or not |
| `/console` | sign-in, then the console |

## Colour

| Job | Token | Value |
|---|---|---|
| Page | `--bg-void` | `#14161A` |
| Inputs, code, wells | `--bg-rail` | `#191C20` |
| Panels | `--bg-panel` | `#1E2127` |
| Drawer, dialogs | `--bg-elevated` | `#262A31` |
| Dividers (decorative) | `--border-subtle` | `#2C3038` |
| Control edges | `--border-control` | `#737986` |
| Text | `--text-primary` | `#E8E4DC` |
| Supporting text | `--text-supporting` | `#B8B2A6` |
| Captions | `--text-tertiary` | `#8F8A80` |
| Action, focus, now | `--accent-brass` | `#C2A15A` |
| Critical (marks, fills) | `--status-crit` | `#C4553B` |
| Critical (small text) | `--status-crit-text` | `#E58E76` |
| Warning | `--status-warn` | `#D9913A` |
| Healthy | `--status-ok` | `#6F9A7A` |

`#C4553B` is too dark for small text on graphite, so critical *text* uses its lighter step.
Text on a brass button is `--on-accent`. After changing a colour run
`python scripts/contrast_report.py`.

### Severity

| Level | Token | Icon |
|---|---|---|
| info | `--status-info` | `alert-info` (circle) |
| low | `--text-supporting` | `alert-low` (dot) |
| medium | `--status-warn` | `alert-medium` (triangle) |
| high | `--status-warn` | `alert-high` (diamond) |
| critical | `--status-crit` | `alert-critical` (octagon) |

## Type

Archivo (variable, slightly widened for headings through `--stretch-display`) for everything
people read, and IBM Plex Mono for addresses, rule IDs and times. Both are under the SIL Open Font
License; the licence texts ship next to the files in `fonts/`.

## Density

The client sets `data-mode` on `<body>` (`layman` for Home, `pro` for Professional). That one
attribute drives body size and target size: 44 px in Home, 36 px in Professional.

## The dial

One day as a clock face: midnight at the top, one mark per alert at the hour it happened, the
brass hand at the present time. The mark's length and colour show severity. Marks can be picked
with a pointer; the same alerts are listed beside the dial, which is the keyboard and
screen-reader route.

## The landing page

One pinned stage. The scroll takes a drawing of the appliance apart in layers, each layer standing
for one job (watch, learn, explain, ask), and closes it again. Lenis smooths the scroll, and one
animation loop drives everything. With reduced motion there is no smoothing or easing. Without
WebGL a still image stands in. The case shown is an illustration, not a product photo, and the
console screenshots (`landing/console-*.webp`) are the real console with simulated data: retake
them when the console changes.

## Third-party files

| File | Version | Licence |
|---|---|---|
| `vendor/three.module.min.mjs` | three.js 0.170.0 | MIT (`vendor/three-LICENSE.txt`) |
| `vendor/lenis.mjs` | Lenis 1.3.32 | MIT (`vendor/lenis-LICENSE.txt`) |
| `fonts/Archivo-var.woff2` | | OFL (`fonts/Archivo-OFL.txt`) |
| `fonts/IBMPlexMono-*.woff2` | | OFL (`fonts/IBMPlexMono-OFL.txt`) |

Only the landing page loads three.js and Lenis; the console does not. The icons were drawn for
this project.

## Adding a component

1. Add a new colour or space as a token in `tokens.css`.
2. Style it in `components.css` with `var(...)` only.
3. If it needs an icon, add a `<symbol>` to `icons.svg`.
4. Run `pytest -q tests/integration/test_static_assets.py`.
