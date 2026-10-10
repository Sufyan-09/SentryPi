# SentryPi design system (Neural Midnight)

The visual contract introduced by UI-P01. Every screen draws from these tokens and
components. **No other file may contain a literal colour.**

Files:

| File | Role |
|---|---|
| `src/sentrypi/web/static/css/tokens.css` | every token + the density switch |
| `src/sentrypi/web/static/css/base.css` | reset, type, focus, `[hidden]`, utilities, `reduced-motion` |
| `src/sentrypi/web/static/css/components.css` | all component styles |
| `src/sentrypi/web/static/icons.svg` | the inline-SVG sprite (34 symbols) |
| `docs/ui/styleguide.html` | living reference (open from the filesystem) |
| `docs/ui/contrast-report.md` | measured WCAG ratios |

## Principles

1. **Surfaces, not glow.** Depth comes from three navy steps (`--bg-void` → `--bg-panel` →
   `--bg-elevated`) plus 1 px borders. Shadows appear on overlays only. No neon, no blur.
2. **Colour is a vocabulary, and never the only signal.** Cyan means "you can act or focus
   here". Violet is SentryPi's own reasoning. Green/amber/coral are status. Every status also
   carries an icon and a word.
3. **One density switch.** A single attribute on `<body>` (`data-mode`) drives Home vs Pro
   spacing and target sizes. Components are written once.
4. **Honest motion.** Only `opacity`, `transform`, colour. Fully suppressed under
   `prefers-reduced-motion: reduce`.
5. **Offline by construction.** No CDN, no `@import`, no external font or icon request.

## Density switch

The client sets `document.body.dataset.mode` inside `applyMode()`. The app's existing value is
`layman` (Home) / `pro`; `home` is accepted as an alias. Both are wired:

```css
body[data-mode="home"], body[data-mode="layman"] { --density-body: 1rem;    --target-min: 44px; }
body[data-mode="pro"]                            { --density-body: 0.875rem; --target-min: 32px; }
```

Read `var(--density-body, 1rem)` and `var(--target-min, 32px)` in component rules so a page
rendered before login (no `data-mode` yet) still gets sane values.

## Tokens (source of truth: `tokens.css`)

**Surfaces** `--bg-void #080D19` · `--bg-navy #0D1524` · `--bg-panel #101A2B` · `--bg-elevated #172338`
**Text** `--text-primary #F2F6FF` · `--text-supporting #A6B4C9` · `--text-tertiary #8A98B0`
**Accents** `--accent-cyan #48E6E8` (actions, links, focus only) · `--accent-violet #9A82FF` (SentryPi reasoning only) · `--on-accent #080D19`
**Status** `--status-ok #62E6A7` · `--status-warn #FFC66D` · `--status-crit #FF6B81` · `--status-info #A6B4C9`
**Borders** `--border-subtle #253249` (decorative only) · `--border-control #66758F` (inputs/buttons)
**Spacing** `--space-1…16` = 4/8/12/16/24/32/48/64
**Radius** control 6 · card 10 · overlay 16 · pill 999
**Elevation** `--shadow-overlay` (overlays only)
**Motion** `--motion-fast` 120ms · `--motion-base` 200ms · `--motion-exit` 140ms · `--ease-out`
**Layout** breakpoints 480/768/1024/1440 · z-index sticky 10 / drawer 30 / modal 40 / toast 50
**Type** `--font-display` Space Grotesk · `--font-body` Inter · `--font-mono` IBM Plex Mono

Backward-compatible aliases (`--bg`, `--fg`, `--accent`, `--sev-*`, …) resolve to the tokens so
legacy rules and the client's inline SVG keep working.

### Severity mapping

| Level | Token | Icon | Label |
|---|---|---|---|
| info | `--status-info` | `alert-info` (circle) | Info |
| low | `--accent-cyan` | `alert-low` (dot) | Low |
| medium | `--status-warn` | `alert-medium` (triangle) | Medium |
| high | `--status-warn` (6 px bar) | `alert-high` (diamond) | High |
| critical | `--status-crit` (6 px bar + tint) | `alert-critical` (octagon) | Critical |
| healthy | `--status-ok` | `shield-check` | OK |

High and Critical differ by **icon shape and weight**, not only colour, per the plan.

## Icons

`icons.svg` is a sprite of `<symbol>`s drawn in `stroke="currentColor"`. Use them as:

```html
<svg class="icon" aria-hidden="true"><use href="/icons.svg#alert-medium"/></svg>
```

- `.icon` sizes in text flow (1em) and inherits the surrounding colour; the `.shield .icon`
  and `.empty-state .icon` rules override the size where needed.
- Decorative icons are always `aria-hidden="true"`. An icon that carries meaning needs adjacent
  text or an accessible name (this is why severity shows icon **and** word).
- **Licensing:** the 34 symbols are original geometry authored for this project and covered by
  the repository's MIT licence. No third-party icon licence applies. (The plan suggested an
  open-licence set such as Lucide/Tabler; none was copied, so no attribution is required.)

## Components

| Class | Notes |
|---|---|
| `.card` / `.card-head` | panel surface, 1 px subtle border, radius 10 |
| `button` / `.primary` / `.danger` / `.destructive-outline` / `.ghost` | min-height `--target-min`; loading via `aria-busy` + `disabled` |
| `.pill` `.ok` `.warn` `.bad` | compact status chips (vitals, stream state) |
| `.badge-*` | tinted severity badge (info/medium/high/critical/ok), tint ≤ 16 % (high 26 %) |
| `.explanation` | violet left rule + `.label` for translated "what happened/why/what to do" |
| `.feed` `.sev-*` | alert list; left border colour + 6 px weight for high/critical |
| `.device-card` `.trust.*` | device grid; trust labels |
| `.table` | sticky header, hover row, `aria-sort` and `aria-selected` hooks |
| `.kv` / `.pre` | key-value pairs (mono values) and code block |
| `.drawer` `.modal` `.popover` `.backdrop` | overlay surfaces; `[hidden]` always wins |
| `.banner.info/.warning/.critical` | offline / stale / degraded notices |
| `.toast` `.ok` `.error` | transient messages (never the only record of an action) |
| `.skeleton` `.empty-state` | loading and empty states |
| `.spark` `.map` | sparkline and network map |

## Do / don't

| Do | Don't |
|---|---|
| Use tokens for every colour, space and radius | Write a hex, `rgba()` or `px` value in a component file |
| Pair colour with an icon and a word | Convey severity by colour alone |
| Use cyan for action/focus, violet for reasoning | Reuse cyan for status, or violet for buttons |
| Keep Home ≥ 44 px targets, Pro ≥ 32 px | Shrink Pro controls below the 24 px WCAG floor |
| Animate `opacity`/`transform` only | `backdrop-filter`, blur, infinite or looping animation |
| Let `[hidden]` hide overlay surfaces | Add author `display` rules that override `hidden` |

## Fonts (self-hosted, offline) — pending installation

The system is configured for three families but **ships no font files** yet, so no `@font-face`
exists and **no font request is ever made**. Browsers use the system fallback stack. To enable
the intended type, place the files and add the `@font-face` block:

```text
src/sentrypi/web/static/fonts/
  Inter-var.woff2            # variable, latin subset
  SpaceGrotesk-var.woff2     # variable, latin subset
  IBMPlexMono-Regular.woff2
  IBMPlexMono-Medium.woff2
  LICENSES/                  # OFL texts, one per family
```

Then, at the top of `tokens.css`:

```css
@font-face { font-family: "Inter"; src: url("/fonts/Inter-var.woff2") format("woff2"); font-weight: 100 900; font-display: swap; }
@font-face { font-family: "Space Grotesk"; src: url("/fonts/SpaceGrotesk-var.woff2") format("woff2"); font-weight: 300 700; font-display: swap; }
@font-face { font-family: "IBM Plex Mono"; src: url("/fonts/IBMPlexMono-Regular.woff2") format("woff2"); font-weight: 400; font-display: swap; }
@font-face { font-family: "IBM Plex Mono"; src: url("/fonts/IBMPlexMono-Medium.woff2") format("woff2"); font-weight: 500; font-display: swap; }
```

Inter, Space Grotesk and IBM Plex Mono are SIL Open Font License — **verify the licence text
from the source you download from** and ship it under `fonts/LICENSES/`. The packaging glob
(`web/static/**/*`) already ships new `.woff2` files; the asset test in
`tests/integration/test_static_assets.py` fails if that glob is ever narrowed.

## Adding a component later

1. Add any new colour/space as a **token** in `tokens.css`, not in the component file.
2. Style it in `components.css` using `var(...)` only.
3. If it needs an icon, add a `<symbol>` to `icons.svg` and reference it by id.
4. Run `pytest -q tests/integration/test_static_assets.py` — it enforces no literal colours,
   no external origins, a valid sprite and the packaged asset set.
