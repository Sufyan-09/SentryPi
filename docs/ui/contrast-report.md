# SentryPi — contrast report (UI-P01)

**Method.** WCAG 2.x relative-luminance formula, computed from the literal token values in
`src/sentrypi/web/static/css/tokens.css`. Only pairs the stylesheets actually produce are
listed. Tinted badge backgrounds are the real `color-mix(in srgb, status N%, var(--bg-panel))`
results. Reproduce by re-running the calculation over the tokens; the numbers below are
output, not estimates.

**Targets.** Normal text ≥ 4.5:1 · large text (≥ 24 px, or ≥ 18.66 px bold) ≥ 3:1 ·
UI-component boundaries and focus indicators ≥ 3:1 (WCAG 1.4.11).

## Text and fills

| pair | fg | bg | ratio | need | result |
|---|---|---|---|---|---|
| text-primary on void | `#F2F6FF` | `#080D19` | 17.93:1 | 4.5:1 | PASS |
| text-supporting on void | `#A6B4C9` | `#080D19` | 9.24:1 | 4.5:1 | PASS |
| text-primary on panel | `#F2F6FF` | `#101A2B` | 16.11:1 | 4.5:1 | PASS |
| text-supporting on panel | `#A6B4C9` | `#101A2B` | 8.30:1 | 4.5:1 | PASS |
| text-primary on elevated | `#F2F6FF` | `#172338` | 14.54:1 | 4.5:1 | PASS |
| text-supporting on elevated | `#A6B4C9` | `#172338` | 7.49:1 | 4.5:1 | PASS |
| text-tertiary on panel | `#8A98B0` | `#101A2B` | 5.98:1 | 4.5:1 | PASS |
| text-tertiary on elevated | `#8A98B0` | `#172338` | 5.40:1 | 4.5:1 | PASS |
| text-supporting on navy (sidebar) | `#A6B4C9` | `#0D1524` | 8.69:1 | 4.5:1 | PASS |
| accent-cyan on void | `#48E6E8` | `#080D19` | 12.72:1 | 4.5:1 | PASS |
| accent-cyan on panel | `#48E6E8` | `#101A2B` | 11.42:1 | 4.5:1 | PASS |
| accent-cyan on elevated | `#48E6E8` | `#172338` | 10.31:1 | 4.5:1 | PASS |
| accent-violet on panel | `#9A82FF` | `#101A2B` | 5.82:1 | 4.5:1 | PASS |
| accent-violet on elevated | `#9A82FF` | `#172338` | 5.26:1 | 4.5:1 | PASS |
| status-ok on panel | `#62E6A7` | `#101A2B` | 11.12:1 | 4.5:1 | PASS |
| status-warn on panel | `#FFC66D` | `#101A2B` | 11.25:1 | 4.5:1 | PASS |
| status-crit on panel | `#FF6B81` | `#101A2B` | 6.37:1 | 4.5:1 | PASS |
| status-info on panel | `#A6B4C9` | `#101A2B` | 8.30:1 | 4.5:1 | PASS |
| on-accent on cyan fill | `#080D19` | `#48E6E8` | 12.72:1 | 4.5:1 | PASS |
| on-accent on ok fill | `#080D19` | `#62E6A7` | 12.38:1 | 4.5:1 | PASS |
| on-accent on warn fill | `#080D19` | `#FFC66D` | 12.52:1 | 4.5:1 | PASS |
| on-accent on crit fill | `#080D19` | `#FF6B81` | 7.09:1 | 4.5:1 | PASS |
| on-accent on violet fill | `#080D19` | `#9A82FF` | 6.48:1 | 4.5:1 | PASS |
| sev-critical-text on critical tint (18% of `bg-elevated`) | `#FFB4B0` | `#413045` | 7.16:1 | 4.5:1 | PASS |

## Badge text on tints (the measured `color-mix` background)

| pair | fg | bg | ratio | need | result |
|---|---|---|---|---|---|
| badge-info 16% | `#F2F6FF` | `#283344` | 11.78:1 | 4.5:1 | PASS |
| badge-medium 16% | `#F2F6FF` | `#363636` | 11.16:1 | 4.5:1 | PASS |
| badge-high 26% | `#F2F6FF` | `#4E473C` | 8.47:1 | 4.5:1 | PASS |
| badge-critical 16% | `#F2F6FF` | `#362739` | 12.88:1 | 4.5:1 | PASS |
| badge-ok 16% | `#F2F6FF` | `#1D3B3F` | 11.09:1 | 4.5:1 | PASS |
| text-primary on 12% violet tint | `#F2F6FF` | `#212644` | 13.61:1 | 4.5:1 | PASS |

## Non-text boundaries and focus (≥ 3:1)

| pair | fg | bg | ratio | need | result |
|---|---|---|---|---|---|
| border-control on panel | `#66758F` | `#101A2B` | 3.74:1 | 3.0:1 | PASS |
| border-control on elevated | `#66758F` | `#172338` | 3.38:1 | 3.0:1 | PASS |
| accent-cyan focus ring on panel | `#48E6E8` | `#101A2B` | 11.42:1 | 3.0:1 | PASS |
| **border-subtle on panel** (decorative only) | `#253249` | `#101A2B` | 1.35:1 | 3.0:1 | **intentional exception** |

**The one exception, and why it is acceptable.** `--border-subtle` is the plan's own value and
is deliberately low-contrast: it is used **only** for decorative dividers and card outlines,
never as the sole visual boundary of a control or a state. Everything a user must perceive as
an input, button or focus indicator uses `--border-control` (3.74:1 / 3.38:1) or the cyan focus
ring (11.42:1). WCAG 1.4.11 covers "visual information required to identify user interface
components and states"; decorative separators are out of scope. This is documented rather than
"fixed" because raising `--border-subtle` would flatten the intended surface hierarchy.

## Notes

- The earlier plan text predicted violet-tinted badges were marginal at 16 % (≈4.57:1). At the
  12 % tint the implementation actually uses, the pair measures **13.61:1**; the concern is moot.
- `--text-tertiary` is used only for the smallest captions (timestamps, hints) and still clears
  AA at 5.98:1 / 5.40:1, so no third "large text" allowance is being leaned on.
- These are computed from tokens. Re-checking against the **composed** UI (fonts, antialiasing,
  compositing) is the browser step reported in the completion report; a screenshot pass was not
  performed here if no browser was available.
