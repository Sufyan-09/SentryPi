/* The 24-hour dial: SentryPi's overview.
 *
 * A clock face where one turn is one day. Every alert of the last 24 hours is a mark at the
 * hour it happened, longer and heavier the more serious it is, and the brass hand is now.
 * The middle answers the one question the page is opened for: does anything need me?
 *
 * Loaded before app.js; it only defines functions and draws nothing by itself. The marks are
 * also reachable as a list (the feed beside the dial), so nothing is available only here.
 */
'use strict';

const DIAL_NS = 'http://www.w3.org/2000/svg';
const DIAL_CENTER = 300;
const DIAL_RING = 252;
const DIAL_DAY = 86400;
/* How far a mark reaches inward from the ring, by severity. */
const DIAL_LENGTH = { info: 14, low: 18, medium: 34, high: 52, critical: 74 };

function dialNode(tag, attrs = {}) {
  const node = document.createElementNS(DIAL_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

/** Point on the face: hour 0 at the top, clockwise. `turn` is 0 to 1. */
function dialPoint(turn, radius) {
  const angle = turn * Math.PI * 2 - Math.PI / 2;
  return [DIAL_CENTER + Math.cos(angle) * radius, DIAL_CENTER + Math.sin(angle) * radius];
}

function dialLine(turn, from, to, cls) {
  const [x1, y1] = dialPoint(turn, from);
  const [x2, y2] = dialPoint(turn, to);
  return dialNode('line', {
    x1: x1.toFixed(2), y1: y1.toFixed(2), x2: x2.toFixed(2), y2: y2.toFixed(2), class: cls,
  });
}

/** Where a moment falls on the face, in the viewer's own time zone. */
function dialTurn(epochSeconds) {
  const d = new Date(epochSeconds * 1000);
  return (d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds()) / DIAL_DAY;
}

/** The bare face: ticks every quarter hour, numerals every three hours. */
function dialFace({ labels = true } = {}) {
  const svg = dialNode('svg', { viewBox: '0 0 600 600' });
  svg.append(dialNode('circle', { cx: DIAL_CENTER, cy: DIAL_CENTER, r: DIAL_RING + 2, class: 'dial-face' }));
  for (let i = 0; i < 96; i += 1) {
    const hour = i % 4 === 0;
    svg.append(dialLine(i / 96, DIAL_RING + 8, DIAL_RING + (hour ? 20 : 13), `dial-tick${hour ? ' hour' : ''}`));
  }
  if (labels) {
    for (let hour = 0; hour < 24; hour += 3) {
      const [x, y] = dialPoint(hour / 24, DIAL_RING + 37);
      const text = dialNode('text', { x: x.toFixed(1), y: y.toFixed(1), class: 'dial-label' });
      text.textContent = String(hour).padStart(2, '0');
      svg.append(text);
    }
  }
  return svg;
}

/**
 * Draw the dial into `box`.
 *   alerts   [{ id, ts, severity, title }]
 *   now      the appliance's clock, epoch seconds
 *   onPick   called with an alert id when its mark is chosen
 *   onHover  called with an alert, or null when the pointer leaves
 */
function renderDial(box, { alerts, now, onPick, onHover }) {
  const svg = dialFace();
  svg.setAttribute('role', 'group');
  svg.setAttribute('aria-label', `${alerts.length} alerts in the last 24 hours, placed by hour`);

  const recent = alerts
    .filter((a) => now - a.ts < DIAL_DAY && a.ts <= now + 60)
    .sort((a, b) => (DIAL_LENGTH[a.severity] || 0) - (DIAL_LENGTH[b.severity] || 0));
  // Drawn from least to most serious, so a critical mark is never hidden under a minor one.
  for (const alert of recent) {
    const turn = dialTurn(alert.ts);
    const inner = DIAL_RING - (DIAL_LENGTH[alert.severity] || DIAL_LENGTH.info);
    const mark = dialNode('g', {
      class: `dial-mark sev-${alert.severity}`, tabindex: '0', role: 'button',
      'aria-label': `${alert.severity}: ${alert.title}`,
    });
    mark.append(dialLine(turn, DIAL_RING - 4, inner, 'ink'), dialLine(turn, DIAL_RING + 6, inner - 8, 'hit'));
    const enter = () => { box.classList.add('hovering'); mark.classList.add('on'); onHover(alert); };
    const leave = () => { box.classList.remove('hovering'); mark.classList.remove('on'); onHover(null); };
    mark.addEventListener('pointerenter', enter);
    mark.addEventListener('pointerleave', leave);
    mark.addEventListener('focus', enter);
    mark.addEventListener('blur', leave);
    mark.addEventListener('click', () => onPick(alert.id));
    mark.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onPick(alert.id); }
    });
    svg.append(mark);
  }

  const turn = dialTurn(now);
  svg.append(dialLine(turn, DIAL_RING - 90, DIAL_RING + 22, 'dial-now'));
  const [cx, cy] = dialPoint(turn, DIAL_RING - 90);
  svg.append(dialNode('circle', { cx: cx.toFixed(1), cy: cy.toFixed(1), r: 5, class: 'dial-now-dot' }));

  const old = box.querySelector('svg');
  if (old) old.replaceWith(svg);
  else box.prepend(svg);
}
