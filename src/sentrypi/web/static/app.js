/* SentryPi dashboard client.
 *
 * No framework and no build step on purpose: the appliance must be able to serve its
 * own UI with no network access and no Node toolchain (NFR-01). Everything below talks
 * to the REST API and listens to the SSE stream.
 *
 * Layman mode is enforced twice: the server strips technical fields from responses,
 * and this client additionally skips rendering anything technical. Hiding a field in
 * the DOM is not a security control, so the server does the real work.
 */
'use strict';

const state = {
  authenticated: false, // the credential itself is an HttpOnly cookie
  session: null,
  lastActivity: Date.now(),
  mode: 'layman',
  alerts: [],
  alertFilter: 'open', // open | all
  openAlert: null, // the one alert shown in full; the rest are single lines
  showAllAlerts: false,
  devices: [],
  counts: null, // severity counts: pushed as alert.summary, or GET /alerts/summary
  countsAt: 0, // when they arrived, by this browser's clock
  capture: null, // packet capture state, pushed with system.status
  openDeviceId: null, // the device in the drawer
  limits: {},
  lastEventId: 0,
};

/* Severity always carries an icon name AND a word (never colour alone).
 * The icons are sprite symbols, drawn from the shared design system. */
const SEVERITY = {
  info:     { icon: 'alert-info',     label: 'Info',     rank: 0 },
  low:      { icon: 'alert-low',      label: 'Low',      rank: 1 },
  medium:   { icon: 'alert-medium',   label: 'Medium',   rank: 2 },
  high:     { icon: 'alert-high',     label: 'High',     rank: 3 },
  critical: { icon: 'alert-critical', label: 'Critical', rank: 4 },
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const SVG_NS = 'http://www.w3.org/2000/svg';

/* Build an inline sprite icon. Uses the SVG namespace explicitly because
 * createElement('svg') yields an HTML element that will not render inside a
 * <use>. Decorative by default. */
function icon(name) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'icon');
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS(SVG_NS, 'use');
  use.setAttribute('href', `/icons.svg#${name}`);
  svg.append(use);
  return svg;
}

/* ── tiny helpers ───────────────────────────────────────────────── */

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'class') node.className = value;
    else if (key === 'hidden') node.hidden = Boolean(value);
    // Styles go through the CSSOM: a style *attribute* is blocked by the CSP
    // (style-src 'self'), which silently left map markers unpositioned.
    else if (key === 'style' && typeof value === 'object') Object.assign(node.style, value);
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (value !== undefined && value !== null) node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function bytes(value) {
  const n = Number(value) || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(v < 10 && i > 0 ? 1 : 0)} ${units[i]}`;
}

/* The appliance's clock, in epoch seconds. In simulation it runs ahead of the browser's
 * (--speed), so "how long ago" must be measured against the server's now, not the
 * browser's. noteServerNow() records the difference from any response that carries it. */
let serverClockOffset = 0;
function noteServerNow(now) {
  if (Number.isFinite(Number(now))) serverClockOffset = Number(now) - Date.now() / 1000;
}
function serverNow() {
  return Date.now() / 1000 + serverClockOffset;
}

function ago(ts) {
  if (!ts) return '—';
  const seconds = Math.max(0, Math.floor(serverNow() - Number(ts)));
  if (seconds < 60) return `${seconds}s ago`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function toast(message, kind = '') {
  const node = el('div', { class: `toast ${kind}` }, message);
  $('#toasts').append(node);
  setTimeout(() => node.remove(), 6000);
  return node;
}

/* A burst of serious alerts (a scan, an exploit run) becomes one toast that counts
 * up, instead of a column of toasts covering the page. */
let alertToastNode = null;
let alertToastCount = 0;

function alertToast(alert) {
  if (alertToastNode && alertToastNode.isConnected) {
    alertToastCount += 1;
    alertToastNode.textContent = `${alertToastCount} new serious alerts. Latest: ${alertTitle(alert)}`;
    return;
  }
  alertToastCount = 1;
  alertToastNode = toast(alertTitle(alert));
}

/* The API allows each client address 30 requests a minute per endpoint, shared by every
 * tab, window and browser on this computer. Each answer says how many are left, so all of
 * them can pace themselves without knowing about each other: the fewer are left, the
 * longer each waits, and the allowance lasts until it is renewed. */
const RESERVED = 6; // left for what the person clicks
const budgets = new Map(); // endpoint -> { left, renewed: when, by this browser's clock }

function noteBudget(path, response) {
  const left = Number(response.headers.get('X-RateLimit-Remaining') ?? NaN);
  const seconds = Number(response.headers.get('Retry-After') ?? NaN);
  if (!Number.isFinite(left) || !Number.isFinite(seconds)) return;
  budgets.set(path.split('?')[0], { left: response.status === 429 ? 0 : left, renewed: Date.now() + seconds * 1000 });
}

/** How long to leave between two reloads of `path`: `ms`, or more when little is left. */
function pace(path, ms) {
  const budget = budgets.get(path);
  const until = budget ? budget.renewed - Date.now() : 0;
  if (until <= 0) return ms;
  const spare = budget.left - RESERVED;
  // The random part keeps waiting tabs from all asking in the same instant.
  return spare > 0 ? Math.max(ms, until / spare) : until + 250 + Math.random() * 1500;
}

/* Reload with `fn` at most once per `ms`, always once more after the last call (trailing),
 * within what the API allows for `path`. A tab nobody looks at waits until it is shown. A
 * refused reload is done again once the allowance is renewed, so no page stays stale. */
const whenShown = new Set();
function throttle(fn, ms, path) {
  let last = 0;
  let timer = null;
  const run = async () => {
    timer = null;
    // One still pending at sign-out would only earn a 401.
    if (!state.authenticated) return;
    if (document.hidden) { whenShown.add(soon); return; }
    last = Date.now();
    try {
      await fn();
    } catch (error) {
      if (error.status === 429) soon();
    }
  };
  function soon() {
    if (timer) return;
    timer = setTimeout(run, Math.max(0, last + pace(path, ms) - Date.now()));
  }
  return soon;
}

/* ── API ────────────────────────────────────────────────────────── */

// The session lives in the HttpOnly `sentrypi_session` cookie set at login, so script
// never holds the credential. Cookie-authenticated mutations must echo the readable
// `sentrypi_csrf` cookie in X-CSRF-Token (double-submit). Before this, the dashboard
// expected a bearer token in the login response that the API no longer returns, so
// every POST failed with "CSRF token missing or mismatched".
function cookie(name) {
  const prefix = `${name}=`;
  for (const part of document.cookie.split(';')) {
    const item = part.trim();
    if (item.startsWith(prefix)) return decodeURIComponent(item.slice(prefix.length));
  }
  return null;
}

async function api(path, options = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, options.headers || {});
  const method = (options.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = cookie('sentrypi_csrf');
    if (csrf) headers['X-CSRF-Token'] = csrf;
  }
  const response = await fetch(path, { ...options, headers, credentials: 'same-origin' });
  if (method === 'GET') noteBudget(path, response);
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { raw: text }; }
  if (!response.ok) {
    const error = new Error((body && body.error && body.error.message) || `HTTP ${response.status}`);
    error.status = response.status;
    error.retryMs = 1000 * (Number(response.headers.get('Retry-After')) || 10) + Math.random() * 1500;
    error.code = body && body.error && body.error.code;
    error.body = body;
    throw error;
  }
  return body;
}

/* ── authentication ─────────────────────────────────────────────── */

function show(view) {
  for (const id of ['login-view', 'password-view', 'app']) $(`#${id}`).hidden = true;
  if (view) $(`#${view}`).hidden = false;
}

async function doLogin(form) {
  const data = new FormData(form);
  const body = {
    username: data.get('username'),
    password: data.get('password'),
    totp: data.get('totp') || undefined,
  };
  try {
    const result = await api('/api/v1/auth/login', { method: 'POST', body: JSON.stringify(body) });
    state.authenticated = true;
    state.session = result.session;
    applyMode(result.session.mode || 'layman'); // syncs the toggle, not just the data
    await afterLogin();
  } catch (error) {
    if (error.code === 'totp_required') {
      $('#totp-row').hidden = false;
      $('#login-error').textContent = 'Enter the code from your authenticator app.';
    } else {
      $('#login-error').textContent = error.message;
    }
    $('#login-error').hidden = false;
  }
}

async function afterLogin() {
  if (state.session && state.session.must_change) {
    show('password-view');
    return;
  }
  show('app');
  await refreshAll();
  followVisibility();
}

async function changePassword(form) {
  const data = new FormData(form);
  try {
    const result = await api('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current: data.get('current'), new: data.get('new') }),
    });
    if (result.session) state.session = result.session; // clears must_change; cookie rotated server-side
    toast('Password updated.', 'ok');
    await afterLogin();
  } catch (error) {
    $('#password-error').textContent = error.message;
    $('#password-error').hidden = false;
  }
}

async function useRecoveryKey() {
  const key = $('#login-form').elements.recovery.value;
  if (!key) return;
  try {
    const result = await api('/api/v1/auth/recovery', {
      method: 'POST', body: JSON.stringify({ key }),
    });
    $('#login-error').hidden = true;
    toast(`Temporary password: ${result.temporary_password}. Sign in and change it.`, 'ok');
    $('#login-form').elements.password.value = result.temporary_password;
  } catch (error) {
    $('#login-error').textContent = error.message;
    $('#login-error').hidden = false;
  }
}

/* ── live stream ────────────────────────────────────────────────── */

let stream = null;
let streamLive = false;
let hiddenTimer = null;

/* Browsers allow six connections to one address, and a stream holds one for as long as it
 * is open. With six tabs open the seventh would load nothing at all, so a hidden tab lets
 * go of its stream and catches up when it is shown again. */
const HIDDEN_KEEP_MS = 10000;

function followVisibility() {
  clearTimeout(hiddenTimer);
  if (!state.authenticated) return;
  if (document.hidden) {
    hiddenTimer = setTimeout(() => {
      if (!document.hidden || !stream) return;
      stream.close();
      stream = null;
      streamLive = false;
    }, HIDDEN_KEEP_MS);
    return;
  }
  if (!stream) connectStream(); // reloads the alerts when it opens
  const waiting = [...whenShown];
  whenShown.clear();
  waiting.forEach((soon) => soon());
}

function connectStream() {
  if (stream) stream.close();
  // Same-origin EventSource sends the session cookie, so no credential goes in the URL.
  // The stream is authenticated and mode-filtered server-side.
  stream = new EventSource('/api/v1/events/stream', { withCredentials: true });
  stream.addEventListener('hello', () => setStreamState('live', 'ok'));
  stream.addEventListener('alert.new', (event) => {
    const alert = JSON.parse(event.data);
    announce('alert', { type: 'new', alert });
    // The severity counts follow in alert.summary. For the feed, ask the server rather than
    // inserting the event's copy: the event can arrive after the owner has already resolved
    // that alert, and its stale "new" status would put a closed alert back in the open list.
    refreshAlertsSoon();
    const exists = state.alerts.some((a) => a.alert_id === alert.alert_id);
    const hidden = state.alertFilter === 'open' && !OPEN_STATUSES.includes(alertStatus(alert));
    if (exists || hidden) return;
    if (alert.severity === 'high' || alert.severity === 'critical') alertToast(alert);
  });
  stream.addEventListener('alert.summary', (event) => applyCounts(JSON.parse(event.data)));
  stream.addEventListener('alert.translated', () => refreshAlertsSoon());
  stream.addEventListener('alert.updated', (event) => {
    announce('alert', { type: 'updated', alert: JSON.parse(event.data) });
    refreshAlertsSoon();
  });
  stream.addEventListener('device.updated', () => refreshDevicesSoon());
  stream.addEventListener('system.status', (event) => {
    const payload = JSON.parse(event.data);
    if (payload.capture) state.capture = payload.capture;
    renderVisibility();
    renderVitals(payload);
    if (!$('#dial').classList.contains('hovering')) renderDialCenter(null);
  });
  stream.addEventListener('error', () => {
    streamLive = false;
    setStreamState('reconnecting', 'warn');
    announce('stream', { live: false });
  });
  stream.addEventListener('open', () => {
    streamLive = true;
    setStreamState('live', 'ok');
    announce('stream', { live: true });
    // What happened while the stream was down was not pushed to this page.
    refreshAlertsSoon();
    refreshDevicesSoon();
  });
}

/* Other views (soc.js) follow the same stream, tab and mode changes through these
 * document events instead of opening a second EventSource. */
function announce(name, detail) {
  document.dispatchEvent(new CustomEvent(`sentrypi:${name}`, { detail }));
}

async function refreshToken() {
  // Only rotate while the operator is actually using the appliance. Refreshing an
  // abandoned tab would keep the session alive and defeat the idle timeout.
  if (!state.authenticated) return;
  if (Date.now() - state.lastActivity > 5 * 60 * 1000) return;
  try {
    await api('/api/v1/auth/refresh', { method: 'POST', body: '{}' }); // rotates the cookie
  } catch { /* the next authenticated request handles the sign-out */ }
}

function setStreamState(text, kind) {
  const pill = $('#stream-state');
  if (!pill) return;
  pill.textContent = text;
  pill.className = `pill ${kind}`;
}

/* ── rendering ──────────────────────────────────────────────────── */

function renderVitals(payload) {
  const health = (payload && payload.health) || {};
  const box = $('#vitals');
  box.innerHTML = '';
  if (health.unavailable) return;
  const temp = health.cpu_temp_c; // null where there is no sensor
  const disk = Number(health.disk_used_pct ?? 0);
  if (Number.isFinite(temp)) {
    box.append(el('span', { class: `pill ${temp >= 80 ? 'bad' : temp >= 70 ? 'warn' : ''}` }, `temp ${temp.toFixed(0)}°C`));
  }
  box.append(
    el('span', { class: `pill ${disk >= 90 ? 'bad' : disk >= 80 ? 'warn' : ''}` }, `disk ${disk.toFixed(0)}%`),
    el('span', { class: `pill ${health.throttled ? 'bad' : 'ok'}` }, health.throttled ? 'throttled' : 'healthy'),
  );
}

/* The overview shows one alert in full and the rest as single lines, so the page asks for
 * one decision at a time. The open one keeps its place while new alerts arrive. */
const FEED_LINES = 6;

function renderFeed(alerts) {
  const list = $('#alert-feed');
  const more = $('#feed-more');
  const hadFocus = list.contains(document.activeElement)
    ? document.activeElement.closest('[data-alert-id]')?.dataset.alertId : null;
  list.innerHTML = '';
  more.hidden = true;
  renderOverviewDial();
  if (!alerts.length) {
    list.append(el('li', { class: 'empty-state' }, icon('shield-check'),
      state.alertFilter === 'open' ? 'Nothing needs you right now.' : 'Nothing has happened yet.'));
    return;
  }
  if (!alerts.some((a) => a.alert_id === state.openAlert)) state.openAlert = mostPressing(alerts).alert_id;
  const visible = state.showAllAlerts ? alerts
    : alerts.filter((a, i) => i < FEED_LINES || a.alert_id === state.openAlert);
  const open = visible.find((a) => a.alert_id === state.openAlert);
  for (const alert of [open, ...visible.filter((a) => a !== open)]) {
    list.append(alert === open ? alertItem(alert) : alertRow(alert));
  }
  const hiddenCount = alerts.length - visible.length;
  if (hiddenCount > 0 || state.showAllAlerts) {
    more.hidden = alerts.length <= FEED_LINES;
    more.textContent = state.showAllAlerts ? 'Show fewer' : `Show ${hiddenCount} more`;
  }
  if (hadFocus) list.querySelector(`[data-alert-id="${CSS.escape(hadFocus)}"] button`)?.focus({ preventScroll: true });
}

/** Unread before acknowledged, then the most serious, then the newest. */
function mostPressing(alerts) {
  const rank = (a) => (alertStatus(a) === 'new' ? 10 : 0) + (SEVERITY[a.severity] || SEVERITY.info).rank;
  return alerts.reduce((best, a) => (rank(a) > rank(best) ? a : best), alerts[0]);
}

function openAlertInFeed(id) {
  state.openAlert = id;
  renderFeed(state.alerts);
  const item = $(`#alert-feed [data-alert-id="${CSS.escape(id)}"]`);
  if (!item) return;
  const top = item.getBoundingClientRect().top;
  if (top < 80 || top > window.innerHeight * 0.7) item.scrollIntoView({ block: 'center' });
  item.querySelector('button')?.focus({ preventScroll: true });
}

function severityMark(severity) {
  const meta = SEVERITY[severity] || SEVERITY.info;
  return el('span', { class: 'sev' }, el('span', { class: 'glyph' }, icon(meta.icon)), el('span', {}, meta.label));
}

function alertMeta(alert) {
  const bits = [];
  if (alert.device_name) bits.push(alert.device_name);
  if (state.mode === 'pro' && alert.rule_id) bits.push(alert.rule_id);
  if (state.mode === 'pro' && alert.mitre && alert.mitre.length) bits.push(alert.mitre.join(', '));
  const status = alertStatus(alert);
  if (status !== 'new') bits.push(STATUS_LABEL[status] || status);
  return bits;
}

/* Signature titles carry a "SENTRYPI " prefix for the IDS's own logs; here it is noise. */
function alertTitle(alert) {
  return String(alert.title || '').replace(/^SENTRYPI\s+/, '');
}

/** One alert as a single line; choosing it opens it. */
function alertRow(alert, onOpen = () => openAlertInFeed(alert.alert_id)) {
  const meta = SEVERITY[alert.severity] || SEVERITY.info;
  return el('li', { class: `alert-row sev-${alert.severity}`, 'data-alert-id': alert.alert_id },
    el('button', { type: 'button', onclick: onOpen },
      el('span', { class: 'sev', title: meta.label }, icon(meta.icon), el('span', { class: 'visually-hidden' }, meta.label)),
      el('span', {},
        el('span', { class: 'alert-name' }, alertTitle(alert)),
        el('span', { class: 'meta row' }, alertMeta(alert).map((b) => el('span', {}, b)))),
      el('span', { class: 'when' }, ago(alert.ts))));
}

/** One alert in full: what happened in plain words, and what the owner can do. */
function alertItem(alert) {
  const status = alertStatus(alert);
  const item = el('li', { class: `alert-open sev-${alert.severity}`, 'data-alert-id': alert.alert_id },
    el('div', { class: 'title' }, severityMark(alert.severity), el('span', { class: 'muted small' }, ago(alert.ts))),
    el('h3', {}, alertTitle(alert)));
  if (alert.translation) {
    const body = alert.translation
      .split('\n')
      .filter((line) => !line.startsWith('Technical detail:'))
      .join('\n')
      .replace(/^(WHAT HAPPENED|WHY IT MATTERS|WHAT TO DO):\s*/gm, '');
    item.append(el('p', { class: 'translation' }, body));
  } else if (alert.description) {
    item.append(el('p', { class: 'translation' }, alert.description));
  } else if (alert.translation_status === 'pending') {
    item.append(el('p', { class: 'translation muted' }, 'Preparing a plain-English summary…'));
  }

  if (alert.known_bad_address) {
    item.append(el('p', { class: 'reputation small' },
      'The other end of this connection has a bad reputation with threat-intelligence services.'));
  }
  const intel = (alert.evidence && alert.evidence.threat_intel) || [];
  if (state.mode === 'pro' && intel.length) {
    item.append(el('p', { class: 'muted small' }, 'Reputation: ' + intel.map((r) =>
      `${r.ip} ${r.score}/100 (${r.providers.map((p) => p.provider).join(', ')})`).join('; ')));
  }

  item.append(el('div', { class: 'meta' }, alertMeta(alert).map((b) => el('span', {}, b))));
  if (status !== 'new' && alert.status_note && status !== 'suppressed') {
    item.append(el('p', { class: 'muted small' }, `Note: ${alert.status_note}`));
  }

  if (state.mode === 'pro' && alert.translation && alert.translation.includes('Technical detail:')) {
    item.append(el('p', { class: 'technical' },
      alert.translation.split('Technical detail:')[1].trim()));
  }
  const buttons = [];
  if (status === 'new') {
    buttons.push(el('button', {
      class: 'primary',
      onclick: async () => {
        await api(`/api/v1/alerts/${alert.alert_id}/acknowledge`, { method: 'POST', body: '{}' });
        alert.acknowledged = true;
        alert.status = 'acknowledged';
        renderFeed(state.alerts);
      },
    }, 'Acknowledge'));
  }
  if (OPEN_STATUSES.includes(status)) {
    buttons.push(el('button', {
      onclick: () => setAlertStatus(alert, { status: 'resolved' }, 'Marked as resolved'),
    }, 'Resolve'));
    buttons.push(el('button', { class: 'ghost', onclick: () => dismissAlert(alert) }, 'Dismiss…'));
  } else {
    buttons.push(el('button', {
      onclick: () => setAlertStatus(alert, { status: 'new' }, 'Reopened'),
    }, 'Reopen'));
  }
  item.append(el('div', { class: 'row end' }, buttons));
  return item;
}

/* ── the dial (dial.js draws it, this decides what it says) ─────── */

function renderOverviewDial(hovered = null) {
  const now = serverNow();
  if (!hovered) {
    renderDial($('#dial'), {
      now,
      alerts: state.alerts.map((a) => ({ id: a.alert_id, ts: Number(a.ts), severity: a.severity, title: alertTitle(a) })),
      onPick: openAlertInFeed,
      onHover: renderDialCenter,
    });
  }
  renderDialCenter(hovered);
}

function renderDialCenter(alert) {
  const box = $('#dial-center');
  if (alert) {
    const at = new Date(alert.ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    box.replaceChildren(
      el('div', { class: 'dial-title' }, alert.title),
      el('div', { class: 'dial-sub' }, `${(SEVERITY[alert.severity] || SEVERITY.info).label}, ${at}`));
    return;
  }
  const waiting = state.alerts.filter((a) => alertStatus(a) === 'new').length;
  const devices = state.devices.length;
  const trouble = captureTrouble();
  const partial = !trouble && hearsOnlyPart();
  const watching = trouble || (partial ? 'Traffic between your devices may not reach SentryPi'
    : `Watching ${devices} device${devices === 1 ? '' : 's'}`);
  box.replaceChildren(...(waiting
    ? [el('div', { class: 'dial-figure' }, waiting >= 100 ? '99+' : String(waiting)),
      el('div', { class: 'dial-title' }, waiting === 1 ? 'alert needs you' : 'alerts need you')]
    // Silence only means "quiet" while packets can be heard.
    : [el('div', { class: 'dial-figure word' }, trouble ? 'Not listening' : partial ? 'Partial view' : 'All quiet')]),
  el('div', { class: 'dial-sub' }, watching));
}

/** What stops SentryPi from hearing the network, in plain words, or null. */
function captureTrouble() {
  const capture = state.capture;
  if (!capture || !['error', 'stopped', 'quiet'].includes(capture.state)) return null;
  if (capture.state === 'stopped') return 'Packet capture is stopped';
  if (capture.state === 'quiet') return 'No packets are arriving. Check the cable and the mirror port';
  return state.mode === 'pro' && capture.error ? capture.error : 'Packet capture is failing';
}

/** The interface works, but other devices' conversations do not seem to arrive on it. */
function hearsOnlyPart() {
  return Boolean(state.capture && state.capture.visibility && state.capture.visibility.state === 'limited');
}

function renderVisibility() {
  const box = $('#visibility-note');
  box.hidden = !hearsOnlyPart();
  if (box.hidden) return;
  const { title, detail } = state.capture.visibility;
  box.replaceChildren(el('strong', {}, title), el('p', { class: 'small' }, detail));
}

/* ── alert lifecycle: acknowledge, resolve, dismiss (and mute), reopen ── */

const OPEN_STATUSES = ['new', 'acknowledged'];
const STATUS_LABEL = {
  acknowledged: 'acknowledged',
  resolved: 'resolved',
  dismissed: 'dismissed',
  suppressed: 'muted',
};

function alertStatus(alert) {
  return alert.status || (alert.acknowledged ? 'acknowledged' : 'new');
}

function alertsUrl() {
  return `/api/v1/alerts?limit=100&status=${state.alertFilter}`;
}

async function setAlertStatus(alert, body, message) {
  try {
    await api(`/api/v1/alerts/${alert.alert_id}/status`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
    toast(message, 'ok');
    await Promise.all([refreshAlerts(), refreshMutes()]);
    return true;
  } catch (error) {
    toast(error.message, 'error');
    return false;
  }
}

function dismissAlert(alert) {
  const mute = el('select', { name: 'mute', 'aria-label': 'Mute similar alerts' },
    el('option', { value: '0' }, 'Just this alert'),
    el('option', { value: '1' }, 'Also mute this kind for 1 hour'),
    el('option', { value: '24' }, 'Also mute this kind for 24 hours'),
    el('option', { value: '168' }, 'Also mute this kind for 7 days'));
  const note = el('input', { name: 'note', maxlength: '200', placeholder: 'e.g. that was me testing' });

  $('#modal-title').textContent = 'Dismiss this alert';
  $('#modal-body').innerHTML = '';
  $('#modal-body').append(
    el('p', {}, alert.title),
    el('p', { class: 'muted small' },
      'Dismissing closes the alert but keeps it on record. A mute applies to the same kind of '
      + 'alert from the same device; those are still recorded, arrive closed, and send no notification.'),
    alert.can_mute === false ? null : el('label', {}, 'Similar alerts', mute),
    el('label', {}, 'Note (optional)', note),
  );
  const confirmButton = $('#modal-confirm');
  confirmButton.textContent = 'Dismiss';
  // Dismissing changes nothing on the network, so it is not styled as destructive.
  confirmButton.className = 'primary';
  confirmButton.disabled = false;
  const close = () => { $('#modal').hidden = true; confirmButton.className = 'danger'; };
  $('#modal-cancel').onclick = close;
  confirmButton.onclick = async () => {
    confirmButton.disabled = true;
    const hours = Number(mute.value) || 0;
    const ok = await setAlertStatus(alert, {
      status: 'dismissed',
      note: note.value.trim() || null,
      mute_hours: hours,
    }, hours ? 'Dismissed, and similar alerts are muted' : 'Dismissed');
    confirmButton.disabled = false;
    if (ok) close();
  };
  $('#modal').hidden = false;
}

async function refreshMutes() {
  const list = $('#mutes-list');
  if (!list) return;
  const mutes = await api('/api/v1/alerts/mutes');
  list.innerHTML = '';
  if (!mutes.length) {
    list.append(el('li', { class: 'empty' }, 'Nothing is muted.'));
    return;
  }
  for (const mute of mutes) {
    const what = [mute.title || 'Alert', mute.device_name].filter(Boolean).join(' on ');
    list.append(el('li', {},
      el('div', { class: 'title' }, el('strong', {}, what)),
      el('div', { class: 'meta' },
        el('span', {}, `until ${new Date(mute.expires_ts * 1000).toLocaleString()}`),
        el('span', {}, `by ${mute.created_by}`),
        mute.reason ? el('span', {}, mute.reason) : null),
      el('div', { class: 'row end' }, el('button', {
        class: 'ghost small',
        onclick: async () => {
          try {
            await api(`/api/v1/alerts/mutes/${mute.mute_id}`, { method: 'DELETE' });
            toast('Mute lifted', 'ok');
            await refreshMutes();
          } catch (error) {
            toast(error.message, 'error');
          }
        },
      }, 'Unmute'))));
  }
}

function sparkline(series) {
  const width = 260, height = 40, pad = 2;
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'spark');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('preserveAspectRatio', 'none');
  const values = series.map((p) => Number(p.bytes_out) + Number(p.bytes_in));
  if (!values.length) return svg;
  const max = Math.max(...values, 1);
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;
  const points = values.map((v, i) => {
    const x = pad + i * step;
    const y = height - pad - (v / max) * (height - pad * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
  svg.setAttribute('aria-hidden', 'true');
  const fill = document.createElementNS('http://www.w3.org/2000/svg', 'polygon');
  fill.setAttribute('points', `${pad},${height} ${points.join(' ')} ${(pad + (values.length - 1) * step).toFixed(1)},${height}`);
  const line = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
  line.setAttribute('points', points.join(' '));
  svg.append(fill, line);
  return svg;
}

function renderDevices() {
  const grid = $('#device-grid');
  if (!state.devices.length) {
    grid.replaceChildren(el('div', { class: 'empty-state' }, 'No devices seen yet.'));
    return;
  }
  const hadFocus = grid.contains(document.activeElement) ? document.activeElement.dataset.deviceId : null;
  grid.innerHTML = '';
  for (const device of state.devices) {
    const seen = `seen ${ago(device.last_seen)}`;
    const detail = state.mode === 'pro'
      ? el('div', { class: 'muted mono' }, [device.ip, device.mac].filter(Boolean).join('  ') || 'no address')
      : null;
    grid.append(el('button', { type: 'button', class: 'device-card', 'data-device-id': device.device_id, onclick: () => openDevice(device.device_id) },
      icon(deviceIcon(device)),
      el('div', {}, el('div', { class: 'dev-name' }, device.display_name), detail,
        el('div', { class: 'muted small' }, device.is_appliance ? `this SentryPi, ${seen}` : seen)),
      sparkline((device.traffic && device.traffic.series) || []),
      el('div', {},
        el('span', { class: `trust ${device.trust}` }, device.trust),
        device.fragile ? el('div', { class: 'muted small', title: device.fragile_reason || 'flagged fragile' }, 'never scanned') : null)));
  }
  if (hadFocus) grid.querySelector(`[data-device-id="${CSS.escape(hadFocus)}"]`)?.focus({ preventScroll: true });
}

/* The sprite has a drawing for the common kinds; anything else gets the neutral one. */
const DEVICE_ICONS = [
  [/cam/, 'dev-camera'], [/tv|stream|chromecast|roku/, 'dev-tv'], [/phone|mobile|pixel/, 'dev-phone'],
  [/laptop|computer|desktop|pc|macbook/, 'dev-laptop'], [/speaker|echo|sonos/, 'dev-speaker'],
  [/bulb|light|hue/, 'dev-bulb'], [/print/, 'dev-printer'], [/router|gateway/, 'dev-router'],
  [/medical|cpap|glucose/, 'dev-medical'],
];

function deviceIcon(device) {
  const hint = [device.device_class, device.display_name, device.hostname].filter(Boolean).join(' ').toLowerCase();
  const found = DEVICE_ICONS.find(([pattern]) => pattern.test(hint));
  return found ? found[1] : 'dev-unknown';
}

function renderCounts() {
  const counts = state.counts || {};
  const box = $('#severity-counts');
  box.innerHTML = '';
  for (const level of ['critical', 'high', 'medium', 'low', 'info']) {
    const n = (counts.last_24h && counts.last_24h[level]) || 0;
    box.append(el('span', { class: `count sev-${level}${n ? ' some' : ''}` },
      icon(SEVERITY[level].icon), el('b', {}, String(n)), SEVERITY[level].label));
  }
  const dev = $('#device-counts');
  dev.innerHTML = '';
  const byTrust = {};
  for (const d of state.devices) byTrust[d.trust] = (byTrust[d.trust] || 0) + 1;
  for (const [key, value] of Object.entries(byTrust)) {
    dev.append(el('span', { class: 'count' }, el('b', {}, String(value)), key));
  }
}

function renderQueue() {
  const list = $('#queue-feed');
  list.innerHTML = '';
  const pending = state.devices.filter((d) => d.trust === 'new' || d.trust === 'unknown');
  if (!pending.length) {
    list.append(el('li', { class: 'empty' }, 'No new devices. Everything here has been reviewed.'));
    return;
  }
  for (const device of pending) {
    list.append(el('li', {},
      el('div', { class: 'title' },
        el('strong', {}, device.display_name),
        el('span', { class: 'muted small' }, `first seen ${ago(device.first_seen)}`)),
      el('p', { class: 'muted small' },
        `Unreviewed for ${Math.round((device.grace && device.grace.age_hours) || 0)} hours. ` +
        'It becomes treated as fragile at 72 hours.'),
      el('div', { class: 'row end' },
        el('button', { class: 'ghost', onclick: () => verifyDevice(device.device_id, false) }, 'Not mine, ignore it'),
        el('button', { onclick: () => verifyDevice(device.device_id, true) }, 'This is mine'))));
  }
}

async function verifyDevice(deviceId, trusted) {
  try {
    await api(`/api/v1/devices/${deviceId}/verify`, {
      method: 'POST', body: JSON.stringify({ trusted }),
    });
    toast(trusted ? 'Device confirmed.' : 'Device ignored.', 'ok');
    await refreshDevices();
    renderQueue();
  } catch (error) {
    toast(error.message, 'error');
  }
}

/* ── device drawer ──────────────────────────────────────────────── */

async function openDevice(deviceId) {
  const drawer = $('#device-drawer');
  const body = $('#drawer-body');
  body.innerHTML = '';
  drawer.hidden = false;
  drawer.setAttribute('aria-hidden', 'false');
  $('#drawer-backdrop').hidden = false;
  $('#drawer-title').textContent = 'Loading…';

  let device;
  try {
    device = await api(`/api/v1/devices/${deviceId}`);
  } catch (error) {
    toast(error.message, 'error');
    closeDrawer();
    return;
  }

  state.openDeviceId = deviceId;
  $('#drawer-title').textContent = device.display_name;
  body.append(el('div', { id: 'drawer-live' }, deviceLive(device)));

  if (device.traffic && device.traffic.series && device.traffic.series.length) {
    body.append(el('div', {},
      el('h3', {}, 'Traffic'),
      sparkline(device.traffic.series)));
  }

  if (device.model) {
    body.append(el('h3', {}, state.mode === 'pro' ? 'Behaviour model' : 'Learning'));
    body.append(el('p', { class: 'muted small' },
      device.model.ready
        ? `Learned from ${device.model.training_rows} normal samples. ${device.model.contamination_pct}% of recent activity was excluded from training.`
        : `Still learning (${device.model.clean_snapshots} clean samples so far). Alerts will start once there is enough normal behaviour.`));
  }

  if (state.mode === 'pro' && (device.findings || []).length) {
    body.append(el('h3', {}, 'Known issues'));
    const list = el('ul', { class: 'feed compact' });
    for (const finding of device.findings) {
      list.append(el('li', {},
        el('div', { class: 'title' },
          el('strong', {}, finding.cve_id),
          el('span', { class: `sev sev-${finding.severity}` }, finding.severity)),
        el('p', { class: 'small' }, finding.summary)));
    }
    body.append(list);
  }

  if ((device.alerts || []).length) {
    body.append(el('h3', {}, 'Recent activity'));
    const list = el('ul', { class: 'feed compact' });
    for (const alert of device.alerts.slice(0, 5)) {
      list.append(alertRow(alert, () => showAlertFromDrawer(alert)));
    }
    body.append(list);
  }

  body.append(deviceEditForm(device));

  body.append(el('h3', {}, 'Actions'));
  const actions = el('div', { class: 'row' });
  const blocked = blockingUnavailable();
  const targets = blocked ? [] : [['Block this device', 'block_mac', device.mac]];
  if (device.ip && !blocked) {
    targets.push(['Block its address', 'block_ip', device.ip]);
    targets.push(['Slow it down', 'rate_limit', device.ip]);
  }
  for (const [label, action, target] of targets) {
    actions.append(el('button', {
      onclick: () => requestRemediation(action, target, device.device_id, label),
    }, label));
  }
  body.append(actions,
    el('p', { class: 'muted small' },
      blocked || 'Nothing is applied until you confirm. Every action is written to the activity log.'));

  body.append(el('h3', {}, 'Open ports'));
  const scanStatus = el('div', { id: 'scan-status', class: 'small' });
  body.append(
    el('p', { class: 'muted small' },
      'Check which services this device makes reachable on your network. Devices that may '
      + 'misbehave when probed (cameras, TVs, medical and smart-home devices) are never scanned.'),
    el('div', { class: 'row' }, el('button', {
      class: 'ghost',
      onclick: () => requestPortScan(device, scanStatus),
    }, 'Check open ports')),
    scanStatus,
  );
}

/** The part of the drawer that keeps moving: when it was seen, and what it is sending. */
function deviceLive(device) {
  const pro = state.mode === 'pro';
  const facts = [
    ['Status', device.trust],
    ['First seen', ago(device.first_seen)],
    ['Last seen', ago(device.last_seen)],
  ];
  if (device.is_appliance) facts.push(['Role', 'This SentryPi itself']);
  if (pro) {
    facts.push(['MAC', device.mac], ['Address', device.ip || '—'],
      ['Manufacturer', device.vendor || 'not identified'],
      ['Class', device.class_reason ? `${device.device_class} (${device.class_reason})` : device.device_class]);
  }
  if (device.fragile) facts.push(['Scan policy', `never scanned: ${device.fragile_reason || 'fragile'}`]);

  const live = device.live;
  if (live) {
    facts.push(
      ['Last minute', `${live.last_minute.packets} packets, ${bytes(live.last_minute.bytes)}`],
      ['Sent', `${live.packets_out} packets, ${bytes(live.bytes_out)}`],
      ['Received', `${live.packets_in} packets, ${bytes(live.bytes_in)}`]);
    const services = (pro && live.services) || [];
    if (services.length) {
      facts.push(['Services', services.slice(0, 5).map((s) => (s.port === null ? s.proto
        : `${s.proto} ${s.port}${s.role === 'server' ? ' (offered)' : ''}`)).join(', ')]);
    }
  }
  return el('dl', { class: 'kv' }, facts.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, String(v))]));
}

async function refreshDrawer() {
  const deviceId = state.openDeviceId;
  if (!deviceId) return;
  const device = await api(`/api/v1/devices/${deviceId}`);
  if (state.openDeviceId === deviceId) $('#drawer-live')?.replaceChildren(deviceLive(device));
}

/* ── on-demand port scan: request, confirm, then follow it ───────── */

const SCAN_POLL_MS = 1500;
const SCAN_POLL_LIMIT = 80; // two minutes

async function requestPortScan(device, statusEl) {
  let request;
  try {
    request = await api(`/api/v1/devices/${device.device_id}/portscan`, { method: 'POST', body: '{}' });
  } catch (error) {
    statusEl.innerHTML = '';
    statusEl.append(el('p', { class: 'muted' }, error.message));
    return;
  }
  $('#modal-title').textContent = 'Check open ports';
  $('#modal-body').innerHTML = '';
  $('#modal-body').append(
    el('p', {}, `SentryPi will probe ${request.ports.length} common ports on ${device.display_name}.`),
    el('p', { class: 'muted small' },
      'This sends connection attempts to the device and takes up to a minute. It changes nothing '
      + 'on the device. The scan is written to the activity log.'),
  );
  const confirmButton = $('#modal-confirm');
  confirmButton.textContent = 'Start scan';
  confirmButton.className = 'primary';
  confirmButton.disabled = false;
  const close = () => { $('#modal').hidden = true; confirmButton.className = 'danger'; };
  $('#modal-cancel').onclick = close;
  confirmButton.onclick = async () => {
    confirmButton.disabled = true;
    try {
      await api(`/api/v1/portscans/${request.scan_id}/confirm`, {
        method: 'POST',
        body: JSON.stringify({ confirm_token: request.confirm_token }),
      });
      close();
      followPortScan(request.scan_id, statusEl);
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      confirmButton.disabled = false;
    }
  };
  $('#modal').hidden = false;
}

async function followPortScan(scanId, statusEl) {
  statusEl.innerHTML = '';
  statusEl.append(el('p', { class: 'muted' }, 'Scanning…'));
  for (let attempt = 0; attempt < SCAN_POLL_LIMIT; attempt += 1) {
    await new Promise((resolve) => { setTimeout(resolve, SCAN_POLL_MS); });
    let run;
    try {
      run = await api(`/api/v1/portscans/${scanId}`);
    } catch (error) {
      statusEl.textContent = error.message;
      return;
    }
    if (run.status === 'running') continue;
    renderPortScan(run, statusEl);
    return;
  }
  statusEl.textContent = 'The scan is taking longer than expected; check the activity log later.';
}

function renderPortScan(run, statusEl) {
  statusEl.innerHTML = '';
  if (run.status !== 'done') {
    statusEl.append(el('p', { class: 'muted' }, `The scan did not finish: ${run.error || run.status}.`));
    return;
  }
  const open = run.open_ports || [];
  statusEl.append(el('p', { 'data-scan-result': 'done' }, open.length
    ? `${open.length} open port${open.length === 1 ? '' : 's'} found.`
    : 'No open ports found among those checked.'));
  if (!open.length) return;
  const list = el('ul', { class: 'feed compact' });
  for (const port of open) {
    const name = port.service || 'unknown service';
    const detail = state.mode === 'pro'
      ? `${port.port}/${port.proto || 'tcp'} ${name}${port.product ? ` · ${port.product} ${port.version || ''}` : ''}`
      : name;
    list.append(el('li', {}, detail.trim()));
  }
  statusEl.append(list);
}

/* Owner edits (FR-04): a name of their own, labels, and whether the device may be
   actively scanned. The server keeps the owner's fragile choice over the
   classifier and the 72-hour default. */
function deviceEditForm(device) {
  const scanNote = el('p', { class: 'muted small' });
  const fragileBox = el('input', { type: 'checkbox', name: 'fragile' });
  fragileBox.checked = Boolean(device.fragile);
  const explain = () => {
    scanNote.textContent = fragileBox.checked
      ? 'SentryPi will only watch this device. It will never probe it for weaknesses.'
      : 'SentryPi may check this device for known weaknesses during the nightly scan at 02:00.';
  };
  fragileBox.addEventListener('change', explain);
  explain();

  const nameInput = el('input', {
    name: 'name', maxlength: '64', placeholder: device.hostname || device.vendor || 'Name this device',
  });
  nameInput.value = device.name || '';
  const labelsInput = el('input', { name: 'labels', placeholder: 'e.g. kitchen, kids' });
  labelsInput.value = (device.labels || []).join(', ');

  const save = el('button', { type: 'submit', class: 'primary' }, 'Save');
  const form = el('form', { class: 'device-edit', novalidate: '' },
    el('h3', {}, 'About this device'),
    el('label', {}, 'Name', nameInput),
    el('label', {}, 'Labels (comma separated)', labelsInput),
    el('label', { class: 'check' }, fragileBox, 'Fragile: never scan this device'),
    scanNote,
    el('div', { class: 'row' }, save));

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const labels = labelsInput.value.split(',').map((v) => v.trim()).filter(Boolean);
    save.disabled = true;
    save.setAttribute('aria-busy', 'true');
    try {
      await api(`/api/v1/devices/${device.device_id}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: nameInput.value.trim() || null, labels, fragile: fragileBox.checked }),
      });
      toast('Device updated', 'ok');
      await refreshDevices();
      openDevice(device.device_id);
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      save.disabled = false;
      save.removeAttribute('aria-busy');
    }
  });
  return form;
}

/* A device's alert opens in the overview; a closed one needs the "All" filter to be there. */
async function showAlertFromDrawer(alert) {
  closeDrawer();
  selectTab('overview');
  if (!OPEN_STATUSES.includes(alertStatus(alert)) && state.alertFilter === 'open') {
    state.alertFilter = 'all';
    $('#alert-filter').value = 'all';
  }
  state.openAlert = alert.alert_id;
  await refreshAlerts().catch(() => {});
  openAlertInFeed(alert.alert_id);
}

function closeDrawer() {
  state.openDeviceId = null;
  $('#device-drawer').hidden = true;
  $('#device-drawer').setAttribute('aria-hidden', 'true');
  $('#drawer-backdrop').hidden = true;
}

/* ── remediation (two-phase) ────────────────────────────────────── */

/** Why nothing can be blocked from here, or null. */
function blockingUnavailable() {
  return state.status && state.status.topology === 'passive'
    ? 'SentryPi only listens on this network, so it cannot block. Use your router to cut a device off.' : null;
}

async function requestRemediation(action, target, deviceId, label, alertId) {
  let request;
  try {
    request = await api('/api/v1/remediation/request', {
      method: 'POST',
      body: JSON.stringify({ action, target, device_id: deviceId, alert_id: alertId || null }),
    });
  } catch (error) {
    toast(error.message, 'error');
    return;
  }

  const summary = {
    block_mac: 'This device will be disconnected from the network immediately.',
    block_ip: 'Traffic to and from this address will be dropped.',
    rate_limit: 'This device will be slowed down but will stay connected.',
  }[action] || 'This changes how the device can use the network.';

  $('#modal-title').textContent = label;
  $('#modal-body').innerHTML = '';
  $('#modal-body').append(
    el('p', {}, summary),
    el('p', { class: 'muted small' },
      `Target: ${target}. The change is recorded against your account.`),
    el('p', { class: 'muted small' },
      'If you are not in the same room as the device, consider whether you can undo this easily.'),
  );

  const confirmButton = $('#modal-confirm');
  const cancelButton = $('#modal-cancel');
  confirmButton.textContent = 'Confirm and apply';
  confirmButton.disabled = false;

  const close = () => { $('#modal').hidden = true; };
  cancelButton.onclick = close;
  confirmButton.onclick = async () => {
    confirmButton.disabled = true;
    try {
      const result = await api('/api/v1/remediation/confirm', {
        method: 'POST',
        body: JSON.stringify({ action_id: request.action_id, confirm_token: request.confirm_token }),
      });
      close();
      if (result.ok) toast('Applied. You can undo this from the activity log.', 'ok');
      else toast(result.error || 'The action could not be applied.', 'error');
      await refreshAudit();
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      confirmButton.disabled = false;
    }
  };
  $('#modal').hidden = false;
}

/* ── audit ──────────────────────────────────────────────────────── */

async function refreshAudit() {
  try {
    const [history, verification, pending] = await Promise.all([
      api('/api/v1/remediation/history?limit=100'),
      api('/api/v1/remediation/audit-verify'),
      api('/api/v1/remediation/pending'),
    ]);
    $('#audit-integrity').textContent = verification.ok
      ? `chain verified (${verification.entries} entries)` : `chain broken at row ${verification.first_bad_row}`;
    $('#audit-integrity').className = `pill ${verification.ok ? 'ok' : 'bad'}`;

    const rows = $('#audit-rows');
    rows.innerHTML = '';
    if (!history.length) {
      rows.append(el('tr', {}, el('td', { colspan: '5', class: 'empty' }, 'No actions taken yet.')));
    }
    for (const entry of history) {
      rows.append(el('tr', {},
        el('td', {}, ago(entry.ts)),
        el('td', {}, entry.action),
        el('td', {}, entry.target),
        el('td', {}, entry.actor),
        el('td', {}, entry.status)));
    }

    const list = $('#pending-feed');
    list.innerHTML = '';
    if (!pending.length) {
      list.append(el('li', { class: 'empty' }, 'No actions are waiting for confirmation.'));
    }
    for (const item of pending) {
      list.append(el('li', {},
        el('div', { class: 'title' },
          el('strong', {}, `${item.action} → ${item.target}`),
          el('span', { class: 'muted small' }, ago(item.requested_ts))),
        el('p', { class: 'muted small' }, `Requested by ${item.requested_by}. Expires if not confirmed.`)));
    }
  } catch { /* the audit tab is not critical */ }
}

/* ── system ─────────────────────────────────────────────────────── */

async function refreshCapture() {
  const { source: c, now } = await api('/api/v1/capture');
  noteServerNow(now);
  state.capture = c;
  renderVisibility();
  const STATES = { capturing: 'receiving packets', quiet: 'open, but no packets are arriving', error: 'failing', stopped: 'stopped' };
  const facts = [['State', c.simulated ? 'simulated traffic' : (STATES[c.state] || c.state)]];
  const n = (value) => Number(value).toLocaleString();
  if (c.interface) facts.push(['Interface', `${c.interface}, link ${c.link}`]);
  if (c.error) facts.push(['Error', c.error]);
  else if (c.last_error) facts.push(['Last error', `${c.last_error} (${ago(c.last_error_ts)})`]);
  if (c.last_packet_ts) facts.push(['Last packet', ago(c.last_packet_ts)]);
  const seen = c.visibility;
  if (seen && !c.simulated) {
    facts.push(['Hearing', `${seen.title}. ${seen.detail}`],
      ['Between other devices', n(seen.totals.unicast_third_party)],
      ['To or from SentryPi', n(seen.totals.unicast_appliance)],
      ['Broadcast and multicast', `${n(seen.totals.broadcast)} and ${n(seen.totals.multicast)}`]);
  }
  if (c.received !== undefined) facts.push(['Received', n(c.received)]);
  facts.push(['Analysed', `${n(c.analysed)} (${bytes(c.analysed_bytes)})`]);
  if (c.unsupported !== undefined) {
    facts.push(['Not analysed: IPv6', `${n(c.unsupported_ipv6)} (${bytes(c.unsupported_ipv6_bytes)}). `
      + 'SentryPi only counts IPv6: no rule looks at it, and it raises no alert.'],
    ['Not analysed: other', n(c.unsupported_other)]);
  }
  if (c.dropped !== undefined) {
    facts.push(['Lost by the kernel', n(c.dropped_kernel)], ['Lost by SentryPi', n(c.dropped_queue)]);
  }
  if (c.malformed) facts.push(['Unreadable', n(c.malformed)]);
  $('#capture-dl').replaceChildren(...facts.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, String(v))]));
}

const refreshCaptureSoon = throttle(refreshCapture, 5000, '/api/v1/capture');

async function refreshSystem() {
  refreshCapture().catch(() => {});
  try {
    const diagnostics = await api('/api/v1/diagnostics');
    $('#diagnostics').textContent = JSON.stringify(diagnostics, null, 2);

    const dl = $('#system-dl');
    dl.innerHTML = '';
    const facts = [
      ['Environment', diagnostics.settings.env],
      ['Hardware mode', diagnostics.settings.hal],
      ['Placement', diagnostics.settings.topology],
      ['Cache', diagnostics.settings.cache],
      ['Translation', diagnostics.settings.llm_mode],
      ['Schema', diagnostics.storage.schema_version],
      ['Database', diagnostics.storage.integrity_ok ? 'integrity ok' : 'CHECK FAILED'],
    ];
    for (const [k, v] of facts) dl.append(el('dt', {}, k), el('dd', {}, String(v)));

    const privacy = $('#privacy-dl');
    privacy.innerHTML = '';
    const p = diagnostics.privacy || {};
    privacy.append(
      el('dt', {}, 'Private addresses sent out'), el('dd', {}, 'never'),
      el('dt', {}, 'Blocked lookups'), el('dd', {}, String(p.private_addresses_blocked ?? 0)),
      el('dt', {}, 'GeoLite2 database'), el('dd', {}, p.geolite2_loaded ? 'loaded' : 'not installed (locations show as unknown; nothing is looked up online)'),
      el('dt', {}, 'LLM'), el('dd', {}, (diagnostics.llm && diagnostics.llm.enabled) ? 'enabled' : 'disabled; templates in use'),
      el('dt', {}, 'Threat intelligence'), el('dd', {}, threatIntelText(diagnostics.threat_intel)),
    );
    refreshBackups().catch(() => {});

    const rules = await api('/api/v1/rules');
    const list = $('#rules-list');
    list.innerHTML = '';
    for (const rule of rules) {
      list.append(el('li', {},
        el('div', { class: 'title' },
          el('strong', {}, `${rule.name.replace(/_/g, ' ')}`, state.mode === 'pro' ? el('span', { class: 'mono muted small' }, ` ${rule.id}`) : null),
          el('span', { class: `sev sev-${rule.severity}` }, rule.severity)),
        state.mode === 'pro' ? el('p', { class: 'muted small' }, rule.description) : null,
        rule.status === 'inert' ? el('p', { class: 'muted small' }, `Waiting for data: ${rule.status_detail}`) : null));
    }
  } catch { /* ignore */ }
}

function threatIntelText(intel) {
  if (!intel || !intel.enabled) return 'off (no provider configured; nothing is looked up)';
  const providers = Object.entries(intel.providers || {})
    .filter(([, status]) => status.enabled).map(([name]) => name).join(', ');
  return `on (${providers}); only public addresses are looked up, `
    + `${intel.used_today}/${intel.daily_limit} lookups today`;
}

/* ── backups ────────────────────────────────────────────────────── */

async function refreshBackups() {
  const list = $('#backups-list');
  if (!list) return;
  const data = await api('/api/v1/backups');
  const note = $('#backup-note');
  if (!data.available) {
    note.textContent = 'Backups are not available: the database is not stored on disk.';
    $('#backup-now').disabled = true;
    list.innerHTML = '';
    return;
  }
  const schedule = data.schedule.enabled
    ? `A backup is taken every day after ${String(data.schedule.hour).padStart(2, '0')}:00`
    : 'Daily backups are off';
  note.textContent = `${schedule}; backups are kept for ${data.retention_days} days and are `
    + (data.encrypted ? 'encrypted.' : 'not encrypted (set SENTRYPI_BACKUP_KEY to encrypt them).');
  list.innerHTML = '';
  if (!data.backups.length) {
    list.append(el('li', { class: 'empty' }, 'No backups yet.'));
    return;
  }
  for (const backup of data.backups) {
    list.append(el('li', { 'data-backup-id': backup.backup_id },
      el('div', { class: 'title' },
        el('strong', {}, new Date(backup.timestamp * 1000).toLocaleString()),
        el('span', { class: 'muted small' }, bytes(backup.size))),
      backup.notes ? el('p', { class: 'muted small' }, backup.notes) : null,
      el('div', { class: 'row end' },
        el('button', { class: 'ghost small', onclick: () => verifyBackup(backup) }, 'Check'),
        el('button', { class: 'ghost small', onclick: () => restoreBackup(backup) }, 'Restore…'))));
  }
}

async function backupNow() {
  const button = $('#backup-now');
  button.disabled = true;
  try {
    await api('/api/v1/backups', { method: 'POST', body: '{}' });
    toast('Backup saved', 'ok');
    await refreshBackups();
  } catch (error) {
    toast(error.message, 'error');
  } finally {
    button.disabled = false;
  }
}

async function verifyBackup(backup) {
  try {
    const result = await api(`/api/v1/backups/${backup.backup_id}/verify`, { method: 'POST', body: '{}' });
    if (result.ok) toast('This backup is intact.', 'ok');
    else toast(`This backup failed its check: ${result.errors.join('; ')}`, 'error');
  } catch (error) {
    toast(error.message, 'error');
  }
}

function restoreBackup(backup) {
  const password = el('input', { type: 'password', name: 'password', autocomplete: 'current-password' });
  $('#modal-title').textContent = 'Restore this backup';
  $('#modal-body').innerHTML = '';
  $('#modal-body').append(
    el('p', {}, `Everything SentryPi knows will be replaced with the backup from `
      + `${new Date(backup.timestamp * 1000).toLocaleString()}.`),
    el('p', { class: 'muted small' },
      'A backup of the current state is taken first, so this can be undone by restoring that one. '
      + 'You may need to sign in again afterwards.'),
    el('label', {}, 'Your password', password),
  );
  const confirmButton = $('#modal-confirm');
  confirmButton.textContent = 'Restore';
  confirmButton.disabled = false;
  const close = () => { $('#modal').hidden = true; };
  $('#modal-cancel').onclick = close;
  confirmButton.onclick = async () => {
    confirmButton.disabled = true;
    try {
      const result = await api(`/api/v1/backups/${backup.backup_id}/restore`, {
        method: 'POST',
        body: JSON.stringify({ confirm: true, password: password.value }),
      });
      close();
      toast(result.warnings && result.warnings.length
        ? `Restored, with warnings: ${result.warnings.join('; ')}` : 'Restored', 'ok');
      await refreshAll().catch(() => {});
    } catch (error) {
      toast(error.message, 'error');
    } finally {
      confirmButton.disabled = false;
    }
  };
  $('#modal').hidden = false;
  password.focus();
}

/* ── refresh ────────────────────────────────────────────────────── */

// Several things refresh the feed (the stream, timers, a status change). Responses can
// arrive out of order, so only the newest request may render: an older one would put
// back an alert that was just resolved.
let alertsGeneration = 0;

/** The counts, unless newer ones are already shown: an answer can overtake a pushed event. */
function applyCounts(counts) {
  if (state.counts && counts.now < state.counts.now && Date.now() - state.countsAt < COUNTS_MAX_AGE_MS) return;
  state.counts = counts;
  state.countsAt = Date.now();
  noteServerNow(counts.now);
  renderCounts();
}

// The stream pushes the counts with every change and once a minute. Older than this, it is
// not doing so, and the page asks for them itself.
const COUNTS_MAX_AGE_MS = 90000;

async function refreshAlerts() {
  const generation = ++alertsGeneration;
  const pushed = streamLive && Date.now() - state.countsAt < COUNTS_MAX_AGE_MS;
  const [alerts, counts] = await Promise.all([
    api(alertsUrl()), pushed ? null : api('/api/v1/alerts/summary')]);
  if (counts) applyCounts(counts);
  if (generation !== alertsGeneration) return;
  state.alerts = alerts;
  renderFeed(state.alerts);
}

const refreshAlertsSoon = throttle(refreshAlerts, 3000, '/api/v1/alerts');

/** In the order they joined: the API lists the most recently seen first, which would
 * shuffle the page on every refresh. */
function inJoinOrder(devices) {
  return [...devices].sort((a, b) => a.first_seen - b.first_seen || a.device_id.localeCompare(b.device_id));
}

async function refreshDevices() {
  state.devices = inJoinOrder(await api('/api/v1/devices'));
  renderDevices();
  renderCounts();
  renderQueue();
  renderDialCenter(null);
  await refreshDrawer();
}

const refreshDevicesSoon = throttle(refreshDevices, 3000, '/api/v1/devices');

async function refreshAll() {
  try {
    const generation = ++alertsGeneration;
    const [status, alerts, devices, counts, onboarding] = await Promise.all([
      api('/api/v1/status'),
      api(alertsUrl()),
      api('/api/v1/devices'),
      api('/api/v1/alerts/summary'),
      api('/api/v1/onboarding/state'),
    ]);
    if (generation === alertsGeneration) state.alerts = alerts;
    applyCounts(counts);
    state.devices = inJoinOrder(devices);
    state.status = status;
    state.capture = status.capture;
    noteServerNow(status.now);

    $('#env-pill').textContent = status.env;
    $('#hal-pill').textContent = status.capture.simulated ? 'simulated data' : status.hal;
    renderFeed(state.alerts);
    renderDevices();
    renderCounts();
    renderQueue();
    renderVisibility();
    renderVitals({ health: status.health && status.health.reading });
    refreshMap().catch(() => {});
    refreshMutes().catch(() => {});

    if (!onboarding.consent) {
      const banner = $('#consent-banner');
      banner.hidden = false;
      banner.innerHTML = '';
      banner.append(
        el('strong', {}, 'Before monitoring starts'),
        el('p', { class: 'small' }, onboarding.consent_text),
        el('button', {
          class: 'primary',
          onclick: async () => {
            await api('/api/v1/onboarding/consent', { method: 'POST', body: JSON.stringify({ accepted: true }) });
            banner.hidden = true;
            toast('Consent recorded.', 'ok');
          },
        }, 'I confirm and accept'));
    }

    const warnings = $('#warnings');
    warnings.innerHTML = '';
    // A critical warning keeps its own banner; standing notes about the setup fold into one line.
    const notes = [];
    for (const warning of onboarding.warnings || []) {
      if (warning.level !== 'critical') { notes.push(warning); continue; }
      warnings.append(el('div', { class: 'banner critical' },
        el('strong', {}, warning.title), el('p', { class: 'small' }, warning.detail)));
    }
    if (notes.length) {
      warnings.append(el('details', { class: 'notices' },
        el('summary', {}, `${notes.length} note${notes.length === 1 ? '' : 's'} about this setup`),
        el('dl', {}, notes.flatMap((n) => [el('dt', {}, n.title), el('dd', {}, n.detail)]))));
    }

    $('#device-grid').dataset.ready = '1';
  } catch (error) {
    if (error.status === 401) { signOut(); return; }
    toast(error.message, 'error');
    // Too many tabs opened at once: this one would otherwise stay empty.
    if (error.status === 429) setTimeout(() => { if (state.authenticated) refreshAll(); }, error.retryMs);
  }
}

/* Network map (blueprint 12.1): countries this network sent data to, placed on an
   equirectangular world outline (/world.svg covers 90N to 60S). Countries come from
   the appliance's local GeoIP data only; nothing is looked up online. */
const MAP_SOUTH = -60;

async function refreshMap() {
  const data = await api('/api/v1/map');
  const map = $('#map');
  const note = $('#map-note');
  const list = $('#map-list');
  map.innerHTML = '';
  list.innerHTML = '';
  map.append(el('img', { src: '/world.svg', alt: '', class: 'world' }));

  const countries = data.countries || [];
  const max = Math.max(...countries.map((c) => Number(c.bytes) || 0), 1);
  for (const country of countries.slice(0, 40)) {
    const lat = Math.max(Number(country.lat), MAP_SOUTH);
    const size = 10 + Math.sqrt((Number(country.bytes) || 0) / max) * 30;
    const devices = `${country.device_count} device${country.device_count === 1 ? '' : 's'}`;
    map.append(el('div', {
      class: 'marker',
      title: `${country.name}: ${bytes(country.bytes)} from ${devices}`,
      style: {
        left: `${(((Number(country.lon) + 180) / 360) * 100).toFixed(2)}%`,
        top: `${(((90 - lat) / (90 - MAP_SOUTH)) * 100).toFixed(2)}%`,
        width: `${size.toFixed(0)}px`,
        height: `${size.toFixed(0)}px`,
      },
    }, size > 26 ? country.code : ''));
  }

  const total = Number(data.total_bytes) || 0;
  for (const country of countries.slice(0, 5)) {
    const share = total ? Math.round((Number(country.bytes) / total) * 100) : 0;
    list.append(el('li', {}, `${country.name}: ${bytes(country.bytes)} (${share}%)`));
  }
  const unknown = data.unknown || {};
  const notes = [];
  if (!total) notes.push('No traffic to the internet recorded yet.');
  if (data.source === 'simulated') notes.push('Simulated locations: this appliance runs on mock hardware.');
  if (data.source === 'none' && total) {
    notes.push('Locations need the free GeoLite2 country database on the appliance (see the docs).');
  }
  if (Number(unknown.bytes) > 0 && total) {
    notes.push(`${bytes(unknown.bytes)} went to ${unknown.destinations} address${unknown.destinations === 1 ? '' : 'es'} with no known location.`);
  }
  note.textContent = notes.join(' ');

  if (state.mode === 'pro' && (data.top_destinations || []).length) {
    const rows = data.top_destinations.slice(0, 8).map((d) => el('tr', {},
      el('td', {}, el('code', {}, d.ip)),
      el('td', {}, d.country || '—'),
      el('td', {}, bytes(d.bytes)),
      el('td', {}, (d.devices || []).join(', '))));
    list.append(el('li', { class: 'map-table' }, el('table', { class: 'table compact' },
      el('thead', {}, el('tr', {}, el('th', {}, 'Address'), el('th', {}, 'Country'),
        el('th', {}, 'Data'), el('th', {}, 'Devices'))),
      el('tbody', {}, rows))));
  }
}

const refreshMapSoon = throttle(refreshMap, 30000, '/api/v1/map');

/* ── wiring ─────────────────────────────────────────────────────── */

function signOut({ revoke = false } = {}) {
  // With an HttpOnly cookie, clearing local state alone would not sign out: a reload
  // would restore the session. A user-initiated sign-out revokes it server-side.
  if (revoke && state.authenticated) {
    api('/api/v1/auth/logout', { method: 'POST', body: '{}' }).catch(() => {});
  }
  state.authenticated = false;
  state.session = null;
  localStorage.removeItem('sentrypi.token'); // left over from older builds
  if (stream) stream.close();
  stream = null;
  streamLive = false;
  show('login-view');
}

function applyMode(mode) {
  state.mode = mode;
  $$('.mode-toggle button').forEach((b) => {
    b.classList.toggle('active', b.dataset.mode === mode);
    b.setAttribute('aria-pressed', String(b.dataset.mode === mode));
  });
  document.body.dataset.mode = mode;
  renderFeed(state.alerts);
  renderDevices();
  announce('mode', { mode });
}

function setMode(mode) {
  applyMode(mode);
  api('/api/v1/settings/mode', { method: 'POST', body: JSON.stringify({ mode }) })
    .then(() => {
      refreshMap();
      refreshDevices().catch(() => {}); // addresses are only sent in Professional mode
      // The stream is filtered by the mode the session had when it connected, so
      // reconnect; otherwise live alerts keep arriving without their technical detail.
      if (state.authenticated) connectStream();
    })
    .catch(() => {});
}

function selectTab(name) {
  const tab = $(`.tab[data-tab="${name}"]`);
  if (!tab) return;
  $$('.tab').forEach((t) => {
    t.classList.toggle('active', t === tab);
    t.setAttribute('aria-selected', String(t === tab));
  });
  $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.dataset.panel === name));
  if (name === 'audit') refreshAudit();
  if (name === 'system') refreshSystem();
  announce('tab', { tab: name });
}

function wire() {
  $('#login-form').addEventListener('submit', (event) => {
    event.preventDefault();
    doLogin(event.target);
  });
  $('#password-form').addEventListener('submit', (event) => {
    event.preventDefault();
    changePassword(event.target);
  });
  $('#recovery-btn').addEventListener('click', useRecoveryKey);
  $('#backup-now').addEventListener('click', backupNow);
  $('#feed-more').addEventListener('click', () => {
    state.showAllAlerts = !state.showAllAlerts;
    renderFeed(state.alerts);
  });
  $('#gate-ring').append(dialFace({ labels: false }));
  $('#signout').addEventListener('click', () => signOut({ revoke: true }));
  $('#alert-filter').addEventListener('change', (event) => {
    state.alertFilter = event.target.value;
    refreshAlerts().catch((error) => toast(error.message, 'error'));
  });
  $$('.mode-toggle button').forEach((button) => {
    button.addEventListener('click', () => setMode(button.dataset.mode));
  });
  $$('.tab').forEach((tab) => {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab));
  });
  $('[data-close-drawer]').addEventListener('click', closeDrawer);
  $('#drawer-backdrop').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') { closeDrawer(); $('#modal').hidden = true; }
  });
  setInterval(refreshDevicesSoon, 20000);
  setInterval(refreshAlertsSoon, 45000);
  setInterval(() => { if (state.authenticated && !$('#dial').classList.contains('hovering')) renderOverviewDial(); }, 60000);
  setInterval(refreshMapSoon, 60000);
  setInterval(() => {
    if ($('.tab-panel[data-panel="system"]').classList.contains('active')) refreshCaptureSoon();
  }, 10000);
  setInterval(refreshToken, 60000);
  const markActivity = () => { state.lastActivity = Date.now(); };
  document.addEventListener('pointerdown', markActivity, { passive: true });
  document.addEventListener('keydown', markActivity);
  document.addEventListener('visibilitychange', () => { markActivity(); followVisibility(); });
}

async function boot() {
  wire();
  localStorage.removeItem('sentrypi.token'); // never store credentials in script-readable storage
  try {
    // The HttpOnly cookie, if still valid, restores the session after a reload.
    state.session = await api('/api/v1/auth/session');
    state.authenticated = true;
    applyMode(state.session.mode || 'layman');
    await afterLogin();
  } catch {
    signOut();
  }
}

boot();
