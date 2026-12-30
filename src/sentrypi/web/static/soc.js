/* SentryPi SOC view: live security monitoring for the Professional mode.
 *
 * Loaded after app.js and uses its helpers ($, at, el, icon, api, ago, toast, state,
 * SEVERITY, alertStatus, setAlertStatus, dismissAlert, openDevice, selectTab).
 * It does not open its own connection: app.js re-announces the event stream as
 * `sentrypi:alert` / `sentrypi:stream` document events, and tab and mode changes as
 * `sentrypi:tab` / `sentrypi:mode`.
 *
 * Data: /api/v1/soc/overview (counters, timeline, sensors), /api/v1/soc/alerts
 * (filtered history), /api/v1/soc/rules (the detection catalogue with hit counts),
 * /api/v1/soc/attack (ATT&CK coverage), /api/v1/soc/network (Zeek's network events)
 * and /api/v1/soc/alerts/<id>/network (what Zeek saw around one alert).
 * New alerts arrive live and are inserted at the top when they match the filters.
 */
'use strict';

const soc = {
  window: '1h',
  alerts: [],
  selected: null,
  paused: false,
  queued: [],
  overview: null,
  rules: [],
  rulesById: {},
  categories: {},
  ruleFilter: null, // { source, rule_id, label }
  loaded: false,
  generation: 0,
  networkGeneration: 0,
  attack: null,
  attackDomain: 'enterprise',
  network: null,
  view: 'alerts', // alerts | trends | network | rules | attack
};

const SOC_LIMIT = 300;
const SOC_ENGINES = {
  snort: 'Snort 3',
  rules: 'Behaviour rules',
  suricata: 'Suricata',
  zeek: 'Zeek',
  anomaly: 'Behaviour learning',
  dns: 'DNS filter',
  scan: 'Vulnerability scan',
  health: 'Appliance health',
  system: 'System',
};
const SOC_BANDS = [
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'other', label: 'Medium and lower' },
];
const SOC_STATUS_LABEL = {
  new: 'New', acknowledged: 'Acknowledged', resolved: 'Resolved', dismissed: 'Dismissed', suppressed: 'Muted',
};

function socPanelActive() {
  const panel = $('.tab-panel[data-panel="soc"]');
  return state.authenticated && state.mode === 'pro' && panel && panel.classList.contains('active');
}

/* Snort messages carry a "SENTRYPI " prefix so they are findable in Snort's own logs;
 * in the console every row is ours, so it is noise. */
function socTitle(alert) {
  return String(alert.title || '').replace(/^SENTRYPI\s+/, '');
}

function socTime(ts) {
  if (!ts) return '—';
  const date = new Date(Number(ts) * 1000);
  const sameDay = new Date(serverNow() * 1000).toDateString() === date.toDateString();
  return sameDay ? date.toLocaleTimeString() : date.toLocaleString();
}

/* The SOC shows one job at a time under a shared timeline. */
function socShowView(name) {
  soc.view = name;
  $$('[data-soc-view]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.socView === name)));
  $$('[data-soc-panel]').forEach((p) => { p.hidden = p.dataset.socPanel !== name; });
  if (name === 'alerts' && soc.overview) renderSocTimeline(); // it is drawn to the width it is shown at
}

/* ── filters ───────────────────────────────────────────────────── */

function socFilters() {
  const form = new FormData($('#soc-filters'));
  return {
    q: String(form.get('q') || '').trim(),
    min_severity: String(form.get('min_severity') || ''),
    source: String(form.get('source') || ''),
    category: String(form.get('category') || ''),
    status: String(form.get('status') || 'open'),
  };
}

function socQuery() {
  const f = socFilters();
  const params = new URLSearchParams({ limit: String(SOC_LIMIT) });
  for (const key of ['q', 'min_severity', 'source', 'category', 'status']) {
    if (f[key]) params.set(key, f[key]);
  }
  if (soc.ruleFilter) params.set('rule_id', soc.ruleFilter.rule_id);
  return params;
}

function alertCategory(alert) {
  return (alert.evidence && alert.evidence.soc_category) || '';
}

/* The server filters history; this decides whether a live alert joins the list. */
function socMatches(alert) {
  const f = socFilters();
  const rank = (SEVERITY[alert.severity] || SEVERITY.info).rank;
  if (f.min_severity && rank < SEVERITY[f.min_severity].rank) return false;
  if (f.source && !f.source.split(',').includes(alert.source)) return false;
  if (f.category && alertCategory(alert) !== f.category) return false;
  const status = alertStatus(alert);
  if (f.status === 'open' && !OPEN_STATUSES.includes(status)) return false;
  if (f.status !== 'open' && f.status !== 'all' && !f.status.split(',').includes(status)) return false;
  if (soc.ruleFilter && alert.rule_id !== soc.ruleFilter.rule_id) return false;
  if (f.q) {
    const haystack = [alert.title, alert.description, alert.device_name, alert.rule_id,
      JSON.stringify(alert.evidence || {})].join(' ').toLowerCase();
    if (!haystack.includes(f.q.toLowerCase())) return false;
  }
  return true;
}

/* ── loading ───────────────────────────────────────────────────── */

async function socRefreshAlerts({ highlightNew = false } = {}) {
  const generation = ++soc.generation;
  const epoch = state.epoch;
  let alerts;
  try {
    alerts = await api(`/api/v1/soc/alerts?${socQuery()}`);
  } catch (error) {
    if (generation === soc.generation && epoch === state.epoch && error.status !== 429) socRowsFailed(error);
    throw error;
  }
  if (generation !== soc.generation || epoch !== state.epoch) return; // a newer filter or mode change won
  const before = new Set(soc.alerts.map((a) => a.alert_id));
  const fresh = highlightNew ? new Set(alerts.filter((a) => !before.has(a.alert_id)).map((a) => a.alert_id)) : new Set();
  soc.alerts = alerts;
  soc.queued = [];
  if (soc.selected) {
    soc.selected = alerts.find((a) => a.alert_id === soc.selected.alert_id) || soc.selected;
  }
  renderSocRows(fresh);
  renderSocQueued();
}

/** The list may answer another filter than the one now set, so it must not stay as if it did. */
function socRowsFailed(error) {
  soc.alerts = [];
  at('#soc-rows').replaceChildren(el('tr', {}, el('td', { colspan: '5' },
    el('div', { class: 'empty-state' }, `The alerts could not be loaded. ${error.message}`))));
  at('#soc-count').replaceChildren('Not known how many alerts match · ', el('button', {
    class: 'ghost small', onclick: () => socRefreshAlerts().catch(() => {}),
  }, 'Try again'));
}

/* Live alerts trigger a reload rather than inserting the event's copy: an alert.new event
 * can arrive after the alert was resolved, and its stale "new" status would put a closed
 * alert back in the list. Bursts are coalesced into one reload. */
const socReloadSoon = throttle(
  () => (socPanelActive() ? socRefreshAlerts({ highlightNew: true }) : null), 3000, '/api/v1/soc/alerts');

async function socRefreshOverview() {
  const epoch = state.epoch;
  const asked = soc.window;
  let overview;
  try {
    overview = await api(`/api/v1/soc/overview?window=${asked}`);
  } catch (error) {
    if (epoch === state.epoch && asked === soc.window && error.status !== 429) socOverviewFailed(error);
    throw error;
  }
  if (epoch !== state.epoch || asked !== soc.window) return;
  soc.overview = overview;
  at('#soc-kpis').classList.remove('stale');
  noteServerNow(soc.overview.now);
  soc.categories = soc.overview.categories || soc.categories;
  fillCategorySelects();
  renderSocKpis();
  renderSocTimeline();
  renderSocSensors();
  renderSocCategories();
  renderSocTop();
}

/** Old numbers for the same window stay, marked as old. For another window nothing is known. */
function socOverviewFailed(error) {
  const sameWindow = soc.overview && soc.overview.window === soc.window;
  at('#soc-kpis').classList.add('stale');
  if (sameWindow) {
    if (!$('#soc-kpis .soc-stale')) {
      at('#soc-kpis').append(el('p', { class: 'soc-stale small' }, `Could not be refreshed since ${socTime(soc.overview.now)}.`));
    }
    return;
  }
  soc.overview = null;
  at('#soc-kpis').replaceChildren(el('p', { class: 'soc-stale small' }, `The numbers could not be loaded. ${error.message}`));
  for (const id of ['#soc-timeline', '#soc-timeline-rows', '#soc-sensors', '#soc-categories', '#soc-top-rules', '#soc-top-devices']) {
    at(id).replaceChildren();
  }
  at('#soc-sensors').append(el('li', { class: 'muted' }, 'It is not known whether the sensors work.'));
}

async function socRefreshRules() {
  const epoch = state.epoch;
  let body;
  try {
    body = await api('/api/v1/soc/rules');
  } catch (error) {
    if (epoch === state.epoch && !soc.rules.length && error.status !== 429) {
      at('#soc-rule-rows').replaceChildren(el('tr', {}, el('td', { colspan: '9', class: 'muted' }, `The rules could not be loaded. ${error.message}`)));
    }
    throw error;
  }
  if (epoch !== state.epoch) return;
  soc.rules = body.rules;
  soc.rulesById = Object.fromEntries(body.rules.map((r) => [`${r.engine}|${r.rule_id}`, r]));
  soc.categories = body.categories || soc.categories;
  fillCategorySelects();
  renderSocRules();
}

async function socRefreshAttack() {
  const epoch = state.epoch;
  const domain = soc.attackDomain;
  let attack;
  try {
    attack = await api(`/api/v1/soc/attack?domain=${domain}`);
  } catch (error) {
    if (error.status === 429 && soc.attack && soc.attack.domain === domain) return;
    attack = { error: error.message };
  }
  if (epoch !== state.epoch || domain !== soc.attackDomain) return;
  soc.attack = attack;
  renderSocAttack();
}

const SOC_NET_KINDS = { conn: 'Connection', dns: 'DNS', http: 'Web', ssl: 'TLS' };

async function socRefreshNetwork() {
  const form = new FormData($('#soc-network-filters'));
  const params = new URLSearchParams({ limit: '100' });
  for (const name of ['q', 'ip', 'kind']) {
    const value = String(form.get(name) || '').trim();
    if (value) params.set(name, value);
  }
  const epoch = state.epoch;
  const generation = ++soc.networkGeneration;
  let network;
  try {
    network = await api(`/api/v1/soc/network?${params}`);
  } catch (error) {
    if (error.status === 429 && soc.network) return;
    network = { error: error.message };
  }
  if (epoch !== state.epoch || generation !== soc.networkGeneration) return;
  soc.network = network;
  renderSocNetwork();
}

function socNetEndpoints(event) {
  const side = (ip, port) => (ip ? `${ip}${port !== null && port !== undefined ? `:${port}` : ''}` : '?');
  return `${side(event.src_ip, event.src_port)} → ${side(event.dst_ip, event.dst_port)}`;
}

function socNetRow(event, highlight = false) {
  return el('tr', { class: highlight ? 'soc-net-match' : '' },
    el('td', { class: 'mono' }, socTime(event.ts)),
    el('td', {}, el('span', { class: 'pill' }, SOC_NET_KINDS[event.kind] || event.kind)),
    el('td', { class: 'soc-net-summary', title: JSON.stringify(event.data || {}, null, 1) }, event.summary || ''),
    el('td', {}, event.device_id
      ? el('button', { class: 'link', onclick: () => openDevice(event.device_id) }, event.device_name || event.device_id) : ''),
    el('td', { class: 'mono small' }, socNetEndpoints(event)));
}

function renderSocNetwork() {
  const body = $('#soc-network-rows');
  const note = $('#soc-network-note');
  const n = soc.network;
  body.innerHTML = '';
  if (!n) return;
  if (n.error) {
    at('#soc-network-counts').textContent = '';
    note.textContent = `The network activity could not be loaded. ${n.error}`;
    return;
  }
  const counts = n.counts_1h || {};
  at('#soc-network-counts').textContent = Object.keys(SOC_NET_KINDS)
    .map((k) => `${(counts[k] || 0).toLocaleString()} ${SOC_NET_KINDS[k].toLowerCase()}`).join(' · ') + ' in the last hour';
  for (const event of n.events) body.append(socNetRow(event));
  if (!n.enabled) note.textContent = 'Zeek is not enabled, so no network activity is recorded. deploy/zeek/setup-zeek.sh sets it up.';
  else if (!n.events.length) note.textContent = 'No network activity matches.';
  else note.textContent = `Newest ${n.events.length} records. Zeek keeps them for a few days; alerts keep their own evidence.`;
}

async function socAlertNetwork(alert, holder) {
  let body;
  try {
    body = await api(`/api/v1/soc/alerts/${encodeURIComponent(alert.alert_id)}/network`);
  } catch {
    if (soc.selected === alert) holder.replaceChildren(el('p', { class: 'small muted' }, 'Network evidence could not be loaded.'));
    return;
  }
  if (soc.selected !== alert) return;
  if (!body.events.length) {
    const why = !body.enabled ? 'Zeek is not enabled.'
      : body.ips.length ? 'Zeek recorded nothing on these addresses within 5 minutes.' : 'The alert names no address.';
    holder.replaceChildren(el('p', { class: 'small muted' }, why));
    return;
  }
  const matches = body.events.filter((e) => e.matches_alert).length;
  holder.replaceChildren(
    el('p', { class: 'small muted' }, `${body.events.length} records within 5 minutes on ${body.ips.join(', ')}`
      + (matches ? `; ${matches} from the same connection (highlighted).` : '.')),
    el('div', { class: 'soc-table-wrap' }, el('table', { class: 'table soc-table soc-net-evidence' },
      el('tbody', {}, body.events.slice(0, 25).map((e) => socNetRow(e, e.matches_alert))))),
  );
}

async function socLoad() {
  if (state.mode !== 'pro') return;
  const epoch = state.epoch;
  // Each part says itself when it could not be loaded; the others are shown all the same.
  const results = await Promise.allSettled([
    socRefreshOverview(), socRefreshRules(), socRefreshAlerts(), socRefreshAttack(), socRefreshNetwork()]);
  if (epoch !== state.epoch) return;
  soc.loaded = results.every((r) => r.status === 'fulfilled');
  if (soc.selected) renderSocDetail();
}

/** Everything here is for the Professional mode: leaving it, or signing out, takes it off the page. */
function socClear() {
  soc.generation += 1;
  Object.assign(soc, {
    alerts: [], selected: null, queued: [], overview: null, rules: [], rulesById: {}, ruleFilter: null,
    loaded: false, attack: null, network: null,
  });
  for (const id of ['kpis', 'timeline', 'timeline-rows', 'tooltip', 'rows', 'count', 'sensors', 'categories', 'top-rules',
    'top-devices', 'network-rows', 'network-note', 'network-counts', 'rule-rows', 'attack-matrix', 'attack-summary', 'attack-detail']) {
    at(`#soc-${id}`).replaceChildren();
  }
  at('#soc-attack-detail').hidden = true;
  at('#soc-tooltip').hidden = true;
  at('#soc-detail').replaceChildren(el('p', { class: 'muted' }, 'Select an alert to see its evidence, rule and history.'));
  renderSocQueued();
}

/* Counters change with every alert; a refresh every 10 s at most is enough. */
const socScheduleOverview = throttle(() => {
  if (!socPanelActive()) return null;
  socRefreshRules().catch(() => {}); // hit counts
  socRefreshAttack();
  socRefreshNetwork();
  return socRefreshOverview();
}, 10000, '/api/v1/soc/overview');

/* ── rendering: header numbers ─────────────────────────────────── */

function socKpi(label, value, detail, kind = '') {
  return el('div', { class: `soc-kpi ${kind}` },
    el('span', { class: 'soc-kpi-label small muted' }, label),
    el('strong', { class: 'soc-kpi-value' }, String(value)),
    detail ? el('span', { class: 'small muted' }, detail) : null);
}

/** Why the others are not counted as working. */
function sensorsNote(sensors) {
  const words = {};
  for (const { service_state: name } of sensors) {
    if (name !== 'operational' && name !== 'simulated') words[SERVICE_WORDS[name]?.[0] || name] = (words[SERVICE_WORDS[name]?.[0] || name] || 0) + 1;
  }
  return Object.entries(words).map(([word, n]) => `${n} ${word}`).join(', ') || 'all working';
}

function renderSocKpis() {
  const o = soc.overview;
  if (!o) return;
  const box = $('#soc-kpis');
  box.innerHTML = '';
  const openCrit = o.open_by_severity.critical + o.open_by_severity.high;
  const windowLabel = at('#soc-window').selectedOptions[0].textContent.toLowerCase();
  const engines = (o.sensors || []).filter((s) => ['operational', 'simulated'].includes(s.service_state)).length;
  box.append(
    socKpi('Open alerts', o.open_total, `${openCrit} critical or high`, openCrit ? 'crit' : ''),
    socKpi('Critical', o.by_severity.critical, windowLabel, o.by_severity.critical ? 'crit' : ''),
    socKpi('High', o.by_severity.high, windowLabel, o.by_severity.high ? 'warn' : ''),
    socKpi('All alerts', o.total, windowLabel),
    socKpi('Last 5 minutes', o.last_5m, o.last_5m ? 'new alerts' : 'quiet'),
    socKpi('Sensors working', `${engines}/${(o.sensors || []).length}`, sensorsNote(o.sensors || [])),
  );
}

/* ── rendering: timeline ───────────────────────────────────────── */

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

function bucketLabel(start, seconds) {
  const from = new Date(start * 1000);
  const to = new Date((start + seconds) * 1000);
  const opts = seconds >= 3600 ? { weekday: 'short', hour: '2-digit', minute: '2-digit' }
    : { hour: '2-digit', minute: '2-digit' };
  return `${from.toLocaleString([], opts)} to ${to.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`;
}

function renderSocTimeline() {
  const t = soc.overview && soc.overview.timeline;
  if (!t) return;
  const box = $('#soc-timeline');
  box.innerHTML = '';
  const legend = $('#soc-legend');
  legend.innerHTML = '';
  for (const band of SOC_BANDS) {
    legend.append(el('span', { class: 'soc-legend-item' }, el('span', { class: `soc-swatch band-${band.id}` }), band.label));
  }
  const n = t.series.critical.length;
  const totals = Array.from({ length: n }, (_, i) => SOC_BANDS.reduce((sum, b) => sum + t.series[b.id][i], 0));
  const max = Math.max(1, ...totals);
  const width = Math.max(320, box.clientWidth || 640);
  const height = 160;
  const pad = { left: 28, right: 4, top: 8, bottom: 22 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;
  const slot = plotW / n;
  const barW = Math.max(1, slot - 2); // 2px surface gap between bars
  const svg = svgEl('svg', { viewBox: `0 0 ${width} ${height}`, width: String(width), height: String(height) });

  // recessive grid: baseline and the top value
  const y = (v) => pad.top + plotH - (v / max) * plotH;
  svg.append(svgEl('line', { x1: pad.left, x2: width - pad.right, y1: y(0), y2: y(0), class: 'soc-axis' }));
  svg.append(svgEl('line', { x1: pad.left, x2: width - pad.right, y1: y(max), y2: y(max), class: 'soc-grid' }));
  const yLabel = (v) => {
    const text = svgEl('text', { x: pad.left - 6, y: y(v) + 4, class: 'soc-tick', 'text-anchor': 'end' });
    text.textContent = String(v);
    return text;
  };
  svg.append(yLabel(0), yLabel(max));

  for (let i = 0; i < n; i += 1) {
    const x = pad.left + i * slot + 1;
    let base = 0;
    for (const band of SOC_BANDS) { // critical sits on the baseline, where it is read first
      const v = t.series[band.id][i];
      if (!v) continue;
      const top = y(base + v);
      const h = Math.max(1, y(base) - top - (base ? 2 : 0)); // 2px gap between stacked segments
      svg.append(svgEl('rect', { x, y: top, width: barW, height: h, rx: Math.min(2, barW / 2), class: `band-${band.id}` }));
      base += v;
    }
    // A hit target the full height of the plot, wider than thin bars.
    const hit = svgEl('rect', { x: pad.left + i * slot, y: pad.top, width: slot, height: plotH, class: 'soc-hit' });
    hit.addEventListener('pointerenter', (event) => socTooltip(event, t, i));
    hit.addEventListener('pointermove', (event) => socTooltip(event, t, i));
    hit.addEventListener('pointerleave', () => { at('#soc-tooltip').hidden = true; });
    svg.append(hit);
  }

  const xLabel = (i, anchor, text) => {
    const node = svgEl('text', { x: pad.left + i * slot, y: height - 6, class: 'soc-tick', 'text-anchor': anchor });
    node.textContent = text;
    return node;
  };
  const span = n * t.bucket_s;
  const spanLabel = span >= 86400 ? `${Math.round(span / 86400)} d ago` : span >= 3600 ? `${Math.round(span / 3600)} h ago` : `${Math.round(span / 60)} min ago`;
  svg.append(xLabel(0, 'start', spanLabel), xLabel(n, 'end', 'now'));
  box.append(svg);

  const rows = $('#soc-timeline-rows');
  rows.innerHTML = '';
  for (let i = n - 1; i >= 0; i -= 1) {
    if (!totals[i]) continue;
    rows.append(el('tr', {},
      el('td', {}, bucketLabel(t.start + i * t.bucket_s, t.bucket_s)),
      ...SOC_BANDS.map((b) => el('td', {}, String(t.series[b.id][i])))));
  }
  if (!rows.children.length) rows.append(el('tr', {}, el('td', { colspan: '4', class: 'muted' }, 'No alerts in this window.')));
}

function socTooltip(event, t, i) {
  const tip = $('#soc-tooltip');
  tip.innerHTML = '';
  tip.append(el('strong', {}, bucketLabel(t.start + i * t.bucket_s, t.bucket_s)));
  for (const band of SOC_BANDS) {
    tip.append(el('div', { class: 'soc-legend-item' }, el('span', { class: `soc-swatch band-${band.id}` }),
      `${band.label}: ${t.series[band.id][i]}`));
  }
  const card = $('.soc-timeline-card').getBoundingClientRect();
  tip.style.left = `${Math.min(event.clientX - card.left + 12, card.width - 220)}px`;
  tip.style.top = `${event.clientY - card.top + 12}px`;
  tip.hidden = false;
}

/* ── rendering: sensors, categories, top lists ─────────────────── */

function renderSocSensors() {
  const list = $('#soc-sensors');
  list.innerHTML = '';
  for (const sensor of soc.overview.sensors || []) {
    const counters = serviceCounters(sensor.counters);
    list.append(el('li', { 'data-sensor': sensor.id, 'data-state': sensor.service_state },
      el('div', { class: 'row' }, el('strong', {}, sensor.name), serviceState(sensor.service_state)),
      el('span', { class: 'small muted' }, sensor.detail,
        sensor.last_alert_ts ? `, last ${sensor.id === 'zeek' ? 'record' : 'alert'} ${ago(sensor.last_alert_ts)}` : ''),
      counters ? el('span', { class: 'small muted' }, counters) : null,
      sensor.last_error ? el('span', { class: 'small muted' }, `Last problem: ${sensor.last_error}`) : null));
  }
}

function renderSocCategories() {
  const list = $('#soc-categories');
  list.innerHTML = '';
  const entries = Object.entries(soc.overview.by_category || {});
  if (!entries.length) { list.append(el('li', { class: 'muted' }, 'No alerts in this window.')); return; }
  const max = Math.max(...entries.map(([, n]) => n));
  for (const [category, count] of entries) {
    const label = soc.categories[category] || (category === 'uncategorised' ? 'Other' : category);
    const bar = el('span', { class: 'soc-bar' });
    bar.style.width = `${Math.max(2, (count / max) * 100)}%`;
    list.append(el('li', {}, el('button', {
      type: 'button',
      class: 'soc-bar-row',
      title: 'Show these alerts',
      onclick: () => {
        if (category === 'uncategorised') return;
        socShowView('alerts');
        $('#soc-filters [name="category"]').value = category;
        socRefreshAlerts().catch(() => {});
      },
    }, el('span', {}, label), el('span', { class: 'soc-bar-track' }, bar), el('span', { class: 'mono' }, String(count)))));
  }
}

function renderSocTop() {
  const rules = $('#soc-top-rules');
  rules.innerHTML = '';
  for (const item of soc.overview.top_rules || []) {
    const meta = SEVERITY[item.severity] || SEVERITY.info;
    rules.append(el('li', {},
      el('button', {
        class: 'link',
        onclick: () => socFilterRule(item.source, item.rule_id, item.title),
      }, el('span', { class: 'mono' }, item.rule_id), ' ', socTitle(item)),
      el('span', { class: 'muted' }, ` ${item.count}× · `, el('span', { class: 'sev' }, icon(meta.icon), ` ${meta.label}`))));
  }
  if (!rules.children.length) rules.append(el('li', { class: 'muted' }, 'No rule alerts in this window.'));

  const devices = $('#soc-top-devices');
  devices.innerHTML = '';
  for (const item of soc.overview.top_devices || []) {
    devices.append(el('li', {},
      el('button', { class: 'link', onclick: () => openDevice(item.device_id) }, item.device_name),
      el('span', { class: 'muted' }, ` ${item.count} alerts`, item.critical ? `, ${item.critical} critical or high` : '')));
  }
  if (!devices.children.length) devices.append(el('li', { class: 'muted' }, 'No device alerts in this window.'));
}

function fillCategorySelects() {
  for (const select of [$('#soc-filters [name="category"]'), $('#soc-rule-category')]) {
    if (select.options.length > 1) continue;
    for (const [id, label] of Object.entries(soc.categories)) select.append(el('option', { value: id }, label));
  }
}

/* ── rendering: the live table ─────────────────────────────────── */

function socEndpoints(alert) {
  const e = alert.evidence || {};
  const src = e.src_ip ? `${e.src_ip}${e.src_port ? `:${e.src_port}` : ''}` : '';
  const dstIp = e.dst_ip || e.dest_ip;
  const dstPort = e.dst_port || e.dest_port;
  const dst = dstIp ? `${dstIp}${dstPort ? `:${dstPort}` : ''}` : '';
  if (!src && !dst) return '';
  return `${src || '?'} → ${dst || '?'}`;
}

function socRow(alert, fresh = false) {
  const meta = SEVERITY[alert.severity] || SEVERITY.info;
  const status = alertStatus(alert);
  const row = el('tr', {
    class: `sev-${alert.severity}${fresh ? ' soc-new' : ''}`,
    'data-alert-id': alert.alert_id,
    tabindex: '0',
    'aria-selected': soc.selected && soc.selected.alert_id === alert.alert_id ? 'true' : 'false',
    onclick: () => socSelect(alert),
    onkeydown: (event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); socSelect(alert); } },
  },
  el('td', { class: 'mono nowrap', title: new Date(alert.ts * 1000).toLocaleString() }, socTime(alert.ts)),
  el('td', { class: 'nowrap' }, el('span', { class: 'sev' }, icon(meta.icon), ` ${meta.label}`)),
  el('td', {}, el('strong', {}, socTitle(alert)),
    el('div', { class: 'under' },
      el('span', {}, SOC_ENGINES[alert.source] || alert.source),
      alert.rule_id ? el('span', { class: 'mono' }, alert.rule_id) : null,
      socEndpoints(alert) ? el('span', { class: 'mono' }, socEndpoints(alert)) : null)),
  el('td', { class: 'col-device' }, alert.device_name || '—'),
  el('td', { class: 'nowrap col-status' }, el('span', { class: `pill ${status === 'new' ? 'warn' : ''}` }, SOC_STATUS_LABEL[status] || status)));
  return row;
}

function renderSocRows(freshIds = new Set()) {
  const body = $('#soc-rows');
  body.innerHTML = '';
  for (const alert of soc.alerts) body.append(socRow(alert, freshIds.has(alert.alert_id)));
  if (!soc.alerts.length) {
    body.append(el('tr', {}, el('td', { colspan: '5' },
      el('div', { class: 'empty-state' }, icon('shield-check'), 'No alerts match these filters.'))));
  }
  const rule = soc.ruleFilter;
  const count = $('#soc-count');
  count.innerHTML = '';
  count.append(`${soc.alerts.length}${soc.alerts.length >= SOC_LIMIT ? '+' : ''} alerts shown`);
  if (rule) {
    count.append(' · only rule ', el('span', { class: 'mono' }, rule.rule_id), ' ',
      el('button', { class: 'ghost small', onclick: () => { soc.ruleFilter = null; socRefreshAlerts().catch(() => {}); } }, 'Show all rules'));
  }
}

function renderSocQueued() {
  const pill = $('#soc-queued');
  pill.hidden = !soc.queued.length;
  pill.textContent = `${soc.queued.length} new while paused`;
}

function socOnAlert(event) {
  const { type, alert } = event.detail;
  if (state.mode !== 'pro') return;
  if (!socPanelActive()) { soc.loaded = false; return; } // reload when the tab opens
  socScheduleOverview();
  if (type === 'new') {
    if (!socMatches(alert) || soc.alerts.some((a) => a.alert_id === alert.alert_id)) return;
    if (soc.paused) {
      if (!soc.queued.some((a) => a.alert_id === alert.alert_id)) soc.queued.unshift(alert);
      renderSocQueued();
      return;
    }
    socReloadSoon();
    return;
  }
  // An update that was overtaken by a newer one must not bring an old status back.
  const older = (known) => known && Number(alert.status_ts || 0) < Number(known.status_ts || 0);
  if (older(soc.alerts.find((a) => a.alert_id === alert.alert_id))) return;
  // updated: replace in place, or drop when it no longer matches (e.g. resolved under "Open")
  const index = soc.alerts.findIndex((a) => a.alert_id === alert.alert_id);
  if (index >= 0) {
    if (socMatches(alert)) soc.alerts[index] = alert;
    else soc.alerts.splice(index, 1);
    renderSocRows();
  }
  if (soc.selected && soc.selected.alert_id === alert.alert_id && !older(soc.selected)) {
    soc.selected = alert;
    renderSocDetail();
  }
}

function socTogglePause() {
  soc.paused = !soc.paused;
  const button = $('#soc-pause');
  button.setAttribute('aria-pressed', String(soc.paused));
  button.querySelector('span').textContent = soc.paused ? 'Resume' : 'Pause';
  const pill = $('#soc-stream-state');
  if (soc.paused) {
    pill.textContent = 'paused';
    pill.className = 'pill warn';
  } else {
    pill.textContent = 'live';
    pill.className = 'pill ok';
    socRefreshAlerts({ highlightNew: true }).catch(() => {});
  }
}

/* ── rendering: alert detail ───────────────────────────────────── */

function socSelect(alert) {
  soc.selected = alert;
  $$('#soc-rows tr').forEach((row) => row.setAttribute('aria-selected', String(row.dataset.alertId === alert.alert_id)));
  renderSocDetail();
  if (window.matchMedia('(max-width: 1100px)').matches) at('#soc-detail').scrollIntoView({ block: 'start' });
}

function socFilterRule(source, ruleId, label) {
  socShowView('alerts');
  soc.ruleFilter = { source, rule_id: ruleId, label };
  socRefreshAlerts().catch(() => {});
  $('.soc-stream').scrollIntoView({ block: 'start' });
}

async function renderSocDetail() {
  const alert = soc.selected;
  const box = $('#soc-detail');
  box.innerHTML = '';
  if (!alert) { box.append(el('p', { class: 'muted' }, 'Select an alert to see its evidence, rule and history.')); return; }
  const meta = SEVERITY[alert.severity] || SEVERITY.info;
  const status = alertStatus(alert);
  const rule = soc.rulesById[`${alert.source}|${alert.rule_id}`]
    || (['suricata', 'snort'].includes(alert.source) ? soc.rulesById[`signature|${alert.rule_id}`] : undefined);
  const category = alertCategory(alert) || (rule && rule.category);
  const e = alert.evidence || {};

  box.append(...[
    el('div', { class: `soc-detail-head sev-${alert.severity}` },
      el('span', { class: 'sev' }, icon(meta.icon), ` ${meta.label}`),
      el('span', { class: 'pill' }, SOC_STATUS_LABEL[status] || status)),
    el('h2', {}, socTitle(alert)),
    alert.description && !alert.description.startsWith(alert.title)
      ? el('p', { class: 'small' }, alert.description) : null,
  ].filter(Boolean)); // append() would print a null as the text "null"


  const dl = el('dl', { class: 'kv' });
  const add = (term, value) => { if (value !== null && value !== undefined && value !== '') dl.append(el('dt', {}, term), el('dd', {}, value)); };
  add('When', `${new Date(alert.ts * 1000).toLocaleString()} (${ago(alert.ts)})`);
  add('Engine', SOC_ENGINES[alert.source] || alert.source);
  add('Rule', alert.rule_id ? `${alert.rule_id}${rule ? ` · ${rule.name}` : ''}` : '');
  add('Kind', category ? (soc.categories[category] || category) : '');
  add('Device', alert.device_id
    ? el('button', { class: 'link', onclick: () => openDevice(alert.device_id) }, alert.device_name || alert.device_id)
    : (alert.device_name || ''));
  add('Traffic', socEndpoints(alert));
  if (Array.isArray(e.destinations)) {
    add('Contacted', e.destinations.map((d) => `${d.dst_ip}${d.dst_port ? `:${d.dst_port}` : ''} (${d.count}×)`).join(', '));
  }
  add('Protocol', e.protocol || e.proto || '');
  add('Classification', e.classification || '');
  if (status !== 'new') add('Status by', [alert.status_by, alert.status_note].filter(Boolean).join(': '));
  box.append(dl);

  const techniques = (rule && rule.mitre_detail && rule.mitre_detail.length)
    ? rule.mitre_detail : (alert.mitre || []).map((id) => ({ id, name: '', tactic: '' }));
  box.append(el('h3', {}, 'MITRE ATT&CK'));
  if (techniques.length) {
    box.append(el('ul', { class: 'soc-mitre small' }, techniques.map((t) => el('li', {},
      el('button', { class: 'soc-link', title: 'Open in the ATT&CK view', onclick: () => socOpenTechnique(t.id, true) },
        el('span', { class: 'mono' }, t.id), t.name ? ` ${t.name}` : ''),
      t.tactic ? el('span', { class: 'muted' }, ` · ${t.tactic}`) : null))));
  } else {
    box.append(el('p', { class: 'small muted' }, 'No published technique for this alert.'));
  }

  const actions = [];
  if (status === 'new') {
    actions.push(el('button', { class: 'small', onclick: () => setAlertStatus(alert, { status: 'acknowledged' }, 'Acknowledged') }, 'Acknowledge'));
  }
  if (OPEN_STATUSES.includes(status)) {
    actions.push(el('button', { class: 'primary small', onclick: () => setAlertStatus(alert, { status: 'resolved' }, 'Marked as resolved') }, 'Resolve'));
    actions.push(el('button', { class: 'ghost small', onclick: () => dismissAlert(alert) }, 'Dismiss…'));
  } else {
    actions.push(el('button', { class: 'ghost small', onclick: () => setAlertStatus(alert, { status: 'new' }, 'Reopened') }, 'Reopen'));
  }
  if (alert.rule_id) {
    actions.push(el('button', { class: 'ghost small', onclick: () => socFilterRule(alert.source, alert.rule_id, alert.title) }, 'All alerts from this rule'));
  }
  box.append(el('div', { class: 'row wrap' }, actions));

  // Response: the same REQUEST -> CONFIRM -> EXECUTE -> AUDIT flow as the device drawer,
  // with the alert linked in the activity log. Nothing is applied until confirmed.
  const respond = [];
  const blocked = blockingUnavailable();
  if (alert.device_id && !blocked) {
    respond.push(el('button', { class: 'small', onclick: () => socIsolateDevice(alert) }, 'Isolate device…'));
  }
  const remote = socRemoteAddress(e);
  if (remote && !blocked) {
    // No device: the block hits the other side, not the device that the alert is about.
    respond.push(el('button', { class: 'small', onclick: () => requestRemediation('block_ip', remote, null, `Block ${remote}`, alert.alert_id) }, `Block ${remote}…`));
  }
  if (respond.length) {
    box.append(el('h3', {}, 'Respond'));
    box.append(el('div', { class: 'row wrap' }, respond));
    box.append(el('p', { class: 'small muted' }, 'Nothing is applied until you confirm. Every action is written to the activity log.'));
  }

  box.append(el('h3', {}, 'Evidence'));
  box.append(el('pre', { class: 'pre' }, JSON.stringify(e, null, 2)));

  const network = el('div', { class: 'soc-net-holder' }, el('p', { class: 'small muted' }, 'Loading network evidence…'));
  box.append(el('h3', {}, 'Network evidence (Zeek)'), network);
  socAlertNetwork(alert, network);

  const history = el('ol', { class: 'soc-history small' }, el('li', { class: 'muted' }, 'Loading history…'));
  box.append(el('h3', {}, 'History'), history);
  try {
    const items = await api(`/api/v1/alerts/${encodeURIComponent(alert.alert_id)}/history`);
    if (soc.selected !== alert) return;
    history.innerHTML = '';
    history.append(el('li', {}, el('span', { class: 'mono' }, socTime(alert.ts)), ' raised by ', SOC_ENGINES[alert.source] || alert.source));
    for (const item of items.slice().reverse()) {
      history.append(el('li', {}, el('span', { class: 'mono' }, socTime(item.ts)), ` ${item.action} by ${item.actor}`,
        item.detail ? el('span', { class: 'muted' }, ` (${item.detail})`) : null,
      ));
    }
  } catch {
    history.innerHTML = '';
    history.append(el('li', { class: 'muted' }, 'History could not be loaded.'));
  }
}

/* ── rendering: rule catalogue ─────────────────────────────────── */

/** Alerts of a catalogue row come from these sources (a signature from either IDS). */
function socRuleSource(engine) {
  return engine === 'signature' ? 'suricata,snort' : engine;
}

function renderSocRules() {
  const body = $('#soc-rule-rows');
  body.innerHTML = '';
  const engine = at('#soc-rule-engine').value;
  const category = at('#soc-rule-category').value;
  const rows = soc.rules
    .filter((r) => (!engine || r.engine === engine) && (!category || r.category === category))
    .sort((a, b) => (b.hits_24h - a.hits_24h) || (b.hits_7d - a.hits_7d)
      || (SEVERITY[b.severity].rank - SEVERITY[a.severity].rank) || a.rule_id.localeCompare(b.rule_id));
  const stateWord = { active: 'active', inert: 'waiting for data', off: 'IDS off' };
  for (const r of rows) {
    const meta = SEVERITY[r.severity] || SEVERITY.info;
    body.append(el('tr', {
      class: `sev-${r.severity}`,
      tabindex: '0',
      title: r.description,
      onclick: () => socFilterRule(socRuleSource(r.engine), r.rule_id, r.name),
      onkeydown: (event) => { if (event.key === 'Enter') socFilterRule(socRuleSource(r.engine), r.rule_id, r.name); },
    },
    el('td', { class: 'mono nowrap' }, r.rule_id),
    el('td', {}, r.name, el('div', { class: 'small muted' }, r.engine === 'signature' ? `Signature${(r.engines || []).length ? ` · ${r.engines.map((n) => SOC_ENGINES[n] || n).join(', ')}` : ''}` : 'Behaviour rule')),
    el('td', {}, soc.categories[r.category] || r.category || '—'),
    el('td', { class: 'nowrap' }, el('span', { class: 'sev' }, icon(meta.icon), ` ${meta.label}`)),
    el('td', { class: 'mono small' }, (r.mitre || []).join(', ') || '—'),
    el('td', { class: 'mono' }, String(r.hits_24h)),
    el('td', { class: 'mono' }, String(r.hits_7d)),
    el('td', { class: 'nowrap' }, r.last_hit ? ago(r.last_hit) : 'never'),
    el('td', { title: r.state_detail || '' }, el('span', { class: `pill ${r.state === 'active' ? 'ok' : 'warn'}` }, stateWord[r.state] || r.state))));
  }
}

/* ── MITRE ATT&CK ──────────────────────────────────────────────── */

function renderSocAttack() {
  const matrix = $('#soc-attack-matrix');
  const summary = $('#soc-attack-summary');
  matrix.innerHTML = '';
  const a = soc.attack;
  if (!a) return;
  if (a.error) { summary.textContent = `The coverage could not be loaded. ${a.error}`; return; }
  summary.textContent = `ATT&CK ${a.version} (${a.library.techniques} techniques, offline copy). `
    + `SentryPi detects ${a.detected} techniques in this matrix; ${a.fired_7d} fired in the last 7 days.`;
  for (const column of a.matrix) {
    const col = el('div', { class: 'soc-attack-col' }, el('h3', { title: column.summary }, column.tactic));
    if (!column.techniques.length) col.append(el('span', { class: 'muted' }, 'none detected'));
    for (const t of column.techniques) {
      const label = `${t.id} ${t.name}: ${t.rules.length} rule(s), ${t.hits_7d} alert(s) in 7 days`;
      col.append(el('button', {
        class: `soc-tech${t.hits_7d ? ' fired' : ''}`, title: label, 'aria-label': label,
        onclick: () => socOpenTechnique(t.id),
      }, t.name, el('span', { class: 'mono' }, `${t.id}${t.hits_7d ? ` · ${t.hits_7d}×` : ''}`)));
    }
    matrix.append(col);
  }
}

async function socOpenTechnique(id, scroll = false) {
  const box = $('#soc-attack-detail');
  let t;
  try {
    t = await api(`/api/v1/soc/attack/${encodeURIComponent(id)}`);
  } catch (error) {
    toast(error.message, 'error');
    return;
  }
  box.innerHTML = '';
  box.hidden = false;
  const head = el('div', { class: 'row wrap' },
    el('h3', {}, el('span', { class: 'mono' }, t.id), ` ${t.name}`),
    el('span', { class: 'pill' }, t.domain === 'ics' ? 'ICS' : 'Enterprise'),
    el('button', { class: 'ghost small', onclick: () => { box.hidden = true; } }, 'Close'));
  box.append(head);
  if (t.requested_id) box.append(el('p', { class: 'small muted' }, `${t.requested_id} was replaced by ${t.id} in ATT&CK ${t.version}.`));
  box.append(el('p', { class: 'small' }, el('strong', {}, 'Tactics: '), t.tactics.join(', ')));
  box.append(el('p', {}, t.summary));
  if (t.url) box.append(el('p', { class: 'small' }, el('a', { href: t.url, target: '_blank', rel: 'noopener noreferrer' }, 'Full entry at attack.mitre.org')));
  box.append(el('h3', {}, 'SentryPi rules that detect it'));
  box.append(t.rules.length
    ? el('ul', { class: 'small' }, t.rules.map((r) => el('li', {},
      el('button', { class: 'soc-link', onclick: () => socFilterRule(socRuleSource(r.engine), r.rule_id, r.name) }, el('span', { class: 'mono' }, r.rule_id), ` ${r.name}`))))
    : el('p', { class: 'small muted' }, 'No SentryPi rule maps to this technique.'));
  box.append(el('h3', {}, 'Recent alerts'));
  box.append(t.recent_alerts.length
    ? el('ul', { class: 'small' }, t.recent_alerts.map((a) => el('li', {}, `${socTime(a.ts)} · ${socTitle(a)}`, a.device_name ? ` · ${a.device_name}` : '')))
    : el('p', { class: 'small muted' }, 'None stored.'));
  if (t.mitigations.length) {
    box.append(el('h3', {}, 'Mitigations'));
    box.append(el('ul', { class: 'small' }, t.mitigations.map((m) => el('li', {}, el('span', { class: 'mono' }, m.id), ` ${m.name}`))));
  }
  if (t.groups.length) {
    box.append(el('h3', {}, 'Threat groups known to use it'));
    box.append(el('p', { class: 'small' }, t.groups.map((g) => g.name).join(', ')));
  }
  if (scroll) socShowView('attack');
  box.scrollIntoView({ block: scroll ? 'center' : 'nearest' });
}

/* ── wiring ────────────────────────────────────────────────────── */

function socApplyMode(mode) {
  const tab = at('.tab[data-tab="soc"]');
  tab.hidden = mode !== 'pro';
  if (mode === 'pro') return;
  if (tab.classList.contains('active')) selectTab('overview');
  socClear();
}

function socWire() {
  $$('[data-soc-view]').forEach((b) => b.addEventListener('click', () => socShowView(b.dataset.socView)));
  let typing = null;
  at('#soc-filters').addEventListener('submit', (event) => event.preventDefault());
  at('#soc-filters').addEventListener('input', (event) => {
    clearTimeout(typing);
    const delay = event.target.name === 'q' ? 300 : 0;
    typing = setTimeout(() => socRefreshAlerts().catch(() => {}), delay);
  });
  at('#soc-window').addEventListener('change', (event) => {
    soc.window = event.target.value;
    socRefreshOverview().catch(() => {});
  });
  at('#soc-pause').addEventListener('click', socTogglePause);
  let netTyping = null;
  at('#soc-network-filters').addEventListener('submit', (event) => event.preventDefault());
  at('#soc-network-filters').addEventListener('input', (event) => {
    clearTimeout(netTyping);
    netTyping = setTimeout(socRefreshNetwork, event.target.tagName === 'SELECT' ? 0 : 400);
  });
  at('#soc-rule-engine').addEventListener('change', renderSocRules);
  at('#soc-rule-category').addEventListener('change', renderSocRules);
  at('#soc-attack-domain').addEventListener('change', (event) => {
    soc.attackDomain = event.target.value;
    socRefreshAttack();
  });

  document.addEventListener('sentrypi:alert', socOnAlert);
  document.addEventListener('sentrypi:mode', (event) => socApplyMode(event.detail.mode));
  document.addEventListener('sentrypi:signout', socClear);
  document.addEventListener('sentrypi:tab', (event) => { if (event.detail.tab === 'soc') socLoad(); });
  document.addEventListener('sentrypi:stream', (event) => {
    if (soc.paused) return;
    const pill = $('#soc-stream-state');
    pill.textContent = event.detail.live ? 'live' : 'reconnecting';
    pill.className = `pill ${event.detail.live ? 'ok' : 'warn'}`;
    if (event.detail.live && socPanelActive()) { socReloadSoon(); socScheduleOverview(); } // catch up
  });
  window.addEventListener('resize', () => { if (socPanelActive()) renderSocTimeline(); });
  // Times read "12s ago"; counters drift as alerts age out of the window.
  setInterval(() => { if (socPanelActive()) socScheduleOverview(); }, 30000);
  socApplyMode(state.mode);
}

attempt('SOC setup', socWire);

/* ── response actions ───────────────────────────────────────────── */

const SOC_PRIVATE_V4 = [/^10\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^127\./, /^169\.254\./, /^0\./, /^2(2[4-9]|[3-5]\d)\./];

/** The outside party of an alert (an IPv4 address that is not on the home network), if any. */
function socRemoteAddress(evidence) {
  for (const ip of [evidence.src_ip, evidence.dst_ip]) {
    if (typeof ip !== 'string' || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) continue;
    if (!SOC_PRIVATE_V4.some((re) => re.test(ip))) return ip;
  }
  return null;
}

async function socIsolateDevice(alert) {
  let device;
  try {
    device = await api(`/api/v1/devices/${encodeURIComponent(alert.device_id)}`);
  } catch (error) {
    toast(error.message, 'error');
    return;
  }
  if (!device.mac) {
    toast('This device has no hardware address to block.', 'error');
    return;
  }
  requestRemediation('block_mac', device.mac, device.device_id, `Isolate ${alert.device_name || device.name || device.hostname || device.mac}`, alert.alert_id);
}
