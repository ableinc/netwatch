'use strict';
// Names shown here come from the network and are untrusted. Everything goes
// through el(), which only creates text nodes; never use innerHTML.

const $ = (id) => document.getElementById(id);
const main = $('main');

function el(tag, attrs, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked') n[k] = v;
    else n.setAttribute(k, v === true ? '' : v);
  }
  n.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return n;
}
const SVG = 'http://www.w3.org/2000/svg';
function svg(tag, attrs, ...children) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  n.append(...children);
  return n;
}

const state = { devices: new Map(), status: null, stream: null, render: null, view: 0 };

// ---- API ----

async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {} };
  if (opts.body !== undefined) {
    init.body = JSON.stringify(opts.body);
    init.headers['Content-Type'] = 'application/json';
  }
  const r = await fetch('api/v1/' + path, init);
  if (r.status === 401 && path !== 'login') {
    showLogin();
    throw new Error('signed out');
  }
  const body = await r.json();
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

function showLogin() {
  closeStream();
  if (!$('login').open) $('login').showModal();
}

async function login(token) {
  await api('login', { method: 'POST', body: { token } });
  $('login').close();
  $('token').value = '';
  $('login-error').textContent = '';
  route();
}

$('login').addEventListener('cancel', (e) => e.preventDefault());
$('login-form').addEventListener('submit', (e) => {
  e.preventDefault();
  login($('token').value.trim()).catch((err) => { $('login-error').textContent = err.message; });
});

// ---- Live updates ----

function closeStream() {
  if (state.stream) state.stream.close();
  state.stream = null;
}

function openStream(params, onFlows) {
  closeStream();
  const es = new EventSource('api/v1/events?' + new URLSearchParams(params || {}));
  state.stream = es;
  es.addEventListener('status', (e) => setStatus(JSON.parse(e.data)));
  es.addEventListener('devices', (e) => {
    setDevices(JSON.parse(e.data));
    if (state.render) state.render();
  });
  if (onFlows) es.addEventListener('flows', (e) => {
    if (state.pressed) return; // replacing the row under the pointer would swallow the click
    const focused = document.activeElement?.getAttribute('href');
    onFlows(JSON.parse(e.data));
    if (focused && !main.contains(document.activeElement)) [...main.querySelectorAll('a')].find((a) => a.getAttribute('href') === focused)?.focus({ preventScroll: true });
  });
  es.addEventListener('alert', () => { refreshAlertCount(); if (state.onAlert) state.onAlert(); });
  es.onerror = () => {
    $('health').textContent = 'Connection lost, retrying…';
    if (es.readyState === EventSource.CLOSED && state.stream === es) {
      // The browser gives up on HTTP errors, e.g. after signing out.
      state.stream = null;
      setTimeout(() => { if (!state.stream && !$('login').open) api('status').then(() => openStream(params, onFlows)).catch(() => openStreamLater(params, onFlows)); }, 3000);
    }
  };
}
window.addEventListener('pointerdown', () => { state.pressed = true; });
for (const e of ['pointerup', 'pointercancel', 'blur']) window.addEventListener(e, () => setTimeout(() => { state.pressed = false; }));

function openStreamLater(params, onFlows) {
  setTimeout(() => { if (!state.stream && !$('login').open) openStream(params, onFlows); }, 5000);
}

function setDevices(list) { state.devices = new Map(list.map((d) => [d.id, d])); }

function setStatus(s) {
  const prev = state.status;
  state.status = s;
  let rate = '';
  if (prev && s.packets >= prev.packets) {
    const secs = (new Date(s.now) - new Date(prev.now)) / 1000;
    if (secs > 0.5) rate = `${Math.round((s.packets - prev.packets) / secs).toLocaleString()} packets/s · `;
  }
  const drops = s.kernel_drops + s.queue_drops;
  $('health').textContent = `${s.replay ? 'Replay' : s.interface + ' · ' + s.mode} · ${rate}${s.flows.toLocaleString()} flows` + (drops ? ` · ⚠ ${drops.toLocaleString()} packets dropped` : '');
  const banner = $('capture-banner');
  banner.hidden = s.capturing.length === 0;
  banner.replaceChildren(...s.capturing.map((c) => el('div', {},
    `● Recording full packet contents of ${deviceName(c.device)} until ${time(c.until)} (${bytes(c.bytes)})`,
    el('button', { onclick: () => api(`captures/${c.id}/stop`, { method: 'POST' }).catch(() => {}) }, 'Stop'))));
  const keeping = s.plaintext?.devices || [];
  const notice = keeping.length > 0 ? ['Keeping plaintext of ', keeping.flatMap((id, i) => [i > 0 && ', ', deviceLink(id)])] : [];
  const box = el('div', {}, notice);
  $('keep-banner').hidden = keeping.length === 0;
  if ($('keep-banner').textContent !== box.textContent) $('keep-banner').replaceChildren(box); // keeps the focus on a link
}

async function refreshAlertCount() {
  const list = await api('alerts?unacked=1&limit=100').catch(() => []);
  $('alert-count').hidden = list.length === 0;
  $('alert-count').textContent = list.length >= 100 ? '99+' : list.length;
}

// ---- Formatting ----

function bytes(n) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
  return (i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)) + ' ' + units[i];
}
const time = (t) => new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dateTime = (t) => new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
function ago(t) {
  const s = Math.max(0, (Date.now() - new Date(t)) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  return dateTime(t);
}
function deviceName(id) {
  const d = state.devices.get(id);
  return d ? d.label || d.hostname || (d.vendor ? `${d.vendor} ${d.id.slice(-8)}` : d.id) : id; // vendor alone is ambiguous
}
const deviceLink = (id) => el('a', { href: '#/device/' + encodeURIComponent(id) }, deviceName(id));
const endpoint = (ip, port) => (ip.includes(':') ? `[${ip}]` : ip) + (port ? ':' + port : '');

function table(headers, rows, empty) {
  if (rows.length === 0) return el('p', { class: 'empty' }, empty);
  return el('div', { class: 'scroll' }, el('table', {},
    el('thead', {}, el('tr', {}, headers.map((h) => el('th', { class: h.num ? 'num' : null, scope: 'col', 'aria-sort': h.sort || null }, h.node || h.name || h)))),
    el('tbody', {}, rows)));
}

// confirmed asks before something that cannot be undone. run does it; if it
// fails, the dialog stays open and says why.
function confirmed(title, text, action, run) {
  const msg = el('p', { class: 'error', role: 'alert' });
  const cancel = el('button', { autofocus: true, onclick: () => box.close() }, 'Cancel');
  const go = el('button', { class: 'danger', onclick: async () => {
    go.disabled = true;
    msg.textContent = '';
    try { await run(); box.close(); } catch (e) { msg.textContent = e.message; go.disabled = false; }
  } }, action);
  const box = el('dialog', { 'aria-labelledby': 'confirm-title', onclose: () => box.remove() },
    el('h2', { id: 'confirm-title' }, title), text.map((t) => el('p', {}, t)), msg, el('div', { class: 'row end' }, cancel, go));
  document.body.append(box);
  box.showModal();
}

const clearDataButton = () => el('button', { class: 'danger', onclick: () => confirmed('Clear all data?', [
  'This permanently deletes all devices with your labels and notes, all flows, DNS lookups, traffic totals, kept content and alerts. It cannot be undone.',
  'netwatch then starts fresh. Devices show up again when they send traffic, and it learns anew what is normal. Keeping plaintext is turned off for all devices.',
  'Alert rules and recordings stay.'], 'Clear all data', async () => { await api('data', { method: 'DELETE' }); route(); }) }, 'Clear data');

// ---- Views ----

const sort = { key: 'online', desc: true };
const isV6 = (a) => a.ip.includes(':');
const addresses = (d) => [...d.addresses].sort((a, b) => isV6(a) - isV6(b)); // IPv4 first
const ipKey = (d) => (d.addresses.length ? addresses(d)[0].ip : '~');
const deviceSorts = {
  // Online devices keep their order: rows must not move while someone clicks.
  online: (a, b) => a.online - b.online || (a.online ? 0 : new Date(a.last_seen) - new Date(b.last_seen)),
  vendor: (a, b) => (a.vendor || '~').localeCompare(b.vendor || '~'),
  name: (a, b) => deviceName(a.id).localeCompare(deviceName(b.id)),
  ip: (a, b) => ipKey(a).localeCompare(ipKey(b), undefined, { numeric: true }),
  type: (a, b) => (a.type || '~').localeCompare(b.type || '~'),
  first: (a, b) => new Date(a.first_seen) - new Date(b.first_seen),
};

function devicesView() {
  const search = el('input', { type: 'search', placeholder: 'Filter by name, address or vendor', 'aria-label': 'Filter devices', oninput: () => render() });
  const summary = el('p', { class: 'muted' });
  const body = el('div', { class: 'panel' });
  const chart = el('section', { class: 'panel' });
  main.replaceChildren(el('h1', {}, 'Devices'), summary, el('div', { class: 'row' }, search, clearDataButton()), body, chart);
  bandwidth(chart, '*', 'Internet traffic, all devices');
  const head = (key, name) => ({
    sort: sort.key === key ? (sort.desc ? 'descending' : 'ascending') : null,
    node: el('button', { onclick: () => { sort.desc = sort.key === key ? !sort.desc : key === 'online'; sort.key = key; render(); } }, name + (sort.key === key ? (sort.desc ? ' ↓' : ' ↑') : '')),
  });
  const render = () => {
    const all = [...state.devices.values()];
    summary.textContent = `${all.filter((d) => d.online).length} online of ${all.length} known`;
    const q = search.value.toLowerCase();
    const list = all.filter((d) => !q || [d.id, d.label, d.hostname, d.vendor, d.type, ...d.addresses.map((a) => a.ip)].some((s) => s && s.toLowerCase().includes(q)));
    list.sort((a, b) => (sort.desc ? -1 : 1) * deviceSorts[sort.key](a, b) || deviceSorts.name(a, b) || a.id.localeCompare(b.id));
    const focusables = () => [...body.querySelectorAll('a, button')];
    const focused = focusables().indexOf(document.activeElement);
    body.replaceChildren(table([head('online', 'Status'), head('name', 'Device'), head('vendor', 'Vendor'), head('ip', 'Addresses'), head('type', 'Type'), head('first', 'First seen')],
      list.map((d) => el('tr', { class: 'link', onclick: (e) => { if (!e.target.closest('a')) location.hash = '#/device/' + encodeURIComponent(d.id); } },
        el('td', { class: 'nowrap' }, el('span', { class: 'dot' + (d.online ? ' on' : '') }), d.online ? 'Online' : 'Offline', !d.online && el('span', { class: 'sub' }, ago(d.last_seen))),
        el('td', { class: 'break' }, deviceLink(d.id), d.self && el('span', { class: 'tag' }, 'this host'), !d.known && el('span', { class: 'tag warning' }, 'unreviewed'),
          el('span', { class: 'sub' }, d.mac || !d.via ? d.id + (d.random_mac ? ' · randomized' : '') : '', d.mac && d.via && ' · ', d.via && ['behind ', deviceLink(d.via)])),
        el('td', { class: 'break' }, d.vendor || '–'),
        el('td', {}, addresses(d).slice(0, 2).map((a) => el('div', {}, a.ip)), d.addresses.length > 2 && el('span', { class: 'sub' }, `+${d.addresses.length - 2} more`)),
        el('td', {}, d.type || '–'), el('td', { class: 'nowrap' }, dateTime(d.first_seen)))),
      q ? 'No device matches the filter.' : 'No devices seen yet. They appear as soon as they send traffic.'));
    if (focused >= 0) focusables()[focused]?.focus({ preventScroll: true }); // keep keyboard users in place
  };
  state.render = render;
  render();
  openStream();
}

async function deviceView(id, part) {
  const view = state.view;
  setDevices(await api('devices'));
  if (view !== state.view) return;
  // The entry may since have been merged into the one with the device's MAC.
  const d = state.devices.get(id) || [...state.devices.values()].find((x) => (x.former_ids || []).includes(id));
  if (d && d.id !== id) { location.replace('#/device/' + encodeURIComponent(d.id)); return; }
  if (!d) { main.replaceChildren(el('h1', {}, 'Unknown device'), el('p', {}, el('a', { href: '#/devices' }, 'Back to all devices'))); return; }
  const path = 'devices/' + encodeURIComponent(id);

  const title = el('h1', {}, deviceName(id));
  const label = el('input', { value: d.label || '', maxlength: 64 });
  const notes = el('textarea', {}); notes.value = d.notes || '';
  const known = el('input', { type: 'checkbox', checked: d.known });
  const saved = el('span', { class: 'muted', role: 'status' });
  const save = async (e) => {
    e.preventDefault();
    try {
      const nd = await api(path, { method: 'PATCH', body: { label: label.value, notes: notes.value, known: known.checked } });
      state.devices.set(id, nd);
      title.textContent = deviceName(id);
      saved.textContent = 'Saved';
    } catch (err) { saved.textContent = err.message; }
  };
  const behind = [...state.devices.values()].filter((x) => x.via === d.id).sort((a, b) => deviceName(a.id).localeCompare(deviceName(b.id)));
  const info = [['MAC address', d.mac ? d.mac + (d.random_mac ? ' (randomized)' : '') : 'unknown'], ['Behind', d.via && deviceLink(d.via)], ['Vendor', d.vendor || 'unknown'], ['Type', d.type || 'unknown'],
    ['IP addresses', addresses(d).map((a) => a.ip).join(', ') || 'none'], ['Names', d.names.map((n) => `${n.name} (${n.source})`).join(', ') || 'none'],
    ['Model', d.hints.model], ['Services', (d.hints.services || []).join(', ')], ['DHCP vendor class', d.hints.vendor_class],
    ['First seen', dateTime(d.first_seen)], ['Last seen', dateTime(d.last_seen)]].filter(([, v]) => v);

  const chart = el('section', { class: 'panel' });
  const tops = el('div', { class: 'grid' });
  const flowBox = el('div');
  const captures = el('div');
  const lookups = el('section', { class: 'panel' });
  main.replaceChildren(el('p', { class: 'muted' }, el('a', { href: '#/devices' }, 'Devices'), ' /'), title,
    el('div', { class: 'grid' },
      el('section', { class: 'panel' }, el('h2', {}, 'Details'), el('dl', {}, info.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)]))),
      el('form', { class: 'panel', onsubmit: save }, el('h2', {}, 'Your notes'), el('label', { class: 'field' }, 'Label', label), el('label', { class: 'field' }, 'Notes', notes),
        el('label', { class: 'check' }, known, 'I recognize this device'), el('div', { class: 'row' }, el('button', { class: 'primary' }, 'Save'), saved))),
    (behind.length > 0 || d.relay_since) ? el('section', { class: 'panel' }, el('h2', {}, 'Devices behind this one'),
      el('p', { class: 'muted' }, 'This device passes on traffic for others under its own MAC address. They are listed as devices of their own, and their traffic is not counted here'
        + (d.relay_since ? `, except in totals from before ${dateTime(d.relay_since)}.` : '.')),
      table(['Status', 'Name', 'Type', 'IP addresses'], behind.map((x) => el('tr', {}, el('td', { class: 'nowrap' }, x.online ? 'Online' : 'Offline'), el('td', { class: 'break' }, deviceLink(x.id)),
        el('td', {}, x.type || '–'), el('td', {}, addresses(x).slice(0, 2).map((a) => el('div', {}, a.ip))))), 'None seen yet.')) : '',
    chart, tops, lookups,
    el('section', { class: 'panel' }, el('h2', {}, 'Live flows'), flowBox),
    el('section', { class: 'panel' }, el('h2', {}, 'Content'), captures));

  bandwidth(chart, id, 'Bandwidth', async (range) => {
    const [t, dest] = await Promise.all([api(`${path}/top?range=${range}`), api(`${path}/destinations?limit=10`)]);
    if (view !== state.view) return;
    tops.replaceChildren(ranking('Top domains', t.domain), ranking('Top destinations', t.dest), ranking('Top countries', t.country, (c) => countryName(c.key)), ranking('Protocols', t.app),
      el('section', { class: 'panel' }, el('h2', {}, 'Newest destinations'), table(['Destination', 'First seen'],
        dest.map((x) => el('tr', {}, el('td', { class: 'break' }, x.destination, place(x) && el('span', { class: 'sub' }, place(x))), el('td', {}, dateTime(x.first_seen)))), 'None yet.')));
  });
  captureControls(captures, d);
  const listed = lookupList(lookups, path);
  if (part === 'dns') listed.then(() => { if (view === state.view) lookups.scrollIntoView(); });
  openStream({ flows: 1, device: id }, (f) => flowBox.replaceChildren(flowTable(f, id)));
}

const recordTypes = { 1: 'IPv4', 2: 'name servers', 5: 'alias', 6: 'zone', 12: 'name of an address', 15: 'mail servers', 16: 'text', 28: 'IPv6', 33: 'service', 64: 'service', 65: 'HTTPS' };

// lookupList shows the names a device looked up, and keeps them up to date.
function lookupList(box, path) {
  const view = state.view;
  const text = el('input', { type: 'search', placeholder: 'Name or address', 'aria-label': 'Search DNS lookups' });
  const which = el('select', { 'aria-label': 'Result' }, [['', 'All results'], ['1', 'Blocked, missing or failed']].map(([v, t]) => el('option', { value: v }, t)));
  const rows = el('div'), more = el('div', { class: 'row' }), about = el('p', { class: 'muted' });
  let limit = 25, shown = '', latest = 0, timer;
  box.replaceChildren(el('h2', {}, 'DNS lookups'), about, el('div', { class: 'row' }, text, which), rows, more);
  const result = (l) => {
    if (l.outcome === 'ok') return l.answers.length > 0 ? [l.answers[0], l.answers.length > 1 && el('span', { class: 'sub' }, l.answers.slice(1).join(', '))] : 'Found';
    return { blocked: [el('span', { class: 'tag warning' }, 'blocked'), el('span', { class: 'sub' }, `answered with ${l.answers.join(', ')}`)], missing: el('span', { class: 'tag warning' }, 'doesn’t exist'),
      failed: el('span', { class: 'tag warning' }, 'server error or refused'), empty: el('span', { class: 'muted' }, 'No address or other data') }[l.outcome];
  };
  const load = async () => {
    const n = ++latest;
    const r = await api(`${path}/lookups?` + new URLSearchParams({ q: text.value.trim(), problems: which.value, limit })).catch(() => null);
    if (!r || view !== state.view || n !== latest) return; // a later request is on its way
    const now = JSON.stringify(r);
    if (now === shown || state.pressed || rows.contains(document.activeElement) || (rows.contains(getSelection().anchorNode) && !getSelection().isCollapsed)) return;
    shown = now;
    about.textContent = r.enabled ? `Names this device asked a DNS server for in the last ${r.days} days, whether or not it then connected. Lookups over encrypted DNS cannot be seen.`
      : 'Turned off (enrich.dns_lookups). Earlier lookups are listed until they expire.';
    rows.replaceChildren(table(['Name', 'Result', { name: 'Times', num: 1 }, 'Last asked'], r.lookups.map((l) => {
      const types = l.types.filter((t) => ![1, 28, 65].includes(t)).map((t) => recordTypes[t] || `type ${t}`);
      return el('tr', {}, el('td', { class: 'break' }, l.name, types.length > 0 && el('span', { class: 'sub' }, [...new Set(types)].join(', '))), el('td', { class: 'break' }, result(l)),
        el('td', { class: 'num' }, l.times.toLocaleString()), el('td', { class: 'nowrap' }, dateTime(l.last_seen)));
    }), text.value.trim() || which.value ? 'No lookup matches.' : 'None seen yet.'));
    more.replaceChildren(...(r.total > r.lookups.length ? [el('span', { class: 'muted' }, `Latest ${r.lookups.length} of ${r.total.toLocaleString()} names`),
      limit < 1000 && el('button', { onclick: () => { limit = Math.min(1000, limit * 4); load(); } }, 'Show more')].filter(Boolean) : []));
  };
  text.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(load, 300); });
  which.addEventListener('change', load);
  const refresh = setInterval(() => { if (view !== state.view) clearInterval(refresh); else if (!document.hidden) load(); }, 10000);
  return load();
}

const place = (x) => [x.country, x.as_org].filter(Boolean).join(' · ');

function countryName(code) {
  try { return `${new Intl.DisplayNames(undefined, { type: 'region' }).of(code)} (${code})`; } catch { return code; }
}

function ranking(title, items, name = (t) => t.key) {
  const max = Math.max(1, ...items.map((t) => t.bytes_in + t.bytes_out));
  return el('section', { class: 'panel' }, el('h2', {}, title), table(['Name', { name: 'Received', num: 1 }, { name: 'Sent', num: 1 }], items.map((t) => {
    const w = Math.max(1, 100 * (t.bytes_in + t.bytes_out) / max);
    return el('tr', {}, el('td', { class: 'break' }, name(t), place(t) && el('span', { class: 'sub' }, place(t)), el('div', { class: 'bar', 'aria-hidden': 'true' }, svg('svg', {}, svg('rect', { width: w + '%', height: 4, rx: 2 })))),
      el('td', { class: 'num' }, bytes(t.bytes_in)), el('td', { class: 'num' }, bytes(t.bytes_out)));
  }), 'No traffic in this period.'));
}

// keepControls turns keeping the plaintext of a device on and off.
function keepControls(box, d) {
  const p = state.status?.plaintext;
  if (!p) return null;
  const msg = el('p', { class: 'error', role: 'alert' });
  const set = async (on) => {
    try {
      const nd = await api('devices/' + encodeURIComponent(d.id), { method: 'PATCH', body: { keep_content: on } });
      state.devices.set(nd.id, nd);
      captureControls(box, nd);
    } catch (e) { msg.textContent = e.message; }
  };
  const hours = Math.round(p.seconds / 360) / 10;
  const about = `the first ${bytes(p.flow_bytes)} of each unencrypted flow, for ${hours} ${hours === 1 ? 'hour' : 'hours'}`;
  if (d.keep_content) {
    return [el('h3', {}, 'Keep plaintext'), el('p', {}, `● On: netwatch keeps ${about}. If you turn it off, what it has kept stays until then.`), el('div', { class: 'row' }, el('button', { onclick: () => set(false) }, 'Turn off')), msg];
  }
  const consent = el('input', { type: 'checkbox', onchange: () => { on.disabled = !consent.checked; } });
  const on = el('button', { class: 'danger', disabled: true, onclick: () => set(true) }, 'Keep plaintext');
  return [el('h3', {}, 'Keep plaintext'),
    el('p', { class: 'muted' }, `Off. When on, netwatch keeps ${about}, so that you can see what was sent without having recorded it. That can include private messages. Passwords and tokens are masked where netwatch recognizes them, but it cannot find all.`),
    el('label', { class: 'check' }, consent, 'I am authorized to keep the content of this device’s traffic'), el('div', { class: 'row' }, on), msg];
}

async function captureControls(box, d) {
  if (!state.status) setStatus(await api('status'));
  const list = (await api('captures').catch(() => [])).filter((c) => c.device === d.id || (d.former_ids || []).includes(c.device));
  const secs = el('select', { 'aria-label': 'Duration' }, [[30, '30 seconds'], [60, '1 minute'], [300, '5 minutes'], [600, '10 minutes']].map(([v, t]) => el('option', { value: v }, t)));
  const consent = el('input', { type: 'checkbox', onchange: () => { start.disabled = !consent.checked; } });
  const msg = el('p', { class: 'error', role: 'alert' });
  const start = el('button', { class: 'danger', disabled: true, onclick: async () => {
    try { await api('captures', { method: 'POST', body: { device: d.id, seconds: Number(secs.value) } }); captureControls(box, d); } catch (e) { msg.textContent = e.message; }
  } }, 'Start recording');
  box.replaceChildren(...[
    el('h3', {}, 'Record everything for a limited time'),
    el('p', { class: 'muted' }, 'netwatch normally keeps metadata only. A recording saves everything the device sends and receives, including any unencrypted content, to a pcap file on the netwatch host.'),
    el('label', { class: 'check' }, consent, 'I am authorized to record this device’s traffic'),
    el('div', { class: 'row' }, secs, start), msg,
    table(['Started', { name: 'Size', num: 1 }, 'File'], list.map((c) => el('tr', {}, el('td', {}, dateTime(c.started)), el('td', { class: 'num' }, bytes(c.bytes)),
      el('td', { class: 'break' }, c.active ? 'recording…' : el('a', { href: `api/v1/captures/${encodeURIComponent(c.id)}/file` }, 'Download')))), 'No recordings of this device.'), keepControls(box, d)].flat().filter(Boolean));
}

function flowTable(list, self) {
  const enc = { yes: 'encrypted', no: 'plaintext', unknown: 'unknown' };
  const dev = (id, ip, port) => [id && id !== self ? deviceLink(id) : id ? deviceName(id) : endpoint(ip, port), id && el('span', { class: 'sub' }, endpoint(ip, port))];
  // Processes are only known on this host, which may be either end.
  const isSelf = (id) => Boolean(id && state.devices.get(id)?.self);
  const served = (f) => isSelf(f.server_device) && !isSelf(f.client_device);
  const proc = (f) => f.process && el('span', { class: 'sub' }, `${f.process} (${f.pid})${f.user ? ' · ' + f.user : ''}`);
  return table(['Last active', 'Client', 'Server', 'Location', 'Protocol', 'Protection', { name: 'Sent', num: 1 }, { name: 'Received', num: 1 }], list.map((f) => el('tr', { class: 'link', onclick: (e) => { if (!e.target.closest('a') && getSelection().isCollapsed) location.hash = '#/flow/' + f.id; } },
    el('td', {}, el('a', { href: '#/flow/' + f.id, 'aria-label': `Details of the flow last active at ${time(f.last)}` }, time(f.last)), f.state && el('span', { class: 'sub' }, f.state.replace('_', ' '))),
    el('td', { class: 'break' }, dev(f.client_device, f.client, f.client_port), !served(f) && proc(f)),
    el('td', { class: 'break' }, f.domain ? [f.domain, el('span', { class: 'sub' }, endpoint(f.server, f.server_port) + (f.domain_source === 'dns' ? ' · name from DNS' : ''))] : dev(f.server_device, f.server, f.server_port),
      served(f) && proc(f)),
    el('td', { class: 'place' }, place(f) ? [f.country || 'Unknown', el('span', { class: 'sub' }, f.as_org)]
      : el('span', { class: 'muted' }, ['internal', 'multicast'].includes(f.direction) ? 'Local network' : 'Unknown')),
    el('td', {}, f.app, el('span', { class: 'sub' }, f.transport)),
    el('td', {}, el('span', { class: 'tag' + (f.encrypted === 'no' ? ' warning' : '') }, enc[f.encrypted]), f.sensitive && el('span', { class: 'tag high' }, '⚠ ' + f.sensitive.replaceAll('_', ' '))),
    el('td', { class: 'num' }, bytes(f.bytes_out)), el('td', { class: 'num' }, bytes(f.bytes_in)))), 'No active flows match.');
}

async function flowsView() {
  const view = state.view;
  if (!state.devices.size) setDevices(await api('devices'));
  if (view !== state.view) return;
  const box = el('div', { class: 'panel' });
  const text = el('input', { type: 'search', placeholder: 'Address, domain, process, country…', 'aria-label': 'Search flows' });
  const pick = (name, first, options) => el('select', { 'aria-label': name }, el('option', { value: '' }, first), options.map((o) => el('option', { value: o[0] }, o[1])));
  const device = pick('Device', 'All devices', [...state.devices.keys()].map((id) => [id, deviceName(id)]).sort((a, b) => a[1].localeCompare(b[1])));
  const transport = pick('Transport', 'Any transport', [['tcp', 'TCP'], ['udp', 'UDP']]);
  const encrypted = pick('Protection', 'Any protection', [['yes', 'Encrypted'], ['no', 'Plaintext'], ['unknown', 'Unknown']]);
  const source = pick('Period', 'Live', [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['168h', 'Last 7 days']]);
  const csv = el('a', { download: '' }, 'Export CSV');
  let timer;
  const apply = async () => {
    const p = { device: device.value, transport: transport.value, encrypted: encrypted.value, q: text.value.trim() };
    csv.href = 'api/v1/export?' + new URLSearchParams({ ...p, format: 'csv', range: source.value || '24h' });
    if (source.value) {
      openStream();
      const r = await api('flows?' + new URLSearchParams({ ...p, range: source.value, limit: 500 })).catch(() => null);
      if (r && view === state.view) box.replaceChildren(flowTable(r));
    } else {
      openStream({ ...p, flows: 1 }, (f) => { if (view === state.view) box.replaceChildren(flowTable(f)); });
    }
  };
  text.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(apply, 300); });
  for (const s of [device, transport, encrypted, source]) s.addEventListener('change', apply);
  main.replaceChildren(el('h1', {}, 'Flows'), el('p', { class: 'muted' }, 'Select a flow to see its details, and its content if it was recorded or kept.'), el('div', { class: 'row' }, source, text, device, transport, encrypted, csv, clearDataButton()), box);
  apply();
}

// ---- One flow ----

// Characters that are invisible or reorder text are shown as codes.
const visible = (s) => s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, (c) => c === '\r' ? '' : '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));

function decodeText(b) {
  let s;
  try { s = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(b); } catch { return null; }
  const odd = (s.match(/[\u0000-\u0008\u000e-\u001f\u007f]/g) || []).length;
  return odd > s.length / 50 ? null : s;
}

function hexDump(b) {
  const lines = [];
  for (let i = 0; i < b.length; i += 16) {
    const row = [...b.subarray(i, i + 16)];
    const hex = row.map((x) => x.toString(16).padStart(2, '0')).join(' ');
    lines.push(i.toString(16).padStart(6, '0') + '  ' + hex.padEnd(47) + '  ' + row.map((x) => x > 31 && x < 127 ? String.fromCharCode(x) : '.').join(''));
  }
  return lines.join('\n');
}

// payload shows base64 data as text if it is text, and as a hex dump otherwise.
// full remembers across updates which parts the user asked to see in full.
function payload(data, key, full) {
  const b = Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
  const text = decodeText(b);
  const limit = text === null ? 1024 : 8192;
  const pre = el('pre', { class: text === null ? null : 'wrap', tabindex: 0 });
  const show = (all) => { pre.textContent = text === null ? hexDump(all ? b : b.subarray(0, limit)) : visible(all ? text : text.slice(0, limit)); };
  const long = (text === null ? b.length : text.length) > limit && !full.has(key);
  show(!long);
  const more = long && el('button', { onclick: () => { full.add(key); show(true); more.remove(); } }, `Show all ${bytes(b.length)}`);
  return [text === null && el('p', { class: 'sub' }, 'Not text; shown as bytes.'), pre, more].filter(Boolean);
}

function httpMessage(title, m, key, full) {
  if (!m) return el('div', { class: 'msg' }, el('h3', {}, title), el('p', { class: 'muted' }, 'Not recorded.'));
  const compressed = m.encoding && m.encoding !== 'identity';
  return el('div', { class: 'msg' }, el('h3', {}, title, el('span', { class: 'sub' }, time(m.time))), el('pre', { class: 'wrap', tabindex: 0 }, visible(m.head)),
    m.body && [el('p', { class: 'sub' }, 'Body' + (compressed ? m.decoded ? `, decompressed from ${m.encoding}` : `, still compressed with ${m.encoding}` : '')), payload(m.body, key, full)],
    m.incomplete && el('p', { class: 'sub' }, '⚠ The rest is missing: it was not recorded, is too long, or has not been sent yet.'));
}

function conversation(c, full, opened) {
  const http = c.http || [];
  const raw = c.messages.map((m, i) => el('div', { class: 'msg' },
    el('h3', {}, m.from === 'client' ? 'Client → server' : 'Server → client', el('span', { class: 'sub' }, `${time(m.time)} · ${bytes(atob(m.data).length)}`)),
    m.missing && el('p', { class: 'sub' }, `⚠ ${bytes(m.missing)} before this were not recorded.`), payload(m.data, 'raw' + i, full),
    m.cut && el('p', { class: 'sub' }, `⚠ The last ${bytes(m.cut)} were not recorded.`)));
  return [
    c.kept && el('p', { class: 'muted' }, 'Kept because that is on for a device of this flow. Asterisks may stand for passwords and tokens that netwatch masked.'),
    c.midway && el('p', { class: 'muted' }, `The connection started before ${c.kept ? 'its content was kept' : 'the recording'}, so its beginning is missing.`),
    http.flatMap((x, i) => [httpMessage('Request', x.request, 'q' + i, full), httpMessage('Response', x.response, 'r' + i, full)]),
    http.length > 0 && c.unparsed && el('p', {}, '⚠ Part of this flow is not valid HTTP or was not recorded in full. See everything as it was sent below.'),
    http.length > 0 || c.flow.encrypted === 'yes' ? el('details', { open: opened.raw ?? (http.length > 0 && c.unparsed), ontoggle: (e) => { opened.raw = e.target.open; } }, el('summary', {}, http.length > 0 ? 'Show as sent' : 'Show the encrypted bytes'), raw) : raw,
    c.truncated && el('p', { class: 'muted' }, c.recordings.length > 0 ? 'This flow is too long to show in full. Download the recording to see the rest.' : 'Only the start of this flow was kept.'),
  ].flat().filter(Boolean);
}

// isRecording tells whether a recording of either end of a flow is running.
function isRecording(f) {
  const ends = [f.client_device, f.server_device].filter(Boolean);
  return (state.status?.capturing || []).some((c) => ends.some((id) => id === c.device || (state.devices.get(id)?.former_ids || []).includes(c.device)));
}

function isKeeping(f) {
  return (state.status?.plaintext?.devices || []).some((id) => id === f.client_device || id === f.server_device);
}

// noContent explains why there is nothing to show of a flow that is not encrypted.
function noContent(c) {
  const f = c.flow;
  const live = f.active && !['closed', 'reset'].includes(f.state);
  if (state.status?.replay) return ['The file being read has no data of this flow.'];
  if (c.recordings.length > 0) return ['This flow was recorded, but no data was sent in it' + (live ? ' so far.' : '.'), 'The recording only has packets that open, maintain or close the connection.'];
  if (isRecording(f)) {
    return live ? ['Recording now, waiting for data.', 'Nothing was sent in this flow since the recording started. New data shows up here. If you repeat what caused this flow, look for a new entry on the Flows page.']
      : ['This flow was not recorded, so its content is gone.', 'A recording is running now. Repeat what caused this flow, then open the new entry on the Flows page.'];
  }
  if (isKeeping(f)) {
    return ['No content of this flow was kept.', f.encrypted === 'unknown' ? 'Keeping plaintext is on, but netwatch cannot tell whether this flow is plaintext. Start a recording below to see such flows.'
      : 'Keeping plaintext is on. This flow may be older than that, its content may have expired, or no data was sent in it.'];
  }
  return [live ? 'The content of this flow is not being recorded.' : 'This flow was not recorded, so its content is gone.',
    'netwatch only keeps metadata unless you record a device. A recording covers what is sent from then on, not what was sent before. To see content, start one below, repeat what caused this flow, then open the new entry on the Flows page. You can also keep the plaintext of this device from now on.'];
}

async function flowView(id) {
  const view = state.view;
  if (!state.devices.size) setDevices(await api('devices'));
  if (!state.status) setStatus(await api('status'));
  if (view !== state.view) return;
  const title = el('h1', {}, 'Flow'), details = el('section', { class: 'panel' }), box = el('div'), record = el('section', { class: 'panel' });
  const full = new Set(), opened = {};
  let shown = '', recorder;
  main.replaceChildren(el('p', { class: 'muted' }, el('a', { href: '#/flows' }, 'Flows'), ' /'), title, details,
    el('section', { class: 'panel' }, el('h2', {}, 'Content'), box), record);
  openStream();

  const render = (c) => {
    const f = c.flow;
    const party = (dev, ip, port, name) => [dev ? deviceLink(dev) : name || '', (dev || name) && ' · ', endpoint(ip, port)];
    title.textContent = `${f.client_device ? deviceName(f.client_device) : f.client} → ${f.domain || (f.server_device ? deviceName(f.server_device) : f.server)}`;
    const info = [['Client', party(f.client_device, f.client, f.client_port)], ['Server', party(f.server_device, f.server, f.server_port, f.domain)],
      ['Protocol', `${f.app} over ${f.transport}`], ['Protection', { yes: 'Encrypted', no: 'Plaintext', unknown: 'Unknown' }[f.encrypted]],
      ['Warning', f.sensitive && `Unencrypted ${f.sensitive.replaceAll('_', ' ')}`], ['Location', place(f)],
      ['Lookups', f.app === 'dns' && f.client_device && el('a', { href: `#/device/${encodeURIComponent(f.client_device)}/dns` }, 'What this device looked up')],
      ['Process', f.process && `${f.process} (${f.pid})${f.user ? ' · ' + f.user : ''}`], ['State', f.active ? f.state?.replace('_', ' ') || 'active' : 'ended'],
      ['Started', `${dateTime(f.start)} (${time(f.start)})`], ['Last active', time(f.last)], ['Sent', `${bytes(f.bytes_out)} in ${f.packets_out.toLocaleString()} packets`],
      ['Received', `${bytes(f.bytes_in)} in ${f.packets_in.toLocaleString()} packets`]].filter(([, v]) => v);
    details.replaceChildren(el('h2', {}, 'Details'), el('dl', {}, info.flatMap(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));

    const encrypted = f.encrypted === 'yes' && el('p', {}, 'This flow is encrypted. netwatch does not break encryption, so what was said cannot be shown.');
    const [nothing, hint] = noContent(c);
    box.replaceChildren(...[encrypted, c.messages.length > 0 ? conversation(c, full, opened) : !encrypted && [el('p', {}, nothing), hint && el('p', { class: 'muted' }, hint)],
      ].flat(Infinity).filter(Boolean));

    const device = state.devices.get(f.client_device) || state.devices.get(f.server_device);
    if (device && recorder !== device.id && !state.status?.replay) {
      recorder = device.id;
      const controls = el('div');
      record.replaceChildren(el('h2', {}, `Record ${deviceName(device.id)}`), controls);
      captureControls(controls, device);
    }
    record.hidden = !recorder;
  };

  // A flow that just ended takes a moment to reach the database.
  for (let misses = 0; view === state.view;) {
    let active = false;
    try {
      const c = await api(`flows/${id}/content`);
      if (view !== state.view) return;
      misses = 0;
      active = c.flow.active;
      const now = JSON.stringify([c, isRecording(c.flow), isKeeping(c.flow)]);
      if (now !== shown && !state.pressed && getSelection().isCollapsed) { shown = now; render(c); }
    } catch (err) {
      if (view !== state.view || err.message === 'signed out') return;
      if (++misses > 4 || shown) {
        if (!shown) box.replaceChildren(el('p', {}, `Could not load this flow: ${err.message}. Flows are kept for a limited time.`));
        return;
      }
    }
    // Nothing about a flow that ended changes until a recording starts.
    do await new Promise((r) => setTimeout(r, 3000)); while (!active && misses === 0 && view === state.view && !(state.status?.capturing || []).length);
  }
}

async function alertsView() {
  const view = state.view;
  if (!state.devices.size) setDevices(await api('devices'));
  const box = el('div', { class: 'panel' });
  const load = async () => {
    const list = await api('alerts');
    if (view !== state.view) return;
    refreshAlertCount();
    box.replaceChildren(table(['Time', 'Severity', 'Alert', ''], list.map((a) => el('tr', {},
      el('td', {}, dateTime(a.time)), el('td', {}, el('span', { class: 'tag ' + a.severity }, (a.severity === 'info' ? '' : '⚠ ') + a.severity)),
      el('td', { class: 'break' }, a.title, el('span', { class: 'sub' }, a.detail || ''), a.device && el('span', { class: 'sub' }, el('a', { href: '#/device/' + encodeURIComponent(a.device) }, 'View device'))),
      el('td', {}, a.acked ? el('span', { class: 'muted' }, 'Read') : el('button', { onclick: () => api(`alerts/${a.id}/ack`, { method: 'POST' }).then(load) }, 'Mark read')))),
    'No alerts. New devices and unusual behaviour will show up here.'));
  };
  const clear = el('button', { class: 'danger', onclick: () => confirmed('Clear all alerts?', [
    'This permanently deletes all alerts, read and unread. It cannot be undone.', 'Devices, flows and alert rules stay. New alerts will show up here as usual.'],
  'Clear alerts', async () => { await api('alerts', { method: 'DELETE' }); await load(); }) }, 'Clear');
  main.replaceChildren(el('h1', {}, 'Alerts'), el('div', { class: 'row' }, el('button', { onclick: () => api('alerts/all/ack', { method: 'POST' }).then(load) }, 'Mark all read'), clear), box);
  state.onAlert = load;
  await load();
  openStream();
}

const ruleText = {
  new_device: 'A device joins the network for the first time', ip_change: 'A device changes address, or an address moves to another device',
  new_country: 'A device contacts a new country', new_asn: 'A device contacts a new network operator (frequent during normal browsing)',
  upload_spike: 'A device uploads far more than usual', sensitive_plaintext: 'Passwords or card numbers appear in unencrypted traffic',
  unusual_resolver: 'A device uses a DNS server your network does not advertise', blocklist: 'A device exchanges traffic with an address on your blocklist',
  payload_capture: 'A recording is started, or keeping plaintext is turned on',
};

async function settingsView() {
  const view = state.view;
  const { config, rules, geoip } = await api('settings');
  if (view !== state.view) return;
  const boxes = Object.entries(ruleText).map(([k, t]) => [k, el('input', { type: 'checkbox', checked: !rules.disabled.includes(k) }), t]);
  const cooldown = el('input', { type: 'number', min: 0, max: 43200, value: rules.cooldown_seconds / 60 });
  const minMB = el('input', { type: 'number', min: 0.1, step: 'any', value: rules.upload_min_bytes_per_minute / 1e6 });
  const factor = el('input', { type: 'number', min: 1, step: 'any', value: rules.upload_factor });
  const msg = el('span', { class: 'muted', role: 'status' });
  const save = async (e) => {
    e.preventDefault();
    try {
      await api('settings/alerts', { method: 'PUT', body: { disabled: boxes.filter((b) => !b[1].checked).map((b) => b[0]), cooldown_seconds: Math.round(cooldown.value * 60), upload_min_bytes_per_minute: Math.round(minMB.value * 1e6), upload_factor: Number(factor.value) } });
      msg.textContent = 'Saved';
    } catch (err) { msg.textContent = err.message; }
  };
  main.replaceChildren(el('h1', {}, 'Settings'),
    el('form', { class: 'panel', onsubmit: save }, el('h2', {}, 'Alert me when'), boxes.map(([, box, t]) => el('label', { class: 'check' }, box, t)),
      el('div', { class: 'grid' }, el('label', { class: 'field' }, 'Minutes before repeating the same alert', cooldown), el('label', { class: 'field' }, 'Upload spike: at least this many MB per minute', minMB), el('label', { class: 'field' }, 'Upload spike: at least this many times the usual rate', factor)),
      el('div', { class: 'row' }, el('button', { class: 'primary' }, 'Save'), msg)),
    el('section', { class: 'panel' }, el('h2', {}, 'Location data'),
      geoip.country ? [['Countries', geoip.country], ['Network operators', geoip.operator]].map(([t, g]) => el('p', {}, `${t}: ${g.source}, from ${g.date}`)) : el('p', {}, 'Turned off (enrich.geoip)'),
      el('p', { class: 'muted' }, 'Looked up on this machine. The built-in data is updated with each netwatch release.')),
    el('section', { class: 'panel' }, el('h2', {}, 'Configuration'), el('p', { class: 'muted' }, 'Read-only. Change it in the config file, NETWATCH_* variables or flags, then restart.'), el('pre', { tabindex: 0 }, JSON.stringify(config, null, 2))),
    el('div', { class: 'row' }, el('button', { onclick: () => api('logout', { method: 'POST' }).then(showLogin) }, 'Sign out')));
  openStream();
}

// ---- Bandwidth chart ----

function bandwidth(box, device, title, onRange) {
  const view = state.view;
  const range = el('select', { 'aria-label': 'Time range' }, [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['168h', 'Last 7 days'], ['2160h', 'Last 90 days']].map(([v, t]) => el('option', { value: v }, t)));
  const unit = el('span');
  const plot = el('div', { class: 'chart' });
  const details = el('details', {}, el('summary', {}, 'Show as table'));
  const rows = el('div');
  details.append(rows);
  box.replaceChildren(el('div', { class: 'row' }, range, el('h2', {}, title), el('div', { class: 'legend' }, el('span', {}, el('i', { class: 'k-in' }), 'Received'), el('span', {}, el('i', { class: 'k-out' }), 'Sent'), unit)), plot, details);
  const load = async () => {
    const r = await api(`devices/${encodeURIComponent(device)}/bandwidth?range=${range.value}`).catch(() => null);
    if (!r || view !== state.view) return;
    const step = { m: 60, h: 3600, d: 86400 }[r.granularity];
    const byTime = new Map(r.points.map((p) => [new Date(p.time) / 1000, p]));
    const pts = []; // silent periods have no row; draw them as zero
    // The current bucket is still filling up and would look like a sudden drop.
    const last = (Math.floor(new Date(r.to) / 1000 / step) - (r.granularity === 'm' ? 1 : 0)) * step;
    for (let t = Math.ceil(new Date(r.from) / 1000 / step) * step; t <= last; t += step) {
      const p = byTime.get(t) || { bytes_in: 0, bytes_out: 0 };
      pts.push({ t: t * 1000, in: p.bytes_in, out: p.bytes_out });
    }
    drawChart(plot, pts, r.granularity);
    const per = { m: 'minute', h: 'hour', d: 'day' }[r.granularity];
    unit.textContent = 'bytes per ' + per;
    rows.replaceChildren(table(['Starting', { name: 'Received per ' + per, num: 1 }, { name: 'Sent per ' + per, num: 1 }],
      pts.filter((p) => p.in || p.out).reverse().map((p) => el('tr', {}, el('td', {}, dateTime(p.t)), el('td', { class: 'num' }, bytes(p.in)), el('td', { class: 'num' }, bytes(p.out)))), 'No traffic in this period.'));
    if (onRange) onRange(range.value).catch(() => {});
  };
  range.addEventListener('change', load);
  load();
  const timer = setInterval(() => { if (view !== state.view) clearInterval(timer); else if (!document.hidden && !plot.matches(':hover, :focus-within')) load(); }, 15000);
}

function niceMax(v) {
  if (v <= 0) return 1000;
  const p = 10 ** Math.floor(Math.log10(v));
  return [1, 2, 4, 5, 8, 10].map((m) => m * p).find((x) => x >= v);
}

function drawChart(box, pts, gran) {
  const W = Math.max(320, box.clientWidth || 800), H = 220, L = 60, R = 12, T = 10, B = 24;
  const max = niceMax(Math.max(...pts.map((p) => Math.max(p.in, p.out))));
  const x = (i) => L + (W - L - R) * (pts.length > 1 ? i / (pts.length - 1) : 0.5);
  const y = (v) => T + (H - T - B) * (1 - v / max);
  const line = (k) => pts.map((p, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(p[k]).toFixed(1)).join('');
  const label = (t) => new Date(t).toLocaleString([], gran === 'd' ? { month: 'short', day: 'numeric' } : gran === 'h' && pts.length > 48 ? { weekday: 'short', hour: '2-digit' } : { hour: '2-digit', minute: '2-digit' });
  const s = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', tabindex: 0, 'aria-label': 'Bandwidth over time. Use the arrow keys to read values, or open the table below.' });
  for (let i = 0; i <= 4; i++) {
    const v = max * i / 4;
    const t = svg('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' });
    t.textContent = bytes(v);
    s.append(svg('line', { class: i ? 'g' : 'axis', x1: L, x2: W - R, y1: y(v), y2: y(v) }), t);
  }
  const ticks = Math.min(6, pts.length);
  for (let i = 0; i < ticks; i++) {
    const j = ticks > 1 ? Math.round(i * (pts.length - 1) / (ticks - 1)) : 0;
    const t = svg('text', { x: x(j), y: H - 6, 'text-anchor': i === 0 ? 'start' : i === ticks - 1 ? 'end' : 'middle' });
    t.textContent = label(pts[j].t);
    s.append(t);
  }
  s.append(svg('path', { class: 'l-in', d: line('in') }), svg('path', { class: 'l-out', d: line('out') }));
  const hover = svg('g', { visibility: 'hidden' }, svg('line', { class: 'cross', y1: T, y2: H - B }), svg('circle', { class: 'm-in', r: 4 }), svg('circle', { class: 'm-out', r: 4 }));
  s.append(hover);
  const tip = el('div', { class: 'tip', hidden: true });
  let at = pts.length - 1;
  const show = (i) => {
    at = Math.max(0, Math.min(pts.length - 1, i));
    const p = pts[at], [cross, a, b] = hover.children;
    hover.setAttribute('visibility', 'visible');
    cross.setAttribute('x1', x(at)); cross.setAttribute('x2', x(at));
    a.setAttribute('cx', x(at)); a.setAttribute('cy', y(p.in));
    b.setAttribute('cx', x(at)); b.setAttribute('cy', y(p.out));
    tip.replaceChildren(el('div', { class: 'muted' }, dateTime(p.t)), el('div', {}, el('i', { class: 'k-in' }), el('b', {}, bytes(p.in)), ' received'), el('div', {}, el('i', { class: 'k-out' }), el('b', {}, bytes(p.out)), ' sent'));
    tip.hidden = false;
    const px = x(at) / W * s.clientWidth;
    tip.style.left = (px > s.clientWidth / 2 ? px - tip.offsetWidth - 12 : px + 12) + 'px';
  };
  const hide = () => { hover.setAttribute('visibility', 'hidden'); tip.hidden = true; };
  s.addEventListener('pointermove', (e) => {
    const r = s.getBoundingClientRect();
    show(Math.round(((e.clientX - r.left) / r.width * W - L) / (W - L - R) * (pts.length - 1)));
  });
  s.addEventListener('pointerleave', hide);
  s.addEventListener('focus', () => { if (s.matches(':focus-visible')) show(at); });
  s.addEventListener('blur', hide);
  s.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') { e.preventDefault(); show(at + (e.key === 'ArrowLeft' ? -1 : 1)); }
  });
  box.replaceChildren(s, tip);
}

// ---- Routing ----

function route() {
  const [name, arg, part] = (location.hash.replace(/^#\//, '') || 'devices').split('/');
  state.view++;
  state.render = state.onAlert = null;
  closeStream();
  for (const a of document.querySelectorAll('nav a')) {
    if (a.getAttribute('href') === '#/' + ({ device: 'devices', flow: 'flows' }[name] || name)) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const views = { devices: devicesView, flows: flowsView, alerts: alertsView, settings: settingsView, device: () => deviceView(decodeURIComponent(arg || ''), part), flow: () => flowView(encodeURIComponent(arg || '')) };
  refreshAlertCount();
  Promise.resolve((views[name] || devicesView)()).catch((err) => {
    if (err.message !== 'signed out') main.replaceChildren(el('p', { class: 'error' }, err.message));
  });
}

window.addEventListener('hashchange', route);
(async () => {
  // A link printed at startup carries the token in the fragment, which is
  // never sent to the server or written to logs. Trade it for a cookie.
  const m = location.hash.match(/^#token=(.+)$/);
  if (m) {
    history.replaceState(null, '', location.pathname);
    await login(decodeURIComponent(m[1])).catch(showLogin);
    return;
  }
  route();
})();
