// Web console of agent-gateway. It talks to the REST Admin API of the gateway that serves it.

const TOKEN_KEY = 'agent-gateway-admin-token';
const LANG_KEY = 'agent-gateway-lang';
const SIGNED_OUT_KEY = 'agent-gateway-signed-out';
const LIVE_REFRESH_MS = 10_000;

const $ = (id) => document.getElementById(id);

// ---------------------------------------------------------------- i18n

const I18N = {
  'en-GB': {
    nav_overview: 'Overview',
    nav_accounts: 'Accounts and pools',
    nav_apps: 'Apps',
    nav_usage: 'Usage and cost',
    nav_dry_run: 'Route inspector',
    nav_users: 'Users',
    sign_out: 'Sign out',
    sign_in: 'Sign in',
    username: 'Username',
    password: 'Password',
    token_toggle: 'Sign in with admin token',
    token_label: 'Admin token',
    token_help: 'The value of GATEWAY_ADMIN_TOKEN.',
    token_submit: 'Sign in with token',
    tailscale_sign_in: 'Sign in with Tailscale',
    sso_continue: 'Continue with',
    role_admin: 'Admin',
    role_viewer: 'Viewer',
    no_auth_methods: 'No sign-in methods are enabled on this gateway.',
    users_intro: 'Manage console accounts, roles, passwords, and linked identities.',
    add_user: 'Add user',
    refresh: 'Refresh',
    edit: 'Edit',
    delete: 'Delete',
    disable: 'Disable',
    enable: 'Enable',
    set_password: 'Set password',
    link_identity: 'Link identity',
    unlink: 'Unlink',
    no_users: 'No users yet.',
    no_identities: 'None linked',
    admin_required: 'Admin role is required to manage users.',
    session_expired: 'Your session expired. Sign in again.',
    token_invalid: 'A token has no spaces and no special characters. Copy it again.',
    auth_err_oidc_denied: 'Sign-in was cancelled or denied by the identity provider.',
    auth_err_oidc_invalid_state: 'Sign-in session expired. Please try again.',
    auth_err_oidc_verification_failed: 'Single sign-on verification failed. Please try again.',
    auth_err_oidc_not_provisioned: 'No console account is linked to this identity.',
    auth_err_user_disabled: 'This user account is disabled.',
    auth_err_generic: 'Sign-in failed. Please try again.',
  },
  th: {
    nav_overview: 'ภาพรวม',
    nav_accounts: 'บัญชีและพูล',
    nav_apps: 'แอป',
    nav_usage: 'การใช้งานและค่าใช้จ่าย',
    nav_dry_run: 'ตรวจสอบเส้นทาง',
    nav_users: 'ผู้ใช้',
    sign_out: 'ออกจากระบบ',
    sign_in: 'เข้าสู่ระบบ',
    username: 'ชื่อผู้ใช้',
    password: 'รหัสผ่าน',
    token_toggle: 'เข้าสู่ระบบด้วยโทเค็นผู้ดูแล',
    token_label: 'โทเค็นผู้ดูแล',
    token_help: 'ค่าของ GATEWAY_ADMIN_TOKEN',
    token_submit: 'เข้าสู่ระบบด้วยโทเค็น',
    tailscale_sign_in: 'เข้าสู่ระบบด้วย Tailscale',
    sso_continue: 'ดำเนินการต่อด้วย',
    role_admin: 'ผู้ดูแลระบบ',
    role_viewer: 'ผู้ดู',
    no_auth_methods: 'ไม่มีวิธีเข้าสู่ระบบที่เปิดใช้งานบนเกตเวย์นี้',
    users_intro: 'จัดการบัญชีคอนโซล บทบาท รหัสผ่าน และตัวตนที่เชื่อมโยง',
    add_user: 'เพิ่มผู้ใช้',
    refresh: 'รีเฟรช',
    edit: 'แก้ไข',
    delete: 'ลบ',
    disable: 'ปิดใช้งาน',
    enable: 'เปิดใช้งาน',
    set_password: 'ตั้งรหัสผ่าน',
    link_identity: 'เชื่อมโยงตัวตน',
    unlink: 'ยกเลิกเชื่อมโยง',
    no_users: 'ยังไม่มีผู้ใช้',
    no_identities: 'ยังไม่เชื่อมโยง',
    admin_required: 'ต้องใช้สิทธิ์ผู้ดูแลระบบเพื่อจัดการผู้ใช้',
    session_expired: 'เซสชันหมดอายุ กรุณาเข้าสู่ระบบใหม่',
    token_invalid: 'โทเค็นต้องไม่มีช่องว่างหรืออักขระพิเศษ กรุณาคัดลอกใหม่',
    auth_err_oidc_denied: 'การเข้าสู่ระบบถูกยกเลิกหรือปฏิเสธโดยผู้ให้บริการตัวตน',
    auth_err_oidc_invalid_state: 'เซสชันเข้าสู่ระบบหมดอายุ กรุณาลองใหม่อีกครั้ง',
    auth_err_oidc_verification_failed: 'การยืนยันตัวตนล้มเหลว กรุณาลองใหม่อีกครั้ง',
    auth_err_oidc_not_provisioned: 'ไม่มีบัญชีคอนโซลที่เชื่อมโยงกับตัวตนนี้',
    auth_err_user_disabled: 'บัญชีผู้ใช้นี้ถูกปิดใช้งาน',
    auth_err_generic: 'การเข้าสู่ระบบล้มเหลว กรุณาลองใหม่อีกครั้ง',
  },
};

let currentLang = sessionStorage.getItem(LANG_KEY) === 'th' ? 'th' : 'en-GB';
let sessionUser = null;
let csrfToken = '';
let authMethods = null;
let autoEntryAttempted = false;

const t = (key) => I18N[currentLang]?.[key] ?? I18N['en-GB'][key] ?? key;

function applyLang(lang) {
  currentLang = lang === 'th' ? 'th' : 'en-GB';
  sessionStorage.setItem(LANG_KEY, currentLang);
  document.documentElement.lang = currentLang;
  const s1 = $('sign-in-lang-select');
  const s2 = $('lang-select');
  if (s1) s1.value = currentLang;
  if (s2) s2.value = currentLang;
  for (const el of document.querySelectorAll('[data-i18n]')) {
    el.textContent = t(el.dataset.i18n);
  }
  const map = [
    ['lbl-username', 'username'],
    ['lbl-password', 'password'],
    ['btn-local-submit', 'sign_in'],
    ['lbl-token-toggle', 'token_toggle'],
    ['lbl-token', 'token_label'],
    ['token-help', 'token_help'],
    ['btn-token-submit', 'token_submit'],
  ];
  for (const [id, key] of map) {
    const el = $(id);
    if (el) el.textContent = t(key);
  }
  updateUserBadge();
  if (authMethods && !$('sign-in').hidden) renderSignInMethods();
}

function updateUserBadge() {
  const badge = $('user-badge');
  const usersNav = document.querySelector('nav a[href="/ui/users"]');
  if (!sessionUser) {
    document.body.removeAttribute('data-role');
    if (badge) badge.hidden = true;
    if (usersNav) usersNav.hidden = true;
    return;
  }
  const role = sessionUser.role === 'viewer' ? 'viewer' : 'admin';
  document.body.dataset.role = role;
  if (badge) {
    badge.hidden = false;
    $('user-name').textContent = sessionUser.display_name || sessionUser.username || role;
    const roleEl = $('user-role');
    roleEl.textContent = t(role === 'admin' ? 'role_admin' : 'role_viewer');
    roleEl.className = `role-badge ${role}`;
  }
  if (usersNav) usersNav.hidden = role !== 'admin';
}

// ---------------------------------------------------------------- Elements

/** Builds an element. Strings become text nodes, so data from the API can never turn into markup. */
const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
const svg = (tag, props, ...children) =>
  build(document.createElementNS('http://www.w3.org/2000/svg', tag), props, children);

const absent = (value) => value === undefined || value === null || value === false;

function build(node, props, children) {
  for (const [name, value] of Object.entries(props ?? {})) {
    if (absent(value)) continue;
    if (name.startsWith('on')) node.addEventListener(name.slice(2), value);
    else if (name === 'style') Object.entries(value).forEach(([k, v]) => node.style.setProperty(k, v));
    else node.setAttribute(name, value === true ? '' : value);
  }
  node.append(...children.flat(Infinity).filter((child) => !absent(child)));
  return node;
}

/**
 * Puts new content in a box. When nothing changed it leaves the box alone, so a live refresh does
 * not take away focus or a text selection.
 */
function fill(box, ...content) {
  const next = build(box.cloneNode(false), null, content);
  if (next.isEqualNode(box)) return;
  const focused = box.contains(document.activeElement) && document.activeElement.id;
  box.replaceChildren(...next.childNodes);
  if (focused) $(focused)?.focus({ preventScroll: true });
}

const SHAPES = {
  check: 'M14.2 8A6.2 6.2 0 1 1 1.8 8a6.2 6.2 0 0 1 12.4 0zM5.3 8.2l1.9 1.9 3.5-4',
  clock: 'M14.2 8A6.2 6.2 0 1 1 1.8 8a6.2 6.2 0 0 1 12.4 0zM8 4.6V8l2.3 1.5',
  pause: 'M14.2 8A6.2 6.2 0 1 1 1.8 8a6.2 6.2 0 0 1 12.4 0zM6.4 5.9v4.2M9.6 5.9v4.2',
  dash: 'M14.2 8A6.2 6.2 0 1 1 1.8 8a6.2 6.2 0 0 1 12.4 0zM5.4 8h5.2',
  stop: 'M5.4 1.8h5.2l3.6 3.6v5.2l-3.6 3.6H5.4l-3.6-3.6V5.4zM6 6l4 4M10 6l-4 4',
  alert: 'M8 2 14.4 13.4H1.6zM8 6.4v3.2M8 11.4v.1',
  gate: 'M8 1.4 14.6 8 8 14.6 1.4 8zM8 5.6 10.4 8 8 10.4 5.6 8z',
};
const icon = (shape, tone) =>
  svg('svg', { class: `icon ${tone}`, viewBox: '0 0 16 16', 'aria-hidden': 'true' }, svg('path', { d: SHAPES[shape] }));

/** Every state has its own shape and words, so colour never carries the meaning alone. */
const STATES = {
  ok: ['check', 'good', 'Healthy'],
  serving: ['check', 'good', 'Serving'],
  healthy: ['check', 'good', 'Healthy'],
  available: ['check', 'good', 'Available'],
  enabled: ['check', 'good', 'Enabled'],
  watching: ['check', 'good', 'Watching'],
  degraded: ['alert', 'warning', 'Degraded'],
  cooling_down: ['clock', 'warning', 'Cooling down'],
  draining: ['clock', 'warning', 'Draining'],
  draining_readiness: ['clock', 'warning', 'Draining, takes no new traffic'],
  draining_inflight: ['clock', 'warning', 'Draining, finishes open requests'],
  reserved: ['pause', 'serious', 'In reserve'],
  missing_credentials: ['alert', 'critical', 'No credentials'],
  exhausted: ['stop', 'critical', 'Exhausted'],
  tripped: ['stop', 'critical', 'Tripped'],
  stopped: ['stop', 'critical', 'Stopped'],
  disabled: ['dash', 'muted', 'Disabled'],
  empty: ['dash', 'muted', 'No accounts'],
};
function state(value) {
  const [shape, tone, label] = STATES[value] ?? ['dash', 'muted', value];
  return h('span', { class: 'state' }, icon(shape, tone), label);
}

/** `columns` holds [name, class, cell]. Each cell name shows again when a narrow table stacks. */
function table(label, columns, rows) {
  return h('table', { class: 'stack', role: 'table', 'aria-label': label },
    h('thead', { role: 'rowgroup' }, h('tr', { role: 'row' }, columns.map(([name, kind]) =>
      h('th', { role: 'columnheader', class: kind }, kind === 'actions' ? h('span', { class: 'sr' }, name) : name)))),
    h('tbody', { role: 'rowgroup' }, rows.map((row) =>
      h('tr', { role: 'row' }, columns.map(([name, kind, cell]) =>
        h('td', { role: 'cell', class: kind, 'data-label': name }, h('div', null, cell(row))))))));
}

const button = (id, label, onclick, kind) => h('button', { id, type: 'button', class: kind, onclick }, label);
const help = (...text) => h('p', { class: 'help' }, text);
const empty = (text) => h('p', { class: 'empty' }, text);
const option = (value, label, current) => h('option', { value, selected: value === current }, label);

// ---------------------------------------------------------------- Numbers and times

const plain = new Intl.NumberFormat('en');
const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
const number = (value) => (Math.abs(value) < 10_000 ? plain : compact).format(value);
const plural = (count, word) => `${number(count)} ${word}${count === 1 ? '' : 's'}`;

function usd(micros) {
  const dollars = micros / 1e6;
  const tiny = dollars !== 0 && Math.abs(dollars) < 0.01;
  return dollars.toLocaleString('en-US', {
    style: 'currency', currency: 'USD', ...(tiny && { maximumSignificantDigits: 2 }),
  });
}

// Daily caps and daily totals follow the calendar day in ICT, so every time here is ICT too.
const ICT = 'Asia/Bangkok';
const DAY_MS = 86_400_000;
const clock = new Intl.DateTimeFormat('en-GB', { timeZone: ICT, hour: '2-digit', minute: '2-digit', second: '2-digit' });
const dayName = new Intl.DateTimeFormat('en-GB', { timeZone: ICT, day: 'numeric', month: 'short' });
const minute = new Intl.DateTimeFormat('en-GB', {
  timeZone: ICT, day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit',
});
const relative = new Intl.RelativeTimeFormat('en-GB');

function distance(iso) {
  const seconds = (new Date(iso) - Date.now()) / 1000;
  const [unit, size] = [['day', 86_400], ['hour', 3600], ['minute', 60], ['second', 1]]
    .find(([, length]) => Math.abs(seconds) >= length) ?? ['second', 1];
  return relative.format(Math.round(seconds / size), unit);
}
const time = (iso) => {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return h('time', { datetime: iso, title: iso }, iso);
  return h('time', { datetime: iso, title: `${minute.format(date)} ICT` }, distance(iso));
};

const startOfDay = (day) => new Date(`${day}T00:00:00+07:00`);
function lastDays(count) {
  const today = Date.now() + 7 * 3_600_000;
  return Array.from({ length: count }, (_, i) =>
    new Date(today - (count - 1 - i) * DAY_MS).toISOString().slice(0, 10));
}

// ---------------------------------------------------------------- Admin API

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function api(path, { method = 'GET', body, token = sessionStorage.getItem(TOKEN_KEY) } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (!token && csrfToken && UNSAFE_METHODS.has(method.toUpperCase())) {
    headers['x-csrf-token'] = csrfToken;
  }
  let response;
  try {
    response = await fetch(`/v1/admin/${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: 'no-store',
      credentials: 'same-origin',
    });
  } catch {
    throw new ApiError(0, 'The gateway does not answer. Check that it runs and that you can reach it.');
  }
  const answer = await response.json().catch(() => null);
  if (response.ok) return answer;
  if (response.status === 401 && !path.startsWith('auth/')) {
    if (token && token === sessionStorage.getItem(TOKEN_KEY)) {
      clearClientAuth(t('session_expired'));
    } else if (!token && sessionUser) {
      clearClientAuth(t('session_expired'));
    }
  }
  throw new ApiError(response.status, answer?.message ?? `The gateway answered with status ${response.status}.`);
}

/** Lets one part of a page fail and leaves the others in place. */
const part = (request) => request.then((data) => ({ data }), (error) => {
  if (error instanceof ApiError) return { problem: error.message };
  throw error;
});
const show = ({ data, problem }, render) => (problem ? empty(problem) : render(data));

const seg = encodeURIComponent;

/** Sends a change that needs no form. */
async function send(done, path, options) {
  try {
    await api(path, options);
    notify(done);
  } catch (error) {
    notify(error.message, true);
  }
  await refresh(true);
}

/** Opens a form with the current data, because the page rounds numbers and can be seconds old. */
async function openWith(path, open) {
  try {
    open(await api(path));
  } catch (error) {
    notify(error.message, true);
  }
}

function notify(message, failed = false) {
  const toast = $('toast');
  toast.textContent = message;
  toast.classList.toggle('failed', failed);
  clearTimeout(notify.timer);
  notify.timer = setTimeout(() => { toast.textContent = ''; }, 6000);
}

// ---------------------------------------------------------------- Forms

function field(label, control, hint) {
  const id = control.id || (control.id = `field-${control.name}`);
  const note = hint && h('p', { class: 'help', id: `${id}-help` }, hint);
  if (hint) control.setAttribute('aria-describedby', `${id}-help`);
  const name = h('label', { for: id }, label);
  return control.type === 'checkbox'
    ? h('div', { class: 'field check' }, control, name, note)
    : h('div', { class: 'field' }, name, control, note);
}
const input = (name, props) => h('input', { name, autocomplete: 'off', spellcheck: 'false', ...props });
const select = (name, options, current) =>
  h('select', { name }, options.map(([value, label]) => option(value, label, current)));

/** Opens a form in a dialog. `save` returns the next view of the dialog, or nothing to close it. */
function openForm({ title, intro, fields = [], action, danger, save }) {
  const problem = h('p', { class: 'form-error', role: 'alert' });
  const submit = h('button', { class: danger ? 'danger' : 'primary' }, action);
  const cancel = button(null, 'Cancel', () => dialog.close());
  const form = h('form', {
    async onsubmit(event) {
      event.preventDefault();
      submit.disabled = true;
      cancel.disabled = true;
      problem.textContent = '';
      try {
        const next = await save(new FormData(form));
        if (next) {
          dialog.replaceChildren(next);
          if (!dialog.isConnected) document.body.append(dialog);
          if (!dialog.open) dialog.showModal();
        } else if (dialog.open) {
          dialog.close();
        }
        await refresh(true);
      } catch (error) {
        problem.textContent = error.message;
        submit.disabled = false;
        cancel.disabled = false;
      }
    },
  },
  h('h2', null, title), intro && h('p', { class: 'muted' }, intro), fields, problem,
  h('footer', null, cancel, submit));
  const dialog = h('dialog', { 'aria-label': title, onclose: () => dialog.remove() }, form);
  document.body.append(dialog);
  dialog.showModal();
}

function confirmDelete(what, intro, path) {
  openForm({
    title: `Delete ${what}?`,
    intro,
    action: 'Delete',
    danger: true,
    async save() {
      await api(path, { method: 'DELETE' });
      notify(`Deleted ${what}`);
    },
  });
}

// ---------------------------------------------------------------- Overview

const tile = (label, value, note, href) =>
  h(href ? 'a' : 'div', { class: 'tile', href }, h('span', null, label), h('strong', null, value), note && h('span', null, note));

/** Names the counts that are not zero. */
const mention = (counts, otherwise) =>
  counts.filter(([count]) => count > 0).map(([count, words]) => `${number(count)} ${words}`).join(', ') || otherwise;

function openOverview(page) {
  const box = h('div', { class: 'group' });
  page.append(box);
  return async () => {
    const [overview, runaway] = await Promise.all([api('overview'), part(api('runaway'))]);
    return () => fill(box, healthPanel(overview), overviewTiles(overview), breakerPanel(runaway), replicaPanel(overview.replicas));
  };
}

function healthPanel({ status, status_reasons: reasons, version }) {
  return h('section', { class: 'panel', 'aria-label': 'Health' },
    h('div', { class: 'row' }, h('p', { class: 'verdict grow' }, state(status)), help(`Version ${version}`)),
    reasons.length > 0 && h('ul', { class: 'reasons' }, reasons.map((reason) => h('li', null, reason))));
}

function overviewTiles({ accounts, pools, apps, today, runaway }) {
  const missing = ['No data', 'Not set up, or it did not answer'];
  const totals = (label, section, read, href) => tile(label, ...(section ? read(section) : missing), href);
  return h('div', { class: 'tiles' },
    totals('Accounts available', accounts, (a) => [`${number(a.available)} of ${number(a.total)}`, mention([
      [a.cooling_down, 'cooling down'], [a.reserved, 'in reserve'],
      [a.missing_credentials, 'without credentials'], [a.disabled, 'disabled'],
    ], 'None out of use')], '/ui/accounts'),
    totals('Pools healthy', pools, (p) => [`${number(p.healthy)} of ${number(p.total)}`, mention([
      [p.exhausted, 'exhausted'], [p.degraded, 'degraded'], [p.empty, 'without accounts'], [p.disabled, 'disabled'],
    ], 'None out of use')], '/ui/accounts'),
    totals('Apps enabled', apps, (a) => [`${number(a.enabled)} of ${number(a.total)}`,
      a.rotating ? `${plural(a.rotating, 'token rotation')} in progress` : 'No token rotation in progress'], '/ui/apps'),
    totals('Spend today', today, (d) => [usd(d.totals.cost_usd_micros), 'Since midnight ICT'], '/ui/usage?range=1'),
    totals('Tokens today', today, (d) => [number(d.totals.total_tokens), plural(d.totals.requests, 'request')],
      '/ui/usage?range=1&measure=tokens'),
    totals('Runaway trips', runaway, (r) => [number(r.tripped), `${plural(r.tracked, 'scope')} watched`]));
}

function breakerPanel(runaway) {
  return h('section', { class: 'panel' }, h('h2', null, 'Runaway breakers'), show(runaway, ({ breakers }) =>
    breakers.length === 0 ? empty('No breaker has counted any traffic yet.') : table('Runaway breakers', [
      ['Scope', '', (b) => [h('strong', null, b.scope_key), b.app_name && help(`App ${b.app_name}`)]],
      ['State', 'fit', (b) => [state(b.tripped ? 'tripped' : 'watching'), b.tripped && help('Ends ', time(b.tripped_until))]],
      ['Reason', '', (b) => b.reason ?? 'None'],
      ['Requests', 'num', (b) => number(b.request_count)],
      ['Tokens', 'num', (b) => number(b.token_count)],
      ['Errors in a row', 'num', (b) => number(b.error_streak)],
      ['Actions', 'actions', (b) => b.tripped && button(`reset:${b.scope_key}`, 'Reset', () =>
        send(`Reset the breaker of ${b.scope_key}`, 'runaway', { method: 'POST', body: { scope_key: b.scope_key } }), 'quiet')],
    ], breakers)));
}

function replicaPanel(replicas) {
  if (!replicas) return h('section', { class: 'panel' }, h('h2', null, 'Replicas'), empty('The replica registry did not answer.'));
  const { scope, items } = replicas;
  return h('section', { class: 'panel' }, h('h2', null, 'Replicas'),
    scope === 'local' && help('This gateway has no replica registry, so you see only the replica that answered.'),
    table('Replicas', [
      ['Replica', '', (r) => h('strong', null, r.id)],
      ['State', 'fit', (r) => state(r.phase)],
      ['Open requests', 'num', (r) => number(r.inflight_requests)],
      ['Version', 'fit', (r) => r.version],
      ['Started', 'fit', (r) => time(r.started_at)],
    ], items));
}

// ---------------------------------------------------------------- Accounts and pools

const PROVIDERS = [
  'anthropic', 'basalt', 'bedrock', 'cloudflare_ai_gateway', 'deepgram', 'elevenlabs', 'gemini',
  'local_llm', 'openai', 'opencode', 'subq', 'vertex_ai', 'xai', 'zai',
];
const STRATEGIES = { priority: 'By priority', least_used: 'Least quota used', round_robin: 'In turn' };
const AUTH_CLASSES = {
  class_a: ['Class A', 'Paid API key'],
  class_b: ['Class B', 'OAuth, SDK and CLI only'],
  cloud_sso: ['Cloud', 'AI-scoped cloud login'],
  local: ['Local', 'Own endpoint'],
};
/** The credential guard allows each kind on one track only. */
const CREDENTIALS = {
  api_key: ['Paid API key', 'direct_http', 'You can add the key later. The gateway never shows it again.'],
  oauth: ['OAuth login', 'oauth_official_sdk_cli', 'Only official SDKs and CLIs use it. The account stays out of use until its login reaches the gateway.'],
  ai_cloud_sso: ['AI-scoped cloud login', 'direct_http', 'Only for Bedrock, Vertex AI, and Cloudflare AI Gateway.'],
  local: ['Local endpoint', 'direct_http', 'The endpoint needs no key.'],
};
const enabledBody = (item) => ({ method: 'PUT', body: { enabled: !item.enabled } });
const toggleLabel = (item) => (item.enabled ? 'Disable' : 'Enable');
const toggled = (item, name) => `${item.enabled ? 'Disabled' : 'Enabled'} ${name}`;

function openAccounts(page) {
  const box = h('div', { class: 'group' });
  page.append(box);
  return async () => {
    const [{ pools }, { accounts }] = await Promise.all([api('pools'), api('accounts')]);
    return () => fill(box, poolPanel(pools), accountPanel(pools, accounts));
  };
}

function poolPanel(pools) {
  return h('section', { class: 'panel' },
    h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Pools'), button('add-pool', 'Add pool', () => editPool())),
    pools.length === 0 ? empty('No pools yet. Add one, then add accounts to it.') : table('Pools', [
      ['Pool', '', (p) => [h('a', { href: `/ui/accounts?pool=${seg(p.name)}` }, p.name), help(p.provider)]],
      ['State', '', (p) => [state(p.status), p.next_available_at && help('Next account back ', time(p.next_available_at))]],
      ['Accounts', '', (p) => [`${number(p.accounts.available)} of ${number(p.accounts.total)} available`, help(mention([
        [p.accounts.cooling_down, 'cooling down'], [p.accounts.reserved, 'in reserve'],
        [p.accounts.missing_credentials, 'without credentials'], [p.accounts.disabled, 'disabled'],
      ], ''))]],
      ['Selection', '', (p) => [STRATEGIES[p.strategy] ?? p.strategy,
        p.reserve_threshold_pct && help(`Reserve from ${p.reserve_threshold_pct}% used`)]],
      ['Actions', 'actions', (p) => [
        p.accounts.cooling_down > 0 && button(`cool:pool:${p.name}`, 'End cooldowns', () =>
          send(`Ended the cooldowns in ${p.name}`, `pools/${seg(p.name)}/cooldown-reset`, { method: 'POST' }), 'quiet'),
        button(`edit:pool:${p.name}`, 'Edit', () => openWith(`pools/${seg(p.name)}`, editPool), 'quiet'),
        button(`toggle:pool:${p.name}`, toggleLabel(p), () =>
          send(toggled(p, p.name), `pools/${seg(p.name)}`, enabledBody(p)), 'quiet'),
        p.accounts.total === 0 && button(`delete:pool:${p.name}`, 'Delete', () =>
          confirmDelete(`pool ${p.name}`, 'The pool has no accounts.', `pools/${seg(p.name)}`), 'quiet'),
      ]],
    ], pools));
}

function accountPanel(pools, accounts) {
  const chosen = query();
  const filters = [
    ['pool', 'Every pool', pools.map((p) => [p.name, p.name]), (a) => a.pool_name],
    ['provider', 'Every provider', [...new Set(accounts.map((a) => a.provider))].sort().map((p) => [p, p]), (a) => a.provider],
    ['status', 'Every state', ['available', 'cooling_down', 'reserved', 'missing_credentials', 'disabled'].map((s) => [s, STATES[s][2]]), (a) => a.status],
  ];
  const rows = accounts.filter((account) =>
    filters.every(([name, , , read]) => !chosen.get(name) || chosen.get(name) === read(account)));
  const thresholds = new Map(pools.map((p) => [p.name, p.reserve_threshold_pct ?? 100]));

  return h('section', { class: 'panel' },
    h('div', { class: 'row' }, h('h2', { class: 'grow' }, 'Accounts'),
      filters.map(([name, every, options]) => h('select', {
        id: `filter-${name}`, class: 'range', 'aria-label': `Filter by ${name}`,
        onchange: (event) => { setQuery({ [name]: event.target.value }); refresh(true); },
      }, option('', every), options.map(([value, label]) => option(value, label, chosen.get(name))))),
      button('add-account', 'Add account', () => editAccount(pools))),
    rows.length === 0 ? empty(accounts.length ? 'No account matches these filters.' : 'No accounts yet.') : table('Accounts', [
      ['Account', 'id', (a) => [h('strong', null, a.id), help(a.provider)]],
      ['Access', '', (a) => [h('span', { class: 'tag' }, AUTH_CLASSES[a.auth_class][0]), help(AUTH_CLASSES[a.auth_class][1])]],
      ['State', '', (a) => [state(a.status), a.cooldown_until && help('Ends ', time(a.cooldown_until)), a.cooldown_reason && help(a.cooldown_reason)]],
      ['Quota used', 'wide', (a) => (a.quota_windows.length
        ? a.quota_windows.map((window) => quota(window, thresholds.get(a.pool_name)))
        : h('span', { class: 'muted' }, 'Not reported'))],
      ['Pool', 'id', (a) => [a.pool_name, help(`Priority ${a.priority}`)]],
      ['Last used', 'fit', (a) => (a.last_used_at ? time(a.last_used_at) : 'Never')],
      ['Actions', 'actions', (a) => [
        a.cooldown_until && button(`cool:${a.id}`, 'End cooldown', () =>
          send(`Ended the cooldown of ${a.id}`, `accounts/${seg(a.id)}/cooldown-reset`, { method: 'POST' }), 'quiet'),
        button(`edit:${a.id}`, 'Edit', () =>
          openWith(`accounts/${seg(a.id)}`, (account) => editAccount(pools, account)), 'quiet'),
        button(`toggle:${a.id}`, toggleLabel(a), () => send(toggled(a, a.id), `accounts/${seg(a.id)}`, enabledBody(a)), 'quiet'),
        button(`delete:${a.id}`, 'Delete', () =>
          confirmDelete(`account ${a.id}`, 'The gateway forgets the account and its credential.', `accounts/${seg(a.id)}`), 'quiet'),
      ]],
    ], rows));
}

/** The mark on the bar shows where the pool starts to hold the account in reserve. */
function quota({ name, used_pct: used, resets_at: resets }, limit) {
  const past = resets && new Date(resets) <= Date.now();
  const tone = !past && used >= 100 ? 'critical' : !past && used >= limit ? 'warning' : '';
  return h('div', { class: 'quota' }, h('span', null, name),
    meter(`Quota used, ${name}`, used, tone, limit),
    h('span', { class: 'num' }, `${Math.round(used)}%`),
    resets && h('span', { class: 'help' }, past ? 'Reset ' : 'Resets ', time(resets)));
}

function meter(label, percent, tone, limit = 100) {
  const shown = Math.min(100, Math.max(0, percent));
  return h('span', {
    class: `meter ${tone}`, role: 'meter', 'aria-label': label,
    'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': Math.round(shown),
  },
  h('span', { class: 'fill', style: { width: `${shown}%` } }),
  limit < 100 && h('span', { class: 'limit', style: { left: `${limit}%` } }));
}

function editPool(pool) {
  const strategies = Object.entries(STRATEGIES);
  if (pool && !STRATEGIES[pool.strategy]) strategies.push([pool.strategy, pool.strategy]);
  openForm({
    title: pool ? `Edit pool ${pool.name}` : 'Add pool',
    action: pool ? 'Save pool' : 'Add pool',
    fields: [
      !pool && field('Name', input('name', { required: true, maxlength: 128 })),
      !pool && field('Provider', select('provider', PROVIDERS.map((p) => [p, p]))),
      field('Selection', select('strategy', strategies, pool?.strategy), 'How the pool picks an account for each request.'),
      field('Reserve from', input('reserve', { type: 'number', min: 1, max: 100, value: pool?.reserve_threshold_pct }),
        'Percent of quota used. The pool then keeps the account in reserve. Empty means 100.'),
    ],
    async save(form) {
      const body = { strategy: form.get('strategy'), reserve_threshold_pct: optionalNumber(form.get('reserve')) };
      if (pool) await api(`pools/${seg(pool.name)}`, { method: 'PUT', body });
      else await api('pools', { method: 'POST', body: { ...body, name: form.get('name').trim(), provider: form.get('provider') } });
      notify(pool ? `Saved pool ${pool.name}` : `Added pool ${form.get('name').trim()}`);
    },
  });
}

const optionalNumber = (text) => (text.trim() === '' ? null : Number(text));

function editAccount(pools, account) {
  if (pools.length === 0) {
    notify('Add a pool first. Every account belongs to one.', true);
    return;
  }
  const poolNames = pools.filter((p) => !account || p.provider === account.provider)
    .map((p) => [p.name, account ? p.name : `${p.name} (${p.provider})`]);
  const key = field('API key', input('api_key', { type: 'password' }),
    account ? 'Leave it empty to keep the current key.' : undefined);
  const kind = select('credential', Object.entries(CREDENTIALS).map(([value, [label]]) => [value, label]));
  const kindField = field('Credential', kind, CREDENTIALS.api_key[2]);
  kind.addEventListener('change', () => {
    key.hidden = kind.value !== 'api_key';
    kindField.querySelector('.help').textContent = CREDENTIALS[kind.value][2];
  });
  openForm({
    title: account ? `Edit account ${account.id}` : 'Add account',
    action: account ? 'Save account' : 'Add account',
    fields: [
      !account && field('Account id', input('id', { required: true, maxlength: 128 })),
      field('Pool', select('pool', poolNames, account?.pool_name ?? query().get('pool'))),
      !account && kindField,
      (!account || account.credential_kind === 'api_key') && key,
      field('Priority', input('priority', { type: 'number', step: 1, required: true, value: account?.priority ?? 0 }),
        'The pool tries lower numbers first.'),
    ],
    async save(form) {
      const body = { pool_name: form.get('pool'), priority: Number(form.get('priority')) };
      const usesKey = (account?.credential_kind ?? form.get('credential')) === 'api_key';
      if (usesKey && form.get('api_key')) body.api_key = form.get('api_key').trim();
      if (account) {
        await api(`accounts/${seg(account.id)}`, { method: 'PUT', body });
        notify(`Saved account ${account.id}`);
        return;
      }
      body.id = form.get('id').trim();
      body.provider = pools.find((p) => p.name === body.pool_name).provider;
      body.credential_kind = form.get('credential');
      body.track = CREDENTIALS[body.credential_kind][1];
      await api('accounts', { method: 'POST', body });
      notify(`Added account ${body.id}`);
    },
  });
}

// ---------------------------------------------------------------- Apps

function openApps(page) {
  const box = h('section', { class: 'panel' });
  page.append(box);
  return async () => {
    const [{ apps }, usage] = await Promise.all([
      api('apps'),
      part(api(`usage/summary?${new URLSearchParams({ group_by: 'app', since: startOfDay(lastDays(1)[0]).toISOString() })}`)),
    ]);
    const used = new Map(usage.data?.groups.map((group) => [group.key, group.totals]));
    const today = (app) => usage.data && (used.get(app.app_name) ?? NO_USAGE);
    return () => fill(box,
      h('div', { class: 'row' },
        h('p', { class: 'muted grow' }, 'Each app calls the gateway with its own token. Caps count from midnight ICT.'),
        button('add-app', 'Add app', () => editApp())),
      apps.length === 0 ? empty('No apps yet. Add one to get its first token.') : table('Apps', [
        ['App', '', (a) => h('strong', null, a.app_name)],
        ['State', '', (a) => [state(a.enabled ? 'enabled' : 'disabled'),
          isRotating(a) && help('Old token ends ', time(a.previous_expires_at))]],
        ['Models', '', (a) => renderAppModelPolicy(a)],
        ['Tokens today', 'cap', (a) => capUse('Token cap', today(a)?.total_tokens, a.daily_token_cap, number)],
        ['Spend today', 'cap', (a) => capUse('Spend cap', today(a)?.cost_usd_micros, a.daily_usd_micros_cap, usd)],
        ['Actions', 'actions', (a) => [
          button(`rotate:${a.app_name}`, 'Rotate token', () => openWith(`apps/${seg(a.app_name)}`, rotateToken), 'quiet'),
          button(`edit:${a.app_name}`, 'Edit', () => openWith(`apps/${seg(a.app_name)}`, editApp), 'quiet'),
          button(`toggle:${a.app_name}`, toggleLabel(a), () =>
            send(toggled(a, a.app_name), `apps/${seg(a.app_name)}`, { ...enabledBody(a), body: { enabled: !a.enabled, must_exist: true } }), 'quiet'),
          button(`delete:${a.app_name}`, 'Delete', () =>
            confirmDelete(`app ${a.app_name}`, 'Its tokens stop at once. Its usage history stays.', `apps/${seg(a.app_name)}`), 'quiet'),
        ]],
      ], apps));
  };
}

/** `used` is missing when the gateway has no usage store. */
function capUse(label, used, cap, format) {
  if (cap === null) return [used !== undefined && format(used), help('No cap')];
  if (used === undefined) return `Cap ${format(cap)}`;
  const percent = cap === 0 ? 100 : (used / cap) * 100;
  return [format(used), meter(`${label} used`, percent, percent >= 100 ? 'critical' : percent >= 80 ? 'warning' : ''),
    help(`of ${format(cap)}`)];
}

const isRotating = (app) => {
  if (!app.has_previous_token || !app.previous_expires_at) return false;
  const end = new Date(app.previous_expires_at);
  return Number.isNaN(end.getTime()) || end > Date.now();
};

function rotateToken(app) {
  openForm({
    title: `Rotate the token of ${app.app_name}`,
    action: 'Rotate token',
    fields: [
      field('Overlap in seconds', input('overlap', { type: 'number', min: 0, step: 1, required: true, value: 300 }),
        'Both tokens work during the overlap, so clients can switch without downtime. 0 ends the old token at once.'),
      isRotating(app) && field('End the token before that now', input('force', { type: 'checkbox', required: true }),
        'The last rotation still has a token in its overlap. Only two tokens can work at a time.'),
    ],
    async save(form) {
      const change = await api(`apps/${seg(app.app_name)}`, {
        method: 'PUT',
        body: { must_exist: true, rotate: true, overlap_secs: Number(form.get('overlap')), force: form.has('force') },
      });
      return tokenView(change);
    },
  });
}

function renderAppModelPolicy(app) {
  const mode = app.model_policy_mode ?? 'allowlist';
  const patterns = app.allowed_models ?? [];
  if (mode === 'denylist') {
    if (patterns.length === 0) {
      return h('span', { class: 'badge live' }, 'Allow all');
    }
    return h('div', { class: 'row tags' }, [
      h('span', { class: 'badge warn' }, 'Denylist'),
      ...patterns.map((model) => h('span', { class: 'tag' }, model)),
    ]);
  }
  if (patterns.length === 0) {
    return h('span', { class: 'badge bad' }, 'None allowed');
  }
  return h('div', { class: 'row tags' }, [
    h('span', { class: 'badge' }, 'Allowlist'),
    ...patterns.map((model) => h('span', { class: 'tag' }, model)),
  ]);
}

function editApp(app) {
  const name = () => app?.app_name;
  const initialMode = app?.model_policy_mode ?? 'allowlist';
  let lastMode = initialMode;
  const modeSelect = h('select', { name: 'model_policy_mode' }, [
    h('option', { value: 'allowlist', selected: initialMode === 'allowlist' }, 'Whitelist (Allowlist)'),
    h('option', { value: 'denylist', selected: initialMode === 'denylist' }, 'Blacklist (Denylist)'),
  ]);
  const modelsInput = h('textarea', { name: 'models', rows: 4, spellcheck: 'false' }, app?.allowed_models.join('\n'));
  const modelsLabel = h('span', null, '');
  const modelsHelp = h('span', null, '');
  const updateModeCopy = () => {
    if (modeSelect.value === 'denylist') {
      modelsLabel.textContent = 'Blocked models';
      modelsHelp.textContent = 'One pattern on each line (exact or trailing *). Empty allows every model.';
    } else {
      modelsLabel.textContent = 'Allowed models';
      modelsHelp.textContent = 'One pattern on each line (exact or trailing *). Empty denies every model.';
    }
  };
  modeSelect.addEventListener('change', () => {
    if (modeSelect.value !== lastMode) {
      // Clear patterns on mode switch so allowed models are never silently flipped to blocked (or vice versa).
      modelsInput.value = '';
      lastMode = modeSelect.value;
    }
    updateModeCopy();
  });
  updateModeCopy();

  const allowAllBtn = button('allow-all-models', 'Allow all models', () => {
    modeSelect.value = 'denylist';
    lastMode = 'denylist';
    modelsInput.value = '';
    updateModeCopy();
  }, 'quiet');

  openForm({
    title: app ? `Edit app ${name()}` : 'Add app',
    action: app ? 'Save app' : 'Add app',
    fields: [
      !app && field('Name', input('name', { required: true, maxlength: 64 })),
      field('Model policy mode', modeSelect,
        'New apps default to Allowlist with no models assigned (all models denied). Switching mode clears the pattern list.'),
      h('div', { class: 'row' }, [allowAllBtn]),
      h('label', { class: 'field' }, [modelsLabel, modelsInput, h('span', { class: 'help' }, modelsHelp)]),
      field('Daily token cap', input('tokens', { type: 'number', min: 0, step: 1, value: app?.daily_token_cap }), 'Empty means no cap.'),
      field('Daily spend cap in US dollars', input('usd', {
        type: 'number', min: 0, step: 'any', value: app?.daily_usd_micros_cap === null ? null : app && app.daily_usd_micros_cap / 1e6,
      }), 'Empty means no cap.'),
    ],
    async save(form) {
      const target = name() ?? form.get('name').trim();
      const dollars = optionalNumber(form.get('usd'));
      const change = await api(`apps/${seg(target)}`, {
        method: 'PUT',
        body: {
          ...(app ? { must_exist: true } : { create_only: true }),
          model_policy_mode: form.get('model_policy_mode'),
          allowed_models: form.get('models').split('\n').map((line) => line.trim()).filter(Boolean),
          daily_token_cap: optionalNumber(form.get('tokens')),
          daily_usd_micros_cap: dollars === null ? null : Math.round(dollars * 1e6),
        },
      });
      if (change.token) return tokenView(change);
      notify(`Saved app ${target}`);
    },
  });
}

/** Shows a new token once. It lives only in this dialog and goes away with it. */
function tokenView({ app_name: app, token, rotated, previous_expires_at: oldEnds }) {
  const text = h('textarea', { class: 'token', rows: 2, readonly: true, 'aria-label': `New token of ${app}` }, token);
  const copy = button(null, 'Copy token', async () => {
    text.select();
    try {
      await navigator.clipboard.writeText(token);
    } catch {
      // Browsers offer `navigator.clipboard` on HTTPS and localhost only.
      if (!document.execCommand('copy')) return;
    }
    copy.textContent = 'Copied';
  }, 'primary first');
  return h('form', { onsubmit: (event) => { event.preventDefault(); event.target.closest('dialog').close(); } },
    h('h2', null, `New token of ${app}`),
    h('p', null, 'Copy it now. The gateway keeps only its hash, so nobody can show it again.'),
    text,
    rotated && h('p', { class: 'muted' }, oldEnds ? ['The old token ends ', time(oldEnds), '.'] : 'The old token no longer works.'),
    h('footer', null, copy, h('button', null, 'Done')));
}

// ---------------------------------------------------------------- Usage

const RANGES = { 1: 'Today', 7: 'Last 7 days', 30: 'Last 30 days', 90: 'Last 90 days' };
const DIMENSIONS = {
  app: 'App', project: 'Project', issue: 'Issue', agent: 'Agent',
  provider: 'Provider', model: 'Model', account: 'Account', modality: 'Modality',
};
const MEASURES = {
  cost: { label: 'Cost', read: (totals) => totals.cost_usd_micros, format: usd },
  tokens: { label: 'Tokens', read: (totals) => totals.total_tokens, format: number },
};
const NO_USAGE = { requests: 0, input_tokens: 0, output_tokens: 0, cached_tokens: 0, total_tokens: 0, cost_usd_micros: 0 };

function openUsage(page) {
  const box = h('div', { class: 'group' });
  page.append(box);
  return async () => {
    const chosen = query();
    const pick = (name, options, otherwise) => (Object.hasOwn(options, chosen.get(name)) ? chosen.get(name) : otherwise);
    const range = pick('range', RANGES, '7');
    const by = pick('by', DIMENSIONS, 'app');
    const measure = pick('measure', MEASURES, 'cost');
    const days = lastDays(Number(range));
    const filters = Object.keys(DIMENSIONS).filter((name) => chosen.get(name)).map((name) => [name, chosen.get(name)]);
    const params = new URLSearchParams([['since', startOfDay(days[0]).toISOString()], ...filters]);
    const [daily, groups, ledger] = await Promise.all([
      part(api(`usage/summary?${params}&group_by=day`)),
      part(api(`usage/summary?${params}&group_by=${by}`)),
      part(api(`usage/ledger?${params}`)),
    ]);
    return () => fill(box,
      usageFilters(range, measure, filters),
      show(daily, ({ totals }) => usageTiles(totals)),
      days.length > 1 && !daily.problem && trendPanel(days, daily.data.groups, MEASURES[measure]),
      breakdownPanel(groups, by, MEASURES[measure]),
      ledgerPanel(ledger, params));
  };
}

function choose(changes) {
  setQuery(changes);
  refresh();
}

const segments = (label, name, options, current) =>
  h('div', { class: 'segments', role: 'group', 'aria-label': label }, Object.entries(options).map(([value, text]) =>
    h('button', {
      id: `${name}-${value}`, type: 'button', 'aria-pressed': String(value === current),
      onclick: () => choose({ [name]: value }),
    }, text)));

function usageFilters(range, measure, filters) {
  const measures = Object.fromEntries(Object.entries(MEASURES).map(([value, { label }]) => [value, label]));
  return h('div', { class: 'row' },
    h('select', {
      id: 'range', class: 'range', 'aria-label': 'Time range', onchange: (event) => choose({ range: event.target.value }),
    }, Object.entries(RANGES).map(([value, label]) => option(value, label, range))),
    segments('Show', 'measure', measures, measure),
    filters.map(([name, value]) => button(`clear-${name}`, `${DIMENSIONS[name]}: ${value} ✕`, () => choose({ [name]: null }))));
}

const usageTiles = (totals) => h('div', { class: 'tiles' },
  tile('Cost', usd(totals.cost_usd_micros)),
  tile('Requests', number(totals.requests)),
  tile('Tokens', number(totals.total_tokens)),
  tile('Input tokens', number(totals.input_tokens)),
  tile('Output tokens', number(totals.output_tokens)),
  tile('Cached tokens', number(totals.cached_tokens)));

function trendPanel(days, groups, measure) {
  const byDay = new Map(groups.map((group) => [group.key, group.totals]));
  const points = days.map((day) => ({ day, totals: byDay.get(day) ?? NO_USAGE }));
  const title = `${measure.label} each day`;
  return h('section', { class: 'panel' }, h('h2', null, title),
    points.every(({ totals }) => measure.read(totals) === 0)
      ? empty('Nothing in this time range.')
      : [trendChart(title, points, measure), h('details', null, h('summary', null, 'Show as a table'),
        table(title, [
          ['Day', '', ({ day }) => dayName.format(startOfDay(day))],
          ['Cost', 'num', ({ totals }) => usd(totals.cost_usd_micros)],
          ['Tokens', 'num', ({ totals }) => number(totals.total_tokens)],
          ['Requests', 'num', ({ totals }) => number(totals.requests)],
        ], points.toReversed()))]);
}

/** The smallest of 1, 2, or 5 times a power of ten that needs at most four steps to pass `max`. */
function niceStep(max) {
  const power = 10 ** Math.floor(Math.log10(max / 4));
  return [1, 2, 5, 10].map((factor) => factor * power).find((step) => step * 4 >= max);
}

function trendChart(title, points, measure) {
  const HEIGHT = 212;
  const TOP = 24;
  const BOTTOM = HEIGHT - 26;
  const values = points.map(({ totals }) => measure.read(totals));
  const step = niceStep(Math.max(...values));
  const ticks = Array.from({ length: Math.ceil(Math.max(...values) / step) + 1 }, (_, i) => i * step);
  const last = points.length - 1;
  let active = null;

  const box = h('div', {
    class: 'chart', tabindex: 0, role: 'group',
    'aria-label': `${title}. Use the left and right arrow keys to read each day.`,
    onpointermove: (event) => {
      const { left, right } = box.plot;
      const share = (event.clientX - box.getBoundingClientRect().left - left) / (right - left);
      activate(Math.min(last, Math.max(0, Math.round(share * last))));
    },
    onpointerleave: () => activate(null),
    onfocus: () => activate(active ?? last),
    onblur: () => activate(null),
    onkeydown: (event) => {
      const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      if (!move) return;
      event.preventDefault();
      activate(Math.min(last, Math.max(0, (active ?? last) + move)));
    },
  });
  const activate = (index) => {
    if (index === active) return;
    active = index;
    draw();
  };

  function draw() {
    const width = box.clientWidth;
    if (width === 0) return;
    const labels = ticks.map((tick) => measure.format(tick));
    const left = 12 + 7 * Math.max(...labels.map((label) => label.length));
    const latest = measure.format(values[last]);
    const right = width - 14 - 7 * latest.length;
    box.plot = { left, right };
    const x = (i) => left + ((right - left) * i) / last;
    const y = (value) => BOTTOM - ((BOTTOM - TOP) * value) / ticks.at(-1);
    const path = (from, to) => values.slice(from, to + 1).map((v, i) => `${i ? 'L' : 'M'}${x(from + i)},${y(v)}`).join('');
    const every = Math.ceil(56 / ((right - left) / last));
    const marked = active ?? last;

    box.replaceChildren();
    build(box, null, [
      svg('svg', { 'aria-hidden': 'true', viewBox: `0 0 ${width} ${HEIGHT}` },
        ticks.map((tick, i) => [
          svg('line', { class: 'grid', x1: left, x2: right, y1: y(tick), y2: y(tick) }),
          svg('text', { x: left - 8, y: y(tick) + 4, 'text-anchor': 'end' }, labels[i]),
        ]),
        points.map(({ day }, i) => (last - i) % every === 0 &&
          svg('text', { x: x(i), y: HEIGHT - 6, 'text-anchor': 'middle' }, i === last ? 'Today' : dayName.format(startOfDay(day)))),
        svg('path', { class: 'area', d: `${path(0, last)}L${x(last)},${BOTTOM}L${x(0)},${BOTTOM}z` }),
        svg('path', { class: 'line', d: path(0, last - 1) }),
        // Today is not over yet, so its part of the line is dashed.
        svg('path', { class: 'line so-far', d: path(last - 1, last) }),
        active !== null && svg('line', { class: 'cursor', x1: x(active), x2: x(active), y1: TOP - 8, y2: BOTTOM }),
        svg('circle', { class: 'dot', cx: x(marked), cy: y(values[marked]), r: 5 }),
        active === null && svg('text', { class: 'latest', x: right + 10, y: y(values[last]) + 4 }, latest)),
      active !== null && tip(points[active], active === last, x(active) > width / 2 ? x(active) - 184 : x(active) + 12),
    ]);
  }

  const tip = ({ day, totals }, soFar, left) => h('div', { class: 'tip', role: 'status', style: { left: `${left}px` } },
    h('div', { class: 'muted' }, soFar ? 'Today so far' : dayName.format(startOfDay(day))),
    h('div', null, h('strong', null, usd(totals.cost_usd_micros)), ' cost'),
    h('div', null, h('strong', null, number(totals.total_tokens)), ' tokens'),
    h('div', null, h('strong', null, number(totals.requests)), ' requests'));

  new ResizeObserver(draw).observe(box);
  return box;
}

const FIRST_GROUPS = 15;

function breakdownPanel(groups, by, measure) {
  const name = DIMENSIONS[by];
  return h('section', { class: 'panel' }, h('h2', null, 'Breakdown'),
    segments('Break down by', 'by', DIMENSIONS, by),
    show(groups, (data) => {
      const rows = data.groups.toSorted((a, b) => measure.read(b.totals) - measure.read(a.totals));
      if (rows.length === 0) return empty('Nothing in this time range.');
      const most = measure.read(rows[0].totals);
      const list = (count) => table(`${measure.label} by ${name.toLowerCase()}`, [
        [name, '', (g) => (g.key === null
          ? h('span', { class: 'muted' }, `No ${name.toLowerCase()} given`)
          : button(`only:${g.key}`, g.key, () => choose({ [by]: g.key }), 'name'))],
        [`By ${measure.label.toLowerCase()}`, 'bar-cell', (g) => h('span', { class: 'rank', style: { width: `${most ? (measure.read(g.totals) / most) * 100 : 0}%` } })],
        ['Cost', 'num', (g) => usd(g.totals.cost_usd_micros)],
        ['Tokens', 'num', (g) => number(g.totals.total_tokens)],
        ['Requests', 'num', (g) => number(g.totals.requests)],
      ], rows.slice(0, count));
      if (rows.length <= FIRST_GROUPS) return list(rows.length);
      const box = h('div', { class: 'group' });
      box.append(list(FIRST_GROUPS), button('all-groups', `Show all ${number(rows.length)}`, () => fill(box, list(rows.length))));
      return box;
    }));
}

function ledgerPanel(ledger, params) {
  return h('section', { class: 'panel' }, h('h2', null, 'Requests'), show(ledger, (first) => {
    if (first.rows.length === 0) return empty('Nothing in this time range.');
    const box = h('div', { class: 'group' });
    const render = ({ rows, next_cursor: cursor }) => fill(box, table('Requests, newest first', [
      ['Time', 'fit', (r) => minute.format(new Date(r.occurred_at))],
      ['App', '', (r) => [r.app_name, help([r.project_id, r.issue_id, r.agent_id].filter(Boolean).join(', '))]],
      ['Model', '', (r) => [r.model, help([r.provider, r.account_id, r.modality].filter(Boolean).join(', '))]],
      ['Input', 'num', (r) => [number(r.input_tokens), r.cached_tokens > 0 && help(`${number(r.cached_tokens)} cached`)]],
      ['Output', 'num', (r) => number(r.output_tokens)],
      ['Cost', 'num', (r) => usd(r.cost_usd_micros)],
      ['Status', 'num', (r) => [h('span', { class: 'state' }, r.status_code >= 400 && icon('stop', 'critical'), r.status_code),
        help(`${number(r.latency_ms)} ms`)]],
    ], rows), cursor && h('div', null, button('older', 'Show older requests', async () => {
      try {
        const next = await api(`usage/ledger?${params}&cursor=${seg(cursor)}`);
        render({ rows: [...rows, ...next.rows], next_cursor: next.next_cursor });
      } catch (error) {
        notify(error.message, true);
      }
    })));
    render(first);
    return box;
  }));
}

// ---------------------------------------------------------------- Dry run

const CHECKS = {
  app: 'App', model_allowlist: 'Model policy', runaway_guard: 'Runaway guard', daily_caps: 'Daily caps',
  pool: 'Pool', provider: 'Provider', accounts: 'Accounts',
};
const CHECK_ICONS = { pass: ['check', 'live'], fail: ['stop', 'critical'], skipped: ['dash', 'muted'] };
const OUTCOME_ICONS = { routable: ['gate', 'live'], rejected: ['stop', 'critical'], no_capacity: ['alert', 'warning'] };
const SKIP_REASONS = {
  pool_disabled: 'Its pool is disabled',
  account_disabled: 'Disabled',
  cooling_down: 'Cooling down',
  quota_reserved: 'In reserve',
  missing_credentials: 'No credentials',
  track_mismatch: 'On the other track',
};
const TRACKS = { direct_http: 'Direct HTTP', oauth_official_sdk_cli: 'Official SDK and CLI' };
const ROUTE_FIELDS = ['app_name', 'model', 'provider', 'pool_name', 'track', 'session_id'];

function openDryRun(page) {
  const form = h('form', {
    class: 'panel',
    onsubmit: (event) => {
      event.preventDefault();
      const data = new FormData(form);
      choose(Object.fromEntries(ROUTE_FIELDS.map((name) => [name, data.get(name).trim()])));
    },
  });
  const result = h('div', { class: 'panel', 'aria-live': 'polite' });
  page.append(h('div', { class: 'inspector' }, form, result));

  return async () => {
    if (!form.hasChildNodes()) {
      const [apps, pools] = await Promise.all([part(api('apps')), part(api('pools'))]);
      fill(form, routeFields(apps.data?.apps ?? [], pools.data?.pools ?? []));
    }
    const chosen = query();
    const body = Object.fromEntries(ROUTE_FIELDS.filter((name) => chosen.get(name)).map((name) => [name, chosen.get(name)]));
    if (!body.model) {
      return () => fill(result, empty('Describe a request to see which account takes it, or which check stops it. Nothing goes to a provider.'));
    }
    const answer = await part(api('dry-run/route', { method: 'POST', body }));
    return () => fill(result, show(answer, routeView));
  };
}

function routeFields(apps, pools) {
  const chosen = query();
  const list = (name, every, options) => select(name, [['', every], ...options], chosen.get(name));
  const provider = list('provider', 'The provider of the pool', PROVIDERS.map((p) => [p, p]));
  const pool = list('pool_name', 'Every pool', pools.map((p) => [p.name, p.name]));
  const check = () => provider.setCustomValidity(provider.value || pool.value ? '' : 'Choose a provider or a pool.');
  provider.addEventListener('change', check);
  pool.addEventListener('change', check);
  check();
  return [
    field('App', list('app_name', 'No app', apps.map((a) => [a.app_name, a.app_name])), 'Its model policy, caps, and breakers count.'),
    field('Model', input('model', { required: true, value: chosen.get('model') })),
    field('Provider', provider),
    field('Pool', pool),
    field('Track', list('track', 'Any track', Object.entries(TRACKS))),
    field('Session', input('session_id', { value: chosen.get('session_id') }), 'A session can stay with the account that it used last.'),
    h('button', { class: 'primary' }, 'Inspect route'),
  ];
}

function checkIcon({ status }, lit) {
  const [shape, tone] = CHECK_ICONS[status];
  return icon(shape, tone === 'live' && !lit ? 'muted' : tone);
}

/** Draws the checks as one line. It stays lit up to the check that stops the request. */
function routeView({ outcome, summary, checks, candidates }) {
  const stop = checks.findIndex((check) => check.status === 'fail');
  const lit = (index) => stop < 0 || index < stop;
  return [
    h('p', { class: 'verdict' }, icon(...OUTCOME_ICONS[outcome]), h('span', null, summary)),
    h('ol', { class: 'trace' }, checks.map((check, index) =>
      h('li', { class: lit(index) && 'lit', style: { '--step': index } }, checkIcon(check, lit(index)),
        h('div', null, h('h3', null, CHECKS[check.name] ?? check.name), h('p', null, check.detail),
          check.name === 'accounts' && candidates.length > 0 && h('ol', { class: 'candidates' }, candidates.map(candidate)))))),
  ];
}

function candidate({ account_id: id, pool_name: pool, provider, track, priority, eligible, selected, skip_reasons: reasons, cooldown_until: until }) {
  const words = selected ? 'Takes the request' : eligible ? 'Can take it' : reasons.map((reason) => SKIP_REASONS[reason] ?? reason).join(', ');
  return h('li', { class: selected && 'selected' },
    selected ? icon('gate', 'live') : eligible ? icon('check', 'muted') : icon('dash', 'muted'),
    h('div', null, h('strong', null, id), help(`${provider}, pool ${pool}, priority ${priority}, ${TRACKS[track] ?? track}`)),
    h('div', null, words, until && help('Ends ', time(until))));
}

// ---------------------------------------------------------------- Users

function openUsers(page) {
  const box = h('section', { class: 'panel' });
  page.append(box);
  return async () => {
    if (sessionUser?.role !== 'admin') {
      return () => fill(box, empty(t('admin_required')));
    }
    const { users } = await api('users');
    return () => fill(box,
      h('div', { class: 'row' },
        h('p', { class: 'muted grow' }, t('users_intro')),
        button('add-user', t('add_user'), () => editUser())),
      users.length === 0 ? empty(t('no_users')) : table('Users', [
        ['User', 'id', (u) => [h('strong', null, u.username), u.display_name && u.display_name !== u.username && help(u.display_name)]],
        ['Role', 'fit', (u) => h('span', { class: `role-badge ${u.role}` }, t(u.role === 'admin' ? 'role_admin' : 'role_viewer'))],
        ['State', 'fit', (u) => state(u.disabled ? 'disabled' : 'enabled')],
        ['Identities', 'wide', (u) => renderIdentities(u)],
        ['Password', 'fit', (u) => (u.has_password ? 'Set' : h('span', { class: 'muted' }, 'None'))],
        ['Actions', 'actions', (u) => [
          button(`edit:user:${u.id}`, t('edit'), () => editUser(u), 'quiet'),
          button(`pwd:user:${u.id}`, t('set_password'), () => setUserPassword(u), 'quiet'),
          button(`id:user:${u.id}`, t('link_identity'), () => linkIdentity(u), 'quiet'),
          button(`toggle:user:${u.id}`, u.disabled ? t('enable') : t('disable'), () =>
            send(`${u.disabled ? 'Enabled' : 'Disabled'} ${u.username}`, `users/${seg(u.id)}`, {
              method: 'PATCH',
              body: { disabled: !u.disabled },
            }), 'quiet'),
          button(`delete:user:${u.id}`, t('delete'), () =>
            confirmDelete(`user ${u.username}`, 'All active sessions and linked identities for this user will be removed.', `users/${seg(u.id)}`), 'quiet'),
        ]],
      ], users));
  };
}

function renderIdentities(user) {
  const list = user.identities ?? [];
  if (list.length === 0) return h('span', { class: 'muted' }, t('no_identities'));
  return h('div', { class: 'row tags' }, list.map((id) =>
    h('span', { class: 'tag identity-tag' },
      `${id.method}: ${id.subject}`,
      id.issuer && help(id.issuer),
      button(`unlink:${id.id}`, '×', () =>
        send(`Unlinked ${id.subject}`, `users/${seg(user.id)}/identities/${seg(id.id)}`, { method: 'DELETE' }), 'quiet'))));
}

function editUser(user) {
  openForm({
    title: user ? `Edit user ${user.username}` : 'Add user',
    action: user ? 'Save user' : 'Add user',
    fields: [
      !user && field('Username', input('username', { required: true, maxlength: 128 })),
      field('Display name', input('display_name', { maxlength: 128, value: user?.display_name ?? '' })),
      field('Role', select('role', [['admin', 'Admin'], ['viewer', 'Viewer']], user?.role ?? 'viewer')),
      !user && field('Password (optional)', input('password', { type: 'password', autocomplete: 'new-password' }),
        'At least 12 characters. Leave empty for SSO-only accounts.'),
    ],
    async save(form) {
      if (user) {
        await api(`users/${seg(user.id)}`, {
          method: 'PATCH',
          body: {
            display_name: form.get('display_name').trim(),
            role: form.get('role'),
          },
        });
        notify(`Saved user ${user.username}`);
        return;
      }
      const pwd = form.get('password');
      const body = {
        username: form.get('username').trim(),
        display_name: form.get('display_name').trim() || form.get('username').trim(),
        role: form.get('role'),
      };
      if (pwd) body.password = pwd;
      await api('users', { method: 'POST', body });
      notify(`Added user ${body.username}`);
    },
  });
}

function setUserPassword(user) {
  openForm({
    title: `Set password for ${user.username}`,
    action: 'Save password',
    fields: [
      field('New password', input('password', { type: 'password', autocomplete: 'new-password' }),
        '12 to 128 characters. Leave empty to remove password sign-in.'),
    ],
    async save(form) {
      const pwd = form.get('password');
      await api(`users/${seg(user.id)}`, {
        method: 'PATCH',
        body: pwd ? { password: pwd } : { clear_password: true },
      });
      notify(pwd ? `Updated password for ${user.username}` : `Cleared password for ${user.username}`);
    },
  });
}

function linkIdentity(user) {
  openForm({
    title: `Link identity to ${user.username}`,
    action: 'Link identity',
    fields: [
      field('Method', select('method', [['oidc', 'OIDC'], ['tailscale', 'Tailscale']], 'oidc')),
      field('Issuer', input('issuer', { required: true, maxlength: 256 }),
        'OIDC issuer URL or Tailscale tailnet name.'),
      field('Subject', input('subject', { required: true, maxlength: 256 }),
        'OIDC sub claim or lowercase Tailscale login.'),
      field('Email (optional)', input('email', { type: 'email', maxlength: 256 })),
    ],
    async save(form) {
      const body = {
        method: form.get('method'),
        issuer: form.get('issuer').trim(),
        subject: form.get('subject').trim(),
      };
      const email = form.get('email').trim();
      if (email) body.email = email;
      await api(`users/${seg(user.id)}/identities`, { method: 'POST', body });
      notify(`Linked ${body.method} identity to ${user.username}`);
    },
  });
}

// ---------------------------------------------------------------- Pages

/** `open` builds the frame of a page. It returns a function that loads data and returns a render step. */
const PAGES = {
  overview: { title: 'Overview', open: openOverview, live: true },
  accounts: { title: 'Accounts and pools', open: openAccounts, live: true },
  apps: { title: 'Apps', open: openApps, live: true },
  usage: { title: 'Usage and cost', open: openUsage },
  'dry-run': { title: 'Route inspector', open: openDryRun },
  users: { title: 'Users', open: openUsers },
};

const query = () => new URLSearchParams(location.search);

function setQuery(changes) {
  const params = query();
  for (const [name, value] of Object.entries(changes)) {
    if (value) params.set(name, value);
    else params.delete(name);
  }
  history.replaceState(null, '', `${location.pathname}${params.size ? `?${params}` : ''}`);
}

let current = null;
let ticket = 0;
let loading = false;

function isAuthenticated() {
  return Boolean(sessionUser || sessionStorage.getItem(TOKEN_KEY));
}

function openPage() {
  if (!isAuthenticated()) return;
  const wanted = location.pathname.split('/')[2];
  const name = Object.hasOwn(PAGES, wanted) ? wanted : 'overview';
  const { title, open, live } = PAGES[name];
  document.title = `${title}, agent-gateway`;
  for (const link of document.querySelectorAll('nav a')) {
    if (link.pathname === `/ui/${name}`) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  const page = $('page');
  page.replaceChildren(
    h('div', { class: 'row' }, h('h1', { class: 'grow' }, title),
      h('div', { class: 'row' }, h('p', { id: 'updated', class: 'help' }), button('refresh', t('refresh'), () => refresh(), 'quiet'))),
    h('p', { id: 'problem', class: 'form-error', role: 'alert' }));
  current = { live, load: open(page) };
  refresh();
}

/** Loads the page data again. The old content stays until the new content is ready. */
async function refresh(quiet = false) {
  if (!current) return;
  const mine = ++ticket;
  const page = $('page');
  loading = true;
  if (!quiet) page.setAttribute('aria-busy', 'true');
  let problem = '';
  let render = () => {};
  try {
    render = await current.load();
  } catch (error) {
    if (!(error instanceof ApiError)) console.error(error);
    problem = error.message;
  }
  // A newer refresh, another page, or a sign-out makes this answer stale.
  if (mine !== ticket) return;
  loading = false;
  page.removeAttribute('aria-busy');
  render();
  $('problem').textContent = problem;
  if (!problem) $('updated').textContent = `Updated ${clock.format(new Date())} ICT`;
}

setInterval(() => {
  if (current?.live && !loading && !document.hidden && !document.querySelector('dialog[open]')) refresh(true);
}, LIVE_REFRESH_MS);

document.addEventListener('click', (event) => {
  const link = event.target.closest('a[href^="/ui/"]');
  if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  history.pushState(null, '', link.href);
  openPage();
  scrollTo(0, 0);
  $('page').focus({ preventScroll: true });
});
addEventListener('popstate', openPage);

// ---------------------------------------------------------------- Sign-in

const AUTH_ERROR_KEYS = {
  oidc_denied: 'auth_err_oidc_denied',
  oidc_invalid_state: 'auth_err_oidc_invalid_state',
  oidc_verification_failed: 'auth_err_oidc_verification_failed',
  oidc_not_provisioned: 'auth_err_oidc_not_provisioned',
  user_disabled: 'auth_err_user_disabled',
};

function authErrorMessage(code) {
  if (!code) return '';
  const key = AUTH_ERROR_KEYS[code] ?? 'auth_err_generic';
  return t(key);
}

function clearClientAuth(message = '') {
  sessionStorage.removeItem(TOKEN_KEY);
  sessionUser = null;
  csrfToken = '';
  ticket += 1;
  loading = false;
  current = null;
  document.querySelectorAll('dialog').forEach((dialog) => dialog.remove());
  $('page').replaceChildren();
  $('console').hidden = true;
  $('sign-in').hidden = false;
  $('sign-in-error').textContent = message;
  updateUserBadge();
  renderSignInMethods();
}

async function signOut(message = '') {
  const hadSession = Boolean(sessionUser && !sessionStorage.getItem(TOKEN_KEY));
  if (hadSession) {
    try {
      await fetch('/v1/admin/auth/logout', {
        method: 'POST',
        headers: csrfToken ? { 'x-csrf-token': csrfToken } : {},
        cache: 'no-store',
        credentials: 'same-origin',
      });
    } catch {
      // Clear local state regardless of network errors during sign-out.
    }
  }
  sessionStorage.setItem(SIGNED_OUT_KEY, '1');
  clearClientAuth(message);
  await loadAuthMethods();
}

function start() {
  sessionStorage.removeItem(SIGNED_OUT_KEY);
  updateUserBadge();
  $('sign-in').hidden = true;
  $('console').hidden = false;
  openPage();
}

function renderSignInMethods() {
  const methods = authMethods ?? {};
  const ssoBox = $('sso-methods');
  const localForm = $('local-sign-in');
  const tokenSection = $('token-section');
  const next = location.pathname.startsWith('/ui/') ? `${location.pathname}${location.search}` : '/ui/overview';

  const ssoButtons = [];
  for (const provider of methods.oidc_providers ?? []) {
    ssoButtons.push(h('a', {
      class: 'sso-btn',
      href: `/v1/admin/auth/oidc/${seg(provider.id)}/start?next=${seg(next)}`,
    }, `${t('sso_continue')} ${provider.display_name || provider.id}`));
  }
  if (methods.tailscale?.enabled) {
    ssoButtons.push(button('btn-tailscale', t('tailscale_sign_in'), () => signInWithTailscale(), 'sso-btn'));
  }
  ssoBox.hidden = ssoButtons.length === 0;
  ssoBox.replaceChildren(...ssoButtons);

  localForm.hidden = !methods.local_enabled;
  const showToken = methods.admin_token_ui_enabled !== false;
  tokenSection.hidden = !showToken;
  if (showToken && !methods.local_enabled && ssoButtons.length === 0) {
    tokenSection.open = true;
  }
}

async function signInWithTailscale(silent = false) {
  const problem = $('sign-in-error');
  if (!silent) problem.textContent = '';
  try {
    const data = await api('auth/tailscale', { method: 'POST' });
    sessionUser = data.user ?? { role: data.role, display_name: data.display_name, username: data.username };
    csrfToken = data.csrf_token ?? '';
    start();
  } catch (error) {
    if (!silent) problem.textContent = error.message;
  }
}

async function loadAuthMethods() {
  try {
    const response = await fetch('/v1/admin/auth/methods', {
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (!response.ok) throw new Error(`Status ${response.status}`);
    authMethods = await response.json();
  } catch {
    authMethods = { admin_token_ui_enabled: true, local_enabled: false, oidc_providers: [] };
  }

  if (authMethods.session) {
    sessionUser = authMethods.session.user ?? authMethods.session;
    csrfToken = authMethods.session.csrf_token ?? '';
    start();
    return;
  }

  if (sessionStorage.getItem(TOKEN_KEY)) {
    sessionUser = { username: 'admin-token', display_name: 'Admin Token', role: 'admin' };
    start();
    return;
  }

  clearClientAuth(authErrorMessage(query().get('auth_error') ?? ''));
  if (query().get('auth_error')) setQuery({ auth_error: null });

  if (
    !autoEntryAttempted &&
    authMethods.tailscale?.enabled &&
    authMethods.tailscale?.automatic_entry &&
    sessionStorage.getItem(SIGNED_OUT_KEY) !== '1'
  ) {
    autoEntryAttempted = true;
    await signInWithTailscale(true);
  }
}

$('local-sign-in').addEventListener('submit', async (event) => {
  event.preventDefault();
  const username = $('username').value.trim();
  const password = $('password').value;
  const problem = $('sign-in-error');
  problem.textContent = '';
  try {
    const data = await api('auth/login', {
      method: 'POST',
      body: { username, password },
    });
    $('password').value = '';
    sessionUser = data.user ?? { role: data.role, display_name: data.display_name, username: data.username };
    csrfToken = data.csrf_token ?? '';
    start();
  } catch (error) {
    problem.textContent = error.message;
    $('password').select();
  }
});

$('token-sign-in').addEventListener('submit', async (event) => {
  event.preventDefault();
  const token = $('token').value.trim();
  const problem = $('sign-in-error');
  problem.textContent = '';
  if (!/^[\x21-\x7e]+$/.test(token)) {
    problem.textContent = t('token_invalid');
    return;
  }
  try {
    const data = await api('auth/token', {
      method: 'POST',
      body: { token },
    });
    sessionStorage.removeItem(TOKEN_KEY);
    $('token').value = '';
    sessionUser = data.user ?? { username: 'admin-token', display_name: 'Admin Token', role: 'admin' };
    csrfToken = data.csrf_token ?? '';
    start();
  } catch (error) {
    if (error.status === 404) {
      try {
        await api('overview', { token });
        sessionStorage.setItem(TOKEN_KEY, token);
        sessionUser = { username: 'admin-token', display_name: 'Admin Token', role: 'admin' };
        $('token').value = '';
        start();
        return;
      } catch (fallbackError) {
        problem.textContent = fallbackError.message;
        $('token').select();
        return;
      }
    }
    problem.textContent = error.message;
    $('token').select();
  }
});

$('sign-in-lang-select').addEventListener('change', (event) => applyLang(event.target.value));
$('lang-select').addEventListener('change', (event) => applyLang(event.target.value));
$('sign-out').addEventListener('click', () => signOut());

applyLang(currentLang);
loadAuthMethods();
