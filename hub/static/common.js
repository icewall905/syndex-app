/* Syndex hub - shared helpers: API, formatting, nav, approvals, run replay, drawer. */
const LAB = { agents: [], charts: {}, last: 0 };

const ICONS = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m9 12 2 2 4-4"/></svg>',
  radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12 18.5 5.5"/><circle cx="12" cy="12" r="1" fill="currentColor"/></svg>',
  pulse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l3-8 4 16 3-8h4"/></svg>',
  chat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="M4 5h16v11H9l-5 4z"/><path d="M8 10h8M8 13h5"/></svg>',
  bot: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 4v4M9 13h.01M15 13h.01"/></svg>',
  hub: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><circle cx="12" cy="12" r="3"/><circle cx="4.5" cy="6" r="1.8"/><circle cx="19.5" cy="6" r="1.8"/><circle cx="12" cy="20.5" r="1.8"/><path d="M6 7l3.6 3M18 7l-3.6 3M12 15v3.7"/></svg>',
};

// Site values from the hub's site config (GET /api/site), loaded once; empty until siteReady resolves.
const SITE = { owner: '', jumphost: '', root_hosts: [], default_focus: '', hub_internal: '' };
// SSH login shown in terminal prompts: agents log in as `agent` (commands run with sudo);
// these hosts have no agent account and stay root (site config ssh.root_hosts, same list as lab-ssh-guard).
const ROOT_HOSTS = SITE.root_hosts;
const siteReady = fetch('/api/site').then(r => r.ok ? r.json() : {}).catch(() => ({})).then(d => {
  const { root_hosts, ...rest } = d || {};
  Object.assign(SITE, rest);
  if (Array.isArray(root_hosts)) ROOT_HOSTS.push(...root_hosts);
  return SITE;
});
const sshPrompt = h => `${ROOT_HOSTS.includes(h) ? 'root' : 'agent'}@${esc(h || '?')}$`;

/* Themes: a mode (light|dark, or follow the OS) and one palette per mode, all kept in localStorage.
   Palettes live at the end of common.css; Settings > Appearance picks them, the ◐ button flips the mode. */
const THEMES = {
  dark: [
    { id: 'syndex-night', name: 'Syndex Night', from: 'The house theme' },
    { id: 'syndicate', name: 'Syndicate', from: 'Bullfrog’s Amiga classic, 1993' },
    { id: 'dracula', name: 'Dracula', from: 'draculatheme.com' },
    { id: 'nord', name: 'Nord', from: 'Arctic Ice Studio' },
    { id: 'solarized-dark', name: 'Solarized Dark', from: 'Ethan Schoonover' },
    { id: 'gruvbox-dark', name: 'Gruvbox Dark', from: 'morhetz/gruvbox' },
    { id: 'tokyo-night', name: 'Tokyo Night', from: 'enkia/tokyo-night' },
    { id: 'catppuccin-mocha', name: 'Catppuccin Mocha', from: 'catppuccin.com' },
  ],
  light: [
    { id: 'syndex-day', name: 'Syndex Day', from: 'The house theme' },
    { id: 'workbench', name: 'Workbench', from: 'AmigaOS 2.0 desktop' },
    { id: 'solarized-light', name: 'Solarized Light', from: 'Ethan Schoonover' },
    { id: 'github-light', name: 'GitHub Light', from: 'Primer' },
    { id: 'gruvbox-light', name: 'Gruvbox Light', from: 'morhetz/gruvbox' },
    { id: 'catppuccin-latte', name: 'Catppuccin Latte', from: 'catppuccin.com' },
    { id: 'nord-light', name: 'Nord Snow Storm', from: 'Arctic Ice Studio' },
    { id: 'rose-pine-dawn', name: 'Rosé Pine Dawn', from: 'rosepinetheme.com' },
  ],
};
const lsGet = k => { try { return localStorage.getItem(k); } catch (e) { return null; } };
const lsSet = (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch (e) {} };
const osDark = matchMedia('(prefers-color-scheme: dark)');
function themeNow() {
  const pref = ['light', 'dark'].includes(lsGet('lab-theme')) ? lsGet('lab-theme') : null;
  const mode = pref || (osDark.matches ? 'dark' : 'light');
  const pick = m => { const v = lsGet('lab-palette-' + m); return THEMES[m].some(t => t.id === v) ? v : THEMES[m][0].id; };
  return { pref, mode, palette: pick(mode), dark: pick('dark'), light: pick('light') };
}
function applyTheme() {
  const t = themeNow(), r = document.documentElement, plain = t.palette === THEMES[t.mode][0].id;
  if (t.pref || !plain) r.dataset.theme = t.mode; else delete r.dataset.theme;
  if (plain) delete r.dataset.palette; else r.dataset.palette = t.palette;
  return t;
}
/* setTheme(mode) with mode 'light' | 'dark' | null (follow the OS); setTheme(undefined, mode, id) picks a palette */
function setTheme(mode, palMode, id) {
  if (mode !== undefined) lsSet('lab-theme', mode);
  if (palMode) lsSet('lab-palette-' + palMode, id === THEMES[palMode][0].id ? null : id);
  applyTheme();
  if (typeof LAB !== 'undefined' && LAB.redraw) LAB.redraw();
  document.dispatchEvent(new Event('lab-theme'));
}
osDark.addEventListener('change', () => { if (!themeNow().pref) setTheme(); });
applyTheme();
addEventListener('pageshow', e => { if (e.persisted) setTheme(); });

// Give slow page links visible feedback while the browser follows them normally.
let navigationEnd;
function clearNavigationFeedback() {
  clearTimeout(navigationEnd);
  delete document.documentElement.dataset.navigating;
}
document.addEventListener('click', e => {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
  const link = e.target.closest('a[href]');
  if (!link || link.hasAttribute('download') || (link.target && link.target !== '_self')) return;
  const url = new URL(link.href, location.href);
  if (url.origin !== location.origin || (url.pathname === location.pathname && url.search === location.search)) return;
  if (url.pathname === '/logout') {
    headerSigningOut = true;
    try { sessionStorage.removeItem(HEADER_STATE_KEY); } catch (e) {}
  } else {
    saveHeaderState();
  }
  clearTimeout(navigationEnd);
  document.documentElement.dataset.navigating = '';
  navigationEnd = setTimeout(clearNavigationFeedback, 10000);
});
addEventListener('pagehide', clearNavigationFeedback);

const css = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const DISPLAY_LOCALE = 'da-DK';
const num = (n, options) => (n ?? 0).toLocaleString(DISPLAY_LOCALE, options);
const decimal = (n, digits) => num(n, { minimumFractionDigits: digits, maximumFractionDigits: digits });
const TIME_24_HOUR_PATTERN = '([01][0-9]|2[0-3]):[0-5][0-9]';
function ago(ts) {
  if (!ts) return '–';
  const s = Math.round((Date.now() - new Date(ts)) / 1000);
  if (s < 0) return 'in ' + dur(-s);
  if (s < 60) return s + 's ago'; if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago'; return Math.round(s / 86400) + 'd ago';
}
function dur(s) {
  if (s == null || isNaN(s)) return '–'; s = Math.round(s);
  if (s < 60) return s + 's'; if (s < 3600) return Math.floor(s / 60) + 'm ' + String(s % 60).padStart(2, '0') + 's';
  return Math.floor(s / 3600) + 'h ' + String(Math.floor(s % 3600 / 60)).padStart(2, '0') + 'm';
}
// INC-K/W/H/O/D-<n> -> the incident page (cmdb.js CM.views.incident); anything else stays plain text
const incLink = t => /^INC-[KWHOD]-\d+$/.test(String(t ?? '')) ? `<a class="inc-link" href="/cmdb.html#/incident?t=${esc(t)}" title="Open incident ${esc(t)}">${esc(t)}</a>` : esc(t);
const clock = ts => ts ? new Date(ts).toLocaleString(DISPLAY_LOCALE, { timeZone: 'UTC', day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }) : '–';
const clockTime = (ts, options) => ts ? new Date(ts).toLocaleTimeString(DISPLAY_LOCALE, { hour: '2-digit', minute: '2-digit', hourCycle: 'h23', ...options }) : '–';
/* small markdown: ``` blocks, `code`, **bold**, [links](https://..), # headings, - / 1. lists, | tables |, paragraphs.
   md(s, {wiki: true}) adds [[Page]] / [[Page|label]] / [[ci:<key>|label]] links, [x](#/.. or /path) links, *italic*,
   ~~strike~~, > quotes, --- rules, - [ ] task lists and h2-h4 headings (wiki.js) */
const wikiSlug = t => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 80);
function md(s, opts = {}) {
  const pre = [], W = !!opts.wiki;
  const langs = [];
  const t = String(s || '').replace(/```([^\n`]*)\n?([\s\S]*?)```/g, (m, lang, c) => (pre.push(c.replace(/^\n+|\s+$/g, '')), langs.push(lang.trim()), `\n\n\u0000${pre.length - 1}\u0000\n\n`));
  const codes = [];
  const inl = x => {
    let h = esc(x).replace(/`([^`\n]+)`/g, (m, c) => (codes.push(c), `\u0001${codes.length - 1}\u0001`));
    if (W) h = h.replace(/\[\[([^\[\]\n|]{1,250})(?:\|([^\[\]\n]{1,200}))?\]\]/g, (m, target, label) => {
      target = target.trim();
      if (/^ci:/i.test(target)) { const k = target.slice(3); return `<a href="#" class="wk-ci" data-ci="${k}">${label || k}</a>`; }
      const sl = wikiSlug(target.replace(/&[a-z#0-9]+;/g, ' '));
      return `<a href="#/wiki?p=${sl}" class="wk-link" data-slug="${sl}">${label || target}</a>`;
    });
    h = h.replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>')
      .replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
    if (W) h = h.replace(/\[([^\]\n]+)\]\(((?:#\/|\/)[^\s)]*)\)/g, '<a href="$2">$1</a>')
      .replace(/(^|[^*\w])\*([^*\n]+)\*(?!\w)/g, '$1<i>$2</i>').replace(/~~([^~\n]+)~~/g, '<s>$1</s>');
    return h.replace(/\u0001(\d+)\u0001/g, (m, i) => `<code>${codes[+i]}</code>`);
  };
  const cells = l => l.trim().replace(/^\||\|$/g, '').split('|').map(c => c.trim());
  const out = []; let para = [], list = null;
  const flushP = () => { if (para.length) out.push(`<p>${para.map(inl).join('<br>')}</p>`); para = []; };
  const item = i => { const c = W && i.match(/^\[([ xX])\]\s+(.*)/); return c ? `<li class="wk-task"><span class="wk-box" data-done="${c[1] !== ' '}">${c[1] !== ' ' ? '☑' : '☐'}</span> ${inl(c[2])}</li>` : `<li>${inl(i)}</li>`; };
  const flushL = () => { if (list) out.push(`<${list.tag}>${list.items.map(item).join('')}</${list.tag}>`); list = null; };
  const lines = t.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]; let m;
    if ((m = l.trim().match(/^\u0000(\d+)\u0000$/))) {
      flushP(); flushL();
      out.push(W ? `<div class="wk-code"${langs[+m[1]] ? ` data-lang="${esc(langs[+m[1]])}"` : ''}><pre class="term">${esc(pre[+m[1]])}</pre></div>` : `<pre class="term">${esc(pre[+m[1]])}</pre>`);
      continue;
    }
    if (!l.trim()) { flushP(); flushL(); continue; }
    if ((m = l.match(/^(#{1,4})\s+(.*)/))) {
      flushP(); flushL();
      if (W) { const lv = Math.min(4, m[1].length + 1); out.push(`<h${lv} class="wk-h" id="h-${wikiSlug(m[2])}">${inl(m[2])}</h${lv}>`); }
      else out.push(`<h4 class="mdh">${inl(m[2])}</h4>`);
      continue;
    }
    if (W && /^\s*(-{3,}|\*{3,})\s*$/.test(l)) { flushP(); flushL(); out.push('<hr>'); continue; }
    if (W && (m = l.match(/^\s*>\s?(.*)/))) {
      flushP(); flushL(); const q = [m[1]];
      for (; i + 1 < lines.length && /^\s*>/.test(lines[i + 1]); i++) q.push(lines[i + 1].replace(/^\s*>\s?/, ''));
      // callouts: > [!NOTE] / [!TIP] / [!WARNING] / [!DANGER] / [!INFO], or a quote that starts with **Note:** / **Warning:** ...
      const c = q[0].match(/^\[!(note|tip|info|warning|caution|danger|important)\]\s*(.*)$/i) || q[0].match(/^\*\*(note|tip|info|warning|caution|danger|important)\b[:.]?\*\*[:.]?\s*(.*)$/i);
      if (c) {
        const kind = { caution: 'warning', important: 'info' }[c[1].toLowerCase()] || c[1].toLowerCase();
        const rest = [c[2], ...q.slice(1)].filter((x, i) => i || x);
        out.push(`<div class="wk-callout ${kind}"><b class="wk-callout-t">${{ note: 'Note', tip: 'Tip', info: 'Info', warning: 'Warning', danger: 'Danger' }[kind]}</b><div>${md(rest.join('\n'), opts)}</div></div>`);
      } else out.push(`<blockquote>${q.map(inl).join('<br>')}</blockquote>`);
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(l)) {
      flushP(); flushL(); const rows = [];
      for (; i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i]); i++) if (!/^\s*\|[\s:|-]+\|\s*$/.test(lines[i])) rows.push(cells(lines[i]));
      i--;
      out.push(`<div class="tablewrap"><table>${rows.map((r, k) => `<tr>${r.map(c => k ? `<td>${inl(c)}</td>` : `<th>${inl(c)}</th>`).join('')}</tr>`).join('')}</table></div>`);
      continue;
    }
    if ((m = l.match(/^\s*([-*•]|\d+[.)])\s+(.*)/))) {
      flushP(); const tag = /\d/.test(m[1]) ? 'ol' : 'ul';
      if (list && list.tag !== tag) flushL();
      (list = list || { tag, items: [] }).items.push(m[2]); continue;
    }
    if (list && /^\s{2,}\S/.test(l)) { list.items[list.items.length - 1] += ' ' + l.trim(); continue; }
    flushL(); para.push(l);
  }
  flushP(); flushL();
  return out.join('');
}
function tryJSON(s) { if (typeof s !== 'string') return s; try { return JSON.parse(s); } catch (e) { return null; } }
function agentOutput(o) {  // agents reply as {"reply": "..."} or {..verdict JSON..}; show the readable part
  const j = tryJSON(String(o || '').trim().replace(/^```(json)?|```$/g, ''));
  if (j && typeof j === 'object') return j.reply || j.summary || j.message || JSON.stringify(j, null, 2);
  return o || '';
}

// ---------------------------------------------------------------- errors -> Syndex overseer (n8n syndex-overseer)
// The server reports failed API calls itself; the page reports its own crashes (once per message per page load).
const REPORTED = new Set();
function reportError(title, detail = {}) {
  title = String(title || '').slice(0, 300);
  if (!title || REPORTED.has(title) || REPORTED.size >= 10) return;
  REPORTED.add(title);
  try { fetch('/api/error', { method: 'POST', headers: { 'Content-Type': 'application/json' }, keepalive: true,
    body: JSON.stringify({ title, detail: { page: location.pathname + location.search + location.hash, ...detail } }) }).catch(() => {}); } catch (e) {}
}
function oops(e, where) {  // call from catch blocks that swallow an error into the UI
  if (!e || e.serverReported || e.message === 'signed out') return;
  reportError(`${where}: ${e.message || e}`, { stack: String(e.stack || '').slice(0, 2000), request_id: e.requestId || '', view: e.view || '' });
}
// One handler for uncaught errors and rejections; one filter decides for both the toast and the report.
// Noise: ResizeObserver loop warnings, other origins (extensions, CDN scripts, "Script error."), aborted fetches,
// and network failures while the hub still answers /healthz (navigation, sleep, a dropped Wi-Fi blip).
const NET_ERR = /^(Failed to fetch|NetworkError when attempting to fetch resource\.?|Load failed|The network connection was lost\.?)$/i;
function pageErrorNoise(msg, err, file) {
  if (/ResizeObserver loop/i.test(msg) || /^Script error\.?$/i.test(msg)) return true;
  if (file !== undefined && !(file && file.startsWith(location.origin))) return true;
  if (err && (err.name === 'AbortError' || err.message === 'signed out')) return true;
  return false;
}
let hubCheck = null;   // one /healthz probe at a time for a burst of network errors
function hubAnswers() {
  return hubCheck || (hubCheck = fetch('/healthz', { cache: 'no-store' }).then(r => r.ok, () => false)
    .finally(() => setTimeout(() => { hubCheck = null; }, 5000)));
}
async function pageError(msg, err, where, file) {
  msg = String(msg || '');
  if (!msg || pageErrorNoise(msg, err, file)) return;
  if (NET_ERR.test(msg)) {
    if (await hubAnswers()) return;
    if (typeof toast === 'function') toast('Syndex is not answering; retrying when you reload.', { err: true });
    return;   // nothing would reach /api/error anyway
  }
  if (typeof toast === 'function') toast(`${where}: ${msg}`, { err: true });
  if (!(err && err.serverReported)) reportError(`${msg}${where === 'Page error' ? '' : ` (${where})`}`, { stack: String((err && err.stack) || '').slice(0, 2000) });
}
window.addEventListener('error', e => {
  if (!e.message) return;   // resource load errors (img/script) do not bubble here with a message
  const file = e.filename || '';
  pageError(file ? `${e.message} (${file.split('/').pop()}:${e.lineno})` : e.message, e.error, 'Page error', file);
});
window.addEventListener('unhandledrejection', e => {
  const r = e.reason;
  pageError((r && r.message) || r, r instanceof Error ? r : null, 'Something failed');
});

// ---------------------------------------------------------------- API
async function api(path, body) {
  await siteReady;   // pages render from api() data; SITE is filled by then
  const options = body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {};
  const viewName = path.startsWith('/api/lab/view?') ? new URLSearchParams(path.split('?')[1]).get('view') : null;
  const requestId = viewName && globalThis.crypto?.randomUUID?.().replaceAll('-', '');
  if (requestId) options.headers = { ...options.headers, 'X-Syndex-Request-Id': requestId };
  let r;
  try { r = await fetch(path, options); }
  catch (error) {
    error.requestId = requestId;
    error.view = viewName;
    throw error;
  }
  if (r.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.search + location.hash); throw new Error('signed out'); }
  const j = await r.json().catch(() => ({ error: 'bad response' }));
  if (!r.ok || j.error) { const err = new Error(j.error || ('HTTP ' + r.status)); err.serverReported = true; throw err; }
  return j;
}
const view = (v, slug, fresh) => api(`/api/lab/view?view=${v}${slug ? '&slug=' + encodeURIComponent(slug) : ''}${fresh ? '&fresh=1' : ''}`);
const act = body => api('/api/lab/action', body);

// ---------------------------------------------------------------- shell
function agentBy(slug) { return LAB.agents.find(a => a.slug === slug) || (slug === 'health' ? { slug, name: 'Health check', color: '--critical', icon: 'pulse' } : { slug, name: slug, color: '--neutral', icon: 'bot' }); }
function badge(slug) { const a = agentBy(slug); return `<span class="ab" style="--c:var(${a.color})">${ICONS[a.icon] || ICONS.bot}${esc(a.name)}</span>`; }
const PAGE_FOR = a => a.kind === 'wazuh' ? '/wazuh/' : a.kind === 'kuma' ? '/kuma.html' : `/agent.html?slug=${encodeURIComponent(a.slug)}`;

const CM_NAV = [
  ['overview', 'Overview'], ['map', 'Topology map'], ['impact', 'Blast radius'], ['cis', 'Configuration items'],
  ['incidents', 'Incidents'], ['timeline', 'Incident timeline'], ['health', 'Service health'], ['quality', 'Data quality'], ['wiki', 'Wiki'],
];
const INDEX_ICONS = {
  chevron: '<path d="m15 18-6-6 6-6"/>',
  cis: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  health: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  impact: '<circle cx="12" cy="12" r="2"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="10" stroke-dasharray="2 3"/>',
  inbox: '<path d="M5 5h14l3 8v6H2v-6zM2 13h6l2 3h4l2-3h6"/>',
  incidents: '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0zM12 9v4M12 17h.01"/>',
  map: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 7.5l3 8.5M16 7.5l-3 8.5M8.5 6h7"/>',
  overview: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  quality: '<path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m9 12 2 2 4-4"/>',
  timeline: '<path d="M3 3v18h18"/><path d="M7 16v-3M11 16V8M15 16v-5M19 16V6"/>',
  wiki: '<path d="M4 4.5A2.5 2.5 0 0 1 6.5 2H20v17H6.5A2.5 2.5 0 0 0 4 21.5z"/><path d="M4 21.5A2.5 2.5 0 0 1 6.5 19H20v3H6.5M8 7h8M8 11h6"/>',
};
function cmHref(name, params = {}) {
  const p = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''));
  return '#/' + name + (String(p) ? '?' + p : '');
}

// Carry display state between documents in this tab while the new requests run.
// The snapshot contains no user identity or actionable run details.
const HEADER_STATE_KEY = 'syndex-header';
let headerState = {};
let headerSigningOut = false;
function readHeaderState() {
  try {
    const state = JSON.parse(sessionStorage.getItem(HEADER_STATE_KEY));
    sessionStorage.removeItem(HEADER_STATE_KEY);
    if (new URL(document.referrer).origin === location.origin && Date.now() - state?.savedAt < 30_000) return state;
  } catch (e) {}
  return {};
}
function saveHeaderState() {
  const savedAt = LAB.me ? Date.now() : headerState.savedAt;
  if (headerSigningOut || !savedAt || Date.now() - savedAt >= 30_000) return;
  try {
    sessionStorage.setItem(HEADER_STATE_KEY, JSON.stringify({
      ...headerState, last: LAB.last || headerState.last, failed: LAB.failed ?? headerState.failed, savedAt,
      assistantDocked: document.body.classList.contains('assistant-docked'),
    }));
  } catch (e) {}
}
function showHeaderAccount(account) {
  headerState.account = account;
  $('#header-viewer').hidden = account !== 'viewer';
  $('#assistant-launcher').hidden = account !== 'admin';
  if (account !== 'admin') document.body.classList.remove('assistant-docked');
}
function showHeaderLive() {
  const last = LAB.last || headerState.last;
  const failed = LAB.failed ?? headerState.failed;
  const seconds = (Date.now() - last) / 1000;
  $('#live').className = 'live' + (failed ? ' down' : !last || seconds > 60 ? ' stale' : '');
  $('#livetxt').textContent = failed ? 'OFFLINE' : last ? `LIVE · ${Math.round(seconds)}s` : 'LIVE';
}

const WORKSPACE_RAILS = {
  overview: ['Syndicate', [
    ['overview', 'Overview', 'overview'], ['quality', 'Approvals', 'approvals'],
    ['inbox', 'Inbox', 'inbox'], ['bot', 'Agents', 'agentsh'],
    ['history', 'Recent activity', 'feedcard'], ['timeline', 'Run metrics', 'run-metrics'],
  ]],
  agents: ['Agents', [
    ['history', 'Coming up', 'nexth'], ['bot', 'The syndicate', 'listh'],
    ['timeline', 'Model use', 'modelh'], ['map', 'Scout log', 'scout'], ['quality', 'Overseer log', 'overseer'],
  ]],
  history: ['Run history', [
    ['cis', 'Filters', 'filters'], ['timeline', 'Runs per day', 'daily-runs'], ['history', 'Runs', 'list'],
  ]],
};

function workspaceRail(frame, rail, current) {
  const icon = name => ICONS[name] || `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${INDEX_ICONS[name]}</svg>`;
  const local = WORKSPACE_RAILS[current];
  const [title, sections] = local || ['Index', CM_NAV.map(([id, label]) => [id, label, cmHref(id)])];
  rail.setAttribute('aria-label', title + ' sections');
  rail.innerHTML = `<div class="cm-rail-title">${title}</div>` + sections.map(([id, label, target]) =>
    `<a href="${local ? '#' + target : target}" ${local ? 'data-section="' + target + '"' : 'data-view="' + id + '"'} title="${label}" aria-label="${label}">${icon(id)}<span class="lbl">${label}</span>${!local && (id === 'quality' || id === 'health') ? '<span class="cm-badge" hidden></span>' : ''}</a>`).join('')
    + `<div class="cm-rail-foot"><button class="cm-collapse" type="button" aria-expanded="true">${icon('chevron')}<span class="lbl">Collapse</span></button></div>`;
  const button = $('.cm-collapse', rail);
  const setCollapsed = min => {
    frame.classList.toggle('rail-min', min);
    button.setAttribute('aria-expanded', String(!min));
    button.setAttribute('aria-label', (min ? 'Expand ' : 'Collapse ') + title + ' navigation');
    button.title = button.getAttribute('aria-label');
  };
  const restore = () => {
    try { setCollapsed(localStorage.getItem('cm-rail') === 'min'); } catch (e) { setCollapsed(false); }
  };
  restore();
  addEventListener('pageshow', e => { if (e.persisted) restore(); });
  button.onclick = () => {
    const min = !frame.classList.contains('rail-min');
    setCollapsed(min);
    try { localStorage.setItem('cm-rail', min ? 'min' : ''); } catch (e) {}
  };
  if (!local) {
    indexRailBadges(headerState.index);
    return;
  }
  const main = $('main');
  const links = [...rail.querySelectorAll('[data-section]')];
  let pending;
  const select = anchor => {
    const active = links.find(link => link.hash === anchor) || links[0];
    for (const link of links) {
      if (link === active) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    }
  };
  select(location.hash);
  for (const link of links) link.addEventListener('click', event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    select(link.hash);
    if (current !== 'history') return;
    event.preventDefault();
    pending = link.dataset.section;
    if (!main.hasAttribute('data-content-loading')) document.getElementById(pending).scrollIntoView({ block: 'start' });
  });
  addEventListener('hashchange', () => { if (current !== 'history') select(location.hash); });
  if (current === 'overview') {
    for (const link of document.querySelectorAll('a[href="#overview"]')) {
      link.addEventListener('click', event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        $('.dashboard-content', main).scrollTop = 0;
      });
    }
  }
  main.addEventListener('workspace-ready', () => {
    const target = pending || links.find(link => link.hash === location.hash)?.dataset.section;
    if (target) document.getElementById(target)?.scrollIntoView({ block: 'start' });
  }, { once: true });
}

function indexRailBadges(counts) {
  if (!counts) return;
  headerState.index = counts;
  for (const [view, count] of Object.entries(counts)) {
    const badge = document.querySelector(`.cm-rail [data-view="${view}"] .cm-badge`);
    if (!badge) continue;
    badge.textContent = count || '';
    badge.hidden = !count;
    badge.classList.toggle('soft', view === 'quality');
  }
}

function workspaceReady() {
  delete document.documentElement.dataset.workspaceLoading;
}

function finishPageLoading(main = $('main')) {
  if (!main.hasAttribute('data-content-loading')) return;
  main.removeAttribute('data-content-loading');
  main.dataset.contentReady = '';
  main.dispatchEvent(new Event('workspace-ready'));
  workspaceReady();
}

function shell(current, pickCI) {
  const main = $('main');
  main.id = 'main-content';
  main.tabIndex = -1;
  document.body.insertAdjacentHTML('afterbegin', `
  <a class="skip-link" href="#main-content">Skip to content</a>
  <header class="top" id="hub-header"><div class="topin">
    <a class="brand" href="${current === 'overview' ? '#overview' : '/'}" title="Syndex by TDGS Studios"><img class="logo" src="/syndex.svg" alt="" width="30" height="30"><span><b>Syndex</b></span></a>
    <button class="hub-search" type="button" aria-haspopup="dialog" aria-keyshortcuts="Control+k Meta+k">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
      Search <kbd aria-hidden="true">Ctrl K</kbd>
    </button>
    <nav class="tabs" id="tabs" aria-label="Primary navigation">
      <div class="navgrp syn" role="group" aria-label="Syndicate">
        <a href="${current === 'overview' ? '#overview' : '/'}" class="navlbl" data-nav="overview" title="Overview: approvals, Inbox and activity">Syndicate<span class="cnt" id="nav-attention" hidden></span></a>
        <a href="/agents.html" data-nav="agents" title="What every agent does and which workflows it triggers">Agents</a>
        <button class="iconbtn assistant-launcher" id="assistant-launcher" type="button" aria-label="Assistant" title="Assistant" aria-controls="assistant-window" aria-expanded="false" hidden disabled>
          ${ICONS.bot}
        </button>
      </div>
      <div class="navgrp idx" role="group" aria-label="Index">
        <a href="/cmdb.html#/" class="navlbl" data-nav="cmdb" title="CMDB: every host, service and how they connect">Index</a>
        <a href="/cmdb.html#/health" data-nav="health" id="nav-health" title="Every CI with a health check">Service health<span class="cnt" id="nav-health-n" hidden></span></a>
        <a href="/cmdb.html#/incidents" data-nav="incidents">Incidents</a>
        <a href="/history.html" data-nav="history">History</a>
        <a href="/cmdb.html#/wiki" data-nav="wiki" title="Notes and runbooks, linked to the CMDB">Wiki</a>
      </div>
    </nav>
    <div class="nowrun" id="nowrun"><button class="nrbtn" id="nrbtn" aria-expanded="false" title="What the agents are doing right now"><i></i><span id="nrtxt">…</span></button><div class="nrpop" id="nrpop" hidden><div class="empty" role="status">Loading agent activity…</div></div></div>
    <span class="live" id="live"><i></i><span id="livetxt">LIVE</span></span>
    <span class="viewonly" id="header-viewer" title="This account can look, but not change anything" hidden>View only</span>
    <div class="top-actions">
      <a class="monpause" id="monitoring-paused" href="/settings.html#f=monitoring" hidden>Paused</a>
      <a class="iconbtn" id="setlink" href="/settings.html" aria-label="Settings" title="Settings" ${current === 'settings' ? 'aria-current="page"' : ''}>⚙</a>
      <button class="iconbtn" id="theme" aria-label="Toggle color theme" title="Toggle color theme">◐</button>
      <a class="iconbtn" href="/logout" aria-label="Sign out" title="Sign out">⎋</a>
    </div>
  </div></header>
  <div class="scrim" id="scrim"></div>
  <aside class="drawer" id="drawer" aria-hidden="true"><div class="dh"><h2 id="dtitle"></h2><button class="iconbtn" id="dclose" aria-label="Close details">✕</button></div><div class="db" id="dbody"></div></aside>
  <dialog id="dlg"><h3 id="dlgt"></h3><p class="small" id="dlgp"></p><textarea id="dlgi" rows="3"></textarea><div class="btnrow"><button class="btn" value="cancel" id="dlgc">Cancel</button><button class="btn" id="dlga" hidden></button><button class="btn primary" id="dlgo">OK</button></div></dialog>
  <dialog id="mdlg"><h3 id="mdlgt">Mute</h3><p class="small">No attention items for this monitor until the mute ends. Alerts are still logged, and agents still run.</p>
    <div class="chips" id="mdur"><button class="chip" data-d="1" aria-pressed="true">1 day</button><button class="chip" data-d="7" aria-pressed="false">7 days</button><button class="chip" data-d="0" aria-pressed="false">Forever</button></div>
    <textarea id="mdlgi" rows="2" placeholder="Reason (e.g. test box, being rebuilt)"></textarea><div class="btnrow"><button class="btn" id="mdlgc">Cancel</button><button class="btn primary" id="mdlgo">Mute</button></div></dialog>
  <dialog class="search-dialog" aria-label="Search Syndex">
    <input type="search" aria-label="Search Syndex" autofocus autocomplete="off" maxlength="120">
    <div class="search-status" role="status"></div>
    <div class="search-results"></div>
    <div class="search-footer">↑ ↓ Select · Enter Open · Shift Enter Map · Alt Enter Blast radius · Esc Close</div>
  </dialog>
  <div id="toast"></div>`);
  $('.skip-link').onclick = e => { e.preventDefault(); main.focus(); };
  if (!document.querySelector('link[rel=icon]')) document.head.insertAdjacentHTML('beforeend', '<link rel="icon" href="/syndex.svg" type="image/svg+xml">');
  LAB.current = current;
  headerState = readHeaderState();
  if (current === 'cmdb') {
    workspaceRail($('#cm-shell'), $('#cm-rail'), current);
  } else if (WORKSPACE_RAILS[current] && main.firstElementChild?.matches('.cm-bar')) {
    document.body.classList.add('dashboard-app');
    main.classList.add('dashboard-work');
    main.insertAdjacentHTML('beforebegin', '<div class="cm-shell dashboard-frame"><nav class="cm-rail"></nav></div>');
    const frame = main.previousElementSibling;
    frame.append(main);
    const bar = main.firstElementChild;
    const content = document.createElement('div');
    content.className = 'dashboard-content';
    while (bar.nextSibling) content.append(bar.nextSibling);
    main.append(content);
    workspaceRail(frame, $('.cm-rail', frame), current);
  }
  document.body.classList.toggle('assistant-docked', headerState.assistantDocked === true && headerState.account === 'admin');
  showHeaderAccount(headerState.account);
  showHeaderAttention(headerState.attention);
  if (headerState.health) healthBadgeShow(headerState.health);
  if (headerState.running) showHeaderRunning(headerState.running);
  showHeaderLive();
  setMonitoringPause();
  navMark();
  addEventListener('pagehide', saveHeaderState);
  $('#scrim').onclick = closeDrawer; $('#dclose').onclick = closeDrawer;
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('.search-dialog').open) closeDrawer(); });
  $('#theme').onclick = () => { setTheme(themeNow().mode === 'dark' ? 'light' : 'dark'); };
  $('#nrbtn').onclick = e => { e.stopPropagation(); const p = $('#nrpop'), open = p.hidden; p.hidden = !open; $('#nrbtn').setAttribute('aria-expanded', String(open)); };
  $('#nrpop').onclick = e => {
    const b = e.target.closest('[data-cancel-run]');
    if (b) cancelAgentRun(b.dataset.slug, b.dataset.cancelRun);
  };
  document.addEventListener('click', e => { if (!e.target.closest('#nowrun')) { $('#nrpop').hidden = true; $('#nrbtn').setAttribute('aria-expanded', 'false'); } });
  // who is signed in: view-only accounts get a badge; the server refuses their changes anyway
  LAB.meP = fetch('/api/me').then(r => r.ok ? r.json() : null).catch(() => null).then(m => {
    LAB.me = m;
    if (m) {
      document.documentElement.dataset.role = m.role;
      document.querySelector('a[href="/logout"]')?.setAttribute('title', `Sign out ${m.user}`);
    }
    const account = m?.role === 'admin' && m.user?.startsWith('token:') ? 'token' : m?.role;
    showHeaderAccount(account);
    if (account === 'admin') {
      const style = document.createElement('link'), script = document.createElement('script');
      style.rel = 'stylesheet'; style.href = '/assistant.css';
      script.src = '/assistant.js';
      script.onload = () => {
        const launcher = $('#assistant-launcher');
        launcher.disabled = typeof launcher.onclick !== 'function';
      };
      style.onload = () => document.head.append(script);
      document.head.append(style);
    }
    setMonitoringPause();
    nowRunning(LAB.runningSnapshot);
    return m;
  });
  if (current !== 'overview') setInterval(pollNow, 15000);
  labEvents();
  addEventListener('pageshow', e => { if (e.persisted) labEvents(); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) pollNow(); });
  setInterval(() => {
    document.querySelectorAll('[data-run-since]').forEach(el => el.textContent = dur((Date.now() - new Date(el.dataset.runSince)) / 1000));
    showHeaderLive();
    document.querySelectorAll('[data-count]').forEach(tick);
    setMonitoringPause();
  }, 1000);
  return hubSearch(pickCI);
}
// Health-alert pause: the control is on Settings (Settings > Monitoring pause); every other page only shows that
// alerts are held back. The state comes from the header snapshot and from the action's reply.
function setMonitoringPause(state) {
  if (state && (!LAB.monitoringPause?.changed_at || Date.parse(state.changed_at) >= Date.parse(LAB.monitoringPause.changed_at))) {
    LAB.monitoringPause = state;
  }
  const until = LAB.monitoringPause ? Date.parse(LAB.monitoringPause.until) || 0 : headerState.pauseUntil || 0;
  headerState.pauseUntil = until;
  const seconds = Math.ceil((until - Date.now()) / 1000);
  const active = seconds > 0;
  const badge = $('#monitoring-paused');
  if (badge) {
    badge.hidden = !active || !['admin', 'token'].includes(headerState.account);
    if (active) {
      const label = `Paused · ${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
      if (badge.textContent !== label) badge.textContent = label;
      badge.title = `Health alerts are paused until ${clockTime(until)} · open Settings to resume`;
    }
  }
  const key = LAB.monitoringPause ? `${until}|${LAB.monitoringPause.changed_at || ''}` : 'unknown';
  if (key !== LAB.monitoringKey) {
    LAB.monitoringKey = key;
    document.dispatchEvent(new CustomEvent('lab-monitoring'));   // settings.js redraws its pause row
  }
}
function hubSearch(pickCI) {
  const trigger = $('.hub-search'), dialog = $('.search-dialog');
  const input = dialog.querySelector('input'), list = $('.search-results'), status = $('.search-status');
  const commands = CM_NAV.map(([id, title]) => ({ title: 'Go to ' + title, href: cmHref(id) }));
  let mode, timer, generation = 0, selected = 0, rows = [];

  function select(index, scroll = false) {
    selected = index;
    list.querySelectorAll('button').forEach((button, i) => {
      if (i === index) {
        button.setAttribute('aria-current', 'true');
        if (scroll) button.scrollIntoView({ block: 'nearest' });
      } else button.removeAttribute('aria-current');
    });
  }

  function draw(groups) {
    rows = groups.flatMap(([, items]) => items);
    list.innerHTML = groups.filter(([, items]) => items.length).map(([label, items]) =>
      `<section aria-label="${esc(label)}"><h2>${esc(label)}</h2>
      ${items.map(row => `<button type="button"><strong>${esc(row.title)}</strong>
        ${row.detail ? `<small>${esc(row.detail)}</small>` : ''}</button>`).join('')}</section>`).join('');
    select(0);
  }

  function navigate(href) {
    if (pickCI) location.hash = href;
    else location.href = '/cmdb.html' + href;
  }

  function choose(index, action) {
    const row = rows[index];
    if (!row) return;
    dialog.close();
    if (row.href) navigate(row.href);
    else if (pickCI) pickCI(row.key, mode, action);
    else if (action === 'map') navigate(cmHref('map', { focus: row.key }));
    else if (action === 'impact') navigate(cmHref('impact', { root: row.key }));
    else navigate(cmHref('cis', { ci: row.key }));
  }

  function update() {
    clearTimeout(timer);
    const request = ++generation, q = input.value.trim().slice(0, 120);
    const navigation = ['Navigate', mode ? [] : commands.filter(row =>
      row.title.toLowerCase().includes(q.toLowerCase()))];
    draw([navigation]);
    status.textContent = q.length < 2 ? 'Type at least two characters to search.' : 'Searching…';
    if (q.length < 2) return;
    timer = setTimeout(async () => {
      const results = await Promise.allSettled([
        view('cmdb_search', q),
        mode ? null : view('incidents', JSON.stringify({ q })),
        mode ? null : view('wiki_search', q),
      ]);
      if (request !== generation || !dialog.open) return;
      const [cis, incidents, wiki] = results.map(result => result.value);
      const groups = [
        ['Configuration items', (cis?.results || []).slice(0, mode ? 25 : 6).map(r => ({
          key: r.key, title: r.name,
          detail: [r.subtitle || r.key, r.match !== r.name && r.match !== r.key ? r.match : ''].filter(Boolean).join(' · '),
        }))],
        ['Incidents', (incidents?.rows || []).slice(0, 5).map(r => ({
          title: r.title || r.ticket, detail: [r.ticket, r.host].filter(Boolean).join(' · '),
          href: cmHref('incident', { t: r.ticket }),
        }))],
        ['Wiki', (wiki || []).slice(0, 5).map(w => ({
          title: w.title, detail: (w.snippet || '').replace(/<<|>>/g, ''),
          href: cmHref('wiki', { p: w.slug }),
        }))],
      ];
      if (incidents?.total > 5) groups[1][1].push({
        title: 'See all matching incidents', href: cmHref('incidents', { q }),
      });
      const count = groups.reduce((n, [, items]) => n + items.length, 0);
      draw([...groups, navigation]);
      status.textContent = results.some(result => result.status === 'rejected')
        ? 'Some search results are unavailable.' : count ? '' : 'No matching records.';
    }, 160);
  }

  function open(picker = '') {
    if (dialog.open) return;
    mode = picker;
    input.placeholder = mode === 'focus' ? 'Center the map on…' : mode === 'root'
      ? 'Which item fails?' : 'Search configuration items, incidents, and wiki…';
    input.value = '';
    update();
    dialog.showModal();
  }

  trigger.onclick = () => open();
  input.addEventListener('input', update);
  dialog.addEventListener('close', () => { if (!dialog.open) clearTimeout(timer); });
  dialog.addEventListener('click', e => { if (e.target === dialog) dialog.close(); });
  list.addEventListener('click', e => {
    const button = e.target.closest('button');
    if (button) choose(Array.from(list.querySelectorAll('button')).indexOf(button));
  });
  input.addEventListener('keydown', e => {
    if (e.isComposing) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      dialog.close();
    } else if (rows.length && ['ArrowDown', 'ArrowUp'].includes(e.key)) {
      const offset = e.key === 'ArrowDown' ? 1 : -1;
      select((selected + offset + rows.length) % rows.length, true);
      e.preventDefault();
    } else if (e.key === 'Enter') {
      choose(selected, e.shiftKey ? 'map' : e.altKey ? 'impact' : '');
      e.preventDefault();
    }
  });
  document.addEventListener('keydown', e => {
    if (e.defaultPrevented || e.isComposing || document.querySelector('dialog[open]')) return;
    const shortcut = (e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k';
    const slash = e.key === '/' && !e.target.closest('input, textarea, select, [contenteditable]');
    if (shortcut || slash) { e.preventDefault(); open(); }
  });
  return open;
}

function tabs(agents, attentionBySlug) {
  LAB.agents = agents;
  const count = Object.values(attentionBySlug || {}).reduce((sum, value) => sum + value, 0);
  showHeaderAttention(count);
  navMark();
  healthBadge();
}
function showHeaderAttention(count) {
  headerState.attention = count;
  const attention = $('#nav-attention');
  attention.textContent = count || '';
  attention.hidden = !count;
}
/* top-bar Service health count: red = CIs down, amber = degraded (stale backups...) when none is down.
   Same set and predicate as the Service health list it links to (lab_health_view 'health_badge'). */
let healthBadgeAt = 0, healthBadgeLast = null;
async function healthBadge(force) {
  if (!document.getElementById('nav-health-n')) return;
  if (healthBadgeLast) healthBadgeShow(healthBadgeLast);
  if (!force && (document.hidden || Date.now() - healthBadgeAt < 55000)) return;
  healthBadgeAt = Date.now();
  try { healthBadgeShow(healthBadgeLast = await view('health_badge')); } catch (e) { /* keep the last value */ }
}
function healthBadgeShow(h) {
  const el = document.getElementById('nav-health-n');
  if (!el) return;
  headerState.health = { down: h.down, degraded: h.degraded };
  {
    const s = h.down ? 'down' : h.degraded ? 'degraded' : '';
    el.hidden = !s;
    el.textContent = h.down || h.degraded || '';
    el.classList.toggle('warn', !h.down && !!h.degraded);
    el.title = s ? `${h.down ? h.down + ' down' : ''}${h.down && h.degraded ? ', ' : ''}${h.degraded ? h.degraded + ' degraded' : ''}` : '';
    document.getElementById('nav-health').href = '/cmdb.html#/health' + (s ? '?s=' + s : '');
  }
}
setInterval(() => { if (!document.hidden) healthBadge(); }, 60000);
document.addEventListener('visibilitychange', () => { if (!document.hidden) healthBadge(); });
/* the CMDB page hosts Incidents too: its hash decides which Index tab is lit */
const NAV_KEYS = ['overview', 'agents', 'cmdb', 'health', 'incidents', 'history', 'wiki'];
function navCurrent() {
  const h = LAB.current === 'cmdb' && (location.hash.match(/^#\/?(incidents?|health|wiki)\b/) || [])[1];
  const c = h === 'incident' ? 'incidents' : h || LAB.current;
  return NAV_KEYS.includes(c) ? c : c === 'metrics' ? 'cmdb' : c === 'settings' ? '' : 'agents';
}
function navMark() { const c = navCurrent(); document.querySelectorAll('#tabs a[data-nav]').forEach(a => a.dataset.nav === c ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')); }
async function bootAgents() {  // for pages that do not load the overview
  try {
    const o = await view('header');
    const att = o.attention_by_slug || {};
    for (const x of o.attention || []) if (x.kind !== 'wazuh_bundle') att[x.slug] = (att[x.slug] || 0) + 1;
    tabs(o.agents || [], att);
    nowRunning(o);
    return o;
  }
  catch (e) { return null; }
}
// ---------------------------------------------------------------- "now running" header chip (every page)
async function pollNow() { if (document.hidden || Date.now() - (LAB.sse || 0) < 30000) return; try { nowRunning(await view('header')); } catch (e) {} }
// Live events (server-sent, /api/events): the header snapshot every few seconds for all open pages, plus a notice when
// a dispatch finishes or a plan starts waiting for approval. Polling (pollNow) only runs while the stream is down.
const DISPATCH_TICKET = { health: 'INC-H-', kuma: 'INC-K-', wazuh: 'INC-W-', overseer: 'INC-O-' };
function labEvents() {
  if (!window.EventSource || LAB.es) return;
  const es = LAB.es = new EventSource('/api/events');
  es.onmessage = e => {
    let m; try { m = JSON.parse(e.data); } catch (err) { return; }
    LAB.sse = Date.now();
    if (m.type === 'header') nowRunning(m.data);
    else if (m.type === 'dispatch' && m.status !== 'skipped') {
      const t = DISPATCH_TICKET[m.source] ? DISPATCH_TICKET[m.source] + m.ref : 'INC-D-' + m.id;
      toast((m.status === 'failed' ? 'Dispatcher failed: ' : m.fix_status === 'fixed' ? 'Dispatcher fixed it: ' : 'Dispatcher reported: ') + short(m.title || m.summary || t, 90),
        { link: { href: '/cmdb.html#/incident?t=' + encodeURIComponent(t), label: 'Open' }, err: m.status === 'failed' });
      if (LAB.refresh) LAB.refresh(true);
    } else if (m.type === 'approval') {
      toast('A plan waits for your approval: ' + short(m.command, 70), { link: { href: '/#approvals', label: 'Review' } });
      if (LAB.refresh) LAB.refresh(true);
    }
    if (LAB.onEvent) LAB.onEvent(m);
  };
  es.onerror = () => { LAB.sse = 0; };
  addEventListener('pagehide', () => {
    es.close();
    LAB.es = null;
    LAB.sse = 0;
  }, { once: true });
}
function showHeaderRunning({ waiting, working, queued, color }) {
  headerState.running = { waiting, working, queued, color };
  const btn = $('#nrbtn');
  btn.className = 'nrbtn' + (waiting ? ' wait' : working ? ' busy' : '');
  btn.style.setProperty('--c', /^--[\w-]+$/.test(color) ? `var(${color})` : 'var(--s1)');
  $('#nrtxt').textContent = (waiting ? `${waiting} waiting for you` : working ? `${working} agent${working === 1 ? '' : 's'} working` : 'all idle') +
    (queued ? ` · ${queued} queued` : '');
}
function agentActivityRows(o) {
  const rows = [];
  // Pages without Replay Theater may use their hash for their own routing.
  const replayPage = typeof replayFromHash === 'function' ? location.pathname + location.search : '/history.html';
  const finished = new Set((o.dispatches || []).filter(d => ['done', 'failed', 'skipped'].includes(d.status) && d.exec_id).map(d => String(d.exec_id)));
  (o.agents || []).forEach(a => ((a.meta || {}).running || []).filter(r => !endedAgentRuns.has(String(r.id)) && !(a.slug === 'dispatcher' && finished.has(String(r.id)))).forEach(r => rows.push({ slug: a.slug, exec: String(r.id), since: r.started, what: `execution #${r.id} · watch live`, href: `${replayPage}#live=${a.slug}:${r.id}`, kind: 'run' })));
  (o.dispatches || []).filter(d => d.status === 'running').forEach(d => {
    const exec = d.exec_id ? String(d.exec_id) : '';
    if (!endedAgentRuns.has(exec) && !rows.some(r => r.slug === 'dispatcher' && r.exec === exec)) rows.push({ slug: 'dispatcher', exec, since: d.at, what: 'working on: ' + (d.title || ''), href: exec ? `${replayPage}#live=dispatcher:${exec}` : '/#inbox', kind: 'run' });
  });
  (o.fix_queue || []).forEach(q => rows.push({ slug: q.slug, since: q.at, what: `queued #${q.position}: ${short(q.title, 70)}`, href: q.kind === 'wazuh' ? '/wazuh/#g' + q.ref : '/#inbox', kind: 'queue' }));
  const pend = o.pending || [];
  pend.forEach(c => rows.push({ slug: c.agent || 'kuma', since: c.requested_at, what: `paused - waiting for your approval: ${short(c.command, 60)}`, href: '/#approvals', kind: 'wait' }));
  return rows;
}
function nowRunning(o) {
  if (!o || !$('#nrbtn')) return;
  LAB.runningSnapshot = o;
  setMonitoringPause(o.monitoring_pause);
  LAB.agents = o.agents || LAB.agents;
  const rows = agentActivityRows(o);
  const working = new Set(rows.filter(r => r.kind === 'run').map(r => r.slug));
  showHeaderRunning({
    waiting: (o.pending || []).length, working: working.size, queued: (o.fix_queue || []).length,
    color: working.size === 1 ? agentBy([...working][0]).color : '--s1',
  });
  $('#nrpop').innerHTML = `<div class="nrh">Right now</div>` + (rows.length ? rows.map(r => `<div class="nrentry"><a class="nrrow ${r.kind}" href="${esc(r.href)}">${badge(r.slug)}<span class="nrw">${esc(r.what)}</span>${r.since ? `<span class="mono small" data-run-since="${esc(r.since)}">${dur((Date.now() - new Date(r.since)) / 1000)}</span>` : ''}</a>
    ${LAB.me?.role === 'admin' && r.exec ? `<button class="btn sm ghost" type="button" data-cancel-run="${esc(r.exec)}" data-slug="${esc(r.slug)}" aria-label="Cancel run ${esc(r.exec)}"${cancelingAgentRuns.has(r.exec) ? ' disabled' : ''}>${cancelingAgentRuns.has(r.exec) ? 'Canceling…' : 'Cancel'}</button>` : ''}</div>`).join('')
    : '<div class="empty" style="padding:6px 2px">No agent is running. Kuma and Wazuh wake on alerts, the chat agent on messages.</div>') +
    `<div class="nrf small">Running executions sync every 2 min; dispatches and approvals are live.</div>`;
  LAB.onActivity?.(o, rows);
}

const cancelingAgentRuns = new Set();
const endedAgentRuns = new Set();
async function cancelAgentRun(slug, id) {
  if (cancelingAgentRuns.has(id) || endedAgentRuns.has(id)) return;
  const confirm = await ask(`Cancel run #${id}?`, `Stop this ${agentBy(slug).name || slug} execution in n8n?`, '', 'Cancel run', false, '', true);
  if (confirm === null || cancelingAgentRuns.has(id) || endedAgentRuns.has(id)) return;
  cancelingAgentRuns.add(id);
  nowRunning(LAB.runningSnapshot);
  try {
    const result = await act({ action: 'cancel_run', slug, id });
    if (!result?.ok || !['canceled', 'finished'].includes(result.status)) throw new Error(result?.error || 'Syndex could not confirm the cancellation.');
    endedAgentRuns.add(id);
    toast(result.warning || (result.status === 'canceled' ? `Run #${id} canceled in n8n` : `Run #${id} had already ended`));
    if (LAB.refresh) LAB.refresh(true);
  } catch (e) {
    toast(e.message, { err: true });
  } finally {
    cancelingAgentRuns.delete(id);
    nowRunning(LAB.runningSnapshot);
  }
}

function toast(msg, opt = {}) {
  const t = $('#toast'); if (!t) return;
  t.innerHTML = `<span>${esc(msg)}</span>${opt.undo ? '<button class="undo">Undo</button>' : ''}${opt.link ? `<a class="undo" href="${esc(opt.link.href)}">${esc(opt.link.label)}</a>` : ''}`;
  t.className = 'show' + (opt.err ? ' err' : '');
  if (opt.undo) t.querySelector('.undo').onclick = async () => { t.classList.remove('show'); try { await opt.undo(); toast('Undone'); if (LAB.refresh) LAB.refresh(true); } catch (e) { toast('Undo failed: ' + e.message, { err: true }); } };
  clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove('show'), opt.undo || opt.err || opt.link ? 7000 : 3200);
}
// A refresh can return an overview captured before the action committed.
const clearingQueue = { inbox: new Map(), approvals: new Map() };
const inboxQueueKey = item => JSON.stringify([item.slug, item.kind, item.ref]);
const approvalQueueKey = item => String(item.id);

function visibleQueueRows(queue, rows, keyOf) {
  const hidden = clearingQueue[queue], present = new Set(rows.map(keyOf)), now = Date.now();
  for (const [key, until] of hidden) {
    if (until !== Infinity && (!present.has(key) || until <= now)) hidden.delete(key);
  }
  return rows.filter(row => !hidden.has(keyOf(row)));
}

function visibleInboxRows(rows) {
  const visible = visibleQueueRows('inbox', rows, inboxQueueKey);
  const hiddenBundles = new Set(rows.filter(row => row.kind === 'wazuh_bundle' && clearingQueue.inbox.has(inboxQueueKey(row))).map(row => row.ref));
  return visible.filter(row => !row.bundle || !hiddenBundles.has(row.bundle));
}

function inboxCardHasFocus(root, items) {
  const card = root.querySelector('.ibx:focus-within');
  return card && items.some(item => inboxQueueKey(item) === card.dataset.queueKey);
}

function beginQueueClear(queue, keys) {
  const hidden = clearingQueue[queue];
  keys.forEach(key => hidden.set(key, Infinity));
  LAB.redraw?.();
  return (ok, accepted = keys) => {
    const confirmed = new Set(ok ? accepted : []);
    keys.forEach(key => {
      if (confirmed.has(key)) hidden.set(key, Date.now() + 30000);
      else hidden.delete(key);
    });
    LAB.redraw?.();
  };
}

async function clearInboxItem(item, perform) {
  const finish = beginQueueClear('inbox', [inboxQueueKey(item)]);
  let result;
  try { return (result = await perform()); }
  finally { finish(Boolean(result)); }
}

// run an action, toast the outcome (with Undo when given), refresh; never fails silently
async function doAct(body, okMsg, undoBody, inboxItems = []) {
  try {
    const r = await act(body);
    if (r.ok === false) throw new Error(r.error || 'The hub did not confirm the action');
    toast(typeof okMsg === 'function' ? okMsg(r) : okMsg, undoBody ? { undo: async () => {
      await act(typeof undoBody === 'function' ? undoBody(r) : undoBody);
      inboxItems.forEach(item => clearingQueue.inbox.delete(inboxQueueKey(item)));
      if (inboxItems.length) LAB.redraw?.();
    } } : {});
    if (LAB.refresh) LAB.refresh(true);
    return r;
  } catch (e) { toast('Failed: ' + e.message, { err: true }); return null; }
}
function ask(title, prompt, placeholder = '', okLabel = 'OK', needText = false, altLabel = '', noText = false) {
  return new Promise(res => {
    const d = $('#dlg'); $('#dlgt').textContent = title; $('#dlgp').textContent = prompt; $('#dlgp').style.whiteSpace = 'pre-line';
    const i = $('#dlgi'); i.value = ''; i.placeholder = placeholder; i.hidden = noText; $('#dlgo').textContent = okLabel;
    const al = $('#dlga'); al.hidden = !altLabel; al.textContent = altLabel;
    al.onclick = () => { if (needText && !i.value.trim()) { i.focus(); return; } d.close(); res({ text: i.value.trim(), alt: true }); };
    $('#dlgo').onclick = () => { if (needText && !noText && !i.value.trim()) { i.focus(); return; } d.close(); res(i.value.trim()); };
    $('#dlgc').onclick = () => { d.close(); res(null); };
    d.oncancel = () => res(null);
    d.showModal(); setTimeout(() => (noText ? $('#dlgc') : i).focus(), 50);
  });
}
function openDrawer(title, html) { $('#dtitle').innerHTML = title; $('#dbody').innerHTML = html; $('#drawer').classList.add('open'); $('#scrim').classList.add('open'); $('#drawer').setAttribute('aria-hidden', 'false'); $('#dbody').scrollTop = 0; }
function closeDrawer() { $('#drawer').classList.remove('open'); $('#scrim').classList.remove('open'); $('#drawer').setAttribute('aria-hidden', 'true'); if (LAB.replayTimer) clearTimeout(LAB.replayTimer); if (location.hash.startsWith('#run')) history.replaceState(null, '', location.pathname + location.search); }

// ---------------------------------------------------------------- countdown
function tick(el) {
  const until = new Date(el.dataset.count).getTime(), left = Math.round((until - Date.now()) / 1000);
  el.textContent = left > 0 ? `expires in ${dur(left)}` : 'expiring…';
  el.classList.toggle('late', left < 180);
}

// ---------------------------------------------------------------- approvals
// Snooze 1 / 7 days: decline the plan and leave the health check or Kuma monitor it is for alone until then (kuma_snooze_target)
function snoozeBtns(c) {
  return c.snooze ? `<button class="btn big snz" data-a="snooze" data-days="1" title="Decline and leave the ${esc(c.snooze.label)} alone for 1 day">⏾ Snooze 1 day</button><button class="btn big snz" data-a="snooze" data-days="7" title="Decline and leave the ${esc(c.snooze.label)} alone for 7 days">⏾ Snooze 7 days</button>` : '';
}
// Saved repair plans recheck their preconditions before running.
function latePlanHTML(c) {
  const failed = c.late_status === 'failed', running = c.late_status === 'running';
  return `<div class="appr late" data-id="${c.id}">
      <div class="row1">${badge(c.agent || 'kuma')}<b>Saved plan for ${esc(c.host || '?')}</b>${c.service ? `<span class="tag">${esc(c.service)}</span>` : ''}<span class="count mono">${failed ? 'ran late · failed' : running ? 'running…' : 'waiting for approval'}</span></div>
      <div class="why plan-summary">${esc(String(c.reason || '').replace(/^Repair plan\n/, ''))}</div>
      <div class="term"><span class="p">${sshPrompt(c.host)}</span> ${esc(c.command)}</div>
      ${failed ? `<div class="term">${esc(c.late_output || '')}</div>` : ''}
      <div class="why">${failed ? 'The late run did not pass its own verification.' : 'The plan checks its preconditions before making changes and stops if they changed.'} Requested ${ago(c.requested_at)}.</div>
      <div class="btns">${failed || running ? '' : `<button class="btn big ok" data-a="run_late">✓ Approve &amp; run</button>`}<button class="btn big no" data-a="dismiss_late">✕ Dismiss</button>${snoozeBtns(c)}
        ${c.exec_id ? `<button class="btn big ctx" data-a="ctx" data-exec="${esc(c.exec_id)}" data-agent="${esc(c.agent || 'kuma')}">Open run</button>` : ''}</div>
    </div>`;
}
function approvalsHTML(pending, timeoutMin, late = []) {
  if (!pending.length && !late.length) return `<div class="noappr">Nothing waiting for approval.</div>`;
  const native = pending.filter(c => c.class === 'repair_native' && !c.draft_sha256);   // a written script is read and approved on its own card
  // one repair per host and template: a CVE sweep queues several per host, so the bulk buttons also work per host
  const live = native.filter(c => !c.review_expired);
  const hosts = [...new Set(live.map(c => c.host || '').filter(Boolean))];
  const bulk = (action, host, label) => `<button class="btn" data-bulk-repair="${action}"${host ? ` data-host="${esc(host)}"` : ''}>${label}</button>`;
  const controls = native.length ? `<div class="btns">
    ${native.some(c => c.review_expired) ? bulk('revalidate', '', 'Revalidate all') : ''}
    ${live.length ? bulk('approve', '', 'Approve All') : ''}
    ${native.length ? bulk('deny', '', 'Reject All') : ''}
  </div>${hosts.length > 1 ? `<div class="why">Approve or reject every listed repair of one host: ${
    hosts.map(h => `${bulk('approve', h, `Approve all on ${esc(h)} (${live.filter(c => c.host === h).length})`)} ${
      bulk('deny', h, `Reject all on ${esc(h)} (${native.filter(c => c.host === h).length})`)}`).join(' · ')}</div>` : ''}` : '';
  return `<div class="approvals">${controls}${late.map(latePlanHTML).join('')}${pending.map(c => {
    const exp = new Date(new Date(c.requested_at).getTime() + (Number(timeoutMin) || 15) * 60000).toISOString();
    const cmdb = c.class === 'cmdb_change';
    const batch = c.class === 'patch_batch';
    const shadow = c.class === 'repair_shadow';
    const nativeRepair = c.class === 'repair_native';
    const plan = c.reason?.startsWith('Repair plan\n');
    const saved = !shadow && !nativeRepair && plan && (c.agent === 'wazuh' || c.command?.includes('PLAN_STALE'));
    const actionLabel = batch ? 'Approve for the next maintenance window' : shadow ? 'Confirm dry run' : c.draft_sha256 ? 'Approve this script' : nativeRepair ? 'Approve native repair' : c.agent === 'wazuh' && c.reason?.startsWith('Repair plan\nFix and snooze for 7 days\n')
      ? 'Fix and snooze' : 'Approve & run';
    const finding = c.wazuh_finding_id || (c.agent === 'wazuh' ? c.service?.match(/\bWazuh group #([0-9]+)$/)?.[1] : null);
    const context = finding
      ? `<a class="btn big ctx" href="/wazuh/#g${finding}">Open finding</a>`
      : c.exec_id ? `<button class="btn big ctx" data-a="ctx" data-exec="${esc(c.exec_id)}" data-agent="${esc(c.agent || 'kuma')}">Open run</button>` : '';
    return `<div class="appr" data-id="${c.id}" data-host="${esc(c.host || '')}"${nativeRepair && !c.draft_sha256 ? ' data-native-repair="true"' : ''}${c.draft_sha256 ? ` data-reviewed="${esc(c.draft_sha256)}"` : ''}${shadow ? ' data-shadow="true"' : ''}>
      <div class="row1">${badge(c.agent || 'kuma')}<b>${batch ? `Patch batch: ${(c.command || '').split('\n').filter(Boolean).length} hosts` : cmdb ? 'CMDB change set' : (shadow ? 'Repair dry run for ' : plan ? 'Repair plan for ' : 'Command for ') + esc(c.host || '?')}</b>${c.service ? `<span class="tag">${esc(c.service)}</span>` : ''}${c.review_expired ? '<span class="tag">Approval expired</span>' : saved || batch ? '' : `<span class="count mono" data-count="${exp}"></span>`}</div>
      ${shadow ? '<div class="why">Confirmation records the dry run for review. The workload keeps its current state.</div>' : ''}
      ${plan ? `<div class="why plan-summary">${esc(c.reason.slice('Repair plan\n'.length))}</div>` : ''}
      ${batch ? `<div class="why plan-summary">${esc(c.reason || '')}</div>` : ''}
      <div class="term">${cmdb || batch ? '' : `<span class="p">${sshPrompt(c.host)}</span> `}${esc(c.command)}</div>
      ${c.draft_sha256 ? `<div class="why">Script SHA-256 <span class="mono">${esc(c.draft_sha256)}</span></div>` : ''}
      <div class="why">${plan || batch ? '' : `Flagged by the safety filter: <b>${esc(c.reason || 'dangerous pattern')}</b> · `}requested ${ago(c.requested_at)}</div>
      ${c.review_expired ? '<div class="why">Revalidate the plan to reopen its approval window.</div>' : ''}
      <div class="btns">${c.review_expired ? '<button class="btn big" data-a="revalidate">Revalidate</button>' : `<button class="btn big ok" data-a="approve">✓ ${esc(actionLabel)}</button>`}
        <button class="btn big no" data-a="deny">${c.review_expired ? 'Dismiss expired repair' : '✕ Deny'}</button>${snoozeBtns(c)}
        ${context}</div>
    </div>`;
  }).join('')}</div>`;
}
let bulkRepairBusy = false;
function wireBulkRepairs(root, after) {
  root.querySelectorAll('[data-bulk-repair]').forEach(button => button.onclick = async () => {
    if (bulkRepairBusy) return;
    const action = button.dataset.bulkRepair, host = button.dataset.host;
    const cards = [...root.querySelectorAll('[data-native-repair]')].filter(card => {
      const control = card.querySelector(`[data-a="${action}"]`);
      const deadline = card.querySelector('[data-count]')?.dataset.count;
      return control && !control.disabled && (!host || card.dataset.host === host)
        && (action !== 'approve' || Date.parse(deadline) > Date.now());
    });
    if (!cards.length) return;
    bulkRepairBusy = true;
    try {
      if (action === 'approve' && await ask('Approve all current native repairs?',
        `Run ${cards.length} listed repairs in order? Each can change its target host.`, '', 'Approve All', false, '', true) === null) return;
      if (action === 'deny' && await ask('Reject all current native repairs?',
        `Reject ${cards.length} listed repairs? The agents hand each problem back with another plan or for review.`, '', 'Reject All', false, '', true) === null) return;
      let accepted = 0;
      const failed = [];
      for (const card of cards) {
        const id = card.dataset.id;
        const finish = action !== 'revalidate' ? beginQueueClear('approvals', [id]) : null;
        let decided = false;
        try {
          const result = await act({action: 'kuma_' + action, command_id: id});
          if (!result.ok || (action === 'deny' && result.status !== 'canceled' && result.changed === 0)) {
            throw new Error(result.error || 'The hub did not confirm the decision');
          }
          decided = true;
          finish?.(true);
          accepted++;
          if (action === 'approve') {
            for (let i = 0; i < 62; i++) {
              await new Promise(resolve => setTimeout(resolve, 5000));
              const status = await act({action: 'native_repair_status', id});
              if (!['approved', 'running'].includes(status.status)) break;
            }
          }
        } catch { if (!decided) finish?.(false); failed.push(id); }
      }
      toast(`${accepted} ${{approve: 'approved', revalidate: 'revalidated', deny: 'rejected'}[action]}${failed.length ? ' · Check requests #' + failed.join(', #') : ''}`);
    } finally { bulkRepairBusy = false; if (after) after(); }
  });
}
function wireApprovals(root, after) {
  wireBulkRepairs(root, after);
  root.querySelectorAll('.appr').forEach(card => card.querySelectorAll('button').forEach(b => b.onclick = async () => {
    const id = card.dataset.id, a = b.dataset.a;
    if (a === 'ctx') return openContext(b.dataset.agent, b.dataset.exec);
    let note = '';
    if (a === 'deny') { note = await ask('Deny this request?', 'Optional: tell the agent why or what to do instead - it reads this.', 'e.g. restart only the app container, not the database', 'Deny'); if (note === null) return; }
    if (a === 'snooze') {
      const finish = beginQueueClear('approvals', [id]);
      try {
        const r = await act({ action: 'kuma_snooze', command_id: id, days: b.dataset.days });
        if (r.ok === false) throw new Error(r.error || 'failed');
        finish(true);
        toast(`Snoozed ${r.label || 'it'} until ${clock(r.until)} - plan declined`); if (after) after();
      } catch (e) { finish(false); toast('Failed: ' + e.message, { err: true }); }
      return;
    }
    card.querySelectorAll('button').forEach(x => x.disabled = true);
    const finish = a === 'revalidate' ? null : beginQueueClear('approvals', [id]);
    const msg = { approve: card.dataset.shadow ? 'Dry run confirmed' : 'Approved - the agent runs it within 15 s',
      deny: card.dataset.shadow ? 'Dry run denied' : 'Denied - the agent has been told',
      run_late: 'Running the saved plan - the result shows here in a few minutes', dismiss_late: 'Dismissed',
      revalidate: 'Repair ready for approval' }[a];
    try {
      const result = await act({ action: 'kuma_' + a, command_id: id, note, ...(a === 'approve' && card.dataset.reviewed ? { reviewed: card.dataset.reviewed } : {}) });
      if (result.ok === false || (['deny', 'dismiss_late'].includes(a)
          && result.status !== 'canceled' && result.changed === 0)) {
        throw new Error(result.error || 'The hub did not confirm the decision');
      }
      if (result?.native_repair) {
        toast(`Native repair #${id} approved`);
        reportNativeRepair(id);
      } else toast(msg);
      finish?.(true);
      if (!finish) card.querySelectorAll('button').forEach(x => x.disabled = false);
      if (after) after();
    }
    catch (e) { finish?.(false); toast('Failed: ' + e.message, { err: true }); card.querySelectorAll('button').forEach(x => x.disabled = false); }
  }));
}
async function reportNativeRepair(id) {
  const end = Date.now() + 310000;
  while (Date.now() < end) {
    await new Promise(resolve => setTimeout(resolve, 5000));
    try {
      const result = await act({ action: 'native_repair_status', id });
      if (['approved', 'running'].includes(result.status)) continue;
      const labels = { verified: 'verified', stale: 'preconditions changed', failed: 'failed',
        indeterminate: 'outcome needs review', expired: 'approval expired', canceled: 'canceled' };
      const undo = { undone: ', change undone', failed: ', undo failed too: check the host', unknown: ', undo not confirmed' }[result.undo] || '';
      if (labels[result.status]) toast(`Native repair #${id} · ${labels[result.status]}${undo}`, { err: result.undo === 'failed' });
      return;
    } catch { /* The hub may restart while a repair is in flight. */ }
  }
  toast(`Native repair #${id} · outcome needs review`);
}
function openContext(agent, exec) {
  if (agent === 'kuma') location.href = `/kuma.html#run${exec}`;
  else openRun(agent, exec);
}

// ---------------------------------------------------------------- run replay
function toolLabel(t) {
  let i = t.input || {};
  const qj = typeof i.query === 'string' ? tryJSON(i.query) : null;  // langchain tools wrap their args as {query: "<json>"}
  if (qj && typeof qj === 'object' && qj.command) i = qj;
  if (i.command) return { kind: 'ssh', head: `ssh ${i.host || ''}`.trim(), cmd: i.command, host: i.host };
  const q = i.query || i.input || i.Query || i.question;
  if (q) return { kind: 'query', head: 'query', cmd: typeof q === 'string' ? (tryJSON(q)?.input || q) : JSON.stringify(q) };
  return { kind: 'call', head: 'call', cmd: i ? JSON.stringify(i) : '' };
}
function stepHTML(t, i, t0, animate) {
  const l = toolLabel(t);
  const off = t.at && t0 ? '+' + dur((t.at - t0) / 1000) : '';
  let out = String(t.output ?? '');
  if (out.includes('"pageContent"')) {  // vector-store hits: show the documents, not the JSON envelope
    const docs = [...out.matchAll(/"pageContent":"((?:[^"\\]|\\.)*)/g)].map(m => { try { return JSON.parse('"' + m[1] + '"'); } catch (e) { return m[1]; } });
    if (docs.length) out = docs.map((d, k) => `[doc ${k + 1}] ${d.replace(/\s+/g, ' ').slice(0, 300)}`).join('\n');
  }
  out = out.replace(/\u001b\[[0-9;]*m/g, '');
  const prompt = l.kind === 'ssh' ? `<span class="p">${sshPrompt(l.host)}</span> ` : l.kind === 'query' ? '<span class="p">?</span> ' : '<span class="p">›</span> ';
  return `<div class="step ${t.ok ? '' : 'bad'}" ${animate ? 'style="display:none"' : ''}>
    <div class="n">${i + 1}</div>
    <div><div class="h"><b>${esc(t.tool)}</b>${l.host ? `<span class="tag">${esc(l.host)}</span>` : ''}<span class="small mono">${off}</span><span class="small mono">${t.ms != null ? decimal(t.ms / 1000, 1) + ' s' : ''}</span>${t.ok ? '' : '<span class="tag crit">failed / blocked</span>'}</div>
      <div class="term"><span class="cmdline">${prompt}<span class="cmd" data-full="${esc(l.cmd)}">${animate ? '' : esc(l.cmd)}</span></span><span class="outp" ${animate ? 'style="display:none"' : ''}>\n<span class="${t.ok ? 'dim' : 'err'}">${esc(out.length > 1400 ? out.slice(0, 1400) + '…' : out)}</span></span></div>
    </div></div>`;
}
const RUN_OUTCOMES = { failed: 'Failed', approval: 'Awaiting approval', verified: 'Verified fix', recovered: 'Verified recovery',
  budget: 'Tool budget exhausted', incomplete: 'Incomplete evidence', partial: 'Partial report', reported: 'Report delivered', no_work: 'No agent work' };
function runTimingHTML(run) {
  const t = run.timing || {};
  const spans = [['Queue', t.queue_s], ['Evidence', t.evidence_s],
    ['First decision', t.decision_s], ['After decision', t.after_decision_s], ['Approval wait', t.approval_s],
    ['Model queue', t.model_wait_s], ['Model inference', t.generation_s], ['Tools', t.tool_s], ['Finalize', t.finalize_s],
    ['Prior attempt', t.previous_run_s], ['Retry wait', t.retry_s]];
  // A model interval can include gateway wait. Merge overlaps before displaying the total.
  const calls = (run.models || []).filter(m => Number.isFinite(m.t) && m.ms > 0)
    .map(m => [m.t, m.t + m.ms]).sort((a, b) => a[0] - b[0]);
  if (calls.length) {
    let end = 0, total = 0;
    for (const [start, stop] of calls) {
      total += Math.max(0, stop - Math.max(start, end));
      end = Math.max(end, stop);
    }
    spans.push(['Model calls incl. wait', total / 1000]);
  }
  const known = spans.filter(([, value]) => Number.isFinite(value) && value >= 0);
  return known.length ? '<div class="actions small">' + known.map(([name, value]) =>
    `<span><b>${esc(name)}</b> ${dur(Math.round(value))}</span>`).join('') + '</div>' : '';
}
function runExecutionLink(run) {
  if (run.runtime === 'native') return `Syndex run #${esc(run.id)}`;
  return `<span>Legacy run #${esc(run.id)}</span>`;
}
function nativeStatusTrace(run, section) {
  const trace = run.trace || {};
  const tick = trace.tick;
  const model = trace.model;
  const published = trace.publication;
  const show = name => !section || section === name;
  const payload = (label, text) => text ? `<details class="status-payload"><summary>${esc(label)}</summary><pre>${esc(text)}</pre></details>` : '';
  const entries = (items, render) => `<ol class="status-trace-list">${items.map(render).join('')}</ol>`;
  const label = { opened: 'Opened', reopened: 'Reopened', identified: 'Cause identified', resolved: 'Resolved',
    published: 'Model wording published', template: 'Template kept', expired: 'Superseded or expired' };
  const change = item => `<li><div class="status-trace-row"><strong>${esc(item.title || 'Status incident')}</strong>
    <span class="status-trace-state" data-state="${esc(item.event || item.result)}">${esc(label[item.event || item.result] || '')}</span></div>
    <span class="status-ref">Status #${esc(item.id)}</span>${item.text ? `<p>${esc(item.text)}</p>` : ''}${item.reason ? `<p class="status-trace-note">${esc(item.reason)}</p>` : ''}</li>`;
  const parts = [];
  if (tick && show('tick')) parts.push(`<section class="status-trace-section"><h3>Incident transitions</h3>
    ${tick.changes?.length ? entries(tick.changes, change) : '<p class="status-trace-note">No incident state changes.</p>'}
    <p class="status-trace-note">${tick.busy ? 'Another status tick held the lock.' : tick.maintenance ? 'Maintenance kept the template wording.' : `${num(tick.queued)} queued for wording`}</p></section>`);
  if (model && show('model')) parts.push(`<section class="status-trace-section"><h3>Model request</h3>
    <dl class="status-model-metrics"><div><dt>Backend</dt><dd>${esc(model.id || model.role)}</dd></div>
    <div><dt>Time</dt><dd>${run.models?.[0]?.ms != null ? decimal(run.models[0].ms / 1000, 2) + ' s' : '–'}</dd></div>
    <div><dt>Tokens</dt><dd>${num(run.tokens_in)} in / ${num(run.tokens_out)} out</dd></div></dl>
    ${model.error || trace.end ? `<p class="status-trace-note">${esc(model.error || trace.end)}</p>` : ''}
    ${(model.messages || []).map(message => payload(message.role === 'system' ? 'System prompt' : 'Incident input', message.content)).join('')}
    ${payload('Model response', model.response)}</section>`);
  if (published && show('publication')) parts.push(`<section class="status-trace-section"><h3>Public wording</h3>
    ${entries(published.items || [], change)}</section>`);
  if (trace.end && !section) parts.push(`<p class="status-trace-end">${esc(trace.end)}</p>`);
  return parts.length ? `<div class="status-trace">${parts.join('')}</div>` : '';
}
function nativeAgentTrace(run, target) {
  const trace = run.trace || {};
  if (run.slug === 'wiki') {
    const results = new Map((trace.results || []).map(item => [item.slug, item]));
    const pages = (trace.targets || []).filter(item => !target || target === item.slug)
      .map(item => results.get(item.slug) || item);
    if (!pages.length) return '';
    return `<section class="status-trace-section"><h3>${trace.shadow ? 'Proposal-only Wiki review' : 'Wiki review'}</h3>
      <ul class="status-trace-list">${pages.map(p => `<li><a href="/cmdb.html#/wiki?p=${encodeURIComponent(p.slug)}">${esc(p.slug)}</a>
        · revision ${esc(p.rev)}${p.status ? ' · ' + esc(p.status) : ''}${p.report_id ? ' · report #' + esc(p.report_id) : ''}
        ${p.note ? `<p>${esc(p.note)}</p>` : ''}</li>`).join('')}</ul></section>`;
  }
  if (run.slug === 'overseer' && trace.case) {
    const ticket = 'INC-O-' + trace.case;
    const review = trace.cmdb_review || trace.report?.cmdb_review;
    return `<section class="status-trace-section"><h3><a href="/cmdb.html#/incident?t=${encodeURIComponent(ticket)}">${esc(ticket)}</a></h3>
      ${trace.report?.summary ? `<p>${esc(trace.report.summary)}</p>` : ''}
      ${review ? `<p>CMDB review · ${esc(review)}</p>` : ''}
      ${trace.cmdb_result ? `<pre>${esc(trace.cmdb_result)}</pre>` : ''}</section>`;
  }
  return '';
}
function runHTML(run, extraTop = '') {
  const tools = run.tools || [];
  const t0 = run.at ? new Date(run.at).getTime() : (tools[0] && tools[0].at);
  const out = agentOutput(run.output);
  const nativeStatus = run.runtime === 'native' && run.slug === 'status';
  return `${extraTop}
    <div class="actions">${badge(run.slug)}<span class="st" style="--c:var(${run.status === 'success' ? '--good' : '--critical'})">${esc(run.status)}</span>
      <span class="small mono">${clock(run.at)} · ${dur(run.secs)}${nativeStatus ? '' : ` · ${run.tool_count} tool calls`} · ${run.llm_calls} model call${run.llm_calls === 1 ? '' : 's'}${run.fallback ? (run.runtime === 'native' ? ' · template fallback' : ' · fallback model used') : ''}</span></div>
    ${runTimingHTML(run)}
    ${run.trigger ? `<div class="card"><h2>Trigger</h2><div class="md">${md(run.trigger)}</div></div>` : ''}
    <div class="theaterbtn"><button class="btn primary big" id="play">▶ Open Replay Theater</button><span class="small">${nativeStatus ? 'Step through the incident check, model request, and publication.' : 'Watch the run move through its workflow: every node, model call (with tokens) and command. Step through or play at 0.5–8×.'}</span></div>
    ${nativeStatus ? nativeStatusTrace(run) : ''}
    ${run.runtime === 'native' && !nativeStatus ? nativeAgentTrace(run) : ''}
    ${tools.length ? `<div class="card"><h2>Tool calls</h2>
      <p class="sub">Every tool call the agent made, in order, with what came back.</p>
      <div class="replay" id="replay">${tools.map((t, i) => stepHTML(t, i, t0, false)).join('')}</div></div>` : ''}
    ${out ? `<div class="card" id="answer"><h2>Agent's answer</h2><div class="md">${md(out)}</div></div>` : ''}
    ${run.error ? `<div class="card"><h2 class="err">Failed in ${esc(run.error_node || '?')}</h2><div class="term err">${esc(run.error)}</div>
      ${!run.ack ? `<div class="actions" style="margin-top:10px"><button class="btn" id="ackrun">Acknowledge</button></div>` : ''}</div>` : ''}
    <div class="small">${runExecutionLink(run)}</div>`;
}
function wireReplay(run) { const btn = $('#play'); if (btn) btn.onclick = () => openTheater(run.slug, run.id); }
function automaticRepairHTML(repair) {
  const status = { verified: 'command succeeded', stale: 'preconditions changed', failed: 'failed',
    indeterminate: 'outcome unknown' }[repair.status] || repair.status;
  return `<span class="tag" title="${esc(repair.template + ' on ' + repair.host)}">Automatic fix #${esc(repair.command_id)} · ${esc(status)}</span>`;
}
async function wireRecurringRepair(container, run) {
  const rule = run.recurring_repair;
  if (!container || !rule || (await LAB.meP)?.role !== 'admin' || !container.isConnected) return;
  container.innerHTML = '<button class="btn" type="button"></button>';
  const button = container.firstElementChild;
  let enabled = rule.enabled;
  const label = () => { button.textContent = enabled ? 'Turn off automatic fix' : 'Auto-run this fix next time'; };
  label();
  button.onclick = async () => {
    if (!enabled && await ask('Auto-run this fix next time',
      `When ${rule.check_id} fails again, Syndex can run ${rule.template} on ${rule.host} once before the Dispatcher validates the outcome.`,
      '', 'Enable automatic fix', false, '', true) === null) return;
    button.disabled = true;
    const result = await doAct({ action: 'recurring_repair_set', id: run.id, check_id: rule.check_id,
      command_id: rule.command_id, check_hash: rule.check_hash, enabled: !enabled },
    enabled ? 'Automatic fix turned off' : 'Automatic fix enabled');
    if (result) { enabled = result.enabled; label(); }
    button.disabled = false;
  };
}
async function openRun(slug, id, extraTop) {
  openDrawer(`${esc(agentBy(slug).name)} · run #${esc(id)}`, '<div class="empty">Loading…</div>');
  try {
    const { run } = await act({ action: 'run', slug, id });
    $('#dbody').innerHTML = runHTML(run, extraTop || '');
    wireReplay(run);
    if (run.recurring_repair || run.automatic_repair) {
      const actions = document.createElement('div');
      actions.className = 'actions';
      ($('#answer') || $('#dbody')).append(actions);
      if (run.automatic_repair) actions.innerHTML = automaticRepairHTML(run.automatic_repair);
      const option = document.createElement('span');
      actions.append(option);
      wireRecurringRepair(option, run);
    }
    const ack = $('#ackrun'); if (ack) ack.onclick = async () => { if (await doAct({ action: 'ack', slug, id }, 'Acknowledged', { action: 'unack', slug, id })) ack.remove(); };
  } catch (e) { $('#dbody').innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}

// ---------------------------------------------------------------- charts
function loadScript(src, timeout = 0) {
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const fail = () => {
      clearTimeout(timer);
      script.remove();
      reject(new Error('Could not load ' + src));
    };
    const timer = timeout ? setTimeout(fail, timeout) : undefined;
    script.src = src;
    script.onload = () => { clearTimeout(timer); resolve(); };
    script.onerror = fail;
    document.head.append(script);
  });
}
let chartReady;
function prepareCharts() {
  chartReady ||= (window.Chart ? Promise.resolve() :
    loadScript('https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js', 2500)).then(() => {
    Chart.defaults.font.family = 'system-ui, -apple-system, "Segoe UI", sans-serif';
    Chart.defaults.font.size = 11;
    Chart.defaults.locale = DISPLAY_LOCALE;
  }).catch(() => { chartReady = null; });
  return chartReady;
}
async function chart(id, cfg) {
  const el = document.getElementById(id);
  if (!el) return false;
  await prepareCharts();
  if (!window.Chart || !el.isConnected) return false;
  if (LAB.charts[id]) LAB.charts[id].destroy();
  Chart.defaults.color = css('--muted');
  if (el.closest('[data-content-loading]')) cfg.options = { ...cfg.options, animation: false };
  LAB.charts[id] = new Chart(el, cfg);
  return true;
}
function axes(stacked) {
  return { x: { stacked, grid: { display: false }, border: { color: css('--axis') }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 10 } },
           y: { stacked, beginAtZero: true, grid: { color: css('--grid') }, border: { display: false }, ticks: { precision: 0 } } };
}
const tip = { backgroundColor: css('--ink') || '#111', padding: 10, cornerRadius: 8, boxPadding: 4 };
function bars(id, labels, sets, opt = {}) {
  const scales = axes(!!opt.stacked);
  return chart(id, { type: 'bar', data: { labels, datasets: sets.map(s => ({ borderRadius: 4, borderSkipped: 'start', maxBarThickness: 26, borderColor: css('--surface'), borderWidth: { top: 2 }, ...s })) },
    options: { responsive: true, maintainAspectRatio: false, indexAxis: opt.horizontal ? 'y' : 'x', interaction: { mode: 'index', intersect: false }, onClick: opt.onClick,
      plugins: { legend: { display: false }, tooltip: { ...tip, backgroundColor: css('--ink') } }, scales: opt.horizontal ? { x: scales.y, y: { ...scales.x, ticks: { autoSkip: false } } } : scales } });
}
function donut(id, labels, data, colors, onClick) {
  chart(id, { type: 'doughnut', data: { labels, datasets: [{ data, backgroundColor: colors, borderColor: css('--surface'), borderWidth: 2, hoverOffset: 6 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '64%', onClick, plugins: { legend: { display: false }, tooltip: { ...tip, backgroundColor: css('--ink') } } } });
}
const legend = (id, items) => { const el = document.getElementById(id); if (el) el.innerHTML = items.map(([l, c, n]) => `<span style="--c:var(${c})">${esc(l)}${n != null ? ` · ${num(n)}` : ''}</span>`).join(''); };
const dayLabel = d => new Date(d + 'T12:00:00').toLocaleDateString(DISPLAY_LOCALE, { day: 'numeric', month: 'short' });

// ---------------------------------------------------------------- schedules
function nextRun(s) {
  const now = new Date(); const n = new Date(now);
  if (s.field === 'minutes') { const e = s.every || 1; n.setSeconds(0, 0); n.setMinutes(Math.floor(now.getMinutes() / e) * e + e); return n; }
  if (s.field === 'hours') { n.setSeconds(0, 0); n.setMinutes(s.minute || 0); if (n <= now) n.setHours(n.getHours() + 1); return n; }
  if (s.field === 'days') { n.setSeconds(0, 0); n.setHours(s.hour || 0, s.minute || 0); if (n <= now) n.setDate(n.getDate() + 1); return n; }
  return null;
}


// ---------------------------------------------------------------- inbox: what is needed + what you can do
function muteDialog(monitor) {
  return new Promise(res => {
    const d = $('#mdlg'); let days = 1;
    $('#mdlgt').textContent = 'Mute ' + monitor; $('#mdlgi').value = '';
    d.querySelectorAll('#mdur .chip').forEach(c => { c.setAttribute('aria-pressed', String(c.dataset.d === '1')); c.onclick = () => { days = +c.dataset.d; d.querySelectorAll('#mdur .chip').forEach(x => x.setAttribute('aria-pressed', String(x === c))); }; });
    $('#mdlgo').onclick = () => { d.close(); res({ days, reason: $('#mdlgi').value.trim() }); };
    $('#mdlgc').onclick = () => { d.close(); res(null); };
    d.showModal();
  });
}
const short = (s, n) => { s = String(s || '').replace(/\s+/g, ' ').trim(); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
// An agent run's error (n8n / HTTP client text) in plain words; the raw error stays under Evidence.
function runErrorText(e) {
  const s = String(e || ''), plain = [
    [/llm-server|chat\/completions|Max retries exceeded/i, 'it could not reach the LLM server'],
    [/^Connection error\.?$/i, 'it lost the connection to the LLM server'],
    [/^Request timed out\.?$/i, 'the LLM did not answer in time'],
    [/out-of-memory|out of memory/i, 'n8n stopped it, probably out of memory'],
    [/host is unreachable|server is offline/i, 'a server it needed was unreachable (offline?)'],
    [/timed out|ETIMEDOUT/i, 'a connection it needed timed out'],
    [/ECONNREFUSED|connection refused/i, 'a service it needed refused the connection'],
    [/ENOTFOUND|getaddrinfo/i, 'a hostname it needed does not resolve'],
    [/too many requests|rate limit|\b429\b/i, 'a service it used rate-limited it'],
    [/No event data found in webhook/i, 'it was triggered without any event data'],
    [/column reference .* is ambiguous|syntax error at or near|relation .* does not exist/i, 'a database query in the workflow is broken (' + short(s, 80) + ')'],
  ].find(([re]) => re.test(s));
  return plain ? plain[1] : s;
}
/* The newest repair/mitigation plan of a Wazuh finding (lab_attention last_plan): declined or failed, and the line that says why. */
function planOutcome(x) {
  const p = x.last_plan || {}, t = String(p.text || '').replace(/^(Second plan: )?Repair did not complete or could not be verified\.\s*/, '');
  const lines = t.split('\n').map(l => l.trim()).filter(l => l && !/^\[(exit code \d+|stderr)\]$/.test(l));
  const hit = lines.find(l => /^(REJECTED|DENIED)\b|^[A-Z][A-Z_]{3,}(FAILED|STALE|SMALL|MISSING|ERROR)\b/.test(l));
  return { at: p.at, change: p.change, declined: /^REJECTED:|DENIED/m.test(t),
    reason: hit ? hit.replace(/^(PLAN_STALE|[A-Z_]+):\s*/, (m, k) => k === 'PLAN_STALE' ? 'the host changed since the plan was written: ' : '') : lines[0] || '' };
}
function describeAttention(x) {
  const B = (a, label, primary) => ({ a, label, primary });
  if (x.kind === 'wazuh_bundle') {
    const n = x.count, hosts = (x.hosts || []).join(', ');
    const bits = [x.no_patch ? `${x.no_patch === n ? 'None' : x.no_patch + ' of ' + n} ha${x.no_patch === 1 ? 's' : 've'} a fixed package for ${x.host ? 'this host' : 'these hosts'} yet.` : '',
      x.unreachable ? `${x.unreachable === n ? 'All' : x.unreachable + ' of ' + n} could not be checked: ${x.host || 'the host'} did not answer SSH. Fix access, then re-investigate.` : '',
      x.errors ? `${x.errors} investigation${x.errors > 1 ? 's' : ''} failed twice.` : '',
      x.plan_decided ? `${x.plan_decided === n ? 'All' : x.plan_decided + ' of ' + n} had a repair plan that ran (or was declined) without closing the finding; the agent will not ask again.` : ''].filter(Boolean).join(' ');
    return { tone: /high|critical/.test(x.severity || '') ? 'crit' : 'warn',
      need: `${n} findings for ${esc(x.package || 'the same rule')} on ${esc(hosts)}. ${esc(bits)}${x.detail ? `<div class="sugg"><b>Most common suggestion:</b> ${esc(short(x.detail, 220))}</div>` : ''}`,
      raw: true, buttons: [B('b_watch', `Watch all ${n} for a patch`, true), B('b_snooze', 'Snooze all 1 day'), B('b_known', 'Known issue (all)'), B('b_fp', 'Not an issue (all)')] };
  }
  if (x.slug === 'wazuh' && x.saved_plan) {
    const p = x.saved_plan;
    return { tone: 'crit', raw: true,
      need: `A repair plan was ready ${esc(ago(p.at))} on ${esc(p.host || x.host || '?')}, and is waiting for your approval. <b>Approve and run</b> starts this exact script now; it re-checks its preconditions first and stops (PLAN_STALE) if anything changed.
        <details><summary>Plan</summary><div class="evd"><div style="white-space:pre-wrap">${esc(p.plan || '')}</div><pre class="mono small" style="white-space:pre-wrap">${esc(p.command || '')}</pre></div></details>`,
      buttons: [B('approve_saved', 'Approve and run', true), B('reanalyze', 'Re-investigate'), B('snooze_week', 'Snooze 1 week'), B('open', 'Open finding')] };
  }
  if (x.slug === 'wazuh' && x.plan_decided && x.kind !== 'error') {
    const o = planOutcome(x), noun = o.change === 'mitigate' ? 'temporary mitigation' : o.change === 'patch' ? 'patch' : 'repair plan';
    const what = o.declined ? `You declined the ${noun} ${o.at ? ago(o.at) : ''}.`
      : `<b>The ${noun} you approved ran ${o.at ? ago(o.at) : ''} on ${esc(x.host || '?')} and did not work</b>${o.reason ? `: ${esc(short(o.reason, 200).replace(/\.$/, ''))}.` : '.'}`;
    const open = x.patch_available === false ? ' The finding is still open, and there is no patched package for this host yet.' : ' The finding is still open.';
    return { tone: /high|critical/.test(x.severity || '') ? 'crit' : 'warn', raw: true,
      need: what + open + (x.analysis_summary ? `<div class="sugg"><b>What the agent found:</b> ${esc(short(x.analysis_summary, 260))}</div>` : ''),
      hint: `<b>Try another fix:</b> the agent looks again, knowing why this attempt failed, and sends you a new plan to approve if it finds one. <b>Watch for a patch:</b> nothing is changed on the host; the finding stays open and is re-checked for a patched package every week.`,
      buttons: [B('reanalyze', 'Try another fix', true), B('snooze_week', 'Watch for a patch'), B('w_known', 'Known issue'), B('w_fp', 'Not an issue'), B('open', 'Open finding')] };
  }
  if (x.slug === 'wazuh' && x.kind === 'error') return { tone: 'warn',
    need: `The investigation failed twice (${short(x.detail, 160)}). Nothing was decided about this finding.`,
    buttons: [B('reanalyze', 'Re-investigate', true), B('open', 'Open finding'), B('w_fp', 'Not an issue')] };
  if (x.slug === 'wazuh') {
    const rec = x.recommendation || {};
    const facts = wazuhEvidenceLabels(x);
    return { tone: /high|critical/.test(x.severity || '') ? 'crit' : 'warn',
      need: `${x.fixing ? 'A fix agent is working on it now. ' : ''}${esc(short(x.detail, 260))}${facts ? `<div class="small">${esc(facts)}</div>` : ''}${rec.action ? `<div class="sugg"><b>Suggested:</b> ${esc(short(rec.action, 220))}${rec.command ? ` <code>${esc(short(rec.command, 120))}</code>` : ''}</div>` : ''}`,
      raw: true, hint: x.patch_available === false && !x.can_prepare_repair ? `<b>Watch for a patch:</b> no fix is attempted; the finding stays open and is re-checked for a patched package every week. <b>Re-investigate:</b> the agent looks again and may propose a mitigation you can approve.` : '',
      buttons: x.patch_available === false && !x.can_prepare_repair
        ? [B('snooze_week', 'Watch for a patch', true), B('reanalyze', 'Re-investigate'), B('w_known', 'Known issue'), B('w_fp', 'Not an issue'), B('open', 'Open finding')]
        : [B(x.can_prepare_repair ? 'prepare_repair' : 'reanalyze', 'Send agent', true), B('snooze_day', 'Snooze 1 day'), B('snooze_week', 'Snooze 1 week'), B('w_known', 'Known issue'), B('w_fp', 'Not an issue'), B('open', 'Open finding', true)] };
  }
  if (x.slug === 'kuma') {
    const up = x.now_up, mon = x.monitor || x.host || 'the monitor', crashed = /agent_error|no_outcome/.test(x.kind || '') || (!x.kind && x.error);
    const err = x.error ? ` (${short(x.error.replace(/^.*?: /, ''), 90)})` : '';
    if (crashed && up) return { tone: 'ok', need: `The troubleshooter crashed before reporting${err}. ${mon} has recovered on its own, so nothing is left to do.`, buttons: [B('ack', 'Acknowledge', true), B('replay', 'Replay'), B('mute', 'Mute'), B('dispatch', 'Send agent')] };
    if (crashed) return { tone: 'crit', need: `${mon} is still down and the troubleshooter crashed${err}, so nobody has looked at it.`, buttons: [B('dispatch', 'Send agent', true), B('mute', 'Mute'), B('ack', 'Acknowledge'), B('replay', 'Replay')] };
    if (x.kind === 'agent_report') {
      const what = /invalid report|parsing failed/i.test(x.report_title || x.title || '') ? `The agent ran, but its report came back in the wrong format, so its result is unknown${x.verified ? ` (the independent probe said ${x.verified})` : ''}.`
        : `The agent finished with “${x.agent_status || 'unknown'}”${x.verified ? `, and the independent probe said ${x.verified}` : ''}.`;
      if (up) return { tone: 'ok', need: `The ${mon} check is passing again. ${what}${x.next_steps ? ' Suggested next steps: ' + short(x.next_steps, 200) : ''}`, buttons: [B('ack', 'Acknowledge', true), B('dispatch', 'Send agent'), B('replay', 'Replay'), B('mute', 'Mute')] };
      return { tone: 'crit', need: `${x.now_up === false ? 'The check is still failing.' : 'The current check state is unknown.'} ${what}${x.next_steps ? ' Suggested next steps: ' + short(x.next_steps, 220) : ''}`, buttons: [B('dispatch', 'Send agent', true), B('mute', 'Mute'), B('ack', 'Acknowledge'), B('replay', 'Replay')] };
    }
    if (x.kind === 'not_investigated') return up
      ? { tone: 'ok', need: `${mon} went down again during the agent's cooldown, so no agent looked. It is up again now.`, buttons: [B('ack', 'Acknowledge', true), B('mute', 'Mute'), B('dispatch', 'Send agent')] }
      : { tone: 'crit', need: `${mon} is down again, and no agent looked (cooldown, or all agents busy).`, buttons: [B('dispatch', 'Send agent', true), B('mute', 'Mute'), B('ack', 'Acknowledge')] };
    return { tone: up ? 'ok' : 'warn', need: `${short(x.title, 160)}${up ? ` ${mon} is up again.` : ` ${mon} is still down.`}`, buttons: [up ? B('ack', 'Acknowledge', true) : B('dispatch', 'Send agent', true), up ? B('dispatch', 'Send agent') : B('ack', 'Acknowledge'), B('mute', 'Mute'), B('replay', 'Replay')] };
  }
  if (x.slug === 'health' && x.check_kind === 'storm') {   // correlated host incident (lab_health_correlate): one problem, many checks
    const [head, classes] = String(x.detail || '').split(' | ');
    return { tone: 'crit', raw: true, need: `${incLink(x.ticket)}: <b>${esc(head)}</b>. ${esc(`${classes ? 'Together: ' + classes + '. ' : ''}Closes once every check recovers.`)}`,
      buttons: [B('dispatch', 'Send one agent for group', true), B('ci', 'Open in CMDB'), B('ack', 'Acknowledge'),
        B('h_snooze1', 'Snooze 1d')] };
  }
  if (x.slug === 'health') {   // native health check incident INC-H-<n> (sql/health.sql); resolves itself after 2 good checks
    const more = x.carried ? ` It also carries ${x.carried} check${x.carried > 1 ? 's' : ''} on things that run on it.` : '';
    const escalation = x.escalated_at ? ' This priority check has been failing for at least 45 minutes.' : '';
    const what = short(x.summary || x.detail, 240), cap = what.charAt(0).toUpperCase() + what.slice(1);
    return { tone: 'crit', raw: true, need: `${incLink(x.ticket)}: <b>${esc(cap)}</b>. ${esc(`${x.hint ? x.hint + ' ' : ''}Failed ${x.fails} checks in a row (${x.check_kind} check “${x.check}”).${more}${escalation} Closes on its own once the check passes again.`)}`,
      buttons: [B('dispatch', 'Send agent', true), B('ci', 'Open in CMDB'), B('ack', 'Acknowledge'),
        B('h_snooze1', 'Snooze 1d'), B('h_snooze7', 'Snooze 7d'), B('h_ignore', 'Ignore')] };
  }
  if (x.slug === 'scout' && x.kind !== 'error') {   // a failed Scout run is a generic run failure, not a finding
    const d = x.scout || {}, txt = d.text || x.detail || '';
    if (x.kind === 'scout_new') {
      if (d.known_alias) return { tone: 'ok', need: txt,
        buttons: [B('scout_ok', 'Acknowledge', true), B('ci', 'Open in CMDB'), B('device', 'Open device')] };
      return { tone: d.added ? 'ok' : 'warn', need: txt,
        buttons: [B('scout_ok', d.added ? 'Keep in CMDB' : 'Add to CMDB', true), B('scout_no', 'Ignore device'),
          B('device', 'Open device'), ...(d.added ? [B('ci', 'Open in CMDB')] : [])] };
    }
    if (x.kind === 'scout_changed') return { tone: 'warn', need: `${txt} Expected? If not, look at the device: who plugged in what, or send the Dispatcher.`,
      buttons: [B('scout_ok', 'Expected', true), B('scout_no', 'Quiet 7 days'), B('device', 'Open device'), B('dispatch', 'Send agent')] };
    if (x.kind === 'scout_removal') return { tone: 'crit', need: `${txt} Remove it from the CMDB? Removal is soft: Restore brings it back, and it returns on its own if it answers again.`,
      buttons: [B('scout_ok', 'Remove', true), B('scout_no', 'Keep it'), B('ci', 'Open in CMDB')] };
    return { tone: 'warn', need: `${txt} The Scout keeps watching; it proposes removal if the device stays quiet.`, buttons: [B('scout_no', 'Keep watching', true), B('scout_ok', 'Remove now'), B('ci', 'Open in CMDB')] };
  }
  // a crashed execution (n8n restart, out of memory) has no failing node and no error text
  const err = short(runErrorText(x.error || ''), 180).trim();
  const state = x.error_node ? `failed in “${x.error_node}”`
    : x.run_status === 'crashed' ? 'crashed'
    : err ? 'failed' : 'stopped without an error';
  const how = err ? `${state}: ${err}${/[.!?…]$/.test(err) ? '' : '.'}` : `${state}.`;
  const what = x.working_on ? ` It was working on “${short(x.working_on, 120)}”.` : '';
  if (x.later_ok) return { tone: 'ok', need: `The run ${how}${what} Later runs succeeded, so nothing is left to do.`, buttons: [B('ack', 'Acknowledge', true), B('replay', 'Replay')] };
  return { tone: 'crit', need: `The run ${how}${what}`, buttons: [B('ack', 'Acknowledge', true), B('replay', 'Replay'), B('dispatch', 'Send agent')] };
}
function wazuhEvidenceLabels(analysis) {
  if (!analysis?.evidence_freshness) return '';
  const freshness = { live: 'Live', cached: 'Recent verified snapshot', unverified: 'Unverified' };
  const exposure = { exposed: 'Confirmed', limited: 'Limited', not_affected: 'Not affected', unknown: 'Unknown' };
  const patch = analysis.patch_available === true ? 'Available' : analysis.patch_available === false ? 'Unavailable' : 'Unknown';
  return `Patch ${patch.toLowerCase()} · Host exposure ${(exposure[analysis.local_exposure] || 'Unknown').toLowerCase()} · Evidence ${(freshness[analysis.evidence_freshness] || 'Unverified').toLowerCase()}`;
}
function dispatchDraftHTML(draft) {
  if (!draft?.change) return '';
  const diagnostic = draft.purpose === 'diagnostic';
  const fields = [['Target', draft.target], [diagnostic ? 'Question' : 'Change', draft.change],
    [diagnostic ? 'Before running' : 'Before changing', draft.preconditions],
    [diagnostic ? 'Expected evidence' : 'Verify', draft.verification],
    ...(diagnostic ? [] : [['Rollback', draft.rollback]])];
  return `<details class="small" open><summary><b>${diagnostic ? 'Diagnostic script ready for review' : 'Repair draft ready for review'}</b></summary>
    <p>${diagnostic ? 'Operator review required. This script does not run from the Inbox.'
      : draft.offered ? 'Offered under Approvals with its exact script. It runs once, after an admin approves it.'
      : `These are written steps for you.${draft.refused ? ` Syndex did not offer to run them: ${esc(draft.refused)}.` : ''}`}</p>
    ${fields.map(([label, value]) => `<div><b>${label}:</b> ${esc(value)}</div>`).join('')}
    ${(diagnostic ? [['', draft.script]] : [['Check first', draft.precheck_script], ['Change', draft.script], ['Verify', draft.verify_script], ['Undo', draft.undo_script]])
      .filter(([, text]) => text).map(([label, text]) => `${label ? `<div><b>${label}</b></div>` : ''}<pre class="term">${esc(text)}</pre>`).join('')}</details>`;
}
// A handback that needs a decision: each answer sends the Dispatcher back with it.
function dispatchQuestionHTML(d) {
  if (!d.question?.answers?.length) return '';
  return `<div class="small"><b>${esc(d.question.text)}</b><div class="btns">${d.question.answers.map((answer, k) =>
    `<button type="button" class="btn" data-answer-dispatch="${esc(d.id)}" data-answer="${k}">${esc(answer)}</button>`).join(' ')}</div></div>`;
}
function dispatchLine(x) {
  const d = x.dispatch; if (!d) return '';
  const done = { fixed: '✅ Dispatcher fixed it',
    watching: `⏳ Dispatcher expects this to recover on its own${d.recheck_at ? ' and looks again at ' + clock(d.recheck_at) + ' UTC' : ''}` }[d.fix_status] || '🧭 Dispatcher reported';
  const st = { queued: `⏳ Queued${d.position ? ' · #' + d.position + ' in line' : ''}`, running: '🧭 Dispatcher working…', done, failed: '⚠ Dispatcher failed', skipped: 'Investigation skipped' }[d.status] || d.status;
  const monitoring = (d.monitoring || []).map((p, k) => `<button type="button" class="btn" data-monitoring-dispatch="${esc(d.id)}" data-monitoring-check="${esc(p.check_id)}" data-monitoring-action="${esc(p.action)}" data-monitoring-key="${k}">${esc(MONITORING_LABEL[p.action] || 'Review monitoring change')}</button>`).join(' ');
  return `<div class="disp ${d.status}"><b>${st}</b> ${d.status === 'queued' && d.blocker ? '· ' + esc(d.blocker) : ''} ${d.summary ? '· ' + esc(short(d.summary, 240)) : ''} ${d.exec_id && d.replay ? `<a href="#" data-replay="${d.exec_id}" data-live="${d.status === 'running' ? 1 : ''}">${d.status === 'running' ? 'watch live ▶' : 'watch ▶'}</a>` : ''}<span class="small">${ago(d.at)}</span>${(d.needs_action || []).length ? `<div class="small"><b>Needs you:</b> ${d.needs_action.map(esc).join(' · ')}</div>` : ''}${monitoring ? `<div class="small">${monitoring}</div>` : ''}${(d.monitoring || []).filter(p => p.auto).map(p => `<div class="small">${esc(p.auto)}</div>`).join('')}${dispatchQuestionHTML(d)}${dispatchDraftHTML(d.repair_draft)}</div>`;
}
// A monitoring proposal the Dispatcher attached to a finished investigation: what the button says and what applying it means.
const MONITORING_LABEL = { container: 'Review check update', path: 'Review check update', replace_keyword: 'Review check update', drop_keyword: 'Review check update',
  park: 'Review: park this workload', except: 'Review: expected failure' };
function monitoringChange(p) {
  if (p.action === 'park') return `Park ${p.entity}: Syndex stops investigating it and silences its open incidents. Undo it from the item's inspector.`;
  if (p.action === 'except') return `List ${p.name} on ${p.host} as an expected failure, so the failed-units check stops counting it.`;
  return `${p.check_id}: ${p.from} → ${p.to}${p.drop_keyword ? ' · replace the old text assertion with HTTP 200' : ''}`;
}
function inboxHTML(items) {
  if (!items.length) return '<div class="empty">Nothing needs you. 🎉</div>';
  const card = (x, i) => {
    const D = describeAttention(x), busy = x.dispatch && ['queued', 'running'].includes(x.dispatch.status);
    const repairs = x.repairs || [];
    const repairing = repairs.some(r => ['queued', 'running'].includes(r.status));
    const repairRows = repairs.map(r => {
      const state = { queued: 'Queued', running: 'Investigating', approval: 'Awaiting approval',
        failed: 'Investigation failed', skipped: 'Skipped',
        done: { fixed: 'Verified', not_needed: 'No repair needed', needs_human: 'Needs review' }[r.fix_status] || 'Reported' }[r.status];
      const monitoring = (r.monitoring || []).map(p => `<div>
        <button type="button" class="btn" data-monitoring-repair="${esc(r.id)}" data-monitoring-check="${esc(p.check_id)}">Review check update</button>
        ${esc(p.check_id)} · ${esc(p.from)} → ${esc(p.to)}${p.drop_keyword ? ' · Verify HTTP 200' : ''}${p.auto ? `<div>${esc(p.auto)}</div>` : ''}
      </div>`).join('');
      return `<div class="small"><b>${esc(r.target)}</b> · ${esc(monitoring ? 'Check update ready' : state || r.status)}
        ${r.exec_id && r.replay ? `<a href="#" data-replay="${esc(r.exec_id)}" data-live="${r.status === 'running' ? 1 : 0}">watch ▶</a>` : ''}
        ${r.summary ? `<div>${esc(r.summary)}</div>` : ''}
        ${Array.isArray(r.needs_action) ? r.needs_action.map(note => `<div>${esc(note)}</div>`).join('') : ''}
        ${monitoring}${dispatchDraftHTML(r.repair_draft)}</div>`;
    }).join('');
    const ev = [x.detail && !['wazuh', 'scout'].includes(x.slug) ? `<div><b>Alert:</b> ${esc(short(x.detail, 400))}</div>` : '', x.root_cause ? `<div><b>Root cause (agent):</b> ${esc(x.root_cause)}</div>` : '',
      x.error ? `<div class="mono small">${esc(x.error)}</div>` : '', x.next_steps ? `<div><b>Agent's next steps:</b> ${esc(x.next_steps)}</div>` : ''].filter(Boolean).join('');
    return `<div class="ibx t-${D.tone}" data-i="${i}" data-queue-key="${esc(inboxQueueKey(x))}">
      <div class="r1">${badge(x.slug)}<b class="ttl">${esc(short(x.title, 120))}</b>${x.severity ? `<span class="tag ${/high|critical/.test(x.severity) ? 'crit' : ''}">${esc(x.severity)}</span>` : ''}${x.count > 1 && x.kind !== 'wazuh_bundle' ? `<span class="tag">${x.count} alerts</span>` : ''}${x.parent ? `<span class="tag">part of ${esc(x.parent)}</span>` : ''}${x.now_up === true ? '<span class="tag up">up again</span>' : x.now_up === false ? '<span class="tag crit">still down</span>' : ''}<span class="when">${ago(x.at)}</span></div>
      <div class="need"><span class="lbl">What's needed</span><div>${D.raw ? D.need : esc(D.need)}</div></div>
      ${dispatchLine(x)}
      ${repairs.length ? `<details${repairing ? ' open' : ''}><summary>Workload repairs (${repairs.length})</summary><div class="evd">${repairRows}</div></details>` : ''}
      ${ev ? `<details><summary>Evidence</summary><div class="evd">${ev}</div></details>` : ''}
      ${D.hint ? `<div class="hint">${D.hint}</div>` : ''}
      <div class="btns">${D.buttons.filter(b => b.a !== 'replay' || x.replay).map(b => `<button class="btn ${b.primary ? 'primary' : ''}" data-a="${b.a}" ${(b.a === 'dispatch' && (busy || repairing) || x.fixing && ['prepare_repair', 'reanalyze'].includes(b.a)) ? 'disabled' : ''}>${esc(b.label)}</button>`).join('')}</div>
      ${x.kind === 'wazuh_bundle' ? `<details class="bmem"><summary>Show the ${x.count} findings</summary><div class="inbox">${items.map((m, j) => m.slug === 'wazuh' && m.bundle === x.ref && m.kind !== 'wazuh_bundle' ? card(m, j) : '').join('')}</div></details>` : ''}</div>`;
  };
  return items.map((x, i) => x.bundle && x.kind !== 'wazuh_bundle' && items.some(b => b.kind === 'wazuh_bundle' && b.ref === x.bundle) ? '' : card(x, i)).join('');
}
async function dispatchOne(x, instr) {
  return act({ action: 'dispatch', slug: x.slug, ref: x.ref, instructions: instr });
}
function wireInbox(root, items) {
  root.querySelectorAll('[data-replay]').forEach(a => a.onclick = e => { e.preventDefault(); e.stopPropagation(); openTheater('dispatcher', a.dataset.replay, { live: !!a.dataset.live }); });
  root.querySelectorAll('[data-monitoring-repair]').forEach(b => b.onclick = async () => {
    const item = items[+b.closest('.ibx').dataset.i];
    const repair = item.repairs.find(r => String(r.id) === b.dataset.monitoringRepair);
    const proposal = repair?.monitoring.find(p => p.check_id === b.dataset.monitoringCheck);
    if (!proposal) return;
    const review = [proposal.check_id, `${proposal.from} → ${proposal.to}`,
      proposal.drop_keyword ? 'Replace the old text assertion with HTTP 200.' : '', proposal.evidence].filter(Boolean).join('\n');
    if (await ask('Update this health check?', review, '', 'Apply update', false, '', true) === null) return;
    b.disabled = true;
    const applied = await doAct({ action: 'dispatch_monitoring_apply', id: repair.id,
      check_id: proposal.check_id, expected_change: proposal.to }, 'Check updated. Waiting for the next probe.');
    if (!applied) b.disabled = false;
  });
  // A monitoring proposal on an ordinary investigation: fix the check, park the workload, or expect the failure.
  root.querySelectorAll('[data-monitoring-dispatch]').forEach(b => b.onclick = async () => {
    const item = items[+b.closest('.ibx').dataset.i];
    const proposal = (item.dispatch?.monitoring || [])[+b.dataset.monitoringKey];
    if (!proposal || proposal.action !== b.dataset.monitoringAction) return;
    const title = { park: 'Park this workload?', except: 'Mark this as an expected failure?' }[proposal.action] || 'Update this health check?';
    if (await ask(title, [monitoringChange(proposal), proposal.evidence].filter(Boolean).join('\n'), '', 'Apply', false, '', true) === null) return;
    b.disabled = true;
    const applied = await doAct({ action: 'dispatch_monitoring_apply', id: item.dispatch.id,
      check_id: proposal.check_id, expected_change: proposal.to },
      { park: 'Parked. Its incidents are silenced until you restore it.', except: 'Listed as an expected failure.' }[proposal.action]
        || 'Check updated. Waiting for the next probe.');
    if (!applied) b.disabled = false;
  });
  root.querySelectorAll('[data-answer-dispatch]').forEach(b => b.onclick = async () => {
    const d = items[+b.closest('.ibx').dataset.i].dispatch, answer = d?.question?.answers[+b.dataset.answer];
    if (!answer || String(d.id) !== b.dataset.answerDispatch) return;
    const group = b.parentElement.querySelectorAll('button');
    group.forEach(x => x.disabled = true);
    if (!await doAct({ action: 'dispatch_answer', id: d.id, answer }, 'Sent. The Dispatcher continues with your answer.')) group.forEach(x => x.disabled = false);
  });
  root.querySelectorAll('.ibx').forEach(card => card.querySelectorAll(':scope > .btns button').forEach(b => b.onclick = async () => {
    const x = items[+card.dataset.i], a = b.dataset.a;
    const open = () => x.slug === 'wazuh' ? location.href = '/wazuh/#g' + x.ref : x.slug === 'kuma' ? location.href = '/kuma.html#run' + x.ref : openRun(x.slug, x.ref);
    if (a === 'open') return open();
    if (a === 'ci') return location.href = '/cmdb.html#/cis?ci=' + encodeURIComponent(x.entity || (x.scout || {}).entity || 'server:' + x.host) + (x.slug === 'health' ? '&tab=health' : '');
    if (a === 'device') return location.href = '/devices.html#' + ((x.scout || {}).device_id ? 'd=' + x.scout.device_id : 'q=' + encodeURIComponent(x.host || ''));
    if (a === 'scout_ok' || a === 'scout_no') {
      const msg = { scout_new: ['Kept in the CMDB', 'Device ignored'], scout_removal: ['Removed from the CMDB', 'Kept'], scout_missing: ['Removed from the CMDB', 'Kept; not asked again for 30 days'], scout_changed: ['Marked as expected', 'Quiet for 7 days'] }[x.kind] || ['Done', 'Done'];
      return clearInboxItem(x, () => doAct({ action: 'scout_decide', id: x.ref, decision: a === 'scout_ok' ? 'approve' : 'dismiss' },
        x.scout?.known_alias ? 'Acknowledged existing device' : msg[a === 'scout_ok' ? 0 : 1]));
    }
    if (a === 'replay') return openTheater(x.slug, x.ref);
    if (a === 'ack') {
      const body = x.slug === 'kuma' ? { action: 'kuma_ack', id: x.ref } : x.slug === 'health' ? { action: 'health_ack', id: x.ref } : { action: 'ack', slug: x.slug, id: x.ref };
      const undo = x.slug === 'kuma' ? { action: 'kuma_unack', id: x.ref } : x.slug === 'health' ? null : { action: 'unack', slug: x.slug, id: x.ref };
      return clearInboxItem(x, () => doAct(body, 'Acknowledged', undo, [x]));
    }
    if (a === 'h_snooze1' || a === 'h_snooze7' || a === 'h_ignore') {   // health incident: hide from the Inbox (lab_health_action)
      const days = a === 'h_snooze1' ? 1 : 7, ign = a === 'h_ignore';
      return clearInboxItem(x, () => doAct(ign ? { action: 'health_ignore', id: x.ref } : { action: 'health_snooze', id: x.ref, days },
        ign ? 'Ignored until it recovers' : `Snoozed for ${days} day${days > 1 ? 's' : ''}`,
        { action: 'health_unsnooze', id: x.ref }, [x]));
    }
    if (a === 'mute') {
      const m = await muteDialog(x.monitor || x.host); if (!m) return;
      return clearInboxItem(x, () => doAct({ action: 'kuma_mute', monitor: x.monitor || x.host, days: m.days, reason: m.reason }, r => `Muted ${x.monitor || x.host} ${m.days ? 'for ' + m.days + ' day' + (m.days > 1 ? 's' : '') : 'forever'}${r.changed ? ' · ' + r.changed + ' item(s) cleared' : ''}`,
        r => ({ action: 'kuma_unmute', monitor: x.monitor || x.host, ids: r.ids }), [x]));
    }
    if (a === 'dispatch') {
      const t = await ask('Dispatch an agent', `The Dispatcher reads current checks and relevant evidence, then reports its findings in Agents. Repairs require approval.`, 'Optional instructions, e.g. "verification only"', 'Dispatch');
      if (t === null) return;
      b.disabled = true;
      return doAct({ action: 'dispatch', slug: x.slug, ref: x.ref, instructions: t }, r => r.run === 'queued'
        ? `Queued as #${r.position || '?'} - waiting for an investigation slot`
        : 'Dispatcher sent - watch it here; it reports in a few minutes');
    }
    if (a === 'reanalyze') {
      const note = await ask('Send an agent', 'The Wazuh agent will investigate again and request your approval if it can prepare a repair.', 'Optional context for the agent', 'Send agent');
      if (note === null) return;
      b.disabled = true;
      if (!await wazuhAct({ action: 'reanalyze', group_id: +x.ref, note }, 'Investigation started')) b.disabled = false;
      return;
    }
    if (a === 'prepare_repair') {
      b.disabled = true;
      if (!await prepareWazuhRepair(x.ref)) b.disabled = false;
      return;
    }
    if (a === 'snooze_day' || a === 'snooze_week') {
      return clearInboxItem(x, () => snoozeWazuh(x.ref, a));
    }
    if (a.startsWith('b_')) return bundleAct(x, a);
    if (a === 'approve_saved') {
      return clearInboxItem(x, () => wazuhAct({ action: 'approve_saved_plan', group_id: +x.ref }, 'Approved - the plan runs within a minute; the result lands on the finding'));
    }
    if (a === 'w_known') { const n = await ask('Mark as a known issue?', 'It stays visible but stops asking for attention.', 'Optional note', 'Known issue'); if (n === null) return; return wazuhAct({ action: 'mark_known', group_id: +x.ref, note: n }, 'Marked as known issue'); }
    if (a === 'w_fp') { const n = await ask('Not an issue?', 'Creates a rule on this host: matching alerts are no longer analysed.', 'Why is it harmless?', 'Not an issue', true); if (n === null) return; return wazuhAct({ action: 'mark_fp', group_id: +x.ref, scope: 'agent', reason: n }, 'Rule created'); }
  }));
}
// one decision for every finding in a bundle (wazuh_bulk in sql/wazuh_agent.sql)
async function bundleAct(x, a) {
  const ids = x.ids || [], n = ids.length, op = { b_watch: 'watch', b_snooze: 'snooze', b_known: 'known', b_fp: 'fp' }[a];
  const body = { action: 'bulk', op, group_ids: ids };
  if (op === 'snooze') body.days = 1;
  if (op === 'known') { const t = await ask(`Mark ${n} findings as known issues?`, 'They stay visible but stop asking for attention.', 'Optional note', 'Known issue'); if (t === null) return; body.note = t; }
  if (op === 'fp') { const t = await ask(`Not an issue: ${n} findings?`, 'Creates a rule on each host: matching alerts are no longer analysed.', 'Why is it harmless?', 'Not an issue', true); if (t === null) return; body.reason = t; }
  const msg = { watch: r => `Watching ${r.changed} for a patch: checked weekly`, snooze: r => `Snoozed ${r.changed} for 1 day`, known: r => `Marked ${r.changed} as known`, fp: r => `Rules created for ${r.changed}` }[op];
  const undo = { watch: 'unsnooze', snooze: 'unsnooze', known: 'reopen' }[op];
  const key = inboxQueueKey(x);
  const finish = beginQueueClear('inbox', [key]);
  try {
    const r = await api('/wazuh/api/action', body); if (r.ok === false) throw new Error(r.error || 'failed');
    const text = msg(r) + (r.skipped ? ` · ${r.skipped} skipped (busy or already changed)` : '');
    finish(!r.skipped);
    toast(text, undo && r.changed ? { undo: async () => {
      await api('/wazuh/api/action', { action: 'bulk', op: undo, group_ids: r.ids });
      clearingQueue.inbox.delete(key);
      LAB.redraw?.();
    } } : {});
    if (LAB.refresh) LAB.refresh(true);
  } catch (e) { finish(false); toast('Failed: ' + e.message, { err: true }); }
}
function prepareWazuhRepair(id) {
  return wazuhAct({ action: 'prepare_repair', group_id: id }, 'Checking the repair preconditions. If they pass, the plan will appear under Approvals.');
}
function snoozeWazuh(id, action) {
  return wazuhAct({ action: 'snooze', group_id: id, days: action === 'snooze_day' ? 1 : 7 },
    r => 'Recheck scheduled for ' + clock(r.snoozed_until));
}
async function wazuhAct(body, msg) {
  try { const r = await api('/wazuh/api/action', body); if (r.ok === false) throw new Error(r.error || 'failed'); toast(typeof msg === 'function' ? msg(r) : msg); if (LAB.refresh) LAB.refresh(true); return r; }
  catch (e) { toast('Failed: ' + e.message, { err: true }); return null; }
}
// bulk bar for Kuma items
function bulkHTML(items) {
  const up = items.filter(x => x.slug === 'kuma' && x.now_up === true).length;
  const down = items.filter(x => x.slug === 'kuma' && x.now_up === false && !(x.dispatch && ['queued', 'running'].includes(x.dispatch.status)));
  const mons = [...new Set(down.map(x => x.monitor))];
  return (up || mons.length) ? `<div class="bulk">${up ? `<button class="btn" data-b="ackup">✓ Acknowledge all ${up} whose monitor is up again</button>` : ''}${mons.length ? `<button class="btn" data-b="dispall">🧭 Dispatch an agent for ${mons.length === 1 ? esc(mons[0]) : 'each of ' + mons.length + ' monitors'} still down</button>` : ''}</div>` : '';
}
function wireBulk(root, items) {
  const b1 = root.querySelector('[data-b=ackup]');
  if (b1) b1.onclick = async () => {
    const candidates = items.filter(item => item.slug === 'kuma' && item.now_up === true);
    const finish = beginQueueClear('inbox', candidates.map(inboxQueueKey));
    const r = await doAct({ action: 'kuma_ack_all_up' }, r => `Acknowledged ${r.changed} item${r.changed === 1 ? '' : 's'}`,
      r => ({ action: 'kuma_unack_ids', ids: r.ids }), candidates);
    const ids = new Set((r?.ids || []).map(String));
    finish(Boolean(r), candidates.filter(item => ids.has(String(item.ref))).map(inboxQueueKey));
  };
  const b2 = root.querySelector('[data-b=dispall]');
  if (b2) b2.onclick = async () => {
    const down = items.filter(x => x.slug === 'kuma' && x.now_up === false && !(x.dispatch && ['queued', 'running'].includes(x.dispatch.status)));
    const latest = {}; down.forEach(x => { if (!latest[x.monitor] || x.at > latest[x.monitor].at) latest[x.monitor] = x; });
    const t = await ask(`Dispatch ${Object.keys(latest).length} agent run(s)?`, `One Dispatcher run per monitor still down (${Object.keys(latest).join(', ')}). Fix agents run one at a time; the rest wait in the queue.`, 'Optional instructions for all of them', 'Dispatch');
    if (t === null) return; b2.disabled = true; let n = 0;
    let qd = 0;
    for (const x of Object.values(latest)) { try { const r = await dispatchOne(x, t); n++; if (r.run === 'queued') qd++; } catch (e) { toast(`${x.monitor}: ${e.message}`, { err: true }); } }
    toast(qd ? `Dispatched ${n}: they run one at a time (${qd} queued)` : `Dispatched ${n}`); if (LAB.refresh) LAB.refresh(true);
  };
}
// counts link to the page that shows them
function goHref(h) { if (h) location.href = h; }
document.addEventListener('click', e => { const k = e.target.closest('[data-href]'); if (k && !e.target.closest('a,button')) goHref(k.dataset.href); });
window.addEventListener('load', () => { if (typeof replayFromHash === 'function') replayFromHash(); });
window.addEventListener('hashchange', () => { if (typeof replayFromHash === 'function' && /^#(replay|live)=/.test(location.hash)) { const p = $('#nrpop'); if (p) p.hidden = true; replayFromHash(); } });
