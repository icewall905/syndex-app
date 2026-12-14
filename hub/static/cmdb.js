/* CMDB app core: routing, shared CI helpers, inspector, search palette and the list views.
   Graph views (map, impact) live in cmdb-graph.js. Globals are prefixed cm / CM (pages share scope). */
const CM = { views: {}, cache: {}, cur: null, insp: null, summary: null };

// ---------------------------------------------------------------- vocabulary
const CM_SVG = p => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;
const CM_PATHS = {
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  guest: '<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/>',
  service: '<path d="m12 2 9 5v10l-9 5-9-5V7z"/><path d="m3 7 9 5 9-5M12 12v10"/>',
  compose: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/>',
  route: '<path d="M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9"/>',
  datastore: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  backup: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l3 2"/>',
  cluster: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5 6.5 17M12 11.5l5.5 5.5"/>',
  group: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6M12 17h.01"/>',
  close: '<path d="M18 6 6 18M6 6l12 12"/>',
  focus: '<circle cx="12" cy="12" r="3"/><path d="M3 9V5a2 2 0 0 1 2-2h4M15 3h4a2 2 0 0 1 2 2v4M21 15v4a2 2 0 0 1-2 2h-4M9 21H5a2 2 0 0 1-2-2v-4"/>',
  expand: '<path d="M12 5v14M5 12h14"/>', collapse: '<path d="M5 12h14"/>', hide: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><path d="m3 3 18 18"/>',
  bot: '<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 4v4M9 13h.01M15 13h.01"/>',
  path: '<circle cx="5" cy="19" r="2"/><circle cx="19" cy="5" r="2"/><path d="M7 19h6a4 4 0 0 0 0-8h-2a4 4 0 0 1 0-8h6"/>',
  fit: '<path d="M8 3H5a2 2 0 0 0-2 2v3M21 8V5a2 2 0 0 0-2-2h-3M3 16v3a2 2 0 0 0 2 2h3M16 21h3a2 2 0 0 0 2-2v-3"/>',
  image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-5-5L5 21"/>',
  edit: '<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>', check: '<path d="M20 6 9 17l-5-5"/>',
  refresh: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8M21 3v5h-5"/>', link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
};
const cmI = name => CM_SVG(CM_PATHS[name] || INDEX_ICONS[name] || CM_PATHS.unknown);
const CM_TYPES = {
  server: { label: 'Server', plural: 'Servers', c: '--ci-server' }, guest: { label: 'VM / LXC', plural: 'VMs & LXCs', c: '--ci-guest' },
  service: { label: 'Service', plural: 'Services', c: '--ci-service' }, compose: { label: 'Compose project', plural: 'Compose', c: '--ci-compose' },
  route: { label: 'Proxy route', plural: 'Routes', c: '--ci-route' }, datastore: { label: 'Datastore', plural: 'Datastores', c: '--ci-datastore' },
  backup: { label: 'Backup', plural: 'Backups', c: '--ci-datastore' },
  cluster: { label: 'Cluster', plural: 'Clusters', c: '--ci-cluster' }, group: { label: 'Group', plural: 'Groups', c: '--ci-group' },
  unknown: { label: 'Unknown', plural: 'Unknown', c: '--ci-unknown' },
};
const CM_KINDS = {
  hosted_on: { label: 'Hosted on', down: 'Hosts', c: '--s1' }, runs_on: { label: 'Runs on', down: 'Runs', c: '--s3' },
  resolves_to: { label: 'Same machine as', down: 'Same machine as', c: '--s7' }, uses_storage: { label: 'Uses storage', down: 'Stores', c: '--s4' },
  exposed_by: { label: 'Exposed by', down: 'Exposes', c: '--s2' }, member_of: { label: 'Member of', down: 'Contains', c: '--neutral' },
  depends_on: { label: 'Depends on', down: 'Needed by', c: '--s8' }, reachable_via: { label: 'Reachable via', down: 'Gateway for', c: '--s5' },
};
const CM_SEV = {
  confirmed_down: 'Confirmed down', expected_impact: 'Expected impact', degraded: 'Degraded / at risk', unknown: 'Unknown', not_running: 'Already stopped',
};
const cmType = k => k.startsWith('server:') ? 'server' : k.startsWith('service:') ? 'service' : k.startsWith('guest:') ? 'guest'
  : k.startsWith('group:compose:') ? 'compose' : k.startsWith('group:cluster:') ? 'cluster' : k.startsWith('group:route:') ? 'route'
  : k.startsWith('group:datastore:') ? 'datastore' : k.startsWith('group:backup:') ? 'backup' : k.startsWith('group:') ? 'group' : 'unknown';
const cmT = t => CM_TYPES[t] || CM_TYPES.unknown;
const cmKind = k => CM_KINDS[k] || { label: String(k || 'relation').replace(/_/g, ' '), down: String(k || 'relation'), c: '--neutral' };
const cmEditable = k => /^(server|service|guest):/.test(k);
const cmAddr = k => { const t = cmType(k); return t === 'server' ? k.slice(7) : ['service', 'guest'].includes(t) ? k.split(':')[1] : ''; };
const cmFallbackName = (k = "") => { k = String(k || "");
  const t = cmType(k), p = k.split(':');
  return t === 'server' ? k.slice(7) : t === 'service' ? p.slice(2).join(':') : t === 'guest' ? 'guest ' + p[2]
    : ['compose', 'route', 'datastore', 'backup'].includes(t) ? p.slice(3).join(':') : t === 'cluster' ? p.slice(2).join(':') : k;
};
const cmPlural = (n, s, p = s + 's') => num(n) + ' ' + (n === 1 ? s : p);

/* health from a CI/node/health row: up | down | stale (check older than 15 min) | unchecked */
function cmHealth(x) {
  if (x?.monitoring_suspended) return 'suspended';
  const st = x?.health?.status ?? (typeof x?.health === 'string' ? x.health : null);
  const at = x?.health?.checked_at ?? x?.checked_at;
  if (!st) return 'unchecked';
  return at && Date.now() - Date.parse(at) > (x?.stale_min || 15) * 60_000 ? 'stale' : st;   // stale_min: typed checks with a long interval
}
const CM_HEALTH_LABEL = { up: 'Up', down: 'Down', degraded: 'Degraded', error: 'Check broken', asleep: 'Asleep (Sablier)', ignored: 'Ignored', suspended: 'Monitoring suspended', stale: 'Check stale', unchecked: 'No check' };
const cmState = (s, label) => `<span class="cm-state" data-s="${esc(s)}"><i class="cm-dot"></i>${esc(label ?? s)}</span>`;
const cmIco = (type, lg) => `<span class="cm-ico${lg ? ' lg' : ''}" style="--c:var(${cmT(type).c})" title="${esc(cmT(type).label)}">${cmI(type)}</span>`;
const cmNameHTML = (type, name, sub) => `<span class="cm-name">${cmIco(type)}<span><b>${esc(name)}</b>${sub ? `<small>${esc(sub)}</small>` : ''}</span></span>`;
const cmCiLink = (key, name) => `<button class="cm-link" type="button" data-ci="${esc(key)}">${esc(name || cmFallbackName(key))}</button>`;
const cmFresh = f => cmState(f || 'missing', { fresh: 'Fresh', ageing: 'Ageing', stale: 'Stale', missing: 'No evidence' }[f || 'missing']);
function cmConf(e) {
  if (e.state === 'proposed') return '<span class="cm-tag warn">proposed</span>';
  if (e.confidence && e.confidence !== 'verified') return `<span class="cm-tag warn">${esc(e.confidence)}</span>`;
  return '<span class="cm-tag good">verified</span>';
}
const cmSevColor = s => `var(--sev-${s})`;

// ---------------------------------------------------------------- data
async function cmData(v, slug = '', fresh = true) {
  const d = await view(v, slug, fresh);
  if (d && d.error) throw new Error(d.error);
  return d;
}
async function cmAct(body) {
  const r = await act({ ...body, actor: 'ui' });
  if (r && (r.ok === false || r.error)) throw new Error(r.error || 'Request failed');
  const cis = CM.cache.cis;
  CM.cache = cis ? { cis: { ...cis, at: 0 } } : {};
  CM.summary = null;
  return r;
}
function cmSummary() {
  const cache = CM.cache;
  if (!cache.summaryRequest) {
    cache.summaryRequest = cmData('cmdb_summary', '', CM.reloadSummary).then(summary => {
      if (CM.cache === cache) CM.summary = summary;
      return summary;
    }).finally(() => { delete cache.summaryRequest; });
    CM.reloadSummary = false;
  }
  return cache.summaryRequest;
}
async function cmCIs(force = false) {
  const cache = CM.cache;
  const c = cache.cis;
  force ||= CM.reloadCIs;
  CM.reloadCIs = false;
  if (!force && c && Date.now() - c.at < 60_000) return c.items;
  const d = await cmData('cmdb_cis', '', force);
  cache.cis = { at: Date.now(), items: d.items, byKey: new Map(d.items.map(x => [x.key, x])) };
  return d.items;
}
const cmCI = key => CM.cache.cis?.byKey.get(key);
const cmLoading = (text = 'Loading…') => `<div class="cm-loading" role="status"><span class="cm-spin" aria-hidden="true"></span>${esc(text)}</div>`;
const cmErr = e => `<div class="cm-pad"><div class="cm-error"><b>Could not load this view.</b><br>${esc(e.message || e)}</div></div>`;

// ---------------------------------------------------------------- routing
const CM_ROUTES = [...CM_NAV, ['incident', 'Incident']];   // incident: one ticket (#/incident?t=INC-H-5), opened from incLink
function cmParse() {
  const h = location.hash.replace(/^#\/?/, '');
  const [name, qs] = h.split('?');
  const params = Object.fromEntries(new URLSearchParams(qs || ''));
  return { name: CM_ROUTES.some(n => n[0] === name) ? name : 'overview', params };
}
function cmGo(name, params = {}, replace = false) {
  const h = cmHref(name, params);
  if (replace) { history.replaceState(null, '', h); cmRoute(); } else location.hash = h;
}
/* change some params of the current route; keeps the others */
function cmPatch(changes, replace = true) {
  const { name, params } = cmParse();
  const next = { ...params, ...changes };
  for (const k of Object.keys(next)) if (next[k] === null || next[k] === undefined || next[k] === '') delete next[k];
  cmGo(name, next, replace);
}
function cmRouteTitle(name, params) {
  const rail = name === 'incident' ? 'incidents' : name;
  for (const a of document.querySelectorAll('#cm-rail a[data-view]')) {
    if (a.dataset.view === rail) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const title = name === 'incident' && params.t ? String(params.t).toUpperCase() : CM_ROUTES.find(n => n[0] === name)[1];
  $('#cm-title').textContent = title;
  document.title = title + ' · Syndex';
  navMark();
}

async function cmMount(el, name, params, reveal) {
  try { CM.cur?.inst?.destroy?.(); } catch (e) {}
  const current = CM.cur = { name, inst: null };
  cmRouteTitle(name, params);
  cmCloseInspector(true);
  $('#cm-crumb').textContent = '';
  delete el.dataset.contentReady;
  el.setAttribute('aria-busy', 'true');
  el.replaceChildren();
  el.scrollTop = 0;
  const loading = $('.cm-route-loading');
  const timer = setTimeout(() => { loading.hidden = false; }, 140);
  try {
    if (name === 'map' || (name === 'impact' && params.root)) await cmLoadGraph();
    current.inst = (await CM.views[name](el, params)) || null;
  } catch (e) {
    oops(e, 'CMDB ' + name);
    el.innerHTML = cmErr(e);
  } finally {
    clearTimeout(timer);
    loading.hidden = true;
    el.removeAttribute('aria-busy');
    if (reveal()) el.dataset.contentReady = '';
  }
}

async function cmRoute() {
  // View initializers use document-wide IDs. Finish one mount before replacing its DOM,
  // then pick up the latest URL if the user moved on while it was loading.
  if (CM.mounting) return;
  const hash = location.hash;
  const { name, params } = cmParse();
  if (CM.cur?.name === name && CM.cur.inst?.update) {
    cmRouteTitle(name, params);
    CM.cur.inst.update(params);
  } else {
    CM.mounting = true;
    const el = $('#cm-view');
    try {
      if (CM.cur && document.startViewTransition && !document.hidden &&
          matchMedia('(prefers-reduced-motion: no-preference)').matches) {
        let mounted;
        const transition = document.startViewTransition(async () => {
          let waiting = true;
          let timeout;
          mounted = cmMount(el, name, params, () => !waiting);
          await Promise.race([mounted, new Promise(resolve => { timeout = setTimeout(resolve, 900); })]);
          clearTimeout(timeout);
          waiting = false;
        });
        transition.ready.catch(() => {}); // The browser may skip the animation.
        await transition.updateCallbackDone;
        await mounted;
      } else {
        await cmMount(el, name, params, () => true);
      }
    } finally {
      CM.mounting = false;
    }
    if (location.hash !== hash) return cmRoute();
    workspaceReady();
  }
  if (params.ci) cmInspect(params.ci, params.tab); else cmCloseInspector(true);
}
function cmOpen(key, tab) { cmPatch({ ci: key, tab: tab || null }, false); }

// ---------------------------------------------------------------- shell
function cmShell() {
  const resize = () => CM.cur?.inst?.resize?.();
  $('#cm-rail .cm-collapse').addEventListener('click', resize);
  addEventListener('pageshow', e => { if (e.persisted) resize(); });
  document.addEventListener('click', e => {
    const b = e.target.closest('[data-ci]');
    if (b && !b.closest('.cm-menu')) { e.preventDefault(); cmOpen(b.dataset.ci, b.dataset.tab); }
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !e.defaultPrevented && $('#cm-insp').classList.contains('open')
        && !document.querySelector('dialog[open]')) cmPatch({ ci: null, tab: null }, false);
  });
  addEventListener('hashchange', cmRoute);
  LAB.redraw = () => CM.cur?.inst?.restyle?.();
  setInterval(() => { if (!document.hidden) cmBadges(); }, 60_000);
}
async function cmBadges() {
  try {
    const s = await cmSummary();
    const review = (s.gaps?.open || 0) + (s.edges?.proposed || 0) + (s.edges?.unverified || 0);
    indexRailBadges({ quality: review, health: s.health?.down || 0 });
  } catch (e) {}
}

// ---------------------------------------------------------------- inspector
function cmCloseInspector(fromRoute) {
  const el = $('#cm-insp');
  if (!el.classList.contains('open')) return;
  CM.insp?.metricsCleanup?.();
  el.classList.remove('open'); el.setAttribute('aria-hidden', 'true');
  CM.insp = null;
  CM.cur?.inst?.select?.(null);
  if (!fromRoute) cmPatch({ ci: null, tab: null }, false);
}
const cmGraphHost = key => /^(server|guest):/.test(key);
const CM_TABS = [['overview', 'Overview'], ['graphs', 'Graphs'], ['relations', 'Relationships'], ['health', 'Health'], ['incidents', 'Incidents'], ['history', 'History'], ['discovery', 'Discovery']];
async function cmInspect(key, tab = 'overview') {
  const el = $('#cm-insp');
  tab = CM_TABS.some(t => t[0] === tab) && (tab !== 'graphs' || cmGraphHost(key)) ? tab : 'overview';
  CM.cur?.inst?.select?.(key);
  if (CM.insp?.key === key && CM.insp.data) { CM.insp.tab = tab; cmInspDraw(); return; }
  CM.insp?.metricsCleanup?.();
  CM.insp = { key, tab, data: null };
  el.classList.add('open'); el.setAttribute('aria-hidden', 'false');
  el.innerHTML = `<div class="cm-insp-head"><div class="top">${cmIco(cmType(key), true)}<div style="flex:1;min-width:0"><h2>${esc(cmCI(key)?.name || cmFallbackName(key))}</h2><div class="key">${esc(key)}</div></div>
    <button class="btn ghost sm" data-close aria-label="Close">${cmI('close')}</button></div><div style="height:10px"></div></div>${cmLoading()}`;
  el.querySelector('[data-close]').onclick = () => cmCloseInspector();
  try {
    const d = await cmData('cmdb_ci', key);
    if (CM.insp?.key !== key) return;
    CM.insp.data = d;
    cmInspDraw();
  } catch (e) {
    oops(e, 'CMDB inspector');
    if (CM.insp?.key === key) el.querySelector('.cm-loading').outerHTML = `<div class="cm-insp-body"><div class="cm-error">${esc(e.message)}</div></div>`;
  }
}
async function cmInspReload() {
  if (!CM.insp) return;
  const { key } = CM.insp;
  const d = await cmData('cmdb_ci', key);
  if (CM.insp?.key !== key) return;
  CM.insp.data = d; cmInspDraw();
}
function cmInspDraw() {
  CM.insp.metricsCleanup?.();
  CM.insp.metricsCleanup = null;
  const el = $('#cm-insp'), { key, tab, data: d } = CM.insp, n = d.node || {}, type = n.type || cmType(key);
  const h = cmHealth(n), up = d.upstream || [], down = d.downstream || [];
  const monitoring = d.health_checks || {};
  const pending = [...up, ...down].filter(e => e.state === 'proposed' || e.confidence !== 'verified').length;
  const counts = { relations: up.length + (d.downstream_total || 0), incidents: d.incident_total || 0, history: (d.history || []).length, discovery: (d.jobs || []).length };
  el.innerHTML = `<div class="cm-insp-head">
    <div class="top">${cmIco(type, true)}<div style="flex:1;min-width:0"><h2>${esc(d.details?.name || n.name || cmFallbackName(key))}</h2><div class="key">${esc(key)}</div></div>
      <button class="btn ghost sm" data-close aria-label="Close">${cmI('close')}</button></div>
    <div class="pills"><span class="cm-tag">${esc(cmT(type).label)}</span>${monitoring.monitoring_suspended ? cmState('ignored', 'Monitoring suspended') : h !== 'unchecked' ? cmState(h, CM_HEALTH_LABEL[h]) : ''}
      ${n.runtime_state ? cmState(n.runtime_state === 'running' ? 'running' : 'stopped', n.runtime_state) : ''}
      ${cmFresh(n.freshness)}${d.gaps?.length ? `<span class="cm-tag warn">${cmPlural(d.gaps.length, 'gap')}</span>` : ''}
      ${pending ? `<span class="cm-tag warn">${pending} to review</span>` : ''}${d.parked ? '<span class="cm-tag">Parked</span>' : ''}</div>
    ${d.retired ? `<div class="cm-retired" role="status"><span>Removed from the CMDB by ${esc(d.retired.by)} ${esc(ago(d.retired.retired_at))}${d.retired.reason ? ': ' + esc(d.retired.reason) : ''}</span><button class="btn sm" data-restore>Restore</button></div>` : ''}
    ${d.parked ? `<div class="cm-retired" role="status"><span>Parked by ${esc(d.parked.by || 'someone')} ${esc(ago(d.parked.parked_at))}${d.parked.reason ? ': ' + esc(d.parked.reason) : ''}. Switched off on purpose: agents do not investigate it and its health incidents are snoozed.</span>${LAB.me?.role === 'admin' ? '<button class="btn sm" data-park="0">Unpark</button>' : ''}</div>` : ''}
    <div class="cm-btns">
      <button class="btn sm" data-go="map">${cmI('map')} Map</button>
      <button class="btn sm" data-go="impact">${cmI('impact')} Blast radius</button>
      ${!d.retired && LAB.me?.role === 'admin' && 'monitoring_suspended' in monitoring ? `
        ${monitoring.monitoring_suspended_here ? '<button class="btn sm" data-monitoring="resume">Resume monitoring</button>'
          : monitoring.monitoring_suspended ? '' : '<button class="btn sm" data-monitoring="suspend">Suspend monitoring</button>'}
        <button class="btn sm ghost" data-archive>Remove from Index</button>` : ''}
      ${!d.retired && !d.parked && LAB.me?.role === 'admin' && /^(server|service|guest):/.test(key) ? '<button class="btn sm ghost" data-park="1" title="Switched off on purpose: agents leave it alone, health incidents are snoozed">Park</button>' : ''}

      ${cmEditable(key) ? `<button class="btn sm" data-tabgo="discovery">${cmI('bot')} Discover</button>` : ''}
    </div>
    <div class="cm-tabs" role="tablist">${CM_TABS.filter(([id]) => id !== 'graphs' || cmGraphHost(key)).map(([id, label]) => `<button role="tab" data-tab="${id}" aria-selected="${id === tab}">${label}${counts[id] ? `<span class="cnt">${num(counts[id])}</span>` : ''}</button>`).join('')}</div>
  </div><div class="cm-insp-body" id="cm-insp-body"></div>`;
  el.querySelector('[data-close]').onclick = () => cmCloseInspector();
  const rb = el.querySelector('[data-restore]');
  if (rb) rb.onclick = async () => { rb.disabled = true; try { await cmAct({ action: 'scout_restore', entity: key, by: LAB.me?.user }); toast('Restored; its connections return with the next topology refresh'); cmInspReload(); } catch (e) { toast(e.message, { err: true }); rb.disabled = false; } };
  const monitor = el.querySelector('[data-monitoring]');
  const archive = el.querySelector('[data-archive]');
  const park = el.querySelector('[data-park]');
  if (park) park.onclick = async () => {
    const on = park.dataset.park === '1';
    const reason = on ? prompt('Why is it parked? (e.g. "kept for later, onboot off")', '') : '';
    if (on && reason === null) return;
    park.disabled = true;
    try {
      await cmAct({ action: on ? 'cmdb_park' : 'cmdb_unpark', entity: key, reason, by: LAB.me?.user });
      toast(on ? 'Parked: agents leave it alone' : 'Active again');
      await cmInspReload();
    } catch (e) { toast(e.message, { err: true }); park.disabled = false; }
  };
  if (monitor) monitor.onclick = async () => {
    const resume = monitor.dataset.monitoring === 'resume';
    if (!resume && !confirm('Suspend monitoring for this item, its hosted items and their dedicated routes?')) return;
    monitor.disabled = true;
    try {
      await cmAct({ action: resume ? 'health_resume' : 'health_suspend', entity: key });
      toast(resume ? 'Monitoring resumed' : 'Monitoring suspended');
      await cmInspReload();
    } catch (e) { toast(e.message, { err: true }); monitor.disabled = false; }
  };
  if (archive) archive.onclick = async () => {
    if (!confirm('Remove this item from the Index and suspend its monitoring scope? You can restore it from Removed items.')) return;
    archive.disabled = true;
    try {
      await cmAct({ action: 'health_archive_item', entity: key, confirm_entity: key });
      toast('Removed from the Index');
      await cmInspReload();
    } catch (e) { toast(e.message, { err: true }); archive.disabled = false; }
  };
  el.querySelector('[data-go="map"]').onclick = () => cmGo('map', { focus: key, ci: key });
  el.querySelector('[data-go="impact"]').onclick = () => cmGo('impact', { root: key });
  el.querySelectorAll('[data-tabgo]').forEach(b => b.onclick = () => cmPatch({ tab: b.dataset.tabgo }, true));
  el.querySelectorAll('.cm-tabs [data-tab]').forEach(b => b.onclick = () => cmPatch({ tab: b.dataset.tab }, true));
  const body = $('#cm-insp-body');
  ({ overview: cmTabOverview, graphs: cmTabGraphs, relations: cmTabRelations, health: cmTabHealth, incidents: cmTabIncidents, history: cmTabHistory, discovery: cmTabDiscovery })[tab](body, d, key);
  if ((tab === 'overview' || tab === 'health')
      && (/^(service|server|guest|group:route):/.test(key) || d.health_checks?.checks?.length)) {
    body.firstElementChild.insertAdjacentHTML('afterend',
      '<section data-config-files hidden><div class="cm-config-head"><h3>Config files</h3></div><div class="cm-config-files" aria-live="polite"></div></section>');
    void cmLoadConfigFiles(body.querySelector('[data-config-files]'), key);
  }
}
function cmConfigCoverage() {
  const cached = CM.cache.configCoverage;
  if (cached && Date.now() - cached.at < 30000) return cached.request;
  const entry = { at: Date.now() };
  entry.request = api('/api/reporting/configs?view=coverage').then(data => data.items).catch(error => {
    if (CM.cache.configCoverage === entry) delete CM.cache.configCoverage;
    throw error;
  });
  CM.cache.configCoverage = entry;
  return entry.request;
}
async function cmLoadConfigFiles(section, entity) {
  if ((await LAB.meP)?.role !== 'admin' || !section.isConnected) return;
  section.hidden = false;
  const content = section.lastElementChild;
  content.textContent = 'Loading config files…';
  const params = new URLSearchParams({ entity, view: 'snapshots' });
  try {
    const [{ checks, discovered = [] }, coverage] = await Promise.all([
      api('/api/reporting/configs?' + params),
      entity.startsWith('server:') && SITE.metric_agents?.[entity] ? cmConfigCoverage().catch(() => ({})) : {},
    ]);
    const hasHosted = Object.entries(coverage).some(([key, host]) => host === entity && key !== entity);
    const hosted = hasHosted
      ? `<a href="${esc(cmHref('cis', { flag: 'config', config_host: entity }))}">Browse synced configs on this host</a>` : '';
    if (!checks.length && !discovered.length && !hosted) {
      content.textContent = 'No configuration files have been reported for this item.';
      return;
    }
    const manage = new URLSearchParams({ entity });
    if (checks.length) section.firstElementChild.insertAdjacentHTML('beforeend',
      `<a class="btn sm ghost" href="/reporting-configs.html?${esc(manage.toString())}">Manage reporting</a>`);
    const discoveredPaths = new Set(discovered.map(file => file.path));
    const selected = checks.map(check => ({
      ...check, files: check.files.filter(file => !discoveredPaths.has(file.path)),
    })).filter(check => check.files.length);
    if (!selected.length && !discovered.length && !hosted) {
      content.textContent = 'No configuration files selected for this item.';
      return;
    }
    const automatic = discovered.length ? `<div class="cm-config-check"><b>Discovered by Reporting Client</b>
      ${discovered.map(cmConfigFile).join('')}</div>` : '';
    content.innerHTML = hosted + automatic + selected.map(check => `<div class="cm-config-check">
      <div><b>${esc(check.name)}</b> <span class="cm-tag">${esc(check.kind)}</span></div>
      ${check.files.map(cmConfigFile).join('')}
    </div>`).join('');
  } catch (error) {
    content.textContent = 'Could not load config files. ' + error.message;
  }
}
function cmConfigFile({ path, snapshot }) {
  const fields = snapshot?.report.fields || [];
  const states = { missing: 'File missing', unavailable: 'File unavailable', unsupported: 'File could not be read' };
  const changedAt = snapshot?.changed_at * 1000;
  const changed = changedAt ? ' · changed ' + ago(changedAt) : '';
  const status = snapshot ? (states[snapshot.report.state] || 'Redacted snapshot') + changed : 'Waiting for first snapshot';
  const label = `<code>${esc(path)}</code> <span class="cm-muted">${esc(status)}</span>`;
  return fields.length
    ? `<details><summary>${label}</summary><pre class="cm-note">${esc(fields.map(([field, value]) => `${field} = ${value}`).join('\n'))}</pre></details>`
    : `<div>${label}</div>`;
}
function cmGapRows(gaps) {
  return gaps.map(g => `<div class="cm-rel"><div><b style="font-size:13px">${esc(g.reason)}</b><div class="cm-muted" style="font-size:12px">${esc(g.needed || '')}</div></div>
    <div class="meta"><span class="cm-tag">${esc(g.kind)}</span><span class="cm-tag">w${esc(g.weight)}</span></div>
    <div class="cm-btns" style="grid-column:1/-1"><button class="btn sm" data-gap-agent="${g.gap_id}">${cmI('bot')} Send to discovery agent</button>
      <button class="btn sm ghost" data-gap-resolve="${g.gap_id}">Mark fixed</button><button class="btn sm ghost" data-gap-dismiss="${g.gap_id}">Dismiss</button></div></div>`).join('');
}
function cmWireGaps(root, after) {
  root.querySelectorAll('[data-gap-agent]').forEach(b => b.onclick = async () => {
    b.disabled = true;
    try { const r = await cmAct({ action: 'cmdb_discover_gap', gap_id: b.dataset.gapAgent }); toast(`Discovery #${r.job_id} queued`); after?.(); }
    catch (e) { toast(e.message, { err: true }); b.disabled = false; }
  });
  root.querySelectorAll('[data-gap-dismiss], [data-gap-resolve]').forEach(b => b.onclick = async () => {
    const dismiss = !!b.dataset.gapDismiss;
    const note = await ask(dismiss ? 'Dismiss gap' : 'Mark gap fixed', dismiss ? 'The gap stays closed even if discovery reports it again.' : 'The gap re-opens if discovery reports it again.', 'Note (optional)', dismiss ? 'Dismiss' : 'Mark fixed');
    if (note === null) return;
    try { await cmAct({ action: dismiss ? 'cmdb_gap_dismiss' : 'cmdb_gap_resolve', gap_id: b.dataset.gapDismiss || b.dataset.gapResolve, notes: note }); toast(dismiss ? 'Gap dismissed' : 'Gap closed'); after?.(); }
    catch (e) { toast(e.message, { err: true }); }
  });
}
function cmTabOverview(body, d, key) {
  const n = d.node || {}, det = d.details || {}, dep = d.depends, type = n.type;
  const kv = [];
  if (n.address) kv.push([n.type === 'guest' ? 'Proxmox host address' : 'Address', `<span class="cm-mono">${esc(n.address)}</span>`]);
  if (n.aliases?.length) kv.push(['Aliases', n.aliases.map(a => `<span class="cm-tag">${esc(a)}</span>`).join(' ')]);
  if (type === 'guest') {
    kv.push(['Guest', `${esc((n.guest_kind || '').toUpperCase())} ${esc(n.vmid)} on ${esc(n.node || '?')}`]);
    kv.push(['State', `${esc(n.runtime_state || 'unknown')} <span class="cm-muted">· seen ${esc(ago(n.observed_at))}</span>`]);
    if (n.cluster) kv.push(['Cluster', cmCiLink(n.cluster)]);
  }
  if (type === 'service') {
    const host = (d.upstream || []).find(e => e.kind === 'runs_on');
    if (host) kv.push(['Runs on', cmCiLink(host.parent, host.other?.name)]);
  }
  if (det.port) kv.push(['Health check', `<span class="cm-mono">${esc(det.target)}:${esc(det.port)}</span> ${cmState(cmHealth(n), CM_HEALTH_LABEL[cmHealth(n)])}`]);
  kv.push(['Evidence', `${cmFresh(n.freshness)}`]);
  kv.push(['Relationships', `${num((d.upstream || []).length)} upstream · ${num(d.downstream_total || 0)} downstream`]);
  const obs = d.observations || [];
  body.innerHTML = `
    <section><dl class="cm-kv">${kv.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl></section>
    ${SITE.metric_agents?.[key] ? '<div data-asset-metrics></div>' : ''}
    <section><h3 style="display:flex;align-items:center">Notes<span style="flex:1"></span>${cmEditable(key) ? `<button class="btn sm ghost" id="cm-edit">${cmI('edit')} Edit</button>` : ''}</h3>
      <div id="cm-notes">${det.description || det.troubleshooting ? `${det.description ? `<div class="cm-note">${esc(det.description)}</div>` : ''}
        ${det.troubleshooting ? `<p class="cm-muted" style="margin:10px 0 4px;font-size:12px">Troubleshooting</p><div class="cm-note">${esc(det.troubleshooting)}</div>` : ''}`
        : `<p class="cm-muted" style="margin:0;font-size:13px">${cmEditable(key) ? 'No description yet. Add what it is, who owns it and how to troubleshoot it.' : 'Groups carry no notes; edit the member items instead.'}</p>`}</div></section>
    ${d.gaps?.length ? `<section><h3>Discovery gaps</h3><div class="cm-rel-group">${cmGapRows(d.gaps)}</div></section>` : ''}
    ${obs.length ? `<section><h3>Observed runtime</h3><div class="cm-rel-group">${obs.map(o => `<div class="cm-rel"><div><b style="font-size:13px">${esc(o.kind)} · ${esc(o.service)}</b>
      <div class="cm-muted cm-mono">${esc([o.metadata?.compose_project && 'compose ' + o.metadata.compose_project, o.metadata?.ports].filter(Boolean).join(' · ') || o.host)}</div></div>
      <div class="meta">${cmState(o.state === 'running' ? 'running' : o.state === 'failed' ? 'down' : 'stopped', o.state)}<span class="cm-muted" style="font-size:12px">${esc(ago(o.observed_at))}</span></div></div>`).join('')}</div></section>` : ''}
    <section id="cm-wiki-refs" hidden></section>
    ${dep ? cmDependsHTML(dep) : ''}`;
  const metrics = body.querySelector('[data-asset-metrics]');
  if (metrics) CM.insp.metricsCleanup = cmMountResourceMetrics(metrics, d, SITE.metric_agents[key]);
  cmWireGaps(body, cmInspReload);
  $('#cm-edit')?.addEventListener('click', () => cmEditForm($('#cm-notes'), key, det));
  cmData('wiki_ci', key).then(pages => {
    const el = body.querySelector('#cm-wiki-refs');
    if (!el?.isConnected || CM.insp.key !== key) return;
    el.innerHTML = `<h3 style="display:flex;align-items:center">Wiki<span style="flex:1"></span><a class="btn sm ghost" href="#/wiki?new=1&link=${encodeURIComponent(key)}">${cmI('expand')} New page</a></h3>`
      + (pages.length ? `<div class="cm-rel-group">${pages.map(p => `<a class="cm-rel" href="#/wiki?p=${encodeURIComponent(p.slug)}" style="text-decoration:none;color:inherit"><div><b style="font-size:13px">${esc(p.title)}</b></div><div class="meta"><span class="cm-muted" style="font-size:12px">${esc(ago(p.updated_at))}</span></div></a>`).join('')}</div>`
        : `<p class="cm-muted" style="margin:0;font-size:13px">No wiki page links here yet. Link one with <code>[[ci:${esc(key)}]]</code>.</p>`);
    const reviews = pages.flatMap(page => [
      ...(page.scout_queued_at ? [{page, at: page.scout_queued_at, label: 'Scout queued a Wiki page',
        run: page.scout_exec_id, agent: 'scout'}] : []),
      ...(page.due_at && page.due_at !== page.scout_queued_at ?
        [{page, at: page.due_at, label: 'Wiki review queued', detail: page.due_reason}] : []),
      ...(page.reviews || []).map(review => ({
        page, at: review.at,
        label: {ok: 'Wiki reviewed', updated: 'Wiki updated', flagged: 'Wiki flagged',
          stale: 'Wiki evidence changed during review', canceled: 'Wiki review canceled',
          expired: 'Wiki review expired', preview: 'Wiki preview recorded',
          locked: 'Wiki page locked', deferred: 'Wiki review deferred',
          error: 'Wiki review failed', unfinished: 'Wiki review unfinished'}[review.status] || 'Wiki review recorded',
        detail: review.note, run: review.id, agent: 'wiki', rev: review.rev,
      })),
    ]).sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
    if (reviews.length) el.insertAdjacentHTML('beforeend', `<h3>Agent activity</h3><ul>${reviews.map(event =>
      `<li><strong>${esc(event.label)}</strong> · <a href="#/wiki?p=${encodeURIComponent(event.page.slug)}">${esc(event.page.title)}</a>
      <time datetime="${esc(event.at)}">${esc(ago(event.at))}</time>
      ${event.run ? ` · <a href="/history.html#replay=${event.agent}:${encodeURIComponent(event.run)}">Replay</a>` : ''}
      ${event.rev ? ` · <a href="#/wiki?p=${encodeURIComponent(event.page.slug)}&rev=${encodeURIComponent(event.rev)}&compare=${encodeURIComponent(event.rev - 1)}">Revision ${esc(event.rev)} diff</a>` : ''}${event.detail ? `<p>${esc(event.detail)}</p>` : ''}</li>`).join('')}</ul>`);
    el.hidden = false;
  }).catch(() => {});
}
function cmDependsHTML(dep) {
  const wl = dep.workloads || [], running = wl.filter(w => w.state === 'running').length;
  return `<section><h3>Maintenance preview</h3>
    <p class="cm-muted" style="margin:0 0 8px;font-size:12.5px">What taking this down touches directly. Use Blast radius for the full transitive impact.</p>
    <dl class="cm-kv">
      <dt>Workloads</dt><dd>${wl.length ? `${num(running)} running of ${num(wl.length)}` : '—'}</dd>
      <dt>Checked endpoints</dt><dd>${(dep.endpoints || []).length ? dep.endpoints.map(e => `${cmCiLink(e.entity, e.name || cmFallbackName(e.entity))} ${e.health ? cmState(e.health) : ''}`).join(', ') : '—'}</dd>
      <dt>Recent incidents</dt><dd>${(dep.recent_incidents || []).length ? num(dep.recent_incidents.length) + ' in 30 days' : 'None in 30 days'}</dd>
      <dt>Alternatives</dt><dd>${(dep.alternatives || []).length ? dep.alternatives.map(a => `${cmCiLink(a.provider, a.label?.name)}${a.shares_proxmox_host ? ' <span class="cm-tag warn">same PVE host</span>' : ''}${a.shares_datastore ? ' <span class="cm-tag warn">same datastore</span>' : ''}`).join('<br>') : 'No failover recorded'}</dd>
    </dl></section>`;
}
function cmEditForm(host, key, det) {
  host.innerHTML = `<form class="cm-form" id="cm-edit-form">
    <label class="cm-field">Display name<input class="cm-input" name="name" maxlength="120" value="${esc(det.name || '')}"></label>
    <label class="cm-field">Description<textarea name="description" rows="3" maxlength="1500" placeholder="What this is, who uses it">${esc(det.description || '')}</textarea></label>
    <label class="cm-field">Troubleshooting<textarea name="troubleshooting" rows="4" maxlength="1500" placeholder="Where logs live, restart steps, known issues">${esc(det.troubleshooting || '')}</textarea></label>
    <div class="cm-btns"><button class="btn primary sm" type="submit">Save</button><button class="btn sm ghost" type="button" data-cancel>Cancel</button></div></form>`;
  const f = $('#cm-edit-form');
  f.querySelector('[data-cancel]').onclick = () => cmInspDraw();
  f.onsubmit = async e => {
    e.preventDefault();
    const b = f.querySelector('[type=submit]'); b.disabled = true;
    try { await cmAct({ action: 'cmdb_edit', entity: key, details: Object.fromEntries(new FormData(f)) }); toast('Saved'); await cmInspReload(); }
    catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
}
function cmRelRow(e, side) {
  const other = side === 'up' ? e.parent : e.child, o = e.other || {};
  const pending = e.state === 'proposed' || e.confidence !== 'verified';
  return `<div class="cm-rel">
    <div>${`<button class="cm-link" data-ci="${esc(other)}" style="display:block;color:var(--ink)">${cmNameHTML(o.type || cmType(other), o.name || cmFallbackName(other), o.subtitle)}</button>`}</div>
    <div class="meta">${cmConf(e)}<span title="Last seen ${esc(clock(e.last_seen))}">${cmFresh(e.freshness)}</span></div>
    <details><summary>${esc(e.source)} · first seen ${esc(clock(e.first_seen))} · last seen ${esc(ago(e.last_seen))}${e.requirement === 'optional' ? ' · optional' : ''}</summary>
      <pre>${esc(JSON.stringify(e.evidence || {}, null, 2))}</pre>
      <div class="cm-btns" style="margin-top:8px">${pending ? `<button class="btn sm ok" data-review="approve" data-c="${esc(e.child)}" data-p="${esc(e.parent)}" data-k="${esc(e.kind)}">${cmI('check')} Approve</button>
        <button class="btn sm" data-review="reject" data-c="${esc(e.child)}" data-p="${esc(e.parent)}" data-k="${esc(e.kind)}">Reject</button>`
        : `<button class="btn sm ghost" data-retire data-c="${esc(e.child)}" data-p="${esc(e.parent)}" data-k="${esc(e.kind)}">Retire relationship</button>`}</div>
    </details></div>`;
}
function cmRelGroups(edges, side) {
  const by = new Map();
  for (const e of edges) { if (!by.has(e.kind)) by.set(e.kind, []); by.get(e.kind).push(e); }
  return [...by].map(([kind, list]) => `<div class="cm-rel-group"><div class="cm-muted" style="font-size:12px;display:flex;gap:6px;align-items:center;padding:4px 10px"><i class="cm-dot" style="--c:var(${cmKind(kind).c})"></i>${esc(side === 'up' ? cmKind(kind).label : cmKind(kind).down)} · ${list.length}</div>${list.map(e => cmRelRow(e, side)).join('')}</div>`).join('');
}
function cmWireRel(root, after) {
  root.querySelectorAll('[data-review]').forEach(b => b.onclick = async () => {
    b.disabled = true;
    try { await cmAct({ action: 'cmdb_rel_review', decision: b.dataset.review, child: b.dataset.c, parent: b.dataset.p, kind: b.dataset.k }); toast(b.dataset.review === 'approve' ? 'Relationship approved' : 'Relationship rejected'); after?.(); }
    catch (e) { toast(e.message, { err: true }); b.disabled = false; }
  });
  root.querySelectorAll('[data-retire]').forEach(b => b.onclick = async () => {
    const note = await ask('Retire relationship', `${b.dataset.c}\n${cmKind(b.dataset.k).label}\n${b.dataset.p}\n\nIt moves to history and stops counting for blast radius. A refresh that still sees it will add it again.`, 'Why (optional)', 'Retire');
    if (note === null) return;
    try { await cmAct({ action: 'cmdb_rel_retire', child: b.dataset.c, parent: b.dataset.p, kind: b.dataset.k, notes: note || 'retired in CMDB' }); toast('Relationship retired'); after?.(); }
    catch (e) { toast(e.message, { err: true }); }
  });
}
function cmTabRelations(body, d, key) {
  const up = d.upstream || [], down = d.downstream || [];
  body.innerHTML = `
    <section><h3>Depends on (${num(up.length)})</h3>${up.length ? cmRelGroups(up, 'up') : '<p class="cm-muted" style="margin:0;font-size:13px">Nothing recorded upstream.</p>'}</section>
    <section><h3>Depended on by (${num(d.downstream_total || 0)})</h3>${down.length ? cmRelGroups(down, 'down') : '<p class="cm-muted" style="margin:0;font-size:13px">Nothing depends on this.</p>'}
      ${(d.downstream_total || 0) > down.length ? `<p class="cm-muted" style="font-size:12px">Showing ${num(down.length)}. Open the map for the rest.</p>` : ''}</section>
    <section><h3>Add relationship</h3>
      <form class="cm-form" id="cm-rel-form">
        <div class="row" style="grid-template-columns:1fr 1fr"><label class="cm-field">Direction<select name="dir" class="cm-input"><option value="up">This item depends on…</option><option value="down">…depends on this item</option></select></label>
        <label class="cm-field">Relationship<select name="kind" class="cm-input">${Object.entries(CM_KINDS).map(([k, v]) => `<option value="${k}" ${k === 'depends_on' ? 'selected' : ''}>${esc(v.label)}</option>`).join('')}</select></label></div>
        <label class="cm-field">Other item<input class="cm-input" name="other" list="cm-rel-opts" required placeholder="Type a name or address" autocomplete="off"><datalist id="cm-rel-opts"></datalist></label>
        <div class="row" style="grid-template-columns:1fr 1fr"><label class="cm-field">Requirement<select name="requirement" class="cm-input"><option value="required">Required</option><option value="optional">Optional (has failover)</option></select></label>
        <label class="cm-field">Confidence<select name="confidence" class="cm-input"><option value="verified">Verified</option><option value="probable">Probable</option></select></label></div>
        <label class="cm-field">Why<input class="cm-input" name="notes" maxlength="600" placeholder="e.g. app reads its config from this database"></label>
        <div><button class="btn primary sm" type="submit">Add relationship</button></div></form></section>
    ${(d.past || []).length ? `<section><details><summary class="cm-muted" style="cursor:pointer;font-size:12px">Past relationships (${d.past.length})</summary>
      ${d.past.map(e => `<div class="cm-rel"><div style="font-size:12.5px">${cmCiLink(e.child)} <span class="cm-muted">${esc(cmKind(e.kind).label.toLowerCase())}</span> ${cmCiLink(e.parent)}</div><div class="meta"><span class="cm-tag">${esc(e.state)}</span><span class="cm-muted" style="font-size:12px">${esc(ago(e.retired_at || e.last_seen))}</span></div></div>`).join('')}</details></section>` : ''}`;
  cmWireRel(body, cmInspReload);
  const f = $('#cm-rel-form'), other = f.elements.other, opts = $('#cm-rel-opts');
  let t;
  other.addEventListener('input', () => {
    clearTimeout(t);
    const q = other.value.trim(); if (q.length < 2 || /^(server|service|guest|group):/.test(q)) return;
    t = setTimeout(async () => {
      try { const r = await cmData('cmdb_search', q, false); opts.innerHTML = (r.results || []).map(x => `<option value="${esc(x.key)}">${esc(x.name)} · ${esc(cmT(x.type).label)}</option>`).join(''); } catch (e) {}
    }, 180);
  });
  f.onsubmit = async e => {
    e.preventDefault();
    const v = Object.fromEntries(new FormData(f)), o = v.other.trim();
    if (!/^(server|service|guest|group):\S+/.test(o)) { toast('Pick an item from the suggestions', { err: true }); return; }
    const b = f.querySelector('[type=submit]'); b.disabled = true;
    try {
      await cmAct({ action: 'cmdb_rel_add', child: v.dir === 'up' ? key : o, parent: v.dir === 'up' ? o : key, kind: v.kind,
        requirement: v.requirement, confidence: v.confidence, source: 'manual', notes: v.notes, evidence: { added_in: 'cmdb', note: v.notes } });
      toast('Relationship added'); await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
}
/* Send agent: a degraded/down item gets the Dispatcher (its open INC-H, or the item itself; lab_health_action 'health_dispatch') */
function cmSendBox(d, s) {
  if (LAB.me?.role !== 'admin' || d.retired || d.parked || d.health_ignore) return '';
  const x = d.health_checks?.dispatch, busy = x && ['queued', 'running'].includes(x.status);
  const run = x?.exec_id ? `/agent.html?slug=dispatcher#run${x.exec_id}` : '';
  if (busy) return `<div class="cm-ign cm-send"><p><b>Dispatcher ${x.status === 'queued' ? 'queued' : 'working on this'}</b> since ${esc(ago(x.at))}.
      ${x.status === 'queued' ? 'It starts when an investigation slot opens.' : 'Repairs follow your approval settings.'}</p>${run ? `<div class="cm-btns"><a class="btn sm" href="${esc(run)}">Watch the run</a></div>` : ''}</div>`;
  if (s === 'up' && d.health_checks?.can_verify && d.health_checks.checks.some(c => c.enabled)) {
    return `<form class="cm-ign cm-send" id="cm-send"><div class="cm-btns"><button class="btn sm" type="submit"
      name="verification_only" value="true">Verify health</button></div></form>`;
  }
  if (!['degraded', 'down'].includes(s)) return '';
  const last = x?.finished_at && Date.now() - Date.parse(x.finished_at) < 7 * 864e5
    ? `<p class="cm-muted" style="font-size:12.5px">Last agent ${esc(ago(x.finished_at))}: ${esc(x.fix_status || x.status)}${x.summary ? ' · ' + esc(x.summary.slice(0, 220)) : ''}${run ? ` <a href="${esc(run)}">run</a>` : ''}</p>` : '';
  return `<form class="cm-ign cm-send" id="cm-send"><p>Send the Dispatcher to diagnose the outage and prepare a repair under your approval settings.</p>${last}
    <label class="cm-field">Instructions (optional)<input class="cm-input" name="instructions" maxlength="600" placeholder="e.g. check only, change nothing"></label>
    <div class="cm-btns"><button class="btn primary sm" type="submit">Send agent</button></div></form>`;
}
async function cmSendAgent(entity, instructions, verificationOnly = false) {
  const r = await cmAct({ action: 'health_dispatch', entity, instructions: instructions.trim(),
    verification_only: verificationOnly });
  toast((r.ticket ? r.ticket + ': ' : '') + (r.run === 'queued' ? `Queued as #${r.position || '?'} - waiting for an investigation slot` : 'Dispatcher sent - follow the run in Agents'));
}
/* mutes and ignores end by themselves (30 days unless chosen otherwise) and need a reason, so none is forgotten */
const CM_MUTE_DAYS = '<option value="1">1 day</option><option value="7">7 days</option><option value="30" selected>30 days</option><option value="90">90 days</option><option value="0">until I undo it</option>';
/* ignore a health check: for services you only start now and then (lab_cmdb_health_ignore) */
function cmIgnoreBox(d) {
  const i = d.health_ignore;
  if (i) return `<form class="cm-ign" id="cm-ign"><p><b>Ignored</b> ${i.until ? 'until ' + esc(clock(i.until)) : 'until you watch it again'}${i.reason ? ': ' + esc(i.reason) : ''}.
      It is still checked, but never counted or listed as down.</p><div class="cm-btns"><button class="btn sm" type="submit">Watch again</button></div></form>`;
  return `<form class="cm-ign" id="cm-ign"><p>Only start this now and then? Ignore it: checks keep running, but it is never counted or listed as down.</p>
    <div class="row"><label class="cm-field">For<select class="cm-input" name="days">${CM_MUTE_DAYS}</select></label>
    <label class="cm-field">Reason<input class="cm-input" name="reason" maxlength="300" required placeholder="only started a few times a year"></label></div>
    <div class="cm-btns"><button class="btn sm" type="submit">Ignore health</button></div></form>`;
}
/* typed checks from health/checks (sql/health.sql lab_health_view('health_ci')) */
function cmTypedChecks(hc) {
  const checks = hc?.checks || [], inc = hc?.incidents || [];
  if (!checks.length) return '';
  const bar = c => (c.hourly || []).slice(-48).map(b => `<i title="${esc(clock(b.hour))}: ${b.up + b.degraded + b.asleep}/${b.n} ok${b.avg_ms != null ? ' · ' + b.avg_ms + ' ms' : ''}" style="--c:var(${b.down ? '--critical' : b.error ? '--warning' : b.degraded ? '--warning' : '--good'})"></i>`).join('');
  return `<section><h3>Checks <span class="cm-muted" style="font-weight:400">defined in health/checks/${esc(checks[0].file || '')}</span></h3>
    <table class="cm-table cm-hchk"><thead><tr><th>Check</th><th>Status</th><th class="hide-sm">Uptime 24h / 7d</th><th class="hide-sm">Last 48 h</th></tr></thead><tbody>
    ${checks.map(c => `<tr><td><b>${esc(c.name)}</b> <span class="cm-tag">${esc(c.kind)}</span>${c.enabled ? '' : ' <span class="cm-tag">off</span>'}${c.edited ? ` <span class="cm-tag" title="Edited in the app ${esc(ago(c.edited))}; differs from ${esc(c.file || 'its file')} until tools/health.py edits --write">edited</span>` : ''}<div class="cm-mono cm-muted" style="font-size:12px">${esc(c.target || '')}</div><div class="cm-muted" style="font-size:12px">${esc(c.note || '')}</div></td>
      <td>${cmState(c.status || 'unchecked', c.muted ? 'Muted' : CM_HEALTH_LABEL[c.status] || 'Pending')}${c.muted ? `<div class="cm-muted" style="font-size:12px">Real result: ${esc(CM_HEALTH_LABEL[c.real_status] || c.real_status || 'pending')} · muted ${esc(ago(c.muted.at))}${c.muted.by ? ' by ' + esc(c.muted.by) : ''}${c.muted.until ? ' until ' + esc(clock(c.muted.until)) : ''}${c.muted.reason ? ': ' + esc(c.muted.reason) : ''}</div>` : ''}${c.summary ? `<div style="font-size:13px">${esc(c.summary.charAt(0).toUpperCase() + c.summary.slice(1))}</div><div class="cm-mono cm-muted" style="font-size:11px">${esc(c.detail || '')}</div>` : `<div class="cm-mono" style="font-size:12px">${esc(c.detail || '')}</div>`}<div class="cm-muted" style="font-size:12px">${c.checked_at ? esc(ago(c.checked_at)) + (c.latency_ms != null ? ' · ' + c.latency_ms + ' ms' : '') : 'awaiting first run'} · every ${Math.round(c.interval / 60)} min, alerts after ${c.fails_to_alert}</div>
        <button class="btn sm ghost" type="button" data-hed="${esc(c.id)}">Edit</button>${c.edited ? `<button class="btn sm ghost" type="button" data-hrv="${esc(c.id)}" title="Drop the app edit and run the version in ${esc(c.file || 'its file')} again">Revert to file</button>` : ''}
        <button class="btn sm ghost" type="button" data-hmute="${esc(c.id)}" title="${c.muted ? 'Count this check again' : 'Keep running this check and showing its result, but never count it toward the item\'s status or open an incident'}">${c.muted ? 'Unmute' : 'Mute'}</button>
        ${c.muted ? '' : `<form class="cm-mute" data-hmf="${esc(c.id)}" hidden><div class="row"><label class="cm-field">For<select class="cm-input" name="days">${CM_MUTE_DAYS}</select></label>
          <label class="cm-field">Reason<input class="cm-input" name="reason" maxlength="300" required placeholder="why this result can be ignored"></label></div>
          <div class="cm-btns"><button class="btn sm" type="submit">Mute</button><button class="btn sm ghost" type="button" data-hmc>Cancel</button></div></form>`}
        <button class="btn sm ghost" type="button" data-hrm="${esc(c.id)}" title="The service no longer exists: stop checking it. Later syncs leave it out until it is deleted from ${esc(c.file || 'its file')}.">Remove</button></td>
      <td class="hide-sm num">${c.uptime_24h ?? '—'}% / ${c.uptime_7d ?? '—'}%</td><td class="hide-sm"><span class="cm-hbar">${bar(c)}</span></td></tr>`).join('')}</tbody></table></section>
    ${inc.length ? `<section><h3>Incidents</h3><div class="cm-timeline">${inc.map(i => `<div><i style="--c:var(${i.resolved_at ? '--good' : '--critical'})"></i><div><div class="t">${esc(clock(i.opened_at))} · ${incLink(i.ticket)}${i.resolved_at ? ' · ' + esc(i.resolution || 'resolved') + ' ' + esc(ago(i.resolved_at)) : ' · open'}</div><div class="d">${esc(i.check_name)}: ${esc(i.last_detail)}</div></div></div>`).join('')}</div></section>` : ''}`;
}
/* Health check editor: one input per field, from /health-fields.json (tools/health_fields.py <- health_engine + README) */
let CM_HFIELDS;
function cmHealthFields() {
  return CM_HFIELDS ||= fetch('/health-fields.json', { credentials: 'same-origin' }).then(r => {
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }).catch(e => { CM_HFIELDS = null; throw e; });
}
function cmFieldTypes(c, F) { return { ...F.common, ...(F.kinds[c.kind] || {}) }; }
function cmFieldHelp(name, c, F) { return F.help[c.kind]?.[name] || F.help.common?.[name] || null; }
function cmFieldRow(name, type, value, c, F) {
  const h = cmFieldHelp(name, c, F);
  const req = (F.required[c.kind] || []).includes(name) || F.required._common.includes(name);
  const labels = {
    note: 'What this check verifies', interval: 'Check interval (seconds)', fails_to_alert: 'Failures before alert',
    expect_status: 'Expected HTTP status codes', keyword: 'Required text', not_keyword: 'Forbidden text',
    json: 'JSON response condition', max_ms: 'Slow response limit (ms)', timeout: 'Timeout (seconds)',
    warn_pct: 'Warning threshold (%)', crit_pct: 'Critical threshold (%)',
    warn_days: 'Warning before expiry (days)', crit_days: 'Critical before expiry (days)',
    max_age_hours: 'Maximum age (hours)', max_unverified_hours: 'Maximum time without verification (hours)',
    max_security_days: 'Maximum age of pending security updates (days)', max_reboot_days: 'Maximum time a reboot may be pending (days)',
    stale_hours: 'Maximum sample age (hours)', require_healthy: 'Require a healthy container', except: 'Ignored failures',
  };
  const label = labels[name] || name.replaceAll('_', ' ');
  const fallback = h?.[0] ? `Default ${h[0]}` : 'Optional';
  const tip = h?.[1] || '';
  const attrs = `class="cm-input" data-f="${esc(name)}" data-t="${esc(type)}"`;
  let input;
  if (type === 'bool') input = `<select ${attrs}><option value="">${esc(fallback)}</option>
    <option value="true"${value === true ? ' selected' : ''}>Yes</option><option value="false"${value === false ? ' selected' : ''}>No</option></select>`;
  else if (['list', 'table', 'raw'].includes(type)) {
    const example = type === 'list' ? '[…]' : type === 'table' ? '{…}' : '';
    input = `<textarea ${attrs} rows="2" placeholder="${esc(h?.[0] || example)}">${esc(value === undefined ? '' : JSON.stringify(value))}</textarea>`;
  } else if (name === 'note') input = `<textarea ${attrs} rows="2" required>${esc(value ?? '')}</textarea>`;
  else input = `<input ${attrs} type="${type === 'number' ? 'number' : 'text'}" value="${esc(value ?? '')}"
    placeholder="${esc(req ? 'Required' : fallback)}"${name === 'interval' ? ' step="60" min="60"' : ''}${req ? ' required' : ''}>`;
  return `<label class="cm-hfield"${name === 'note' ? ' data-row="note"' : ''}><span>${esc(label)}${req ? ' *' : ''}</span>${input}
    <span class="cm-muted cm-hhelp">${esc([!req && h?.[0] && fallback, tip,
      ['list', 'table', 'raw'].includes(type) && 'Use JSON.'].filter(Boolean).join(' · '))}</span></label>`;
}
function cmCheckForm(c, F) {
  const types = cmFieldTypes(c, F), spec = c.spec || {};
  const req = [...F.required._common, ...(F.required[c.kind] || [])];
  const shown = [...new Set([...req, ...Object.keys(spec).filter(k => !F.fixed.includes(k))])];
  const optional = Object.keys(types).filter(k => !shown.includes(k));
  const fields = keys => keys.map(k => cmFieldRow(k, types[k] || 'raw', spec[k], c, F)).join('');
  return `<form class="cm-form cm-hform"><p class="cm-muted" style="margin:0 0 6px;font-size:12px"><b>${esc(c.kind)}</b> check <b>${esc(c.name)}</b> on ${esc(c.entity)}.
      Changes take effect when saved. Blank optional fields use their defaults.</p>
    ${c.name === 'resource-thresholds' ? '<section><h4>Resource alert limits</h4><div data-resource-policy>Loading active rules…</div><p>Mute one firing alert with its Mute button in the check row. Edit trigger, clear or probe-wide mute values in <code>site/health/resource-policy.toml</code> and run <code>tools/deploy.sh metrics</code>. This form controls how often Syndex checks the resulting alerts.</p></section>' : ''}
    <div class="cm-hfields">${fields(shown)}</div>
    ${optional.length ? `<details><summary>More check settings</summary><div class="cm-hfields">${fields(optional)}</div></details>` : ''}
    <div class="cm-btns"><span style="flex:1"></span><button class="btn primary sm" type="submit">Save check</button><button class="btn sm ghost" type="button" data-cancel>Cancel</button></div></form>`;
}
async function cmLoadResourcePolicy(box, agent) {
  const units = name => name.endsWith('Temperature') ? ' °C' : '%';
  const title = name => name.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/Cpu/g, 'CPU');
  try {
    const { policy } = await api('/api/metrics?metric=policy&agent=' + encodeURIComponent(agent || ''));
    box.innerHTML = policy.length ? `<table class="cm-table"><thead><tr><th>Alert</th><th>Applies to</th><th>Trigger</th><th>Clear</th><th>Sustain</th></tr></thead><tbody>
      ${policy.map(({ name, duration, entries }) => entries.map(({ match, trigger, clear, mute, condition }) => {
        const scope = Object.entries(match).filter(([key]) => key !== 'agent').map(([key, value]) => `${key} ${value}`).join(', ');
        return `<tr><td>${esc(title(name))}</td><td>${esc(scope || (match.agent ? 'This probe' : 'Default'))}</td>
          <td>${esc(mute ? 'Muted' : condition || '≥ ' + trigger + units(name))}</td>
          <td>${esc(mute || condition ? '—' : (clear === trigger ? '< ' : '≤ ') + clear + units(name))}</td>
          <td>${esc(mute ? '—' : duration / 60 + ' min')}</td></tr>`;
      }).join('')).join('')}</tbody></table>` : 'No policy details are available from the active rules.';
  } catch {
    box.textContent = 'Could not load active resource limits.';
  }
}
/* Firing resource alerts with a Mute button per series (hub data/resource_mutes.json), and the muted ones */
async function cmLoadResourceAlerts(box, agent) {
  const val = r => r.value != null ? ` (${r.value}${r.alert.endsWith('Temperature') ? ' °C' : '%'})` : '';
  let data;
  try { data = await api('/api/metrics?metric=alerts&agent=' + encodeURIComponent(agent)); }
  catch { box.innerHTML = '<span class="cm-muted">Could not load the firing alerts.</span>'; return; }
  const firing = data.alerts.filter(r => !r.mute), mutes = data.mutes || [];
  if (!firing.length && !mutes.length) { box.remove(); return; }
  box.innerHTML = `${firing.map((r, i) => `<div><span>${esc(r.name)}${esc(val(r))}</span>
      <button class="btn sm ghost" type="button" data-mute="${i}" title="Stop alerting on this one series only. Other ${esc(r.alert)} alerts on ${esc(agent)} keep working.">Mute</button></div>`).join('')}
    ${mutes.length ? `<div class="cm-muted">Muted here:</div>${mutes.map((m, i) => `<div><span class="cm-muted" title="${esc([m.by && 'by ' + m.by, m.at && ago(m.at), m.note].filter(Boolean).join(' · '))}">${esc(m.name)}${m.note ? ' · ' + esc(m.note) : ''}</span>
      <button class="btn sm ghost" type="button" data-unmute="${i}">Unmute</button></div>`).join('')}` : ''}`;
  const send = async (b, body, msg) => {
    b.disabled = true;
    try { await api('/api/metrics/mute', { agent, ...body }); toast(msg); await cmLoadResourceAlerts(box, agent); }
    catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
  box.querySelectorAll('[data-mute]').forEach(b => b.onclick = () => {
    const r = firing[b.dataset.mute];
    send(b, { op: 'mute', alert: r.alert, labels: r.labels }, `Muted ${r.name}; the check clears on its next run`);
  });
  box.querySelectorAll('[data-unmute]').forEach(b => b.onclick = () => {
    const m = mutes[b.dataset.unmute];
    send(b, { op: 'unmute', alert: m.alert, labels: m.labels }, `Unmuted ${m.name}`);
  });
}
function cmCheckFormRead(f, c, F) {
  const spec = {}, req = [...F.required._common, ...(F.required[c.kind] || [])];
  f.querySelectorAll('[data-f]').forEach(el => {
    const name = el.dataset.f, t = el.dataset.t, v = el.value.trim();
    if (v === '') return;
    if (t === 'number') {
      const n = Number(v);
      if (!Number.isInteger(n)) throw new Error(`${name} needs a whole number.`);
      spec[name] = n;
    } else if (t === 'bool') spec[name] = v === 'true';
    else if (['list', 'table', 'raw'].includes(t)) {
      let parsed;
      try { parsed = JSON.parse(v); } catch { throw new Error(`${name} needs valid JSON.`); }
      if (t === 'list' && !Array.isArray(parsed)) throw new Error(`${name} needs a JSON array.`);
      if (t === 'table' && (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))) {
        throw new Error(`${name} needs a JSON object.`);
      }
      spec[name] = parsed;
    } else spec[name] = v;
  });
  const missing = req.filter(k => !(k in spec));
  if (missing.length) throw new Error('Required: ' + missing.join(', '));
  return spec;
}
function cmTabHealth(body, d, key) {
  const det = d.details || {}, h = d.health, s = cmHealth({ ...d.node, health: h || d.node?.health });
  const paused = d.health_checks?.monitoring_suspended;
  const hist = (d.history || []).filter(x => x.kind === 'health');
  const typed = (d.health_checks?.checks || []).length;
  if (typed) {
    body.innerHTML = `<section><h3>Current state</h3><dl class="cm-kv"><dt>Status</dt><dd>${paused ? cmState('ignored', 'Monitoring suspended') : cmState(s, CM_HEALTH_LABEL[s])}</dd>
      ${!paused && h?.detail ? `<dt>Worst check</dt><dd>${esc(h.detail)}</dd>` : ''}</dl>${paused ? '' : cmSendBox(d, s) + cmIgnoreBox(d)}</section>${cmTypedChecks(d.health_checks)}
      ${hist.length ? `<section><h3>State changes</h3><div class="cm-timeline">${hist.map(x => `<div><i style="--c:var(${x.evidence?.status === 'down' ? '--critical' : ['asleep', 'ignored', 'watched again'].includes(x.evidence?.status) ? '--neutral' : x.evidence?.status === 'up' ? '--good' : '--warning'})"></i><div><div class="t">${esc(clock(x.at))}</div><div class="d">${esc(x.evidence?.status || '')}${x.evidence?.check ? ' (' + esc(x.evidence.check) + ')' : ''}</div></div></div>`).join('')}</div></section>` : ''}`;
  } else
  body.innerHTML = `<section><h3>Current state</h3>${det.port ? `<dl class="cm-kv"><dt>Status</dt><dd>${paused ? cmState('ignored', 'Monitoring suspended') : cmState(s, CM_HEALTH_LABEL[s])}</dd>
      <dt>Endpoint</dt><dd class="cm-mono">${esc(det.target)}:${esc(det.port)} (TCP)</dd><dt>Checked</dt><dd>${esc(h ? ago(h.checked_at) : 'awaiting first check')}</dd>
      ${h?.detail ? `<dt>Detail</dt><dd>${esc(h.detail)}</dd>` : ''}</dl>${paused ? '' : cmSendBox(d, s) + cmIgnoreBox(d)}` : '<p class="cm-muted" style="margin:0;font-size:13px">No health check. Add a TCP port and the health worker checks it every 2 minutes.</p>'}</section>
    ${cmEditable(key) ? `<section><h3>Check configuration</h3><form class="cm-form" id="cm-hc"><div class="row">
      <label class="cm-field">Address<input class="cm-input" name="target" value="${esc(det.target || d.node?.address || '')}" placeholder="192.0.2.x"></label>
      <label class="cm-field">TCP port<input class="cm-input" name="port" type="number" min="1" max="65535" value="${esc(det.port ?? '')}"></label></div>
      <div class="cm-btns"><button class="btn primary sm" type="submit">Save check</button>${det.port ? '<button class="btn sm ghost" type="button" data-remove>Remove check</button>' : ''}</div></form></section>` : ''}
    ${hist.length ? `<section><h3>State changes</h3><div class="cm-timeline">${hist.map(x => `<div><i style="--c:var(${x.evidence?.status === 'down' ? '--critical' : ['asleep', 'ignored', 'watched again'].includes(x.evidence?.status) ? '--neutral' : '--good'})"></i><div><div class="t">${esc(clock(x.at))}</div><div class="d">${esc(x.evidence?.status || '')}</div></div></div>`).join('')}</div></section>` : ''}`;
  if (SITE.metric_agents?.[key]) {
    body.querySelector('section').insertAdjacentHTML('beforeend', '<div class="cm-btns"><button class="btn sm" type="button" data-resource-charts>View resource graphs</button></div>');
    body.querySelector('[data-resource-charts]').onclick = () => cmPatch({ tab: 'graphs' }, true);
  }
  const host = d.node?.guest_kind === 'lxc'
    ? (d.upstream || []).find(r => r.kind === 'hosted_on' && r.state === 'current')
    : null;
  if (host) {
    const agent = SITE.metric_agents?.[host.parent];
    const section = body.querySelector('section');
    section.insertAdjacentHTML('beforeend', `<p>Hardware host ${cmCiLink(host.parent, host.other?.name || host.parent)}. <span data-hardware-coverage></span></p>`);
    const status = section.querySelector('[data-hardware-coverage]');
    if (!agent) status.textContent = 'Host resource probe is missing.';
    else api('/api/metrics?metric=hardware-coverage&agent=' + encodeURIComponent(agent)).then(coverage => {
      const missing = [['temperature', 'temperature'], ['smart', 'SMART']].filter(([key]) => !coverage[key]).map(([, label]) => label);
      status.textContent = missing.length ? 'Missing hardware samples for ' + missing.join(' and ') + '.' : 'Temperature and SMART samples available.';
    }).catch(() => { status.textContent = 'Hardware coverage could not be verified.'; });
  }
  const hchecks = Object.fromEntries((d.health_checks?.checks || []).map(c => [c.id, c]));
  const magent = SITE.metric_agents?.[key];
  if (magent) (d.health_checks?.checks || []).filter(c => c.name === 'resource-thresholds').forEach(c => {
    const td = body.querySelector(`[data-hed="${CSS.escape(c.id)}"]`)?.closest('td');
    if (!td) return;
    td.insertAdjacentHTML('beforeend', '<div class="cm-rmute" data-resource-alerts></div>');
    void cmLoadResourceAlerts(td.lastElementChild, magent);
  });
  body.querySelectorAll('[data-hed]').forEach(b => b.onclick = async () => {
    const c = hchecks[b.dataset.hed], row = b.closest('tr');
    if (!c || row.nextElementSibling?.classList.contains('cm-hedit')) return;
    let F;
    try { F = await cmHealthFields(); } catch (err) { toast('Could not load the check fields: ' + err.message, { err: true }); return; }
    row.insertAdjacentHTML('afterend', `<tr class="cm-hedit"><td colspan="4">${cmCheckForm(c, F)}</td></tr>`);
    const tr = row.nextElementSibling, f = tr.querySelector('form');
    const policy = f.querySelector('[data-resource-policy]');
    if (policy) void cmLoadResourcePolicy(policy, SITE.metric_agents?.[key]);
    tr.querySelector('[data-cancel]').onclick = () => tr.remove();
    f.onsubmit = async e => {
      e.preventDefault(); const sb = e.submitter;
      let spec;
      try { spec = cmCheckFormRead(f, c, F); } catch (err) { toast(err.message, { err: true }); return; }
      sb.disabled = true;
      try {
        const r = await cmAct({ action: 'health_edit', id: c.id, spec });
        toast(r.changed ? `Saved - runs within ${Math.round((spec.interval || 120) / 60)} min. Copy it into ${r.file || 'its file'} with tools/health.py edits --write` : 'No change');
        await cmInspReload();
      } catch (err) { toast(err.message, { err: true }); sb.disabled = false; }
    };
  });
  body.querySelectorAll('[data-hmute]').forEach(b => b.onclick = async () => {
    const c = hchecks[b.dataset.hmute];
    if (!c) return;
    if (!c.muted) {   // ask for how long and why first
      const mf = [...body.querySelectorAll('[data-hmf]')].find(x => x.dataset.hmf === c.id);
      if (mf) { mf.hidden = false; mf.elements.reason.focus(); }
      return;
    }
    b.disabled = true;
    try {
      await cmAct({ action: 'health_unmute', id: c.id });
      toast(`Unmuted ${c.name}; it counts again from its next result`);
      await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  });
  body.querySelectorAll('[data-hmf]').forEach(mf => {
    mf.querySelector('[data-hmc]').onclick = () => { mf.hidden = true; };
    mf.onsubmit = async e => {
      e.preventDefault(); const sb = e.submitter, c = hchecks[mf.dataset.hmf];
      if (!c) return;
      sb.disabled = true;
      try {
        const days = mf.elements.days.value;
        await cmAct({ action: 'health_mute', id: c.id, days, reason: mf.elements.reason.value.trim(), by: LAB.me?.user });
        toast(`Muted ${c.name} ${days === '0' ? 'until you unmute it' : 'for ' + days + (days === '1' ? ' day' : ' days')}: it keeps running, but no longer counts or alerts`);
        await cmInspReload();
      } catch (err) { toast(err.message, { err: true }); sb.disabled = false; }
    };
  });
  body.querySelectorAll('[data-hrv]').forEach(b => b.onclick = async () => {
    b.disabled = true;
    try { await cmAct({ action: 'health_revert', id: b.dataset.hrv }); toast('Back to the file version'); await cmInspReload(); }
    catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  });
  body.querySelectorAll('[data-hrm]').forEach(b => b.onclick = async () => {
    if (!b.dataset.armed) { b.dataset.armed = 1; b.textContent = 'Click again to remove'; b.classList.add('danger'); return; }
    b.disabled = true;
    try {
      const r = await cmAct({ action: 'health_remove', id: b.dataset.hrm });
      toast(`Removed ${r.removed}` + (r.file ? ` - delete it from ${r.file} too` : ''));
      await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  });
  const sb = $('#cm-send');
  if (sb) sb.onsubmit = async e => {
    e.preventDefault(); const b = e.submitter; b.disabled = true;
    try {
      await cmSendAgent(key, sb.elements.instructions?.value || "", !!sb.elements.verification_only);
      await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
  const ig = $('#cm-ign');
  if (ig) ig.onsubmit = async e => {
    e.preventDefault(); const b = e.submitter; b.disabled = true;
    const on = !d.health_ignore;
    try {
      await cmAct(on ? { action: 'cmdb_health_ignore', entity: key, days: ig.elements.days.value, reason: ig.elements.reason.value.trim(), by: LAB.me?.user }
                     : { action: 'cmdb_health_unignore', entity: key });
      toast(on ? 'Ignored: it is still checked, but never counted as down' : 'Watching again; the next check runs within 2 minutes');
      await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
  const f = $('#cm-hc');
  if (!f) return;
  const save = async details => {
    try { await cmAct({ action: 'cmdb_edit', entity: key, details }); toast('Health check saved'); await cmInspReload(); }
    catch (e) { toast(e.message, { err: true }); }
  };
  f.onsubmit = e => { e.preventDefault(); save({ target: f.elements.target.value.trim(), port: f.elements.port.value.trim() }); };
  f.querySelector('[data-remove]')?.addEventListener('click', () => save({ target: '', port: '' }));
}
const cmSevTag = s => `<span class="cm-tag ${['critical', 'high'].includes(s) ? 'bad' : s === 'medium' ? 'warn' : ''}">${esc(s || 'unrated')}</span>`;
function cmTabIncidents(body, d, key) {
  const rows = d.incidents || [];
  body.innerHTML = `<section>${rows.length ? `<div class="cm-rel-group">${rows.map(i => `<div class="cm-rel"><div>${incLink(i.ticket)} <b style="font-size:13px">${esc(i.title)}</b>
      <div class="cm-muted" style="font-size:12px">${esc(i.status?.replaceAll('_', ' '))} · ${esc(ago(i.updated_at))}${i.service ? ' · ' + esc(i.service) : ''}</div></div>
      <div class="meta">${cmSevTag(i.severity)}</div>
      <div class="cm-btns" style="grid-column:1/-1"><a class="btn sm ghost" href="${esc(cmHref('impact', { root: key, at: i.opened_at || i.updated_at, ticket: i.ticket }))}">${cmI('impact')} Blast at that time</a>
        <a class="btn sm ghost" href="${esc(cmHref('incidents', { around: i.ticket }))}">Nearby incidents</a></div></div>`).join('')}</div>
      ${d.incident_total > rows.length ? `<p><a href="${esc(cmHref('incidents', { server: d.node?.address || cmAddr(key) }))}">All ${num(d.incident_total)} incidents</a></p>` : ''}`
    : '<p class="cm-muted" style="margin:0;font-size:13px">No incidents recorded for this item.</p>'}</section>`;
}
function cmDescribe(x) {
  const ev = x.evidence || {};
  if (x.kind === 'edit') return 'Details edited' + (Object.keys(ev).length ? ': ' + Object.keys(ev).join(', ') : '');
  if (x.kind === 'health') return 'Health changed to ' + (ev.status || '?');
  if (x.kind === 'health_check') return 'Health check ' + (ev.check || '?') + ' (' + (ev.kind || '?') + ') ' + (ev.change || 'changed');
  if (x.kind === 'gap') return `Gap ${ev.change || ''}: ${ev.reason || ''}${ev.note ? ' — ' + ev.note : ''}`;
  if (x.kind === 'discovery') return ev.note || (x.count != null ? `${x.count} observations from ${ev.target || '?'}` : 'Discovery ran');
  if (x.kind === 'relation') {
    if (ev.child) return `${ev.change}: ${cmFallbackName(ev.child)} ${cmKind(ev.relation).label.toLowerCase()} this`;
    if (ev.from) return `Moved ${ev.kind ? cmKind(ev.kind).label.toLowerCase() + ' ' : ''}${cmFallbackName(ev.from)} → ${cmFallbackName(ev.to)}`;
    return `${ev.change || 'changed'}: ${cmKind(ev.kind).label.toLowerCase()} ${cmFallbackName(ev.parent || '')}${ev.source ? ' (' + ev.source + ')' : ''}`;
  }
  return x.kind;
}
const CM_HCOL = { edit: '--s1', health: '--good', health_check: '--s5', discovery: '--s7', relation: '--s3', gap: '--warning' };
const cmActor = a => a ? `<span class="cm-tag">${esc(a)}</span>` : '';
function cmTabHistory(body, d) {
  const h = d.history || [];
  body.innerHTML = h.length ? `<div class="cm-timeline">${h.map(x => `<div><i style="--c:var(${CM_HCOL[x.kind] || '--neutral'})"></i><div>
    <div class="t">${esc(clock(x.at))} · ${esc(x.kind)} ${cmActor(x.actor)}</div><div class="d">${esc(cmDescribe(x))}</div></div></div>`).join('')}</div>`
    : '<p class="cm-muted" style="font-size:13px">No changes recorded yet.</p>';
}
const CM_JOB = { queued: 'warn', running: 'warn', done: 'good', failed: 'bad' };
function cmTabDiscovery(body, d, key) {
  const jobs = d.jobs || [], n = d.node || {}, t = n.type;
  body.innerHTML = `${cmEditable(key) ? `<section><h3>Ask the discovery agent</h3>
    <p class="cm-muted" style="margin:0 0 10px;font-size:12.5px">The worker connects through the jumphost, lists containers and running or failed units${t === 'guest' || n.address && cmCI(key)?.pve ? ' and Proxmox guests' : ''}, and records them here. Your message is context only, never shell input.</p>
    <form class="cm-form" id="cm-disc"><label class="cm-field">Target address<input class="cm-input" name="target" required value="${esc(n.address || '')}"></label>
      <label class="cm-field">Message<textarea name="message" rows="3" maxlength="1500" placeholder="e.g. moved to 192.0.2.23 last week; check the compose project"></textarea></label>
      <div><button class="btn primary sm" type="submit">${cmI('bot')} Queue discovery</button></div></form></section>`
    : '<p class="cm-muted" style="font-size:13px">Discovery runs per server, service or guest. Open a member item to queue it.</p>'}
    <section><h3>Recent jobs</h3>${jobs.length ? `<div class="cm-rel-group">${jobs.map(j => `<div class="cm-rel"><div><b style="font-size:13px">#${esc(j.job_id)} · ${esc(j.target)}</b><div class="cm-muted" style="font-size:12px">${esc(j.result?.note || j.message || '')}</div></div>
      <div class="meta"><span class="cm-tag ${CM_JOB[j.status] || ''}">${esc(j.status)}</span><span class="cm-muted" style="font-size:12px">${esc(ago(j.created_at))}</span></div></div>`).join('')}</div>`
      : '<p class="cm-muted" style="margin:0;font-size:13px">No discovery jobs yet.</p>'}</section>`;
  const f = $('#cm-disc');
  if (!f) return;
  f.elements.message.addEventListener('input', () => { const m = f.elements.message.value.match(/\b(?:198\.51\.100|192\.0\.2)\.\d{1,3}\b/); if (m) f.elements.target.value = m[0]; });
  f.onsubmit = async e => {
    e.preventDefault();
    const b = f.querySelector('[type=submit]'); b.disabled = true;
    try {
      const r = await cmAct({ action: 'cmdb_discover', entity: key, target: f.elements.target.value.trim(), message: f.elements.message.value,
        subject: t === 'service' ? cmFallbackName(key) : n.name, inspect_proxmox: t === 'guest' || !!cmCI(key)?.pve });
      toast(`Discovery #${r.job_id} queued`); await cmInspReload();
    } catch (err) { toast(err.message, { err: true }); b.disabled = false; }
  };
}

// ---------------------------------------------------------------- overview
function cmStack(parts, total) {
  return `<div class="cm-stack">${parts.filter(p => p.n).map(p => `<a href="${esc(p.href || '#')}" style="--c:var(${p.c});flex:${p.n}" title="${esc(p.label)}: ${num(p.n)}"></a>`).join('')}</div>
    <div class="cm-legend">${parts.map(p => `<a href="${esc(p.href || '#')}"><i style="--c:var(${p.c})"></i>${esc(p.label)} <b>${num(p.n)}</b></a>`).join('')}</div>`;
}
function cmSpark(series) {
  const w = 300, h = 64, max = Math.max(1, ...series.map(s => s.n));
  const x = i => (i / Math.max(series.length - 1, 1)) * (w - 8) + 4, y = v => h - 6 - (v / max) * (h - 14);
  const line = series.map((s, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)},${y(s.n).toFixed(1)}`).join('');
  return `<svg class="cm-spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="Incidents per day, last 14 days">
    <path d="${line}L${x(series.length - 1)},${h}L${x(0)},${h}Z" fill="color-mix(in srgb, var(--accent) 14%, transparent)"/>
    <path d="${line}" fill="none" stroke="var(--accent)" stroke-width="2" vector-effect="non-scaling-stroke"/>
    ${series.map((s, i) => `<circle cx="${x(i)}" cy="${y(s.n)}" r="2.5" fill="var(--accent)"><title>${esc(s.day)}: ${s.n}</title></circle>`).join('')}</svg>`;
}
CM.views.overview = async el => {
  const s = await cmSummary();
  const e = s.edges, g = s.gaps, h = s.health, inc = s.incidents;
  const conf = e.total ? Math.round(100 * e.verified_fresh / e.total) : 0;
  const review = g.open + e.proposed + e.unverified;
  const types = ['server', 'guest', 'service', 'compose', 'route', 'datastore', 'cluster', 'group'];
  const fr = e.by_freshness || {};
  const maxHot = Math.max(1, ...s.hotspots.map(x => x.guests + x.services));
  const refreshAge = s.refresh?.finished_at ? Date.now() - Date.parse(s.refresh.finished_at) : Infinity;
  el.innerHTML = `<div class="cm-pad">
    <div class="cm-tools"><a href="/operator.html" class="btn sm">Operator desk</a></div>
    <div class="cm-kpis">
      <a class="cm-kpi" href="#/cis"><span class="k">${cmI('cis')} Configuration items</span><span class="v">${num(s.ci_total)}</span><span class="n">${num(s.cis.server || 0)} servers · ${num(s.cis.guest || 0)} guests · ${num(s.cis.service || 0)} services</span></a>
      <a class="cm-kpi" href="#/map"><span class="k">${cmI('map')} Relationships</span><span class="v">${num(e.total)}</span><span class="n">${num(e.changed_7d)} changes in 7 days</span></a>
      <a class="cm-kpi ${conf >= 90 ? 'good' : conf >= 70 ? 'warn' : 'bad'}" href="#/quality"><span class="k">${cmI('quality')} Data confidence</span><span class="v">${conf}%</span><span class="n">verified and seen in 26 h</span><span class="meter"><i style="width:${conf}%"></i></span></a>
      <a class="cm-kpi ${review ? 'warn' : 'good'}" href="#/quality"><span class="k">${cmI('bot')} Needs review</span><span class="v">${num(review)}</span><span class="n">${num(g.open)} gaps · ${num(e.proposed + e.unverified)} unconfirmed links</span></a>
      <a class="cm-kpi ${h.down ? 'bad' : 'good'}" href="#/health"><span class="k">${cmI('health')} Health checks</span><span class="v">${num(h.up)}<span class="cm-muted" style="font-size:15px"> / ${num(h.configured)}</span></span><span class="n">${h.down ? num(h.down) + ' down' : 'none down'}${h.stale ? ' · ' + num(h.stale) + ' stale' : ''}</span></a>
      <a class="cm-kpi ${inc.open ? 'warn' : ''}" href="#/incidents?status=needs_action"><span class="k">${cmI('incidents')} Open incidents</span><span class="v">${num(inc.open)}</span><span class="n">${num(inc.d1)} updated in 24 h</span></a>
    </div>
    ${h.down_items?.length ? `<div class="cm-card" style="border-color:color-mix(in srgb,var(--critical) 40%,var(--border))"><header><h2 style="color:var(--critical)">Down right now</h2><span class="sub">fresh TCP checks failing</span></header>
      <div class="cm-btns">${h.down_items.map(d => `<button class="btn sm" data-ci="${esc(d.key)}" data-tab="health">${cmState('down', d.name)}</button>`).join('')}</div></div>` : ''}
    <div class="cm-grid c2">
      <div class="cm-card"><header><h2>Inventory composition</h2><span class="sub">by CI type</span></header>
        ${cmStack(types.filter(t => s.cis[t]).map(t => ({ label: cmT(t).plural, n: s.cis[t], c: cmT(t).c, href: cmHref('cis', { type: t }) })))}</div>
      <div class="cm-card"><header><h2>Relationship evidence</h2><span class="sub">how recently discovery confirmed each link</span></header>
        ${cmStack([{ label: 'Fresh (≤26 h)', n: fr.fresh || 0, c: '--good', href: '#/quality' }, { label: 'Ageing (≤7 d)', n: fr.ageing || 0, c: '--warning', href: '#/quality?t=stale' },
          { label: 'Stale', n: fr.stale || 0, c: '--critical', href: '#/quality?t=stale' }])}
        <div class="cm-bars" style="margin-top:14px">${Object.entries(e.by_kind).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<button type="button" data-kind="${esc(k)}"><span>${esc(cmKind(k).label)}</span><span class="track"><i style="width:${100 * n / e.total}%;--c:var(${cmKind(k).c})"></i></span><span class="num">${num(n)}</span></button>`).join('')}</div></div>
    </div>
    <div class="cm-grid c3">
      <div class="cm-card"><header><h2>Blast-radius hotspots</h2><span class="sub">hosts carrying the most guests and services</span><span class="spacer"></span><a class="btn sm" href="#/impact">${cmI('impact')} Simulate a failure</a></header>
        <div class="cm-bars">${s.hotspots.map(x => `<button type="button" data-impact="${esc(x.key)}"><span>${esc(x.name)}</span><span class="track"><i style="width:${100 * (x.guests + x.services) / maxHot}%;--c:var(--serious)"></i></span><span class="num">${num(x.guests)}·${num(x.services)}</span></button>`).join('') || '<p class="cm-muted">No hosting relationships recorded.</p>'}</div>
        <p class="cm-muted" style="font-size:12px;margin:10px 0 0">guests · services. Select a host to see its full blast radius.</p></div>
      <div class="cm-card"><header><h2>Incidents</h2><span class="sub">opened per day, 14 days</span><span class="spacer"></span><a href="#/incidents" class="btn sm ghost">All</a></header>
        ${cmSpark(inc.by_day || [])}
        <div class="cm-feed" style="margin-top:8px">${(inc.hot_hosts || []).map(x => `<button type="button" data-ci="${esc(x.key)}" data-tab="incidents">${cmIco('server')}<span><b style="font-size:13px">${esc(x.name || x.key.slice(7))}</b></span><span class="cm-tag">${num(x.n)}</span></button>`).join('')}</div></div>
    </div>
    <div class="cm-grid c3">
      <div class="cm-card"><header><h2>Recent changes</h2><span class="sub">edits, discoveries, relationship moves, health flips</span></header>
        <div class="cm-feed">${s.changes.map(c => `<button type="button" data-ci="${esc(c.entity)}" data-tab="history">${cmIco(c.type)}<span style="min-width:0"><b style="font-size:13px">${esc(c.name || cmFallbackName(c.entity))}</b><div class="what">${esc(cmDescribe(c))}</div></span><span class="cm-muted" style="font-size:12px;white-space:nowrap">${cmActor(c.actor)} ${esc(ago(c.at))}</span></button>`).join('') || '<p class="cm-empty">No changes yet.</p>'}</div></div>
      <div class="cm-card"><header><h2>Discovery agents</h2><span class="spacer"></span><a href="#/quality?t=agents" class="btn sm ghost">Details</a></header>
        <dl class="cm-kv">
          <dt>Topology refresh</dt><dd>${s.refresh?.refresh_id ? `${cmState(s.refresh.status === 'ok' && refreshAge < 26 * 3600e3 ? 'fresh' : 'stale', s.refresh.status)} ${esc(ago(s.refresh.finished_at || s.refresh.started_at))}` : 'never'}</dd>
          <dt>Health worker</dt><dd>${h.last_check ? cmState(Date.now() - Date.parse(h.last_check) < 600e3 ? 'up' : 'stale', 'last check ' + ago(h.last_check)) : 'not running'}</dd>
          <dt>Discovery queue</dt><dd>${num(s.jobs.by_status?.queued || 0)} queued · ${num(s.jobs.by_status?.running || 0)} running · ${num(s.jobs.by_status?.done || 0)} done</dd>
        </dl>
        <div class="cm-src" style="margin-top:12px">${(s.sources || []).map(x => `<span class="cm-tag ${x.status === 'ok' ? 'good' : x.status === 'failed' ? 'bad' : 'warn'}" title="${esc(x.detail)}">${esc(x.source)} · ${num(x.edges)}</span>`).join('')}</div></div>
    </div></div>`;
  el.querySelectorAll('[data-impact]').forEach(b => b.onclick = () => cmGo('impact', { root: b.dataset.impact }));
  el.querySelectorAll('[data-kind]').forEach(b => b.onclick = () => cmGo('map', { kinds: b.dataset.kind }));
};

// ---------------------------------------------------------------- configuration items grid
const CM_CI_COLS = [
  ['name', 'Name'], ['type', 'Type', 'hide-sm'], ['host', 'Host', 'hide-sm'], ['health', 'Health'], ['rels', 'Relationships', 'num hide-sm'],
  ['freshness', 'Evidence', 'hide-sm'], ['flags', 'Flags', 'hide-sm'],
];
CM.views.cis = async (el, params) => {
  await LAB.meP;
  const canViewConfigs = LAB.me?.role === 'admin';
  const items = await cmCIs();
  let p = { ...params }, limit = 150, picked = new Set();
  const counts = {};
  for (const x of items) counts[x.type] = (counts[x.type] || 0) + 1;
  const tabs = ['', 'server', 'guest', 'service', 'compose', 'route', 'datastore', 'cluster', 'group'].filter(t => !t || counts[t]);
  el.innerHTML = `<div class="cm-pad" style="max-width:none">
    <div class="cm-tabs" id="cm-ci-tabs">${tabs.map(t => `<button data-type="${t}" aria-selected="false">${t ? esc(cmT(t).plural) : 'All'}<span class="cnt">${num(t ? counts[t] : items.length)}</span></button>`).join('')}</div>
    <div class="cm-tools">
      <input class="cm-input" type="search" id="cm-ci-q" placeholder="Filter by name, address, node, source…" value="${esc(p.q || '')}">
      <select class="cm-input" id="cm-ci-health"><option value="">Any health</option><option value="down">Down</option><option value="up">Up</option><option value="stale">Check stale</option><option value="suspended">Monitoring suspended</option><option value="checked">Has a check</option><option value="unchecked">No check</option></select>
      <select class="cm-input" id="cm-ci-fresh"><option value="">Any evidence age</option><option value="fresh">Fresh</option><option value="ageing">Ageing</option><option value="stale">Stale</option><option value="missing">No relationships</option></select>
      <select class="cm-input" id="cm-ci-flag"><option value="">All items</option>${canViewConfigs ? '<option value="config">Has synced config files</option>' : ''}<option value="gaps">Has discovery gaps</option><option value="unverified">Unconfirmed links</option><option value="notes">Has notes</option><option value="stopped">Stopped guests</option><option value="parked">Parked</option><option value="orphan">No relationships</option></select>
      <span id="cm-ci-config-host" class="cm-muted" hidden></span>
      <span class="spacer" style="flex:1"></span>
      <span id="cm-ci-sel" class="cm-btns"></span>
      ${LAB.me?.role === 'admin' ? '<button class="btn sm" id="cm-removed-items">Removed items</button>' : ''}
    </div><div id="cm-removed-list" hidden></div>
    <div class="cm-scroll"><table class="cm-table"><thead><tr><th class="chk"><input type="checkbox" id="cm-ci-all" aria-label="Select all shown"></th>${CM_CI_COLS.map(([k, l, c]) => `<th data-sort="${k}" class="${c || ''}">${l}</th>`).join('')}</tr></thead><tbody id="cm-ci-rows"></tbody></table>
      <div id="cm-ci-foot" class="cm-empty"></div></div></div>`;
  const removed = $('#cm-removed-items'), removedList = $('#cm-removed-list');
  if (removed) removed.onclick = async () => {
    removedList.hidden = !removedList.hidden;
    if (removedList.hidden) return;
    try {
      const keys = await cmData('health_removed_items');
      removedList.innerHTML = keys.length ? keys.map(k => `<button class="btn sm" data-removed="${esc(k)}">${esc(k)}</button>`).join(' ') : '<p>No manually removed items.</p>';
      removedList.querySelectorAll('[data-removed]').forEach(b => b.onclick = () => cmOpen(b.dataset.removed));
    } catch (e) { toast(e.message, { err: true }); }
  };
  const q = $('#cm-ci-q'), sh = $('#cm-ci-health'), sf = $('#cm-ci-fresh'), sg = $('#cm-ci-flag');
  const configHost = $('#cm-ci-config-host');
  let coverage = null, coverageError = false, loadingCoverage = false;
  let rows = [];
  const sortVal = (x, k) => k === 'name' ? x.name.toLowerCase() : k === 'type' ? x.type : k === 'host' ? (x.host_name || x.address || '') : k === 'health' ? ({ down: 0, degraded: 1, error: 2, stale: 3, up: 4, asleep: 5, ignored: 6, suspended: 6, unchecked: 7 })[cmHealth(x)]
    : k === 'rels' ? x.up + x.down : k === 'freshness' ? ({ stale: 0, ageing: 1, fresh: 2, missing: 3 })[x.freshness || 'missing'] : k === 'flags' ? -((x.gaps || 0) + (x.unverified ? 1 : 0)) : 0;
  function filter() {
    const t = (p.q || '').toLowerCase().trim();
    const onlyConfigs = canViewConfigs && p.flag === 'config';
    rows = items.filter(x => (!p.type || x.type === p.type)
      && (!t || [x.name, x.key, x.address, x.host_name, x.node, x.vmid, ...(x.sources || [])].some(v => String(v ?? '').toLowerCase().includes(t)))
      && (!p.health || (p.health === 'checked' ? !!(x.port || x.checks) : p.health === 'unchecked' ? !(x.port || x.checks) : cmHealth(x) === p.health))
      && (!p.fresh || (x.freshness || 'missing') === p.fresh)
      && (p.flag === 'config' ? !onlyConfigs || (coverage && Object.hasOwn(coverage, x.key)
        && (!p.config_host || coverage[x.key] === p.config_host))
        : !p.flag || (p.flag === 'gaps' ? x.gaps : p.flag === 'unverified' ? x.unverified : p.flag === 'notes' ? x.notes : p.flag === 'stopped' ? x.type === 'guest' && x.runtime_state !== 'running' : p.flag === 'parked' ? x.parked : !(x.up + x.down))));
    const k = p.sort || 'name', dir = p.dir === 'desc' ? -1 : 1;
    rows.sort((a, b) => { const va = sortVal(a, k), vb = sortVal(b, k); return (va > vb ? 1 : va < vb ? -1 : a.name.localeCompare(b.name, DISPLAY_LOCALE)) * dir; });
  }
  function draw() {
    for (const b of el.querySelectorAll('#cm-ci-tabs [data-type]')) b.setAttribute('aria-selected', String(b.dataset.type === (p.type || '')));
    for (const th of el.querySelectorAll('th[data-sort]')) { if (th.dataset.sort === (p.sort || 'name')) th.setAttribute('aria-sort', p.dir === 'desc' ? 'descending' : 'ascending'); else th.removeAttribute('aria-sort'); }
    sh.value = p.health || ''; sf.value = p.fresh || ''; sg.value = !canViewConfigs && p.flag === 'config' ? '' : p.flag || '';
    configHost.hidden = !(canViewConfigs && p.flag === 'config' && p.config_host);
    configHost.innerHTML = configHost.hidden ? '' : `Host: ${esc(cmCI(p.config_host)?.name || p.config_host)}
      <button class="cm-link" type="button" data-clear-host>Show all hosts</button>`;
    configHost.querySelector('[data-clear-host]')?.addEventListener('click', () => cmPatch({ config_host: null }));
    const shown = rows.slice(0, limit);
    $('#cm-ci-rows').innerHTML = shown.map(x => {
      const h = cmHealth(x);
      return `<tr data-key="${esc(x.key)}" aria-selected="${x.key === p.ci}">
        <td class="chk" data-stop><input type="checkbox" data-pick="${esc(x.key)}" ${picked.has(x.key) ? 'checked' : ''} ${cmEditable(x.key) && x.address ? '' : 'disabled'} aria-label="Select ${esc(x.name)}"></td>
        <td>${cmNameHTML(x.type, x.name, x.type === 'guest' ? `${(x.guest_kind || '').toUpperCase()} ${x.vmid} · ${x.node || ''}` : x.key)}</td>
        <td class="hide-sm">${esc(cmT(x.type).label)}</td>
        <td class="hide-sm">${x.host_name ? `${esc(x.host_name)} <span class="cm-muted cm-mono">${esc(x.address)}</span>` : `<span class="cm-mono">${esc(x.address || '—')}</span>`}</td>
        <td>${x.type === 'guest' ? cmState(x.runtime_state === 'running' ? 'running' : 'stopped', x.runtime_state || '?') : x.port ? cmState(h, CM_HEALTH_LABEL[h]) : '<span class="cm-muted">—</span>'}</td>
        <td class="num hide-sm"><span title="depends on">↑${num(x.up)}</span> <span title="depended on by" class="cm-muted">↓${num(x.down)}</span></td>
        <td class="hide-sm">${cmFresh(x.freshness)}</td>
        <td class="hide-sm">${x.gaps ? `<span class="cm-tag warn">${x.gaps} gap${x.gaps > 1 ? 's' : ''}</span> ` : ''}${x.unverified ? '<span class="cm-tag warn">unconfirmed</span> ' : ''}${x.notes ? '<span class="cm-tag">notes</span>' : ''}</td></tr>`;
    }).join('');
    $('#cm-ci-foot').innerHTML = rows.length ? (rows.length > limit ? `Showing ${num(limit)} of ${num(rows.length)} · <button class="cm-link" id="cm-ci-more">show more</button>` : `${num(rows.length)} items`) : 'No items match these filters.';
    if (canViewConfigs && p.flag === 'config' && !coverage) {
      $('#cm-ci-foot').textContent = coverageError ? 'Could not load config coverage.' : 'Loading synced config coverage…';
    }
    $('#cm-ci-more')?.addEventListener('click', () => { limit += 300; draw(); });
    drawSel();
  }
  function drawSel() {
    $('#cm-ci-sel').innerHTML = picked.size ? `<span class="cm-muted" style="font-size:12px">${picked.size} selected</span><button class="btn sm primary" id="cm-ci-disc">${cmI('bot')} Queue discovery</button><button class="btn sm ghost" id="cm-ci-clear">Clear</button>` : '';
    $('#cm-ci-clear')?.addEventListener('click', () => { picked.clear(); draw(); });
    $('#cm-ci-disc')?.addEventListener('click', async () => {
      const selected = [...picked].slice(0, 25).map(cmCI);
      const msg = await ask('Queue discovery', `${selected.length} item(s) go to the discovery worker${picked.size > 25 ? ' (first 25 of ' + picked.size + ')' : ''}. Optional context for the agent:`, 'e.g. verify after the network change', 'Queue');
      if (msg === null) return;
      let ok = 0;
      for (const x of selected) {
        try { await cmAct({ action: 'cmdb_discover', entity: x.key, target: x.address, message: msg, subject: x.type === 'service' ? cmFallbackName(x.key) : x.name, inspect_proxmox: x.type === 'guest' || !!x.pve }); ok++; } catch (e) {}
      }
      toast(`${ok} discovery job(s) queued`); picked.clear(); draw();
    });
  }
  function apply(np) {
    p = { ...np }; limit = 150; filter(); draw();
    if (canViewConfigs && p.flag === 'config' && !coverage && !loadingCoverage) {
      loadingCoverage = true;
      coverageError = false;
      return cmConfigCoverage().then(items => { coverage = items; }).catch(() => { coverageError = true; }).finally(() => {
        loadingCoverage = false;
        if (q.isConnected) { filter(); draw(); }
      });
    }
  }
  el.querySelector('#cm-ci-tabs').onclick = e => { const b = e.target.closest('[data-type]'); if (b) cmPatch({ type: b.dataset.type || null }); };
  let t;
  q.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => cmPatch({ q: q.value.trim() || null }), 200); });
  sh.onchange = () => cmPatch({ health: sh.value || null });
  sf.onchange = () => cmPatch({ fresh: sf.value || null });
  sg.onchange = () => cmPatch({ flag: sg.value || null, config_host: null });
  el.querySelector('thead').onclick = e => { const th = e.target.closest('[data-sort]'); if (th) cmPatch({ sort: th.dataset.sort, dir: (p.sort || 'name') === th.dataset.sort && p.dir !== 'desc' ? 'desc' : null }); };
  $('#cm-ci-all').onchange = e => { for (const x of rows.slice(0, limit)) if (cmEditable(x.key) && x.address) e.target.checked ? picked.add(x.key) : picked.delete(x.key); draw(); };
  $('#cm-ci-rows').onclick = e => {
    const pick = e.target.closest('[data-pick]');
    if (pick) { pick.checked ? picked.add(pick.dataset.pick) : picked.delete(pick.dataset.pick); drawSel(); return; }
    if (e.target.closest('[data-stop]')) return;
    const tr = e.target.closest('tr[data-key]'); if (tr) cmOpen(tr.dataset.key);
  };
  await apply(params);
  return {
    update(np) { const changed = ['type', 'q', 'health', 'fresh', 'flag', 'config_host', 'sort', 'dir'].some(k => (np[k] || '') !== (p[k] || '')); p = { ...np }; if (changed) apply(np); else for (const tr of el.querySelectorAll('tr[data-key]')) tr.setAttribute('aria-selected', String(tr.dataset.key === np.ci)); },
    select(key) { for (const tr of el.querySelectorAll('tr[data-key]')) tr.setAttribute('aria-selected', String(tr.dataset.key === key)); },
  };
};

// ---------------------------------------------------------------- incidents
const CM_INC_KEYS = ['q', 'service', 'server', 'server_type', 'severity', 'source', 'status', 'period', 'around', 'page'];
CM.views.incidents = async (el, params) => {
  el.innerHTML = `<div class="cm-pad" style="max-width:none">
    <form class="cm-tools" id="cm-inc-f">
      <input class="cm-input" type="search" name="q" placeholder="Ticket, title, host or monitor" maxlength="160">
      <input class="cm-input" name="service" placeholder="Service" maxlength="120" style="width:130px">
      <input class="cm-input" name="server" placeholder="Server or IP" maxlength="120" style="width:140px">
      <select class="cm-input" name="severity"><option value="">Any severity</option>${['critical', 'high', 'medium', 'low', 'info', 'unrated'].map(s => `<option>${s}</option>`).join('')}</select>
      <select class="cm-input" name="source"><option value="">Any source</option><option value="health">Health checks</option><option value="kuma">Kuma</option><option value="wazuh">Wazuh</option><option value="overseer">Overseer</option><option value="dispatch">Dispatcher (no other ticket)</option></select>
      <select class="cm-input" name="status"><option value="">Any status</option>${['needs_action', 'analyzing', 'not_investigated', 'agent_report', 'agent_error', 'resolved', 'false_positive', 'suppressed', 'benign', 'blip', 'known', 'external_outage'].map(s => `<option value="${s}">${s.replaceAll('_', ' ')}</option>`).join('')}</select>
      <select class="cm-input" name="period"><option value="">All time</option><option value="24h">24 hours</option><option value="7d">7 days</option><option value="30d">30 days</option></select>
      <select class="cm-input" name="server_type"><option value="">Any server</option><option value="pve">Proxmox VE</option></select>
      <button class="btn primary sm" type="submit">Search</button><a class="btn sm ghost" href="#/incidents">Clear</a><a class="btn sm ghost" id="cm-inc-tl" href="#/timeline">${cmI('timeline')} Timeline</a>
    </form><div id="cm-inc-around"></div>
    <div class="cm-inc-summary" id="cm-inc-summary"><span id="cm-inc-status" role="status"></span><span id="cm-inc-bulk"></span></div>
    <div class="cm-scroll" id="cm-inc-results" hidden><table class="cm-table"><thead><tr><th style="width:28px"><input type="checkbox" id="cm-inc-selall" title="Select every health incident on this page" aria-label="Select every health incident on this page"></th><th>Ticket</th><th>Incident</th><th class="hide-sm">Affected CI</th><th>Severity</th><th class="hide-sm">Status</th><th class="hide-sm">Updated</th><th></th></tr></thead><tbody id="cm-inc-rows"></tbody></table>
      <div class="cm-empty" id="cm-inc-foot"></div></div></div>`;
  const f = $('#cm-inc-f'), results = $('#cm-inc-results'), status = $('#cm-inc-status');
  f.onsubmit = e => {
    e.preventDefault();
    const v = Object.fromEntries([...new FormData(f)].filter(([, x]) => String(x).trim()));
    if (cmParse().params.around) v.around = cmParse().params.around;
    if (location.hash === cmHref('incidents', v)) reload(); else cmGo('incidents', v);
  };
  let last = '', req = {}, incDraw = 0;
  const reload = () => { last = ''; return load(cmParse().params); };
  async function load(p) {
    req = {}; for (const k of CM_INC_KEYS) if (p[k]) req[k] = p[k];
    const sig = JSON.stringify(req); if (sig === last) return; last = sig;
    const drawSeq = ++incDraw;
    for (const k of CM_INC_KEYS) if (f.elements[k]) f.elements[k].value = p[k] || '';
    $('#cm-inc-around').innerHTML = p.around ? `<p class="cm-muted" style="margin:0">Incidents on the same server within 30 minutes of <b class="cm-mono">${esc(p.around)}</b></p>` : '';
    $('#cm-inc-tl').href = cmHref('timeline', { q: req.q, service: req.service, server: req.server, severity: req.severity, source: req.source, status: req.status, period: req.period === '24h' ? null : req.period });
    status.textContent = 'Searching incidents…';
    const selection = $('#cm-inc-selbar');
    if (selection) selection.inert = true;
    results.inert = true;
    results.setAttribute('aria-busy', 'true');
    try {
      const d = await cmData('incidents', sig);
      if (drawSeq !== incDraw || !f.isConnected) return;
      $('#cm-inc-rows').innerHTML = d.rows.map(r => {
        const sk = r.service && r.host ? 'service:' + r.host + ':' + r.service : null, hk = r.host ? 'server:' + r.host : null;
        return `<tr data-row>
          <td>${r.source === 'health' ? `<input type="checkbox" data-sel="${esc(r.source_id)}" aria-label="Select ${esc(r.ticket)}">` : ''}</td>
          <td>${incLink(r.ticket)}<br><a class="cm-muted" style="font-size:12px" href="${esc(cmIncSrc(r)[1])}">${esc(cmIncSrc(r)[0])}</a></td>
          <td style="max-width:460px">${r.summary ? `<details><summary><b>${esc(r.title)}</b></summary><p class="cm-muted" style="white-space:pre-wrap;font-size:12.5px">${esc(r.summary)}</p></details>` : `<b>${esc(r.title)}</b>`}</td>
          <td class="hide-sm">${sk ? cmCiLink(sk, r.service) + '<br>' : ''}${hk ? `<span class="cm-muted" style="font-size:12px">on </span>${cmCiLink(hk, r.server || r.host)}` : '—'}</td>
          <td>${cmSevTag(r.severity)}</td><td class="hide-sm">${esc((r.status || '').replaceAll('_', ' '))}${r.recheck_requested_at ? `<br><span class="cm-tag warn" title="Queued for re-investigation ${esc(clock(r.recheck_requested_at))}">queued</span>` : ''}${r.mitigation_applied_at ? `<br><span class="cm-tag warn" title="Temporary mitigation since ${esc(clock(r.mitigation_applied_at))}; the agent checks for a patch every 7 days">mitigated</span>` : ''}${r.snoozed_until && new Date(r.snoozed_until) > Date.now() ? `<br><span class="cm-muted" style="font-size:12px">next check ${esc(clock(r.snoozed_until))}</span>` : ''}</td>
          <td class="hide-sm" title="${esc(clock(r.updated_at))}">${esc(ago(r.updated_at))}</td>
          <td><div class="cm-btns" style="flex-wrap:nowrap">${['kuma', 'wazuh', 'health'].includes(r.source) ? `<button type="button" class="btn sm ghost" style="white-space:nowrap" data-reinv="${esc(r.ticket)}" title="${r.source === 'wazuh' ? 'Analyse this finding again now (fresh web search and read-only checks)' : 'Send the Dispatcher to look at this outage again'}" ${['analyzing', 'remediating'].includes(r.status) || r.recheck_requested_at ? 'disabled' : ''}>Re-investigate</button>` : ''}${hk ? `<a class="btn sm ghost" title="Blast radius at the time of the incident" href="${esc(cmHref('impact', { root: hk, at: r.opened_at || r.updated_at, ticket: r.ticket }))}">${cmI('impact')}</a>
            <a class="btn sm ghost" title="Nearby incidents" href="${esc(cmHref('incidents', { around: r.ticket }))}">±30m</a>` : ''}</div></td></tr>`;
      }).join('');
      wireReinv(d); wireSelect();
      const pages = Math.ceil(d.total / 50), page = d.page;
      $('#cm-inc-foot').innerHTML = d.total ? `${num(d.total)} incidents${pages > 1 ? ` · page ${page} of ${pages} · ${page > 1 ? `<a href="${esc(cmHref('incidents', { ...req, page: page - 1 }))}">previous</a>` : ''} ${page < pages ? `<a href="${esc(cmHref('incidents', { ...req, page: page + 1 }))}">next</a>` : ''}` : ''}` : 'No incidents match these filters.';
      status.textContent = '';
      results.hidden = false;
    } catch (e) {
      if (drawSeq !== incDraw || !f.isConnected) return;
      oops(e, 'CMDB incidents');
      last = '';
      status.textContent = 'Could not load incidents: ' + e.message;
    } finally {
      if (drawSeq === incDraw && f.isConnected) {
        results.inert = false;
        results.removeAttribute('aria-busy');
        if (selection) selection.inert = false;
      }
    }
  }
  // Bulk actions on the selected health incidents (INC-H): acknowledge or snooze them in one go
  function wireSelect() {
    const boxes = [...el.querySelectorAll('[data-sel]')], all = $('#cm-inc-selall');
    all.checked = false; all.disabled = !boxes.length;
    let bar = $('#cm-inc-selbar');
    if (!bar) { $('#cm-inc-summary').insertAdjacentHTML('afterend', '<div class="cm-tools" id="cm-inc-selbar" hidden></div>'); bar = $('#cm-inc-selbar'); }
    const ids = () => boxes.filter(b => b.checked).map(b => b.dataset.sel);
    const draw = () => {
      const n = ids().length; bar.hidden = !n;
      bar.innerHTML = n ? `<span class="cm-muted" style="font-size:12.5px">${num(n)} health incident${n > 1 ? 's' : ''} selected</span>
        <button type="button" class="btn sm" data-bulk="ack">Acknowledge</button>
        <button type="button" class="btn sm ghost" data-bulk="1">Snooze 1 day</button>
        <button type="button" class="btn sm ghost" data-bulk="7">Snooze 7 days</button>` : '';
      bar.querySelectorAll('[data-bulk]').forEach(b => b.onclick = () => bulk(b.dataset.bulk));
    };
    async function bulk(kind) {
      const sel = ids(); bar.querySelectorAll('button').forEach(b => b.disabled = true);
      let ok = 0, bad = 0;
      for (const id of sel) {
        try { await act(kind === 'ack' ? { action: 'health_ack', id } : { action: 'health_snooze', id, days: +kind }); ok++; } catch (e) { bad++; }
      }
      toast(`${num(ok)} ${kind === 'ack' ? 'acknowledged' : `snoozed for ${kind} day${kind === '1' ? '' : 's'}`}${bad ? ` · ${num(bad)} failed` : ''}`, bad ? { err: true } : {});
      reload();
    }
    all.onchange = () => { boxes.forEach(b => b.checked = all.checked); draw(); };
    boxes.forEach(b => b.onchange = () => { all.checked = boxes.every(x => x.checked); draw(); });
    draw();
  }
  function wireReinv(d) {
    const rows = Object.fromEntries(d.rows.map(r => [r.ticket, r]));
    el.querySelectorAll('[data-reinv]').forEach(b => b.onclick = async () => {
      const r = rows[b.dataset.reinv]; if (!r) return;
      const wz = r.source === 'wazuh';
      const note = await ask('Re-investigate ' + r.ticket, wz
        ? 'The Wazuh agent analyses this finding again now: fresh web search (new advisories, patches) and read-only checks on the host. It asks for approval before any repair.'
        : 'The Dispatcher gets this outage with its earlier report and looks again over SSH. Dangerous commands still wait for your approval.',
        wz ? 'Optional context, e.g. "check whether a fixed package is out yet"' : 'Optional instructions, e.g. "check only, change nothing"', wz ? 'Analyse again' : 'Dispatch');
      if (note === null) return;
      b.disabled = true;
      const ok = wz ? await wazuhAct({ action: 'reanalyze', group_id: +r.source_id, note }, 'Analysis started - the verdict lands on the finding in a few minutes')
        : await doAct({ action: 'dispatch', slug: r.source === 'health' ? 'health' : 'kuma', ref: r.source_id, instructions: note }, x => x.run === 'queued'
          ? `Queued as #${x.position || '?'} - waiting for an investigation slot` : 'Dispatcher sent - it reports in Agents in a few minutes');
      if (!ok) b.disabled = false; else reload();
    });
    const queued = d.rechecks_queued || 0, perHour = d.budget_per_hour || 12;
    $('#cm-inc-bulk').innerHTML = queued
      ? `<span class="cm-muted" style="font-size:12.5px">${num(queued)} queued for re-investigation; the agent works through ${perHour} per hour</span>`
      : '';
  }
  await load(params);
  return { update: load };
};

// ---------------------------------------------------------------- incident timeline (sql/incidents.sql lab_incident_timeline)
// Incidents opened per bucket (default 15 min) over a window, stacked by severity; Discover-style rows below.
// Click a bar or drag across bars to zoom in; browser Back zooms out again. Times are UTC like clock().
const CM_TL_KEYS = ['q', 'service', 'server', 'severity', 'source', 'status', 'period', 'from', 'to', 'interval'];
const CM_TL_SEV = [['critical', '--critical'], ['high', '--serious'], ['medium', '--warning'], ['low', '--accent'], ['info', '--neutral'], ['unrated', '--muted']];
const CM_TL_STEPS = [['1m', 60], ['5m', 300], ['15m', 900], ['1h', 3600], ['6h', 21600], ['1d', 86400]];
const cmUtcTime = ts => new Date(ts).toLocaleTimeString(DISPLAY_LOCALE, { timeZone: 'UTC', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const cmUtcInput = ts => new Date(ts).toISOString().slice(0, 16);
function cmTlZoom(fromMs, toMs, p) {   // keep the chosen interval unless the new window would hold fewer than 12 bars
  const span = (toMs - fromMs) / 1000, cur = CM_TL_STEPS.find(s => s[0] === (p.interval || '15m'))?.[1] || 900;
  const step = span / cur >= 12 ? p.interval : ([...CM_TL_STEPS].reverse().find(s => span / s[1] >= 12) || CM_TL_STEPS[0])[0];
  return { ...p, period: null, from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString(), interval: step === '15m' ? null : step };
}
CM.views.timeline = async (el, params) => {
  el.innerHTML = `<div class="cm-pad" style="max-width:none">
    <form class="cm-tools" id="tl-f">
      <div class="tl-periods" id="tl-periods">${['1h', '6h', '24h', '3d', '7d', '30d'].map(p => `<button type="button" class="btn sm ghost" data-period="${p}">${p}</button>`).join('')}</div>
      <label class="tl-range"><input class="cm-input" type="datetime-local" name="from" title="From (UTC)"> – <input class="cm-input" type="datetime-local" name="to" title="To (UTC)"> <span class="cm-muted">UTC</span></label>
      <select class="cm-input" name="interval" title="Bar width">${CM_TL_STEPS.map(([s]) => `<option value="${s}">per ${s}</option>`).join('')}</select>
      <input class="cm-input" type="search" name="q" placeholder="Ticket, title, host or monitor" maxlength="160">
      <input class="cm-input" name="server" placeholder="Server or IP" maxlength="120" style="width:130px">
      <input class="cm-input" name="service" placeholder="Service" maxlength="120" style="width:120px">
      <select class="cm-input" name="severity"><option value="">Any severity</option>${CM_TL_SEV.map(([s]) => `<option>${s}</option>`).join('')}</select>
      <select class="cm-input" name="source"><option value="">Any source</option><option value="health">Health checks</option><option value="kuma">Kuma</option><option value="wazuh">Wazuh</option><option value="overseer">Overseer</option><option value="dispatch">Dispatcher</option></select>
      <select class="cm-input" name="status"><option value="">Any status</option>${['needs_action', 'analyzing', 'not_investigated', 'agent_report', 'agent_error', 'resolved', 'false_positive', 'suppressed', 'benign', 'blip', 'known', 'external_outage'].map(s => `<option value="${s}">${s.replaceAll('_', ' ')}</option>`).join('')}</select>
      <button class="btn primary sm" type="submit">Apply</button><a class="btn sm ghost" href="#/timeline">Reset</a>
    </form>
    <div class="tl-head" id="tl-head"></div>
    <div class="tl-chart" id="tl-chart"></div>
    <div class="cm-scroll"><table class="cm-table tl-rows"><thead><tr><th>Opened (UTC)</th><th>Ticket</th><th>Severity</th><th class="hide-sm">Source</th><th class="hide-sm">Affected CI</th><th>Incident</th></tr></thead><tbody id="tl-rows"></tbody></table>
      <div class="cm-empty" id="tl-foot"></div></div></div>`;
  const f = $('#tl-f');
  let p = {}, last = '', d = null, rows = [];
  const req = () => { const r = {}; for (const k of CM_TL_KEYS) if (p[k]) r[k] = p[k]; return r; };
  f.onsubmit = e => {
    e.preventDefault();
    const v = Object.fromEntries([...new FormData(f)].filter(([, x]) => String(x).trim()));
    if (!p.from && d && v.from === cmUtcInput(d.from) && v.to === cmUtcInput(d.to)) { delete v.from; delete v.to; }   // untouched rolling window
    for (const k of ['from', 'to']) if (v[k]) v[k] = new Date(v[k] + 'Z').toISOString();
    if (v.from || v.to) { v.from ||= d?.from; v.to ||= d?.to; } else if (p.period) v.period = p.period;
    if (v.interval === '15m') delete v.interval;
    cmGo('timeline', v);
  };
  $('#tl-periods').onclick = e => { const b = e.target.closest('[data-period]'); if (b) cmGo('timeline', { ...req(), from: null, to: null, period: b.dataset.period === '24h' ? null : b.dataset.period }); };

  function chart() {
    const b = d.buckets, n = b.length, max = Math.max(1, ...b.map(x => x.n)), H = 100, span = Date.parse(d.to) - Date.parse(d.from);
    const bars = b.map((x, i) => {
      let y = H;
      return CM_TL_SEV.map(([s, c]) => {
        const v = x.sev[s] || 0; if (!v) return '';
        const h = v / max * H; y -= h;
        return `<rect x="${i + 0.1}" y="${y.toFixed(3)}" width="0.8" height="${h.toFixed(3)}" fill="var(${c})"/>`;
      }).join('');
    }).join('');
    const every = Math.max(1, Math.ceil(n / 8)), long = span > 86400e3;
    const ticks = b.map((x, i) => i % every ? '' : `<span style="left:${(i + 0.5) / n * 100}%">${esc(long ? clock(x.t) : cmUtcTime(x.t))}</span>`).join('');
    $('#tl-chart').innerHTML = `<div class="tl-y"><span>${num(max)}</span><span>${num(Math.round(max / 2))}</span><span>0</span></div>
      <div class="tl-plot" id="tl-plot"><svg viewBox="0 0 ${n} ${H}" preserveAspectRatio="none" role="img" aria-label="Incidents opened per ${esc(d.interval)}">
        ${[0.5, 1].map(f => `<line x1="0" x2="${n}" y1="${H - f * H}" y2="${H - f * H}" class="tl-grid"/>`).join('')}${bars}</svg>
        <div class="tl-brush" id="tl-brush" hidden></div><div class="tl-tip" id="tl-tip" hidden></div></div>
      <div class="tl-x">${ticks}</div>
      <div class="cm-legend tl-legend">${CM_TL_SEV.map(([s, c]) => `<a href="${esc(cmHref('timeline', { ...req(), severity: s }))}"><i style="--c:var(${c})"></i>${s} <b>${num(d.by_severity[s] || 0)}</b></a>`).join('')}</div>`;
    const plot = $('#tl-plot'), brush = $('#tl-brush'), tip = $('#tl-tip');
    const at = e => { const r = plot.getBoundingClientRect(); return Math.min(n - 1, Math.max(0, Math.floor((e.clientX - r.left) / r.width * n))); };
    const pct = i => i / n * 100;
    let start = null;
    plot.onpointermove = e => {
      const i = at(e), x = b[i];
      if (start !== null) {
        const a = Math.min(start, i), z = Math.max(start, i);
        Object.assign(brush.style, { left: pct(a) + '%', width: pct(z - a + 1) + '%' }); brush.hidden = false;
      }
      tip.innerHTML = `<b>${esc(clock(x.t))} – ${esc(cmUtcTime(Date.parse(x.t) + d.interval_s * 1000))}</b><br>${num(x.n)} incident${x.n === 1 ? '' : 's'}`
        + CM_TL_SEV.filter(([s]) => x.sev[s]).map(([s, c]) => `<br><i style="--c:var(${c})"></i>${s} ${num(x.sev[s])}`).join('');
      tip.style.left = pct(i + 0.5) + '%'; tip.classList.toggle('flip', i > n / 2); tip.hidden = false;
    };
    plot.onpointerleave = () => { tip.hidden = true; };
    plot.onpointerdown = e => { start = at(e); plot.setPointerCapture(e.pointerId); };
    plot.onpointerup = e => {
      if (start === null) return;
      const a = Math.min(start, at(e)), z = Math.max(start, at(e)); start = null; brush.hidden = true;
      if (a === z && !b[a].n) return;   // a click on an empty bar does nothing
      cmGo('timeline', cmTlZoom(Date.parse(b[a].t), Date.parse(b[z].t) + d.interval_s * 1000, req()));
    };
  }
  const row = r => {
    const sk = r.service && r.host ? 'service:' + r.host + ':' + r.service : null, hk = r.host ? 'server:' + r.host : null;
    return `<tr class="tl-row" data-t="${esc(r.ticket)}"><td class="cm-mono" style="white-space:nowrap">${esc(clock(r.opened_at))}</td><td>${incLink(r.ticket)}</td>
      <td>${cmSevTag(r.severity)}</td><td class="hide-sm">${esc(r.source)}</td>
      <td class="hide-sm">${sk ? cmCiLink(sk, r.service) + ' <span class="cm-muted">on</span> ' : ''}${hk ? cmCiLink(hk, r.server || r.host) : '—'}</td>
      <td><b>${esc(r.title)}</b></td></tr>`;
  };
  const detail = r => {
    const hk = r.host ? 'server:' + r.host : null, src = cmIncSrc(r);
    const kv = [['ticket', incLink(r.ticket)], ['status', esc((r.status || '').replaceAll('_', ' '))], ['opened', esc(clock(r.opened_at))], ['updated', `${esc(clock(r.updated_at))} (${esc(ago(r.updated_at))})`],
      ['source', `${esc(r.source)} · <a href="${esc(src[1])}">${esc(src[0])}</a>`], ['host', esc(r.server || r.host || '—')], ['service', esc(r.service || '—')],
      ...(r.monitor ? [['monitor', esc(r.monitor)]] : []), ...(r.target ? [['target', esc(r.target)]] : [])];
    return `<tr class="tl-detail"><td colspan="6"><dl class="tl-kv">${kv.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
      ${r.summary ? `<p class="tl-sum">${esc(r.summary)}</p>` : ''}
      <div class="cm-btns"><a class="btn sm" href="/cmdb.html#/incident?t=${esc(r.ticket)}">Open incident</a>${hk ? `<a class="btn sm ghost" href="${esc(cmHref('impact', { root: hk, at: r.opened_at, ticket: r.ticket }))}">Blast radius then</a>` : ''}
        <a class="btn sm ghost" href="${esc(cmHref('timeline', cmTlZoom(Date.parse(r.opened_at) - 3600e3, Date.parse(r.opened_at) + 3600e3, { ...req(), interval: '5m' })))}">±1 h around it</a></div></td></tr>`;
  };
  el.querySelector('#tl-rows').onclick = e => {
    if (e.target.closest('a,button')) return;
    const tr = e.target.closest('tr.tl-row'); if (!tr) return;
    if (tr.nextElementSibling?.classList.contains('tl-detail')) { tr.nextElementSibling.remove(); tr.classList.remove('open'); return; }
    const r = rows.find(x => x.ticket === tr.dataset.t); if (!r) return;
    tr.insertAdjacentHTML('afterend', detail(r)); tr.classList.add('open');
  };
  function foot() {
    const more = rows.length < d.total;
    $('#tl-foot').innerHTML = d.total ? `Showing ${num(rows.length)} of ${num(d.total)}${more ? ` · <button type="button" class="btn sm ghost" id="tl-more">Load ${num(Math.min(d.page_size, d.total - rows.length))} more</button>` : ''}` : 'No incidents opened in this window.';
    const m = $('#tl-more');
    if (m) m.onclick = async () => {
      m.disabled = true;
      const nx = await cmData('incident_timeline', JSON.stringify({ ...req(), from: d.from, to: d.to, page: d.page + 1 }));
      d.page = nx.page; rows.push(...nx.rows); $('#tl-rows').insertAdjacentHTML('beforeend', nx.rows.map(row).join('')); foot();
    };
  }
  async function load(np) {
    p = { ...np }; const r = req(), sig = JSON.stringify(r); if (sig === last) return; last = sig;
    for (const k of CM_TL_KEYS) if (f.elements[k]) f.elements[k].value = (k === 'from' || k === 'to') ? (p[k] ? cmUtcInput(p[k]) : '') : p[k] || (k === 'interval' ? '15m' : '');
    for (const b of el.querySelectorAll('[data-period]')) { const on = !p.from && (p.period || '24h') === b.dataset.period; b.classList.toggle('primary', on); b.classList.toggle('ghost', !on); }
    $('#tl-rows').innerHTML = ''; $('#tl-foot').innerHTML = cmLoading('Loading timeline…');
    d = await cmData('incident_timeline', sig);
    rows = d.rows;
    if (!p.from) { f.elements.from.value = cmUtcInput(d.from); f.elements.to.value = cmUtcInput(d.to); }
    f.elements.interval.value = d.interval;
    const srcs = Object.entries(d.by_source).sort((a, b) => b[1] - a[1]);
    $('#tl-head').innerHTML = `<b>${num(d.total)}</b> incident${d.total === 1 ? '' : 's'} opened ${esc(clock(d.from))} – ${esc(clock(d.to))} UTC · per ${esc(d.interval)}${d.interval !== (p.interval || '15m') ? ' <span class="cm-muted">(widened: at most 2000 bars)</span>' : ''}
      ${srcs.length ? ' · ' + srcs.map(([s, c]) => `<a href="${esc(cmHref('timeline', { ...r, source: s }))}">${esc(s)} ${num(c)}</a>`).join(' · ') : ''}
      ${p.from ? ` · <a href="#" id="tl-out">zoom out</a>` : ''}`;
    const out = $('#tl-out');
    if (out) out.onclick = e => { e.preventDefault(); const a = Date.parse(d.from), z = Date.parse(d.to), w = z - a; cmGo('timeline', cmTlZoom(a - w / 2, Math.min(Date.now(), z + w / 2), r)); };
    chart();
    $('#tl-rows').innerHTML = rows.map(row).join('');
    foot();
  }
  await load(params);
  return { update: np => load(np).catch(e => { $('#tl-foot').textContent = e.message; }) };
};

// ---------------------------------------------------------------- one incident (sql/incidents.sql lab_incident_detail)
const cmIncSrc = r => r.source === 'kuma' ? ['Kuma run', '/kuma.html#run' + encodeURIComponent(r.source_id)]
  : r.source === 'wazuh' ? ['Wazuh finding', '/wazuh/#g' + encodeURIComponent(r.source_id)]
  : r.source === 'overseer' ? ['Overseer case #' + r.source_id, '/agents.html#overseer']
  : r.source === 'dispatch' ? ['Dispatch #' + r.source_id, '/agent.html?slug=dispatcher']
  : ['Health check', cmHref('health', { ci: r.target, tab: 'health' })];
const CM_INC_DOT = { opened: '--critical', escalated: '--critical', resolved: '--good', update: '--warning', command: '--warning', fix: '--warning' };
const cmIncList = (rows, empty) => rows?.length ? `<div class="cm-rel-group">${rows.map(i => `<div class="cm-rel"><div>${incLink(i.ticket)} <b style="font-size:13px">${esc(i.title)}</b>
    <div class="cm-muted" style="font-size:12px">${esc((i.status || '').replaceAll('_', ' '))} · opened ${esc(clock(i.opened_at))} · updated ${esc(ago(i.updated_at))}${i.server || i.host ? ' · ' + esc(i.server || i.host) : ''}</div></div>
    <div class="meta">${cmSevTag(i.severity)}</div></div>`).join('')}</div>` : (empty ? `<p class="cm-muted" style="margin:0;font-size:13px">${esc(empty)}</p>` : '');
function cmIncEvent(e) {
  const run = e.exec_id ? `/agent.html?slug=${encodeURIComponent(e.slug || 'dispatcher')}#run${encodeURIComponent(e.exec_id)}` : '';
  const txt = String(e.text ?? '');
  return `<div><i style="--c:var(${CM_INC_DOT[e.kind] || '--accent'})"></i><div>
    <div class="t">${esc(clock(e.at))} · <b>${esc(String(e.kind || '').replaceAll('_', ' '))}</b>${e.actor ? ' ' + cmActor(e.actor) : ''}${e.status ? ` <span class="cm-tag">${esc(String(e.status).replaceAll('_', ' '))}</span>` : ''}${e.fix_status ? ` <span class="cm-tag">${esc(String(e.fix_status).replaceAll('_', ' '))}</span>` : ''}${run ? ` · <a href="${esc(run)}">run #${esc(e.exec_id)}</a>` : ''}</div>
    ${txt ? (txt.length > 400 || e.kind === 'command'
      ? `<details class="d"><summary>${esc(short(txt.split('\n')[0], 200))}</summary><pre class="cm-mono" style="white-space:pre-wrap;margin:6px 0 0">${esc(txt)}</pre></details>`
      : `<div class="d" style="white-space:pre-wrap">${esc(txt)}</div>`) : ''}</div></div>`;
}
function cmDispatchHref(dispatch) {
  if (!dispatch.exec_id) return '';
  const id = encodeURIComponent(dispatch.exec_id);
  const hash = dispatch.status === 'running' ? `live=dispatcher:${id}`
    : dispatch.replay ? `replay=dispatcher:${id}` : `run${id}`;
  return `/agent.html?slug=dispatcher#${hash}`;
}
CM.views.incident = async (el, params) => {
  let cur = '';
  async function load(p) {
    const t = String(p.t || '').trim().toUpperCase();
    if (t === cur) return; cur = t;
    el.innerHTML = cmLoading();
    const d = await cmData('incident', t);
    if (!d.ok) {
      el.innerHTML = `<div class="cm-pad"><div class="cm-error"><b>${esc(t || 'No ticket given')}</b>: ${esc(d.error || 'not found')}</div><p><a href="#/incidents">All incidents</a></p></div>`;
      return;
    }
    const r = d.incident, rel = d.related || {}, src = cmIncSrc(r);
    // Overseer and Dispatcher cases have no follow-up field: their status comes from the agent's fix_status, so a case
    // handed back as needs_human can only be settled by hand (sql/lab_agent.sql lab_case_close).
    const closable = ['overseer', 'dispatch'].includes(r.source)
      && ['needs_action', 'agent_error', 'not_investigated', 'agent_report'].includes(r.status);
    const sk = r.service && r.host ? 'service:' + r.host + ':' + r.service : null, hk = r.host ? 'server:' + r.host : null;
    const det = d.detail || {}, hi = det.incident, chk = det.check, st = det.state;
    const end = hi?.resolved_at || det.group?.resolved_at;
    const bar = (det.hourly || []).map(b => `<i title="${esc(clock(b.hour))}: ${b.down} down / ${b.n} checks" style="--c:var(${b.down ? '--critical' : b.error ? '--warning' : b.n ? '--good' : '--neutral'})"></i>`).join('');
    const sec = (title, html) => html ? `<section class="cm-card"><header><h2>${title}</h2></header>${html}</section>` : '';
    const dispatches = d.dispatches || [];
    const lastRepair = dispatches.findLast(dispatch => dispatch.fix_status);
    const onlyRun = dispatches.length === 1 ? cmDispatchHref(dispatches[0]) : '';
    const dispatchRows = dispatches.map(dispatch => {
      const href = cmDispatchHref(dispatch);
      return `<div class="cm-rel"><div><b>Dispatch #${esc(dispatch.id)}</b>
        <span class="cm-tag">${esc(dispatch.status)}</span>
        <div class="cm-muted">${esc(clock(dispatch.started_at || dispatch.at))}</div>
        <div>${esc(dispatch.summary || dispatch.instructions || (href ? '' : 'No execution recorded.'))}</div>
        ${(dispatch.needs_action || []).length ? `<div><b>Needs you:</b> ${dispatch.needs_action.map(esc).join(' · ')}</div>` : ''}</div>
        ${href ? `<a href="${esc(href)}">${dispatch.status === 'running' ? 'Watch live' : dispatch.replay ? 'Replay' : 'Open'} run #${esc(dispatch.exec_id)}</a>` : ''}</div>`;
    }).join('');
    const statusPage = (rel.status_page || []).map(s => `<div class="cm-rel"><div><b style="font-size:13px">${esc(s.title)}</b>
      <div class="cm-muted" style="font-size:12px">status page · ${esc(s.state)} · ${esc(s.impact)} · ${esc(clock(s.started_at))}${s.resolved_at ? ' – ' + esc(clock(s.resolved_at)) : ''}</div>
      ${(s.tickets || []).length ? `<div style="font-size:12px">also follows ${s.tickets.map(incLink).join(', ')}</div>` : ''}</div></div>`).join('');
    el.innerHTML = `<div class="cm-pad" style="max-width:1100px">
      <section class="cm-card"><header><h2>${esc(r.title)}</h2>${cmSevTag(r.severity)}<span class="cm-tag">${esc((r.status || '').replaceAll('_', ' '))}</span><span class="spacer"></span>
        <a class="btn sm ghost" href="#/incidents">All incidents</a></header>
        <dl class="cm-kv"><dt>Ticket</dt><dd class="cm-mono">${esc(d.ticket)}</dd>
          <dt>Source</dt><dd><a href="${esc(src[1])}">${esc(src[0])}</a></dd>
          ${sk || hk ? `<dt>Affected</dt><dd>${sk ? cmCiLink(sk, r.service) : ''}${sk && hk ? ' <span class="cm-muted">on</span> ' : ''}${hk ? cmCiLink(hk, r.server || r.host) : ''}</dd>` : ''}
          <dt>Opened</dt><dd>${esc(clock(r.opened_at))} (${esc(ago(r.opened_at))})</dd>
          ${end ? `<dt>Resolved</dt><dd>${esc(clock(end))} · lasted ${esc(dur((new Date(end) - new Date(r.opened_at)) / 1000))}${hi?.resolution ? ' · ' + esc(hi.resolution) : ''}</dd>` : `<dt>Updated</dt><dd>${esc(ago(r.updated_at))}</dd>`}
          ${chk ? `<dt>Check</dt><dd><b>${esc(chk.name)}</b> <span class="cm-tag">${esc(chk.kind)}</span> every ${Math.round(chk.interval_s / 60)} min, alerts after ${esc(chk.fails_to_alert)}${st ? `<div class="cm-mono cm-muted">now: ${esc(st.status)} · ${esc(st.detail)} · ${esc(ago(st.checked_at))}</div>` : ''}</dd>` : ''}
          ${lastRepair ? `<dt>Latest repair report</dt><dd>${esc(lastRepair.fix_status.replaceAll('_', ' '))}
            · ${esc(clock(lastRepair.finished_at || lastRepair.at))}
            ${st?.status === 'up' && lastRepair.fix_status === 'needs_human'
              ? '<div class="cm-muted">The latest probe passed. Review any remaining issue in the repair report.</div>' : ''}</dd>` : ''}
          ${bar ? `<dt>Hourly</dt><dd><span class="cm-hbar">${bar}</span></dd>` : ''}</dl>
        ${r.summary ? `<p style="white-space:pre-wrap;font-size:13px;margin:10px 0 0">${esc(r.summary)}</p>` : ''}
        <div class="cm-btns" style="margin-top:10px">${hk ? `<a class="btn sm ghost" href="${esc(cmHref('impact', { root: hk, at: r.opened_at || r.updated_at, ticket: r.ticket }))}">${cmI('impact')} Blast at that time</a>` : ''}
          <a class="btn sm ghost" href="${esc(cmHref('incidents', { around: r.ticket }))}">Nearby incidents (${num((rel.nearby || []).length)})</a>
          ${onlyRun ? `<a class="btn sm ghost" href="${esc(onlyRun)}">Dispatcher run #${esc(dispatches[0].exec_id)}</a>`
            : dispatches.length ? `<button class="btn sm ghost" type="button" data-dispatch-history>Dispatcher history (${num(dispatches.length)})</button>` : ''}
          ${closable ? `<button class="btn sm ghost" type="button" data-case-close>Close case</button>` : ''}</div></section>
      ${sec(`Timeline <span class="cm-muted" style="font-weight:400">${num((d.timeline || []).length)} events</span>`, (d.timeline || []).length ? `<div class="cm-timeline">${d.timeline.map(cmIncEvent).join('')}</div>` : '<p class="cm-muted" style="margin:0">No events.</p>')}
      ${sec('Dispatcher history', dispatchRows ? `<div class="cm-rel-group" data-dispatch-list tabindex="-1">${dispatchRows}</div>` : '')}
      ${sec('Parent incident', rel.parent ? `<p class="cm-muted" style="margin:0 0 6px;font-size:12.5px">This check runs on something that was already down, so it is shown under that incident.</p>` + cmIncList(rel.parent) : '')}
      ${sec(`Carried incidents (${num((rel.children || []).length)})`, rel.children ? `<p class="cm-muted" style="margin:0 0 6px;font-size:12.5px">Checks on things that run on this one, suppressed while it is down.</p>` + cmIncList(rel.children) : '')}
      ${sec('Status page', statusPage)}
      ${sec(`Same check before (${num((rel.same_check || []).length)})`, cmIncList(rel.same_check))}
      ${sec(`Same monitor before (${num((rel.same_monitor || []).length)})`, cmIncList(rel.same_monitor))}
      ${sec(`Same kind of finding (${num((rel.same_bundle || []).length)})`, cmIncList(rel.same_bundle))}
      ${sec(`Same error before (${num((rel.same_case || []).length)})`, cmIncList(rel.same_case))}
      ${sec(`Same item, other incidents (${num((rel.same_target || []).length)})`, cmIncList(rel.same_target))}
      ${sec(`Same host, ±30 minutes (${num((rel.nearby || []).length)})`, cmIncList(rel.nearby, 'Nothing else on this host around that time.'))}
      <details class="cm-card"><summary class="cm-muted" style="cursor:pointer">Raw source record</summary><pre class="cm-mono" style="white-space:pre-wrap;max-height:480px;overflow:auto">${esc(JSON.stringify(det, null, 2))}</pre></details>
    </div>`;
    el.querySelector('[data-dispatch-history]')?.addEventListener('click', () => {
      const list = el.querySelector('[data-dispatch-list]');
      list.focus({ preventScroll: true });
      list.scrollIntoView({ block: 'nearest' });
    });
    el.querySelector('[data-case-close]')?.addEventListener('click', async e => {
      const b = e.currentTarget;
      const note = prompt(`What did you check, and why is ${r.ticket} done?`, '') || '';
      if (note.trim().length < 20) return toast('Write at least 20 characters of evidence', { err: true });
      b.disabled = true;
      try {
        await cmAct({ action: 'case_close', ticket: r.ticket, verdict: 'resolved', note: note.trim() });
        toast(`${r.ticket} closed`);
        cur = ''; await load({ ...p, t: r.ticket });
      } catch (err) { b.disabled = false; toast(err.message || String(err), { err: true }); }
    });
  }
  await load(params);
  return { update: p => load(p).catch(e => { el.innerHTML = cmErr(e); }) };
};

// ---------------------------------------------------------------- service health
function cmHealthGroups(checks, incidents, state) {
  const byId = new Map(incidents.map(i => [i.id, i]));
  const byCheck = new Map(incidents.map(i => [i.check_id, i]));
  const groups = new Map();
  for (const check of checks) {
    const incident = state(check) === 'down' ? byCheck.get(check.id) : null;
    const parent = incident?.suppressed_by == null ? incident : byId.get(incident.suppressed_by);
    const key = parent || check;
    if (!groups.has(key)) groups.set(key, { parent, checks: [] });
    groups.get(key).checks.push(check);
  }
  return [...groups.values()];
}

CM.views.health = async (el, params) => {
  let p = { ...params }, timer;
  el.innerHTML = `<div class="cm-pad" style="max-width:none"><div class="cm-tools">
      <div class="cm-seg" id="cm-h-seg">${['', 'down', 'degraded', 'error', 'asleep', 'ignored', 'stale', 'up', 'unchecked'].map(s => `<button data-s="${s}" aria-pressed="false">${s ? CM_HEALTH_LABEL[s] : 'All'}<span class="cm-badge soft" data-n="${s}"></span></button>`).join('')}</div>
      <input class="cm-input" type="search" id="cm-h-q" placeholder="Filter checks">
      <select class="cm-input" id="cm-h-mode" aria-label="Health view"><option value="checks">Typed checks</option><option value="items">Monitored items</option></select>
      <span style="flex:1"></span><span class="cm-muted" style="font-size:12px" id="cm-h-at"></span></div>
    <div id="cm-h-body"></div></div>`;
  const q = $('#cm-h-q');
  q.value = p.q || '';
  let typed = null;
  let feeds = null;
  let incidents = null;
  const expandedGroups = new Set();
  let drawId = 0;
  async function drawChecks(force, drawSeq) {
    const groupDown = !p.s || p.s === 'down';
    const [health, infra, , openIncidents] = await Promise.all([
      !typed || force ? view('health', '', force) : typed,
      !feeds || force ? view('mcp_infra', '', force).catch(() => null) : feeds,
      cmCIs().catch(() => []),
      groupDown && (!incidents || force) ? cmData('health_incidents', 'open', force).catch(() => null) : incidents,
    ]);
    if (drawSeq !== drawId || !el.isConnected) return;
    typed = health;
    feeds = infra;
    incidents = Array.isArray(openIncidents) ? openIncidents : null;
    const checks = typed.checks || [];
    const marks = { pending: 'Awaiting first result', disabled: 'Disabled', suspended: 'Monitoring suspended',
      stale: 'Overdue', probe_error: 'Probe error' };
    const state = c => ({ stale: 'stale', pending: 'unchecked', suspended: 'ignored', disabled: 'ignored' })[c.freshness] || c.status;
    const term = (p.q || '').toLowerCase();
    const shown = checks.filter(c => (!p.s || state(c) === p.s) &&
      (!term || [c.entity, c.name, c.kind, c.target, cmCI(c.entity)?.name].some(v => String(v || '').toLowerCase().includes(term))));
    const counts = { '': checks.length };
    for (const c of checks) counts[state(c)] = (counts[state(c)] || 0) + 1;
    for (const b of el.querySelectorAll('[data-n]')) b.textContent = counts[b.dataset.n] || 0;
    for (const b of el.querySelectorAll('#cm-h-seg [data-s]')) b.setAttribute('aria-pressed', String(b.dataset.s === (p.s || '')));
    const partial = Object.entries(feeds?.topology_refresh?.sources || {}).filter(([, result]) => !String(result).startsWith('ok'));
    const feedNotes = [
      feeds?.patches?.not_reached ? num(feeds.patches.not_reached) + ' hosts missed by the patch scan' : '',
      ...partial.map(([name, result]) => name + ': ' + result),
      ...Object.values(feeds?.not_collected || {}),
      feeds ? '' : 'Infrastructure feed coverage is unavailable',
    ].filter(Boolean);
    const checkRow = c => `<tr><td><button class="cm-link" data-ci="${esc(c.entity)}" data-tab="health">${esc(cmCI(c.entity)?.name || c.entity)}</button>
        <div class="small">${esc(c.name)} · ${esc(c.kind)}</div></td>
        <td>${cmState(state(c), marks[c.freshness] || CM_HEALTH_LABEL[state(c)] || state(c))}
        <div class="small">${esc(c.summary || c.detail || '')}</div>
        ${LAB.me?.role === 'admin' && ['down', 'degraded'].includes(state(c)) ? `<button class="btn sm" type="button" data-health-send="${esc(c.entity)}">Send agent</button>` : ''}</td>
        <td>${dur(c.interval)}</td><td>${c.checked_at ? clock(c.checked_at) : '–'}</td>
        <td>${c.last_observed_ok_at ? clock(c.last_observed_ok_at) : '–'}</td></tr>`;
    const groups = cmHealthGroups(shown, groupDown ? incidents || [] : [], state);
    const rows = groups.map(({ parent, checks }) => {
      if (checks.length === 1) return `<tbody>${checkRow(checks[0])}</tbody>`;
      const id = `cm-h-group-${parent.id}`;
      const open = expandedGroups.has(id);
      const name = parent.name || cmCI(parent.entity)?.name || parent.entity;
      return `<tbody><tr class="cm-h-group"><td colspan="5">
        <button class="cm-link" type="button" data-health-group aria-expanded="${open}" aria-controls="${esc(id)}">
          <span class="cm-h-chevron" aria-hidden="true">▸</span> <b>${esc(name)}</b> · ${cmPlural(checks.length, 'sensor')}
        </button> ${incLink(parent.ticket)}</td></tr></tbody>
        <tbody class="cm-h-group-members" id="${esc(id)}"${open ? '' : ' hidden'}>${checks.map(checkRow).join('')}</tbody>`;
    }).join('');
    $('#cm-h-body').innerHTML = `
      ${feedNotes.length ? `<details class="card"><summary>Coverage gaps (${num(feedNotes.length)})</summary><ul>${feedNotes.map(x => `<li>${esc(x)}</li>`).join('')}</ul></details>` : ''}
      <div class="tablewrap"><table><thead><tr><th>Check</th><th>Result</th><th>Interval</th><th>Last attempt</th><th>Last usable result</th></tr></thead>
      ${rows || '<tbody><tr><td colspan="5" class="cm-empty">No checks match.</td></tr></tbody>'}</table></div>`;
    el.querySelectorAll('[data-health-group]').forEach(button => button.onclick = () => {
      const id = button.getAttribute('aria-controls');
      const members = document.getElementById(id);
      const open = members.hidden;
      members.hidden = !open;
      button.setAttribute('aria-expanded', String(open));
      if (open) expandedGroups.add(id);
      else expandedGroups.delete(id);
    });
    el.querySelectorAll('[data-health-send]').forEach(button => button.onclick = async () => {
      button.disabled = true;
      const instructions = await ask('Send agent', 'The Dispatcher will investigate this outage and follow your repair approval settings.', 'Optional instructions', 'Send agent');
      if (instructions === null) { button.disabled = false; return; }
      try {
        await cmSendAgent(button.dataset.healthSend, instructions);
        button.textContent = 'Agent sent';
      } catch (err) { toast(err.message, { err: true }); button.disabled = false; }
    });
    $('#cm-h-at').textContent = 'Refreshed ' + clockTime(new Date(), { second: '2-digit' });
  }
  async function draw(force) {
    const drawSeq = ++drawId;
    $('#cm-h-mode').value = p.mode || 'checks';
    if (p.mode !== 'items') return drawChecks(force, drawSeq);
    const items = (await cmCIs(force)).filter(x => x.port || x.checks);   // same set as lab_health_cis() (summary tiles)
    if (drawSeq !== drawId || !el.isConnected) return;
    const n = { '': items.length, down: 0, degraded: 0, error: 0, asleep: 0, ignored: 0, stale: 0, up: 0, unchecked: 0 };
    for (const x of items) n[cmHealth(x)]++;
    for (const b of el.querySelectorAll('[data-n]')) b.textContent = n[b.dataset.n];
    for (const b of el.querySelectorAll('#cm-h-seg [data-s]')) b.setAttribute('aria-pressed', String(b.dataset.s === (p.s || '')));
    const t = (p.q || '').toLowerCase();
    const shown = items.filter(x => (!p.s || cmHealth(x) === p.s) && (!t || [x.name, x.key, x.target, x.host_name].some(v => String(v || '').toLowerCase().includes(t))));
    const by = new Map();
    // backup CIs (group:backup:<pbs>:<guest>) get one "Backups" card per PBS instead of joining the PBS server's card
    const cardOf = x => x.type === 'server' ? x.key : x.type === 'backup' ? 'group:backup:' + x.address : 'server:' + (x.address || x.target);
    for (const x of shown) { const host = cardOf(x); if (!by.has(host)) by.set(host, []); by.get(host).push(x); }
    const rank = l => l.filter(x => cmHealth(x) === 'down').length * 1000 + l.filter(x => cmHealth(x) === 'degraded').length;
    const order = [...by].sort((a, b) => rank(b[1]) - rank(a[1]) || a[0].localeCompare(b[0], DISPLAY_LOCALE));
    $('#cm-h-body').innerHTML = shown.length ? `<div class="cm-hosts">${order.map(([host, list]) => {
      const backups = host.startsWith('group:backup:'), srv = backups ? 'server:' + host.slice(13) : host;
      const hostCi = cmCI(srv), down = list.filter(x => cmHealth(x) === 'down').length, warn = list.filter(x => cmHealth(x) === 'degraded').length;
      const title = backups ? 'Backups · ' + (hostCi?.name || srv.slice(7)) : hostCi?.name || srv.slice(7);
      return `<div class="cm-host"><header>${cmIco(backups ? 'backup' : 'server')}<b><button class="cm-link" data-ci="${esc(srv)}" style="color:var(--ink)">${esc(title)}</button></b>
        ${down ? `<span class="cm-tag bad">${down} down</span>` : ''}${warn ? `<span class="cm-tag warn">${warn} warning</span>` : ''}${down || warn ? '' : `<span class="cm-tag good">${list.length} ok</span>`}</header>
        <div class="cm-checks">${list.sort((a, b) => a.name.localeCompare(b.name, DISPLAY_LOCALE)).map(x => `<button class="cm-check" data-s="${cmHealth(x)}" data-ci="${esc(x.key)}" data-tab="health" title="${esc(CM_HEALTH_LABEL[cmHealth(x)])} · ${esc(x.checked_at ? ago(x.checked_at) : 'never')}">${esc(x.name)}<small>${x.checks ? esc(cmPlural(x.checks, 'check')) : esc(x.target) + ':' + esc(x.port) + ' TCP'}</small></button>`).join('')}</div></div>`;
    }).join('')}</div>` : `<div class="cm-empty">${items.length ? 'No checks match.' : 'No health checks configured. Typed checks live in health/checks in the agents repo (tools/deploy.sh health); a TCP port on a CI\'s Health tab is the quick fallback.'}</div>`;
    $('#cm-h-at').textContent = 'Refreshed ' + clockTime(new Date(), { second: '2-digit' }) + ' · every 30 s';
  }
  el.querySelector('#cm-h-mode').onchange = e => cmPatch({ mode: e.target.value === 'items' ? 'items' : null });
  el.querySelector('#cm-h-seg').onclick = e => { const b = e.target.closest('[data-s]'); if (b) cmPatch({ s: b.dataset.s || null }); };
  let qt; q.addEventListener('input', () => { clearTimeout(qt); qt = setTimeout(() => cmPatch({ q: q.value.trim() || null }), 200); });
  await draw();
  timer = setInterval(() => { if (!document.hidden) draw(true).catch(() => {}); }, 30_000);
  return { update(np) { p = { ...np }; draw().catch(() => {}); }, destroy() { clearInterval(timer); } };
};

// ---------------------------------------------------------------- data quality / agent upkeep
const CM_Q_TABS = [['review', 'Review queue'], ['gaps', 'Discovery gaps'], ['stale', 'Stale evidence'], ['jobs', 'Discovery jobs'], ['agents', 'Agents & refreshes'], ['closed', 'Closed gaps']];
function cmRing(pct) {
  const r = 50, c = 2 * Math.PI * r, col = pct >= 90 ? '--good' : pct >= 70 ? '--warning' : '--critical';
  return `<svg class="cm-ring" viewBox="0 0 120 120" role="img" aria-label="Data confidence ${pct}%"><circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--grid)" stroke-width="10"/>
    <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(${col})" stroke-width="10" stroke-linecap="round" stroke-dasharray="${c * pct / 100} ${c}" transform="rotate(-90 60 60)"/>
    <text x="60" y="62" text-anchor="middle">${pct}%</text><text class="lbl" x="60" y="80" text-anchor="middle">CONFIDENCE</text></svg>`;
}
CM.views.quality = async (el, params) => {
  let p = { ...params }, timer, rev = null, approvingAll = false;
  const agent = (ok, title, line, hint) => `<div class="cm-agent"><b>${cmState(ok ? 'up' : 'stale', '')}${esc(title)}</b><small>${line}</small>${!ok && hint ? `<small style="color:var(--ink-2)">${hint}</small>` : ''}</div>`;
  function summaryCard(s) {
    const e = s.edges, conf = e.total ? Math.round(100 * e.verified_fresh / e.total) : 0;
    const queued = s.jobs.by_status?.queued || 0, oldestQ = s.jobs.oldest_queued ? Date.now() - Date.parse(s.jobs.oldest_queued) : 0;
    const refreshAge = s.refresh?.finished_at ? Date.now() - Date.parse(s.refresh.finished_at) : Infinity;
    const hAge = s.health.last_check ? Date.now() - Date.parse(s.health.last_check) : Infinity;
    return `<div class="cm-score">${cmRing(conf)}<div style="display:grid;gap:12px">
      <div><b style="font-size:15px">${num(e.verified_fresh)} of ${num(e.total)} relationships are verified and were seen by discovery in the last 26 hours.</b>
        <div class="cm-muted" style="font-size:13px">${num(s.gaps.open)} open gaps on ${num(s.gaps.subjects)} items · ${num(e.proposed)} proposed and ${num(e.unverified)} probable links waiting for review · ${num((e.by_freshness?.ageing || 0) + (e.by_freshness?.stale || 0))} links not seen recently.</div></div>
      <div class="cm-agents">
        ${agent(s.refresh?.status === 'ok' && refreshAge < 26 * 3600e3, 'Topology refresh', s.refresh?.refresh_id ? `#${s.refresh.refresh_id} ${esc(s.refresh.status)} · ${esc(ago(s.refresh.finished_at || s.refresh.started_at))}` : 'never ran', 'Runs every 6 h once <span class="cm-mono">agents-cmdb-topology.timer</span> is enabled.')}
        ${agent(!queued || oldestQ < 15 * 60e3, 'Discovery worker', `${num(queued)} queued · ${num(s.jobs.by_status?.done || 0)} done · ${num(s.jobs.by_status?.failed || 0)} failed`, 'Jobs are waiting. Enable <span class="cm-mono">agents-cmdb-discover.timer</span> or run <span class="cm-mono">tools/cmdb_worker.py discover</span>.')}
        ${agent(hAge < 10 * 60e3, 'Health worker', s.health.last_check ? `last check ${esc(ago(s.health.last_check))} · ${num(s.health.configured)} checks` : 'no checks yet', 'Expected every 2 min from <span class="cm-mono">agents-cmdb-health.timer</span>.')}
      </div></div></div>`;
  }
  const s = await cmSummary();
  el.innerHTML = `<div class="cm-pad" style="max-width:none">
    <div class="cm-card" id="cm-q-summary">${summaryCard(s)}</div>
    <div class="cm-tabs" id="cm-q-tabs">${CM_Q_TABS.map(([id, l]) => `<button data-t="${id}" aria-selected="false">${l}<span class="cnt" data-c="${id}"></span></button>`).join('')}</div>
    <div id="cm-q-body"></div></div>`;
  const body = el.querySelector('#cm-q-body'), summary = el.querySelector('#cm-q-summary');
  el.querySelector('#cm-q-tabs').onclick = ev => { const b = ev.target.closest('[data-t]'); if (b) cmPatch({ t: b.dataset.t }); };
  const setCount = (id, n) => { const c = el.querySelector(`[data-c="${id}"]`); if (c) c.textContent = n ? num(n) : ''; };
  async function review(force) {
    if (!rev || force) { rev = await cmData('cmdb_review'); }
    setCount('review', rev.proposed.length); setCount('gaps', rev.gaps.length); setCount('stale', rev.stale_total); setCount('closed', rev.closed.length);
    return rev;
  }
  const relLine = r => `${cmCiLink(r.child, r.child_name)} <span class="cm-muted" style="font-size:12px">${esc(cmKind(r.kind).label.toLowerCase())}</span> ${cmCiLink(r.parent, r.parent_name)}`;
  async function draw() {
    clearInterval(timer);
    const tab = CM_Q_TABS.some(t => t[0] === p.t) ? p.t : 'review';
    for (const b of el.querySelectorAll('#cm-q-tabs [data-t]')) b.setAttribute('aria-selected', String(b.dataset.t === tab));
    body.innerHTML = cmLoading();
    const after = async () => { await review(true); if (body.isConnected) await draw(); cmBadges(); };
    if (tab === 'review') {
      const r = await review();
      body.innerHTML = r.proposed.length ? `<div class="cm-tools" style="margin-bottom:8px">
        <span class="cm-muted" style="font-size:13px;flex:1 1 300px">Links an agent or refresh proposed, or matched only probably (e.g. by name instead of MAC). Approving makes them count in blast radius.</span>
        <button class="btn sm ok" type="button" id="cm-review-all">Approve all</button></div>
        <div class="cm-scroll"><table class="cm-table"><thead><tr><th>Relationship</th><th class="hide-sm">Source</th><th>State</th><th class="hide-sm">Seen</th><th></th></tr></thead><tbody>
        ${r.proposed.map(x => `<tr><td>${relLine(x)}<details><summary class="cm-muted" style="font-size:12px">evidence</summary><pre class="cm-note cm-mono" style="font-size:11px">${esc(JSON.stringify(x.evidence || {}, null, 2))}</pre></details></td>
          <td class="hide-sm">${esc(x.source)}</td><td>${cmConf(x)}</td><td class="hide-sm">${esc(ago(x.last_seen))}</td>
          <td><div class="cm-btns" style="flex-wrap:nowrap"><button class="btn sm ok" data-review="approve" data-c="${esc(x.child)}" data-p="${esc(x.parent)}" data-k="${esc(x.kind)}">Approve</button><button class="btn sm" data-review="reject" data-c="${esc(x.child)}" data-p="${esc(x.parent)}" data-k="${esc(x.kind)}">Reject</button></div></td></tr>`).join('')}</tbody></table></div>`
        : `<div class="cm-empty">${cmI('check')}<br>Nothing to review. Every current relationship is verified.</div>`;
      cmWireRel(body, after);
      const approveAll = body.querySelector('#cm-review-all');
      const setApproving = active => {
        const button = body.querySelector('#cm-review-all');
        if (!button) return;
        button.disabled = active;
        button.textContent = active ? 'Approving…' : 'Approve all';
        for (const b of body.querySelectorAll('[data-review]')) b.disabled = active;
      };
      if (approvingAll) setApproving(true);
      if (approveAll) approveAll.onclick = async () => {
        const rowButtons = [...body.querySelectorAll('[data-review]')];
        if (rowButtons.some(b => b.disabled)) return;
        if (!confirm('Approve all pending relationships? Competing placements will stay in the review queue.')) return;
        approvingAll = true;
        setApproving(true);
        try {
          const res = await cmAct({ action: 'cmdb_rel_approve_all' });
          const message = `Approved ${cmPlural(res.approved, 'relationship')}`;
          toast(res.conflicts ? `${message}. ${cmPlural(res.conflicts, 'conflicting relationship')} left for individual review.` : message);
          await Promise.all([
            after(),
            cmSummary().then(s => { summary.innerHTML = summaryCard(s); }),
          ]);
        } catch (x) { toast(x.message, { err: true }); }
        finally {
          approvingAll = false;
          setApproving(false);
        }
      };
    } else if (tab === 'gaps') {
      const r = await review();
      const withAddr = r.gaps.filter(g => /^(198\.51\.100|192\.0\.2)\./.test(g.discovery?.target || ''));
      body.innerHTML = r.gaps.length ? `<div class="cm-tools" style="margin-bottom:10px"><span class="cm-muted" style="font-size:13px">Places where the CMDB knows it is missing evidence, highest impact first. Blast radius can be incomplete here.</span><span style="flex:1"></span>
          ${withAddr.length ? `<button class="btn sm primary" id="cm-gap-bulk">${cmI('bot')} Send top ${Math.min(10, withAddr.length)} to discovery agent</button>` : ''}</div>
        <div class="cm-scroll"><table class="cm-table"><thead><tr><th>Item</th><th>Missing evidence</th><th class="hide-sm num">Weight</th><th></th></tr></thead><tbody>
        ${r.gaps.map(g => `<tr><td>${cmCiLink(g.subject)}<br><span class="cm-tag">${esc(g.kind)}</span></td><td style="max-width:520px"><b style="font-size:13px">${esc(g.reason)}</b><div class="cm-muted" style="font-size:12px">${esc(g.needed)}</div></td>
          <td class="hide-sm num">${esc(g.weight)}</td>
          <td><div class="cm-btns" style="flex-wrap:nowrap"><button class="btn sm" data-gap-agent="${g.gap_id}" title="Queue a discovery job for this item">${cmI('bot')}</button><button class="btn sm ghost" data-gap-resolve="${g.gap_id}">Fixed</button><button class="btn sm ghost" data-gap-dismiss="${g.gap_id}">Dismiss</button></div></td></tr>`).join('')}</tbody></table></div>`
        : '<div class="cm-empty">No open discovery gaps.</div>';
      cmWireGaps(body, after);
      $('#cm-gap-bulk')?.addEventListener('click', async ev => {
        ev.target.disabled = true; let ok = 0;
        for (const g of withAddr.slice(0, 10)) { try { await cmAct({ action: 'cmdb_discover_gap', gap_id: g.gap_id }); ok++; } catch (x) {} }
        toast(`${ok} discovery job(s) queued`); cmPatch({ t: 'jobs' });
      });
    } else if (tab === 'stale') {
      const r = await review();
      body.innerHTML = r.stale.length ? `<p class="cm-muted" style="margin:0 0 8px;font-size:13px">Current links no refresh has confirmed for over 26 hours (${num(r.stale_total)}). Blast radius marks paths through them as unknown.</p>
        <div class="cm-scroll"><table class="cm-table"><thead><tr><th>Relationship</th><th class="hide-sm">Source</th><th>Last seen</th><th></th></tr></thead><tbody>
        ${r.stale.map(x => `<tr><td>${relLine(x)}</td><td class="hide-sm">${esc(x.source)}</td><td>${cmFresh(x.freshness)} <span class="cm-muted" style="font-size:12px">${esc(ago(x.last_seen))}</span></td>
          <td><div class="cm-btns" style="flex-wrap:nowrap">${cmEditable(x.child) && cmAddr(x.child) ? `<button class="btn sm" data-rediscover="${esc(x.child)}" title="Queue discovery">${cmI('bot')}</button>` : ''}<button class="btn sm ghost" data-retire data-c="${esc(x.child)}" data-p="${esc(x.parent)}" data-k="${esc(x.kind)}">Retire</button></div></td></tr>`).join('')}</tbody></table></div>`
        : `<div class="cm-empty">${cmI('check')}<br>All relationships were confirmed in the last 26 hours.</div>`;
      cmWireRel(body, after);
      body.querySelectorAll('[data-rediscover]').forEach(b => b.onclick = async () => {
        b.disabled = true; const k = b.dataset.rediscover;
        try { const res = await cmAct({ action: 'cmdb_discover', entity: k, target: cmAddr(k), message: 'Re-confirm stale relationships', subject: cmType(k) === 'service' ? cmFallbackName(k) : '', inspect_proxmox: cmType(k) === 'guest' }); toast(`Discovery #${res.job_id} queued`); }
        catch (x) { toast(x.message, { err: true }); b.disabled = false; }
      });
    } else if (tab === 'jobs') {
      const load = async () => {
        const j = await cmData('cmdb_jobs');
        setCount('jobs', (j.counts.queued || 0) + (j.counts.running || 0));
        if ((cmParse().params.t || 'review') !== 'jobs') return;
        body.innerHTML = `<div class="cm-tools" style="margin-bottom:10px"><span class="cm-legend" style="margin:0">${Object.entries(j.counts).map(([k, n]) => `<span><i style="--c:var(${{ queued: '--warning', running: '--s1', done: '--good', failed: '--critical' }[k] || '--neutral'})"></i>${esc(k)} <b>${num(n)}</b></span>`).join('')}</span>
          <span style="flex:1"></span><span class="cm-muted" style="font-size:12px">live · updates every 10 s</span></div>
          ${j.jobs.length ? `<div class="cm-scroll"><table class="cm-table"><thead><tr><th>Job</th><th>Item</th><th class="hide-sm">Target</th><th>Status</th><th class="hide-sm">Message / result</th><th class="hide-sm">Queued</th></tr></thead><tbody>
          ${j.jobs.map(x => `<tr data-ci="${esc(x.entity)}" data-tab="discovery"><td class="cm-mono">#${esc(x.job_id)}</td><td>${cmNameHTML(x.type, x.name || cmFallbackName(x.entity))}</td><td class="hide-sm cm-mono">${esc(x.target)}</td>
            <td><span class="cm-tag ${CM_JOB[x.status] || ''}">${esc(x.status)}</span></td><td class="hide-sm" style="max-width:420px;font-size:12.5px">${esc(x.result?.note || x.message || '')}${x.result?.count != null ? ` <span class="cm-muted">· ${x.result.count} observed</span>` : ''}</td>
            <td class="hide-sm" title="${esc(clock(x.created_at))}">${esc(ago(x.created_at))}</td></tr>`).join('')}</tbody></table></div>` : '<div class="cm-empty">No discovery jobs yet. Queue one from any item, gap or stale link.</div>'}`;
      };
      await load();
      timer = setInterval(() => { if (!document.hidden) load().catch(() => {}); }, 10_000);
    } else if (tab === 'agents') {
      const r = await cmData('cmdb_refreshes');
      body.innerHTML = `<div class="cm-grid c2">
        <div class="cm-card"><header><h2>How the CMDB stays current</h2></header>
          <div class="cm-timeline">
            <div><i style="--c:var(--good)"></i><div><div class="d"><b>Health worker</b> · every 2 min</div><div class="t">TCP-checks every item with a port and records up/down.</div></div></div>
            <div><i style="--c:var(--s1)"></i><div><div class="d"><b>Topology refresh</b> · every 6 h</div><div class="t">Seven sources (Proxmox guests, cluster, storage, guest identity, Docker, systemd, Traefik) import relationships. Moves keep history, gone items retire only after a complete source run, uncertain matches arrive as proposed links for review.</div></div></div>
            <div><i style="--c:var(--s7)"></i><div><div class="d"><b>Discovery worker</b> · every 5 min, drains the queue</div><div class="t">Inspects hosts queued from items, gaps or stale links through the jumphost and records what runs there.</div></div></div>
            <div><i style="--c:var(--warning)"></i><div><div class="d"><b>You</b> · Review queue</div><div class="t">Approve or reject proposed links, close gaps, retire what is gone. Every change is attributed (ui, worker, refresh, health).</div></div></div>
          </div>
          <p class="cm-muted" style="font-size:12px;margin:8px 0 0">Run a refresh by hand: <span class="cm-mono">tools/topology_refresh.py --apply</span></p></div>
        <div class="cm-card"><header><h2>Refresh history</h2><span class="sub">last ${r.refreshes.length}</span></header>
          ${r.refreshes.map(x => `<div class="cm-refresh"><div><span class="cm-tag ${x.status === 'ok' ? 'good' : x.status === 'failed' ? 'bad' : 'warn'}">#${esc(x.refresh_id)} ${esc(x.status)}</span><div class="cm-muted" style="font-size:11.5px;margin-top:3px">${esc(clock(x.started_at))}</div></div>
            <div class="cm-src">${x.sources.map(src => `<span class="cm-tag ${src.status === 'ok' ? '' : src.status === 'failed' ? 'bad' : 'warn'}" title="${esc(src.detail)}">${esc(src.source)} ${num(src.edges)}</span>`).join('') || '<span class="cm-muted">no sources</span>'}</div></div>`).join('') || '<p class="cm-empty">No refreshes yet.</p>'}</div></div>`;
    } else if (tab === 'closed') {
      const r = await review();
      body.innerHTML = r.closed.length ? `<div class="cm-scroll"><table class="cm-table"><thead><tr><th>Item</th><th>Gap</th><th>Closed</th><th class="hide-sm">Note</th><th></th></tr></thead><tbody>
        ${r.closed.map(g => `<tr><td>${cmCiLink(g.subject)}</td><td style="font-size:13px">${esc(g.reason)}</td><td><span class="cm-tag">${esc(g.status)}</span> <span class="cm-muted" style="font-size:12px">${esc(ago(g.resolved_at))}</span></td>
          <td class="hide-sm">${esc(g.resolution || '')}</td><td><button class="btn sm ghost" data-reopen="${g.gap_id}">Reopen</button></td></tr>`).join('')}</tbody></table></div>` : '<div class="cm-empty">No closed gaps.</div>';
      body.querySelectorAll('[data-reopen]').forEach(b => b.onclick = async () => { try { await cmAct({ action: 'cmdb_gap_reopen', gap_id: b.dataset.reopen }); toast('Gap reopened'); after(); } catch (x) { toast(x.message, { err: true }); } });
    }
  }
  await review();
  await draw();
  return {
    update(np) { const changed = (np.t || '') !== (p.t || ''); p = { ...np }; if (changed) draw().catch(x => { $('#cm-q-body').innerHTML = cmErr(x); }); },
    destroy() { clearInterval(timer); },
  };
};

// ---------------------------------------------------------------- boot
CM.reloadSummary = performance.getEntriesByType('navigation')[0]?.type === 'reload';
CM.reloadCIs = CM.reloadSummary && ['cis', 'health'].includes(cmParse().name);
CM.openPalette = shell('cmdb', (key, mode, action) => {
  if (action === 'map') cmGo('map', { focus: key });
  else if (action === 'impact') cmGo('impact', { root: key });
  else if (mode === 'focus') cmPatch({ focus: key }, false);
  else if (mode === 'root') cmPatch({ root: key, at: null, ticket: null }, false);
  else cmOpen(key);
});
bootAgents();
cmShell();
addEventListener('DOMContentLoaded', () => { cmBadges(); cmRoute(); });
