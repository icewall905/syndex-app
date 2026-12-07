/* CMDB graph views: topology map and blast radius, both on Cytoscape.js.
   Edges are drawn provider -> dependent (the direction impact flows); data edges are child depends on parent. */
let cmGraphReady;
function cmLoadGraph() {
  const cdn = 'https://cdnjs.cloudflare.com/ajax/libs/';
  const npm = 'https://cdn.jsdelivr.net/npm/';
  cmGraphReady ||= (window.cytoscape ? Promise.resolve() :
    loadScript(cdn + 'cytoscape/3.30.2/cytoscape.min.js')).then(async () => {
    if (!window.cytoscape) throw new Error('The graph library did not load.');
    await Promise.allSettled([
      window.cytoscapeDagre ? null : (async () => {
        if (!window.dagre) await loadScript(cdn + 'dagre/0.8.5/dagre.min.js');
        await loadScript(npm + 'cytoscape-dagre@2.5.0/cytoscape-dagre.min.js');
      })(),
      window.cytoscapeFcose ? null : (async () => {
        if (!window.layoutBase) await loadScript(npm + 'layout-base@2.0.1/layout-base.min.js');
        if (!window.coseBase) await loadScript(npm + 'cose-base@2.2.0/cose-base.min.js');
        await loadScript(npm + 'cytoscape-fcose@2.2.0/cytoscape-fcose.min.js');
      })(),
    ]);
    try { if (window.cytoscapeDagre) cytoscape.use(cytoscapeDagre); } catch (e) {}
    try { if (window.cytoscapeFcose) cytoscape.use(cytoscapeFcose); } catch (e) {}
  }).catch(() => {
    cmGraphReady = null;
    throw new Error('The graph library could not load. Reopen this view to retry.');
  });
  return cmGraphReady;
}
const CMG = { iconCache: new Map() };
const CMG_SIZE = { cluster: 54, server: 44, guest: 40, datastore: 34, compose: 32, route: 30, service: 26, group: 30, unknown: 26, bundle: 40 };
const CMG_HEALTH_COL = { up: '--good', down: '--critical', stale: '--warning' };

function cmgColor(v) { return css(v) || '#888'; }
function cmgIcon(type, color = '#ffffff') {
  const k = type + color;
  if (!CMG.iconCache.has(k)) {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${CM_PATHS[type] || CM_PATHS.unknown}</svg>`;
    CMG.iconCache.set(k, 'data:image/svg+xml;utf8,' + encodeURIComponent(svg));
  }
  return CMG.iconCache.get(k);
}
function cmgStyle(mode) {
  const ink = cmgColor('--ink'), ink2 = cmgColor('--ink-2'), surface = cmgColor('--surface'), page = cmgColor('--page'), accent = cmgColor('--accent');
  const style = [
    { selector: 'node', style: {
      'width': 'data(size)', 'height': 'data(size)', 'shape': 'ellipse', 'background-color': 'data(color)',
      'background-image': 'data(icon)', 'background-width': '56%', 'background-height': '56%', 'background-clip': 'none',
      'border-width': 'data(bw)', 'border-color': 'data(bc)', 'border-opacity': 1,
      'label': 'data(label)', 'font-size': 11, 'font-weight': 600, 'color': ink, 'text-valign': 'bottom', 'text-margin-y': 5,
      'text-wrap': 'ellipsis', 'text-max-width': 130, 'text-background-color': page, 'text-background-opacity': .82,
      'text-background-padding': 2, 'text-background-shape': 'roundrectangle', 'min-zoomed-font-size': 7,
      'transition-property': 'opacity, border-width', 'transition-duration': 180 } },
    { selector: 'node[type="server"], node[type="guest"], node[type="cluster"], node[type="datastore"]', style: { 'shape': 'round-rectangle' } },
    { selector: 'node[type="route"]', style: { 'shape': 'round-diamond' } },
    { selector: 'node[type="compose"]', style: { 'shape': 'round-hexagon' } },
    { selector: 'node.dashed', style: { 'border-style': 'dashed' } },
    { selector: 'node.stopped', style: { 'background-opacity': .35 } },
    { selector: 'node.bundle', style: { 'background-color': surface, 'background-image': 'none', 'border-width': 2, 'border-style': 'dashed', 'border-color': ink2,
      'label': 'data(label)', 'text-valign': 'center', 'text-margin-y': 0, 'font-size': 11, 'text-background-opacity': 0, 'color': ink2, 'shape': 'round-rectangle', 'width': 84, 'height': 30 } },
    { selector: 'node:parent', style: { 'background-color': cmgColor('--surface-2'), 'background-opacity': .55, 'background-image': 'none', 'border-width': 1.5, 'border-color': 'data(color)',
      'shape': 'round-rectangle', 'text-valign': 'top', 'text-margin-y': -4, 'padding': 14 } },
    { selector: 'node.focus', style: { 'border-width': 5, 'border-color': accent, 'font-size': 13, 'z-index': 10 } },
    { selector: 'node:selected', style: { 'overlay-color': accent, 'overlay-opacity': .18, 'overlay-padding': 7, 'z-index': 11 } },
    { selector: 'edge', style: {
      'width': 1.6, 'line-color': 'data(color)', 'target-arrow-color': 'data(color)', 'target-arrow-shape': 'triangle', 'arrow-scale': .8,
      'curve-style': mode === 'haystack' ? 'haystack' : 'bezier', 'opacity': .62, 'transition-property': 'opacity', 'transition-duration': 180 } },
    { selector: 'edge.unverified', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 4] } },
    { selector: 'edge.stale', style: { 'opacity': .28 } },
    { selector: 'edge.nav', style: { 'line-style': 'dotted', 'target-arrow-shape': 'none', 'width': 1.2 } },
    { selector: '.faded', style: { 'opacity': .1, 'text-opacity': .15 } },
    { selector: 'edge.hl', style: { 'width': 3.2, 'opacity': 1, 'z-index': 9 } },
    { selector: 'node.hl', style: { 'opacity': 1, 'text-opacity': 1 } },
    { selector: 'node.path', style: { 'border-width': 5, 'border-color': accent } },
    { selector: 'edge.path', style: { 'width': 4, 'line-color': accent, 'target-arrow-color': accent, 'opacity': 1, 'z-index': 12 } },
    { selector: '.hidden', style: { 'display': 'none' } },
  ];
  if (mode === 'impact') style.push(
    { selector: 'node', style: { 'font-size': 10, 'min-zoomed-font-size': 9 } },
    { selector: 'node.root', style: { 'border-width': 6, 'border-color': cmgColor('--critical'), 'font-size': 14, 'min-zoomed-font-size': 0, 'z-index': 20 } },
    { selector: 'node.pre', style: { 'opacity': 0 } },
    { selector: 'edge.pre', style: { 'opacity': 0 } },
  );
  return style;
}
function cmgNodeData(n, extra = {}) {
  const type = n.type || cmType(n.key), h = cmHealth(n);
  return {
    id: n.key, key: n.key, type, label: n.name || cmFallbackName(n.key), sub: n.subtitle || '',
    size: CMG_SIZE[type] || 28, color: cmgColor(cmT(type).c), icon: cmgIcon(type),
    bw: h === 'unchecked' ? 0 : 3, bc: cmgColor(CMG_HEALTH_COL[h] || '--neutral'), health: h, ...extra,
  };
}
function cmgPng(cy, name) {
  const a = document.createElement('a');
  a.href = cy.png({ full: true, scale: 2, bg: cmgColor('--page') });
  a.download = name.replace(/[^a-z0-9.-]+/gi, '_') + '.png';
  a.click();
}
function cmgZoomHTML() {
  return `<div class="cm-float cm-zoom"><button data-z="in" title="Zoom in">+</button><button data-z="out" title="Zoom out">−</button>
    <button data-z="fit" title="Fit to screen">${cmI('fit')}</button><button data-z="png" title="Export PNG">${cmI('image')}</button></div>`;
}
function cmgWireZoom(root, cy, name) {
  root.querySelector('.cm-zoom').onclick = e => {
    const z = e.target.closest('[data-z]')?.dataset.z; if (!z) return;
    const c = { x: cy.width() / 2, y: cy.height() / 2 };
    if (z === 'in') cy.zoom({ level: cy.zoom() * 1.3, renderedPosition: c });
    else if (z === 'out') cy.zoom({ level: cy.zoom() / 1.3, renderedPosition: c });
    else if (z === 'fit') cy.animate({ fit: { eles: cy.elements(':visible'), padding: 40 } }, { duration: 300 });
    else cmgPng(cy, name());
  };
}
function cmgTip(root, cy) {
  const tip = root.querySelector('.cm-tip');
  cy.on('mouseover', 'node', e => {
    const d = e.target.data();
    if (d.bundle) return;
    tip.innerHTML = `<b>${esc(d.label)}</b><span class="cm-muted">${esc(cmT(d.type).label)}${d.sub ? ' · ' + esc(d.sub) : ''}</span>${d.health && d.health !== 'unchecked' ? '<br>' + cmState(d.health, CM_HEALTH_LABEL[d.health]) : ''}${d.sevLabel ? `<br><span class="cm-state"><i class="cm-dot" style="--c:${cmSevColor(d.sev)}"></i>${esc(d.sevLabel)}</span>` : ''}`;
    const p = e.target.renderedPosition();
    tip.style.left = Math.min(p.x + 16, cy.width() - 290) + 'px'; tip.style.top = (p.y + 14) + 'px'; tip.style.display = 'block';
  });
  cy.on('mouseout', 'node', () => { tip.style.display = 'none'; });
  cy.on('viewport', () => { tip.style.display = 'none'; });
}
function cmgHover(cy) {
  cy.on('mouseover', 'node', e => {
    if (cy.$('.path').length) return;
    const nb = e.target.closedNeighborhood();
    cy.batch(() => { cy.elements().addClass('faded'); nb.removeClass('faded').addClass('hl'); });
  });
  cy.on('mouseout', 'node', () => cy.batch(() => cy.elements().removeClass('faded hl')));
}

// ================================================================ topology map
CM.views.map = async (el, params) => {
  if (!window.cytoscape) throw new Error('The graph library did not load (cdnjs / jsdelivr unreachable).');
  const st = {
    focus: params.focus || CM.summary?.hotspots?.[0]?.key || SITE.default_focus || '',
    depth: Math.min(Math.max(Number(params.depth) || 2, 1), 4),
    kinds: params.kinds || '', hide: new Set((params.hide || '').split(',').filter(Boolean)),
    layout: params.layout === 'tree' ? 'tree' : 'organic', nest: params.nest === '1',
    nodes: new Map(), edges: new Map(), open: new Set(), trail: [], trailAt: -1, gen: 0, pathOn: false,
  };
  el.innerHTML = `<div class="cm-stage"><div class="cm-canvas" id="cmg-canvas"><div class="cm-cy" id="cmg-cy"></div>
    <div class="cm-float cm-ctl">
      <button class="cm-palette-btn" id="cmg-focus" type="button" style="min-width:0;width:100%">${cmI('focus').replace('<svg', '<svg width="15" height="15"')}<span id="cmg-focus-name" style="color:var(--ink);font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">…</span><kbd>change</kbd></button>
      <div class="line"><span class="cm-muted" style="font-size:12px;width:44px">Depth</span><div class="cm-seg" id="cmg-depth">${[1, 2, 3, 4].map(d => `<button data-d="${d}" aria-pressed="false">${d}</button>`).join('')}</div></div>
      <div class="line"><span class="cm-muted" style="font-size:12px;width:44px">Layout</span><div class="cm-seg" id="cmg-layout"><button data-l="organic" aria-pressed="false">Organic</button><button data-l="tree" aria-pressed="false">Hierarchy</button></div></div>
      <label class="line" style="font-size:12.5px;cursor:pointer"><input type="checkbox" id="cmg-nest"> Nest services inside their host</label>
      <details class="more"><summary>Relationships</summary><div class="cm-legend" id="cmg-kinds"></div></details>
      <details class="more"><summary>Item types</summary><div class="cm-legend" id="cmg-types"></div></details>
    </div>
    <nav class="cm-float cm-trail" id="cmg-trail" aria-label="Navigation trail" hidden></nav>
    <div class="cm-float cm-hint" id="cmg-hint">Click for details · double-click to expand · right-click for actions · lines flow from provider to dependent</div>
    <div class="cm-float cm-stat" id="cmg-stat"></div>
    ${cmgZoomHTML()}
    <div class="cm-float cm-menu" id="cmg-menu"></div><div class="cm-float cm-tip"></div>
  </div></div>`;
  const cy = cytoscape({ container: $('#cmg-cy'), wheelSensitivity: .25, minZoom: .05, maxZoom: 3, boxSelectionEnabled: false, style: cmgStyle() });
  const menu = $('#cmg-menu');
  try { if (localStorage.getItem('cm-hint-seen')) $('#cmg-hint').hidden = true; else setTimeout(() => { $('#cmg-hint') && ($('#cmg-hint').hidden = true); try { localStorage.setItem('cm-hint-seen', '1'); } catch (e) {} }, 9000); } catch (e) {}

  function setParams(changes) { cmPatch(changes, true); }
  function drawControls() {
    $('#cmg-focus-name').textContent = st.nodes.get(st.focus)?.name || cmCI(st.focus)?.name || cmFallbackName(st.focus);
    for (const b of el.querySelectorAll('#cmg-depth [data-d]')) b.setAttribute('aria-pressed', String(Number(b.dataset.d) === st.depth));
    for (const b of el.querySelectorAll('#cmg-layout [data-l]')) b.setAttribute('aria-pressed', String(b.dataset.l === st.layout));
    $('#cmg-nest').checked = st.nest;
    const only = st.kinds ? st.kinds.split(',') : null;
    const present = new Map(); for (const e of st.edges.values()) present.set(e.kind, (present.get(e.kind) || 0) + 1);
    $('#cmg-kinds').innerHTML = Object.entries(CM_KINDS).map(([k, v]) => `<button data-kind="${k}" aria-pressed="${!only || only.includes(k)}"><i style="--c:var(${v.c})"></i>${esc(v.label)}${present.get(k) ? ` <b>${present.get(k)}</b>` : ''}</button>`).join('');
    const types = new Map(); for (const n of st.nodes.values()) types.set(n.type, (types.get(n.type) || 0) + 1);
    $('#cmg-types').innerHTML = [...types].map(([t, n]) => `<button data-type="${t}" aria-pressed="${!st.hide.has(t)}"><i style="--c:var(${cmT(t).c})"></i>${esc(cmT(t).plural)} <b>${n}</b></button>`).join('');
    const tr = $('#cmg-trail');
    tr.hidden = st.trail.length < 2;
    tr.innerHTML = st.trail.map((k, i) => `${i ? '<span>›</span>' : ''}<button data-step="${i}" ${i === st.trailAt ? 'aria-current="location"' : ''}>${esc(st.nodes.get(k)?.name || cmFallbackName(k))}</button>`).join('');
  }
  el.querySelector('#cmg-focus').onclick = () => CM.openPalette('focus');
  el.querySelector('#cmg-depth').onclick = e => { const b = e.target.closest('[data-d]'); if (b) setParams({ depth: b.dataset.d === '2' ? null : b.dataset.d }); };
  el.querySelector('#cmg-layout').onclick = e => { const b = e.target.closest('[data-l]'); if (b) setParams({ layout: b.dataset.l === 'organic' ? null : b.dataset.l }); };
  $('#cmg-nest').onchange = e => setParams({ nest: e.target.checked ? '1' : null });
  $('#cmg-kinds').onclick = e => {
    const b = e.target.closest('[data-kind]'); if (!b) return;
    let on = st.kinds ? st.kinds.split(',') : Object.keys(CM_KINDS);
    on = on.includes(b.dataset.kind) ? on.filter(k => k !== b.dataset.kind) : [...on, b.dataset.kind];
    setParams({ kinds: on.length === Object.keys(CM_KINDS).length || !on.length ? null : on.join(',') });
  };
  $('#cmg-types').onclick = e => {
    const b = e.target.closest('[data-type]'); if (!b) return;
    st.hide.has(b.dataset.type) ? st.hide.delete(b.dataset.type) : st.hide.add(b.dataset.type);
    setParams({ hide: [...st.hide].join(',') || null });
  };
  $('#cmg-trail').onclick = e => { const b = e.target.closest('[data-step]'); if (!b) return; st.trailAt = Number(b.dataset.step); st.fromTrail = true; setParams({ focus: st.trail[st.trailAt] }); };
  cmgWireZoom(el, cy, () => 'topology-' + cmFallbackName(st.focus));

  // ---- data
  function merge(d) {
    for (const n of d.nodes) {
      const prev = st.nodes.get(n.key);
      st.nodes.set(n.key, { ...prev, ...n, dist: prev ? Math.min(prev.dist ?? 9, n.dist ?? 9) : n.dist });
    }
    for (const e of d.edges) st.edges.set(e.child + '|' + e.parent + '|' + e.kind, e);
  }
  async function load() {
    const my = ++st.gen;
    $('#cmg-stat').innerHTML = '<span class="cm-spin"></span> Loading topology…';
    const q = { focus: st.focus, depth: st.depth, groups: true, kinds: st.kinds ? st.kinds.split(',') : [], types: [] };
    const d = await cmData('topology', JSON.stringify(q));
    if (my !== st.gen) return;
    st.nodes.clear(); st.edges.clear(); st.open.clear(); st.gaps = d.gaps || [];
    merge(d);
    if (!st.fromTrail) { st.trail = st.trail.slice(0, st.trailAt + 1); if (st.trail[st.trail.length - 1] !== st.focus) st.trail.push(st.focus); st.trailAt = st.trail.length - 1; }
    st.fromTrail = false;
    render(true);
  }
  async function expand(key) {
    if (key.startsWith('bundle:')) { st.open.add(key.slice(7)); render(false, key.slice(7)); return; }
    $('#cmg-stat').innerHTML = '<span class="cm-spin"></span> Expanding…';
    const q = { focus: key, depth: 1, groups: true, kinds: st.kinds ? st.kinds.split(',') : [], types: [] };
    try {
      const d = await cmData('topology', JSON.stringify(q));
      const before = st.nodes.size;
      for (const n of d.nodes) n.dist = (st.nodes.get(key)?.dist ?? 0) + 1;
      merge(d); st.open.add(key);
      render(false, key);
      toast(st.nodes.size - before ? `${st.nodes.size - before} new items around ${st.nodes.get(key)?.name || key}` : 'Nothing new around this item');
    } catch (e) { toast(e.message, { err: true }); render(false); }
  }

  // ---- elements
  function build() {
    const visible = new Set([...st.nodes.values()].filter(n => !st.hide.has(n.type) || n.key === st.focus).map(n => n.key));
    const edges = [...st.edges.values()].filter(e => visible.has(e.child) && visible.has(e.parent));
    // bundle crowds of leaf children (services on a busy host) unless the host was opened
    const deg = new Map(); for (const e of edges) { deg.set(e.child, (deg.get(e.child) || 0) + 1); deg.set(e.parent, (deg.get(e.parent) || 0) + 1); }
    const leafKids = new Map();
    for (const e of edges) if (deg.get(e.child) === 1 && e.child !== st.focus && !st.open.has(e.child)) {
      if (!leafKids.has(e.parent)) leafKids.set(e.parent, []);
      leafKids.get(e.parent).push(e);
    }
    const bundled = new Set(), bundles = [];
    const limit = st.nest ? 60 : 12;
    for (const [p, list] of leafKids) if (list.length > limit && !st.open.has(p)) {
      list.forEach(e => bundled.add(e.child));
      const types = new Set(list.map(e => st.nodes.get(e.child)?.type));
      bundles.push({ parent: p, n: list.length, kind: list[0].kind, label: `+${list.length} ${types.size === 1 ? cmT([...types][0]).plural.toLowerCase() : 'items'}` });
    }
    const nestParent = new Map();
    if (st.nest) for (const e of edges) if (e.kind === 'runs_on' && !bundled.has(e.child) && visible.has(e.parent)) nestParent.set(e.child, e.parent);
    const els = [];
    for (const n of st.nodes.values()) {
      if (!visible.has(n.key) || bundled.has(n.key)) continue;
      const cls = [n.key === st.focus ? 'focus' : '', n.runtime_state && n.runtime_state !== 'running' ? 'stopped' : '', st.gaps?.some(g => g.subject === n.key) ? 'dashed' : ''].filter(Boolean).join(' ');
      els.push({ group: 'nodes', data: cmgNodeData(n, { dist: n.dist ?? 0, parent: nestParent.get(n.key) }), classes: cls });
    }
    for (const b of bundles) els.push({ group: 'nodes', data: { id: 'bundle:' + b.parent, key: 'bundle:' + b.parent, bundle: true, label: b.label, type: 'bundle', size: 40, color: '#888', icon: 'none', bw: 2, bc: '#888' }, classes: 'bundle' });
    for (const e of edges) {
      if (bundled.has(e.child) || nestParent.get(e.child) === e.parent) continue;
      const fresh = e.last_seen && Date.now() - Date.parse(e.last_seen) < 26 * 3600e3;
      els.push({ group: 'edges', data: { id: e.child + '|' + e.parent + '|' + e.kind, source: e.parent, target: e.child, kind: e.kind, color: cmgColor(cmKind(e.kind).c), raw: e },
        classes: [e.state === 'proposed' || e.confidence !== 'verified' ? 'unverified' : '', fresh ? '' : 'stale', e.kind === 'member_of' ? 'nav' : ''].filter(Boolean).join(' ') });
    }
    for (const b of bundles) els.push({ group: 'edges', data: { id: 'bundle-e:' + b.parent, source: b.parent, target: 'bundle:' + b.parent, kind: b.kind, color: cmgColor(cmKind(b.kind).c) } });
    return { els, bundles: bundles.length, bundledN: bundled.size };
  }
  function layoutOpts(fit, around) {
    const organic = st.layout === 'organic' || st.nest || !window.cytoscapeDagre;
    if (organic && window.cytoscapeFcose) return { name: 'fcose', quality: 'default', randomize: fit, animate: !fit, animationDuration: 450, fit, padding: 40,
      nodeRepulsion: 9000, idealEdgeLength: 90, nodeSeparation: 60, packComponents: true, nestingFactor: .6 };
    if (organic) return { name: 'cose', animate: false, fit, padding: 40 };
    return { name: 'dagre', rankDir: 'TB', rankSep: 90, nodeSep: 14, edgeSep: 8, animate: !fit, animationDuration: 400, fit, padding: 40 };
  }
  function render(fit, around) {
    const { els, bundles, bundledN } = build();
    const many = els.filter(x => x.group === 'edges').length > 900;
    cy.style(cmgStyle(many ? 'haystack' : ''));
    const old = new Map(cy.nodes().map(n => [n.id(), n.position()]));
    cy.batch(() => { cy.elements().remove(); cy.add(els); });
    if (!fit) cy.nodes().forEach(n => { const p = old.get(n.id()) || (around && old.get(around)); if (p) n.position({ ...p }); });
    const l = cy.layout(layoutOpts(fit, around));
    l.one('layoutstop', () => {
      if (!fit && around && cy.$id(around).length) cy.animate({ center: { eles: cy.$id(around) } }, { duration: 300 });
      if (CM.insp?.key && cy.$id(CM.insp.key).length) cy.$id(CM.insp.key).select();
    });
    l.run();
    const nodes = cy.nodes(':childless').filter(n => !n.data('bundle')).length;
    $('#cmg-stat').innerHTML = `<span><b>${num(nodes)}</b> items</span><span><b>${num(cy.edges().length)}</b> links</span>${bundles ? `<span class="cm-muted">${num(bundledN)} grouped · click a group to open it</span>` : ''}${st.gaps?.length ? `<span class="cm-tag warn" title="Dashed borders mark items with open discovery gaps">${st.gaps.length} gaps</span>` : ''}`;
    drawControls();
  }

  // ---- interactions
  cmgTip(el, cy); cmgHover(cy);
  const clearPath = () => cy.elements().removeClass('path faded');
  cy.on('tap', 'node', e => {
    menu.classList.remove('open');
    const d = e.target.data();
    if (d.bundle) return expand(d.key);
    clearPath(); cmOpen(d.key);
  });
  cy.on('tap', e => { if (e.target === cy) { menu.classList.remove('open'); clearPath(); } });
  cy.on('dbltap', 'node', e => { const d = e.target.data(); if (!d.bundle) expand(d.key); });
  cy.on('cxttap', 'node', e => {
    const d = e.target.data(); if (d.bundle) return expand(d.key);
    const p = e.renderedPosition || e.target.renderedPosition();
    menu.innerHTML = `<div style="padding:6px 10px 4px;font-weight:650;font-size:13px">${esc(d.label)}</div><hr>
      <button data-m="open">${cmI('cis')} Open details</button><button data-m="focus">${cmI('focus')} Focus here</button>
      <button data-m="expand">${cmI('expand')} Expand neighbours</button>${d.key !== st.focus ? `<button data-m="path">${cmI('path')} Highlight path to ${esc(st.nodes.get(st.focus)?.name || 'focus')}</button>` : ''}
      <button data-m="hide">${cmI('hide')} Hide from map</button><hr>
      <button data-m="impact">${cmI('impact')} Blast radius</button>${cmEditable(d.key) ? `<button data-m="discover">${cmI('bot')} Ask discovery agent</button>` : ''}`;
    menu.style.left = Math.min(p.x + 8, cy.width() - 230) + 'px'; menu.style.top = Math.min(p.y + 8, cy.height() - 280) + 'px';
    menu.classList.add('open');
    menu.onclick = ev => {
      const m = ev.target.closest('[data-m]')?.dataset.m; if (!m) return;
      menu.classList.remove('open');
      if (m === 'open') cmOpen(d.key);
      else if (m === 'focus') setParams({ focus: d.key });
      else if (m === 'expand') expand(d.key);
      else if (m === 'hide') { st.nodes.delete(d.key); render(false); }
      else if (m === 'impact') cmGo('impact', { root: d.key });
      else if (m === 'discover') cmOpen(d.key, 'discovery');
      else if (m === 'path') {
        const r = cy.elements().aStar({ root: cy.$id(st.focus), goal: cy.$id(d.key), directed: false });
        if (!r.found) { toast('No path on the current map'); return; }
        cy.batch(() => { cy.elements().addClass('faded'); r.path.removeClass('faded').addClass('path'); });
      }
    };
  });
  document.addEventListener('keydown', st.key = e => { if (e.key === 'Escape') { menu.classList.remove('open'); clearPath(); } });

  await load();
  return {
    update(np) {
      const nf = np.focus || st.focus, nd = Math.min(Math.max(Number(np.depth) || 2, 1), 4), nk = np.kinds || '';
      const nh = np.hide || '', nl = np.layout === 'tree' ? 'tree' : 'organic', nn = np.nest === '1';
      const reload = nf !== st.focus || nd !== st.depth || nk !== st.kinds;
      const rerender = nh !== [...st.hide].join(',') || nl !== st.layout || nn !== st.nest;
      st.focus = nf; st.depth = nd; st.kinds = nk; st.hide = new Set(nh.split(',').filter(Boolean)); st.layout = nl; st.nest = nn;
      if (reload) load().catch(e => toast(e.message, { err: true })); else if (rerender) render(true);
    },
    select(key) { cy.$(':selected').unselect(); if (key && cy.$id(key).length) { cy.$id(key).select(); } },
    resize() { cy.resize(); },
    restyle() { CMG.iconCache.clear(); render(false); },
    destroy() { document.removeEventListener('keydown', st.key); cy.destroy(); },
  };
};

// ================================================================ blast radius
const CM_SEV_ORDER = ['confirmed_down', 'expected_impact', 'degraded', 'unknown', 'not_running'];
const cmTypeRank = t => { const i = ['guest', 'server', 'service', 'route', 'compose', 'datastore', 'cluster'].indexOf(t); return i < 0 ? 99 : i; };
CM.views.impact = async (el, params) => {
  if (!params.root) return cmImpactPicker(el);
  if (!window.cytoscape) throw new Error('The graph library did not load (cdnjs / jsdelivr unreachable).');
  const st = { root: params.root, at: params.at || '', ticket: params.ticket || '', depth: Number(params.depth) || 6, sev: new Set(CM_SEV_ORDER), type: '', q: '', tab: 'impact', limit: 150, gen: 0 };
  const local = iso => { if (!iso) return ''; const d = new Date(iso); return new Date(d - d.getTimezoneOffset() * 60e3).toISOString().slice(0, 16); };
  const [asOfDate, asOfTime = ''] = local(st.at).split('T');
  el.innerHTML = `<div class="cm-stage"><div class="cm-canvas"><div class="cm-cy" id="cmi-cy"></div>
      <div class="cm-float cm-stat" id="cmi-stat"></div>${cmgZoomHTML()}<div class="cm-float cm-tip"></div>
      <div class="cm-float cm-hint" style="max-width:260px"><b style="font-size:12.5px">Read-only simulation.</b> Rings are hops from the failed item; colour is the expected effect.
        <span class="cm-legend" style="margin-top:6px">${CM_SEV_ORDER.map(s => `<span><i style="--c:${cmSevColor(s)}"></i>${CM_SEV[s]}</span>`).join('')}</span></div></div>
    <aside class="cm-side"><div class="cm-side-head">
      <div style="display:flex;gap:10px;align-items:center"><span class="cm-ico lg" style="--c:var(--critical)">${cmI('impact')}</span><div style="min-width:0;flex:1">
        <div class="cm-muted" style="font-size:11.5px">If this fails</div><h2 id="cmi-title" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(cmCI(st.root)?.name || cmFallbackName(st.root))}</h2></div>
        <button class="btn sm" id="cmi-change" title="Simulate another item">Change</button></div>
      <div class="cm-tools" style="gap:6px"><label class="cm-field" style="flex:1;min-width:0;font-weight:500">As of date<input type="date" lang="${DISPLAY_LOCALE}" id="cmi-date" class="cm-input" value="${esc(asOfDate)}"></label>
        <label class="cm-field" style="width:5.5rem;font-weight:500">Time (HH:MM)<input type="text" id="cmi-time" class="cm-input" value="${esc(asOfTime)}" placeholder="HH:MM" pattern="${TIME_24_HOUR_PATTERN}" required autocomplete="off" spellcheck="false"></label>
        <label class="cm-field" style="font-weight:500">Hops<select id="cmi-depth" class="cm-input">${[2, 3, 4, 5, 6, 8].map(d => `<option ${d === st.depth ? 'selected' : ''}>${d}</option>`).join('')}</select></label></div>
      ${st.ticket ? `<div class="cm-tag warn" style="justify-self:start">Incident ${incLink(st.ticket)} · relationships as they were then</div>` : ''}
      <div class="cm-sevs" id="cmi-sevs"></div>
      <div class="cm-tabs" id="cmi-tabs"><button data-t="impact" aria-selected="true">Affected items</button><button data-t="maint" aria-selected="false">Maintenance preview</button></div>
    </div><div class="cm-side-body" id="cmi-body">${cmLoading('Simulating failure…')}</div></aside></div>`;
  const cy = cytoscape({ container: $('#cmi-cy'), wheelSensitivity: .25, minZoom: .03, maxZoom: 3, boxSelectionEnabled: false, style: cmgStyle('impact') });
  cmgWireZoom(el, cy, () => 'blast-' + cmFallbackName(st.root));
  cmgTip(el, cy);
  let data, timers = [];
  $('#cmi-change').onclick = () => CM.openPalette('root');
  const dateInput = $('#cmi-date'), timeInput = $('#cmi-time');
  function changeAsOf() {
    if (!dateInput.value || !timeInput.reportValidity()) return;
    cmPatch({ at: new Date(`${dateInput.value}T${timeInput.value}`).toISOString(), ticket: st.ticket });
  }
  dateInput.onchange = () => {
    if (dateInput.validity.badInput) return;
    if (!dateInput.value) {
      timeInput.value = '';
      cmPatch({ at: null, ticket: null });
      return;
    }
    timeInput.value ||= '00:00';
    changeAsOf();
  };
  timeInput.onchange = changeAsOf;
  $('#cmi-depth').onchange = e => cmPatch({ depth: e.target.value === '6' ? null : e.target.value });
  $('#cmi-tabs').onclick = e => { const b = e.target.closest('[data-t]'); if (!b) return; st.tab = b.dataset.t; for (const x of el.querySelectorAll('#cmi-tabs [data-t]')) x.setAttribute('aria-selected', String(x === b)); drawSide(); };

  async function load() {
    const my = ++st.gen;
    timers.forEach(clearTimeout); timers = [];
    $('#cmi-body').innerHTML = cmLoading('Simulating failure…');
    const q = { root: st.root, depth: st.depth }; if (st.at) q.at = st.at;
    const d = await cmData('blast', JSON.stringify(q));
    if (my !== st.gen) return;
    data = d;
    $('#cmi-title').textContent = d.summary.root?.name || cmFallbackName(st.root);
    drawGraph(); drawSevs(); drawSide();
  }
  function drawGraph() {
    const els = [{ group: 'nodes', data: cmgNodeData(data.summary.root || { key: st.root }, { dist: 0, sev: 'root' }), classes: 'root' }];
    const prevOf = new Map(), hasKids = new Set();
    for (const it of data.items) { const p = it.path || [], prev = p[p.length - 2]; if (prev) { prevOf.set(it.entity, prev.key); hasKids.add(prev.key); } }
    // leaves with many siblings (services on one host) become one bubble per host, sized by count, coloured by worst effect
    const leafGroups = new Map();
    for (const it of data.items) {
      const prev = prevOf.get(it.entity);
      if (!prev || hasKids.has(it.entity) || it.dist < 2) continue;
      if (!leafGroups.has(prev)) leafGroups.set(prev, []);
      leafGroups.get(prev).push(it);
    }
    const bundled = new Map();
    for (const [prev, list] of leafGroups) if (list.length > 3) for (const it of list) bundled.set(it.entity, prev);
    const seen = new Set([st.root]);
    for (const it of data.items) {
      if (seen.has(it.entity) || bundled.has(it.entity)) continue; seen.add(it.entity);
      const d = cmgNodeData({ ...it.label, key: it.entity }, { dist: it.dist, sev: it.severity, sevLabel: CM_SEV[it.severity] });
      d.color = cmgColor(`--sev-${it.severity}`); d.bw = 0;
      d.size = Math.max(18, (CMG_SIZE[d.type] || 26) - 5 * Math.min(it.dist - 1, 2));
      els.push({ group: 'nodes', data: d, classes: 'pre' + (it.severity === 'not_running' ? ' stopped' : '') });
    }
    for (const [prev, list] of leafGroups) {
      if (list.length <= 3 || !seen.has(prev)) continue;
      const worst = CM_SEV_ORDER.find(s => list.some(i => i.severity === s));
      const types = new Set(list.map(i => i.label?.type));
      const label = `${list.length} ${types.size === 1 ? cmT([...types][0]).plural.toLowerCase() : 'items'}`;
      els.push({ group: 'nodes', data: { id: 'bundle:' + prev, key: 'bundle:' + prev, bundle: true, under: prev, label, type: 'bundle', dist: list[0].dist,
        sev: worst, sevLabel: `${label}: ` + CM_SEV_ORDER.filter(s => list.some(i => i.severity === s)).map(s => `${list.filter(i => i.severity === s).length} ${CM_SEV[s].toLowerCase()}`).join(', '),
        size: Math.min(70, 18 + 5 * Math.sqrt(list.length)), color: cmgColor(`--sev-${worst}`), icon: cmgIcon(types.size === 1 ? [...types][0] : 'group'), bw: 0, bc: '#000' }, classes: 'pre' });
      els.push({ group: 'edges', data: { id: 'eb:' + prev, source: prev, target: 'bundle:' + prev, color: cmgColor(`--sev-${worst}`) }, classes: 'pre' });
    }
    for (const it of data.items) {
      const p = it.path || [], last = p[p.length - 1], prev = p[p.length - 2];
      if (!prev || !last || bundled.has(it.entity) || !seen.has(prev.key) || !seen.has(it.entity)) continue;
      els.push({ group: 'edges', data: { id: 'e:' + it.entity, source: prev.key, target: it.entity, color: cmgColor(`--sev-${it.severity}`) },
        classes: 'pre' + (last.edge?.confidence && last.edge.confidence !== 'verified' ? ' unverified' : '') });
    }
    cy.style(cmgStyle('impact'));
    cy.batch(() => { cy.elements().remove(); cy.add(els); });
    const maxD = Math.max(1, ...data.items.map(i => i.dist));
    // radial tree: ring = hops from the failed item, each node near its parent's angle
    const parentOf = new Map(cy.edges().map(e => [e.target().id(), e.source().id()]));
    const rings = new Map();
    cy.nodes().forEach(n => { const d = n.data('dist') || 0; if (!rings.has(d)) rings.set(d, []); rings.get(d).push(n); });
    const angle = new Map([[st.root, 0]]), pos = {};
    let radius = 0;
    for (const d of [...rings.keys()].sort((x, y) => x - y)) {
      const list = rings.get(d);
      if (d === 0) { list.forEach(n => { pos[n.id()] = { x: 0, y: 0 }; }); continue; }
      const need = list.reduce((t, n) => t + (n.data('size') || 20) + 14, 0) / (2 * Math.PI);
      radius = Math.max(radius + 150, need);
      list.sort((x, y) => (angle.get(parentOf.get(x.id())) ?? 0) - (angle.get(parentOf.get(y.id())) ?? 0) || String(x.data('sev')).localeCompare(String(y.data('sev'))));
      list.forEach((n, i) => {
        const a = -Math.PI / 2 + (2 * Math.PI * i) / list.length;
        angle.set(n.id(), a);
        pos[n.id()] = { x: radius * Math.cos(a), y: radius * Math.sin(a) };
      });
    }
    cy.layout({ name: 'preset', positions: n => pos[n.id()], fit: true, padding: 30, animate: false }).run();
    // shock wave: rings appear outward from the failed item
    for (let d = 1; d <= maxD; d++) timers.push(setTimeout(() => cy.batch(() => {
      cy.nodes().filter(n => n.data('dist') === d).removeClass('pre');
      cy.edges().filter(e => e.target().data('dist') === d).removeClass('pre');
    }), 250 + d * 420));
    const root = cy.$id(st.root);
    const pulse = () => { if (!root.inside()) return; root.animate({ style: { 'border-width': 14 } }, { duration: 650, complete: () => root.animate({ style: { 'border-width': 5 } }, { duration: 650, complete: () => timers.push(setTimeout(pulse, 100)) }) }); };
    pulse();
    const s = data.summary;
    $('#cmi-stat').innerHTML = `<span><b>${num(s.total)}</b> affected</span><span>${num(s.guests)} guests</span><span>${num(s.services)} services</span><span>${num(s.endpoints)} checked endpoints</span>${s.topology === 'as_of' ? `<span class="cm-tag warn">as of ${esc(clock(s.at))}</span>` : ''}`;
  }
  function drawSevs() {
    const s = data.summary;
    $('#cmi-sevs').innerHTML = CM_SEV_ORDER.map(k => `<button class="cm-sev" data-sev="${k}" aria-pressed="${st.sev.has(k)}" style="--c:${cmSevColor(k)}"><b>${num(s[k])}</b><span>${CM_SEV[k]}</span></button>`).join('');
    $('#cmi-sevs').onclick = e => {
      const b = e.target.closest('[data-sev]'); if (!b) return;
      if (st.sev.size === CM_SEV_ORDER.length) st.sev = new Set([b.dataset.sev]);
      else if (st.sev.has(b.dataset.sev)) { st.sev.delete(b.dataset.sev); if (!st.sev.size) st.sev = new Set(CM_SEV_ORDER); }
      else st.sev.add(b.dataset.sev);
      drawSevs(); applyFilter(); drawSide();
    };
  }
  function applyFilter() {
    cy.batch(() => cy.nodes().forEach(n => { const s = n.data('sev'); n.toggleClass('faded', s !== 'root' && !st.sev.has(s)); }));
  }
  const pathHTML = p => (p || []).map((x, i) => `${i ? `<span class="via">${esc(cmKind(x.via).down.toLowerCase())} →</span>` : ''}${esc(x.name || cmFallbackName(x.key))}`).join(' ');
  function drawSide() {
    const body = $('#cmi-body');
    if (st.tab === 'maint') return drawMaint(body);
    const t = st.q.toLowerCase();
    const items = data.items.filter(i => st.sev.has(i.severity) && (!st.type || i.label?.type === st.type)
      && (!t || [i.label?.name, i.entity, ...(i.path || []).map(p => p.name)].some(v => String(v || '').toLowerCase().includes(t))));
    const groups = new Map();
    for (const i of items) { const g = i.label?.type || cmType(i.entity); if (!groups.has(g)) groups.set(g, []); groups.get(g).push(i); }
    const typeCounts = new Map(); for (const i of data.items) typeCounts.set(i.label?.type, (typeCounts.get(i.label?.type) || 0) + 1);
    let shown = 0;
    body.innerHTML = `<div class="cm-tools" style="padding:10px 16px"><input class="cm-input" type="search" id="cmi-q" placeholder="Find an affected item" value="${esc(st.q)}" style="flex:1">
        <select class="cm-input" id="cmi-type"><option value="">All types</option>${[...typeCounts].map(([k, n]) => `<option value="${esc(k)}" ${k === st.type ? 'selected' : ''}>${esc(cmT(k).plural)} (${n})</option>`).join('')}</select></div>
      ${data.gaps?.length ? `<div style="padding:0 16px 8px;font-size:12px;color:var(--ink-2)"><span class="cm-tag warn">${data.gaps.length} gaps</span> on affected items: impact may be incomplete. <a href="#/quality?t=gaps">Review</a></div>` : ''}
      ${items.length ? [...groups].sort((a, b) => cmTypeRank(a[0]) - cmTypeRank(b[0])).map(([g, list]) => `<div class="cm-imp-group"><span>${esc(cmT(g).plural)}</span><span>${num(list.length)}</span></div>
        ${list.filter(() => shown++ < st.limit).map(i => `<div class="cm-imp-row" data-item="${esc(i.entity)}"><span class="sevbar" style="--c:${cmSevColor(i.severity)}"></span>
          <span class="cm-name"><span><b>${esc(i.label?.name || cmFallbackName(i.entity))}</b><small>${esc(CM_SEV[i.severity])} · ${i.dist} hop${i.dist > 1 ? 's' : ''}</small></span></span>
          <span class="cm-tag">${esc(cmKind(i.path?.[i.path.length - 1]?.via).down.toLowerCase())}</span>
          <div class="cm-imp-path">${pathHTML(i.path)}</div></div>`).join('')}`).join('')
        + (items.length > st.limit ? `<div class="cm-empty"><button class="cm-link" id="cmi-more">Show all ${num(items.length)}</button></div>` : '')
        : '<div class="cm-empty">No affected items match. Missing relationships can hide impact; check Data quality.</div>'}`;
    const q = $('#cmi-q'); let tq;
    q.oninput = () => { clearTimeout(tq); tq = setTimeout(() => { st.q = q.value.trim(); drawSide(); $('#cmi-q').focus(); $('#cmi-q').setSelectionRange(99, 99); }, 200); };
    $('#cmi-type').onchange = e => { st.type = e.target.value; drawSide(); };
    $('#cmi-more')?.addEventListener('click', () => { st.limit = 5000; drawSide(); });
    body.querySelectorAll('[data-item]').forEach(r => {
      r.onclick = () => cmOpen(r.dataset.item);
      r.onmouseenter = () => {
        const it = data.items.find(i => i.entity === r.dataset.item); if (!it) return;
        const keys = new Set((it.path || []).map(p => p.key));
        cy.batch(() => { cy.elements().addClass('faded'); cy.nodes().filter(n => keys.has(n.id())).removeClass('faded pre').addClass('path');
          cy.edges().filter(e => keys.has(e.source().id()) && keys.has(e.target().id())).removeClass('faded pre').addClass('path'); });
      };
      r.onmouseleave = () => { cy.batch(() => { cy.elements().removeClass('faded path'); }); applyFilter(); };
    });
  }
  async function drawMaint(body) {
    body.innerHTML = cmLoading();
    try {
      const d = await cmData('cmdb_depends', st.root);
      const wl = d.workloads || [];
      body.innerHTML = `<div style="padding:14px 16px;display:grid;gap:16px">
        <p class="cm-muted" style="margin:0;font-size:12.5px">Direct footprint for planned maintenance: what this item sits on, what runs on it, and whether anything can take over.</p>
        <section><h3 class="cm-muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px">Sits on</h3>${(d.hosting_paths || []).map(h => `<div class="cm-rel"><div>${cmCiLink(h.provider, h.label?.name)} <span class="cm-muted" style="font-size:12px">${esc(cmKind(h.kind).label.toLowerCase())}</span></div><div class="meta">${cmFresh(h.freshness)}</div></div>`).join('') || '<p class="cm-muted" style="margin:0">Nothing recorded.</p>'}</section>
        <section><h3 class="cm-muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px">Workloads (${wl.length})</h3>${wl.length ? `<div class="cm-src">${wl.slice(0, 120).map(w => `<span class="cm-tag ${w.state === 'running' ? '' : 'warn'}" title="${esc(w.kind)} · ${esc(w.state)}">${esc(w.service)}</span>`).join('')}</div>` : '<p class="cm-muted" style="margin:0">None observed.</p>'}</section>
        <section><h3 class="cm-muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px">Checked endpoints</h3>${(d.endpoints || []).map(e => `<div class="cm-rel"><div>${cmCiLink(e.entity, e.name || cmFallbackName(e.entity))} <span class="cm-mono cm-muted">${esc(e.target)}:${esc(e.port)}</span></div><div class="meta">${e.health ? cmState(e.health) : ''}</div></div>`).join('') || '<p class="cm-muted" style="margin:0">None.</p>'}</section>
        <section><h3 class="cm-muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px">Failover</h3>${(d.alternatives || []).map(a => `<div class="cm-rel"><div>${cmCiLink(a.provider, a.label?.name)}</div><div class="meta">${a.shares_proxmox_host ? '<span class="cm-tag warn">same PVE host</span>' : ''}${a.shares_datastore ? '<span class="cm-tag warn">same datastore</span>' : ''}${a.shares_proxy ? '<span class="cm-tag warn">same proxy</span>' : ''}</div></div>`).join('') || '<p class="cm-muted" style="margin:0">No alternative provider recorded.</p>'}</section>
        <section><h3 class="cm-muted" style="font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px">Incidents, 30 days</h3>${(d.recent_incidents || []).map(i => `<div class="cm-rel"><div>${incLink(i.ticket)} ${esc(i.title)}</div><div class="meta">${cmSevTag(i.severity)}</div></div>`).join('') || '<p class="cm-muted" style="margin:0">None.</p>'}</section>
      </div>`;
    } catch (e) { body.innerHTML = `<div class="cm-error" style="margin:16px">${esc(e.message)}</div>`; }
  }
  cy.on('tap', 'node', e => {
    const d = e.target.data();
    if (d.bundle) { st.q = cy.$id(d.under).data('label') || ''; st.tab = 'impact'; drawSide(); return; }
    cmOpen(d.key || e.target.id());
  });
  await load();
  return {
    update(np) {
      if (!np.root) { timers.forEach(clearTimeout); cy.destroy(); CM.cur = null; return cmRoute(); }
      const changed = np.root !== st.root || (np.at || '') !== st.at || (Number(np.depth) || 6) !== st.depth;
      st.root = np.root; st.at = np.at || ''; st.depth = Number(np.depth) || 6; st.ticket = np.ticket || '';
      if (changed) { st.sev = new Set(CM_SEV_ORDER); load().catch(e => { $('#cmi-body').innerHTML = `<div class="cm-error" style="margin:16px">${esc(e.message)}</div>`; }); }
    },
    select(key) { cy.$(':selected').unselect(); if (key && cy.$id(key).length) cy.$id(key).select(); },
    resize() { cy.resize(); },
    restyle() { if (data) drawGraph(); },
    destroy() { timers.forEach(clearTimeout); cy.destroy(); },
  };
};
async function cmImpactPicker(el) {
  const s = await cmSummary();
  el.innerHTML = `<div class="cm-pad" style="max-width:900px">
    <div class="cm-card"><header><h2>Simulate a failure</h2><span class="sub">read-only: nothing is stopped</span></header>
      <p style="margin:0 0 12px;font-size:13.5px">Pick any server, VM, service, datastore or proxy route to see everything that would break or degrade if it went down, why, and how sure the CMDB is.</p>
      <button class="cm-palette-btn" id="cmi-pick" style="width:100%">${cmI('impact').replace('<svg', '<svg width="15" height="15"')} Choose the item that fails…<kbd>Ctrl K</kbd></button></div>
    <div class="cm-card"><header><h2>Biggest blast radius</h2><span class="sub">guests · services per host</span></header>
      <div class="cm-feed">${s.hotspots.map(x => `<button type="button" data-root="${esc(x.key)}">${cmIco('server')}<span><b style="font-size:13px">${esc(x.name)}</b><div class="what">${esc(x.key)}</div></span><span class="cm-tag">${num(x.guests)} · ${num(x.services)}</span></button>`).join('')}</div></div></div>`;
  $('#cmi-pick').onclick = () => CM.openPalette('root');
  el.querySelectorAll('[data-root]').forEach(b => b.onclick = () => cmGo('impact', { root: b.dataset.root }));
  return { update(np) { if (np.root) { CM.cur = null; cmRoute(); } } };
}
