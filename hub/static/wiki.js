/* Wiki (#/wiki in cmdb.html), laid out like a Confluence / XWiki space without the team features:
   page tree on the left (parent pages, category folders from tags), breadcrumbs, title + byline + actions, the page,
   child pages, related CMDB items and links, and an "On this page" outline on the right.
   Data: sql/wiki.sql (views wiki_*, actions wiki_*). Rendering: md(s, {wiki: true}) in common.js.
   Routes (#/wiki?...): p=<slug> page · edit=1 · rev=<n> old revision · view=history|all|recent · q= search · tag= ·
   f=flagged|deleted · new=1[&title=][&parent=][&link=<ci key>].  Globals are prefixed wk. */

const WK = { titles: null, titlesAt: 0, open: null };
const WK_CATS = { infra: 'Infrastructure', network: 'Network', storage: 'Storage & backups', security: 'Security', monitoring: 'Monitoring',
  media: 'Media', home: 'Home', ai: 'AI & LLM', dev: 'Development', game: 'Games', legacy: 'Legacy' };
const wkCanEdit = () => document.documentElement.dataset.role !== 'viewer';
async function wkTitles(force) {
  if (!force && WK.titles && Date.now() - WK.titlesAt < 30_000) return WK.titles;
  WK.titles = await cmData('wiki_titles', '', true); WK.titlesAt = Date.now();
  return WK.titles;
}
const wkFresh = () => { WK.titles = null; };
const wkSnippet = s => esc(s || '').replace(/&lt;&lt;/g, '<mark>').replace(/&gt;&gt;/g, '</mark>').replace(/\[\[|\]\]/g, '');
const wkWhen = (at, by) => `${esc(ago(at))}${by ? ' by <b>' + esc(by) + '</b>' : ''}`;
const wkHref = params => cmHref('wiki', params);
const WK_I = {
  page: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  caret: '<path d="m9 6 6 6-6 6"/>', home: '<path d="M3 11 12 4l9 7"/><path d="M5 10v10h14V10"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>', list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  flag: '<path d="M5 21V4h11l-1.5 4L16 12H5"/>', trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  more: '<circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>', tag: '<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="8.5" r="1.3"/>',
};
const wkI = n => `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${WK_I[n]}</svg>`;
const wkReview = p => !p.review_status ? '' : p.review_status === 'checking' ? `<span class="wk-lozenge">checking…</span>`
  : `<span class="wk-lozenge ${p.review_status === 'flagged' ? 'warn' : 'good'}" title="${esc(p.review_note || '')}">${p.review_status === 'flagged' ? 'flagged' : '✓ verified'} ${esc(ago(p.reviewed_at))}</span>`;
const WK_DRAFT = slug => 'wiki-draft:' + (slug || '_new');
const wkStore = (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} };
const wkLoad = k => { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } };
const wkTagList = s => [...new Set(String(s || '').split(/[,\s]+/).map(wikiSlug).filter(Boolean))];

/* page tree: real parents first; top-level pages sit in category folders from their tags (media, infra, ...) */
function wkTree(titles) {
  const by = new Map(titles.map(t => [t.slug, { ...t, kids: [] }]));
  const roots = [];
  for (const n of by.values()) (n.parent && by.has(n.parent) ? by.get(n.parent).kids : roots).push(n);
  const cats = new Map();
  for (const n of roots) {
    const c = (n.tags || []).find(t => WK_CATS[t]) || '';
    if (!cats.has(c)) cats.set(c, []);
    cats.get(c).push(n);
  }
  const useCats = cats.size > 1 || !cats.has('');
  return { by, groups: useCats ? [...cats].sort((a, b) => !a[0] - !b[0] || (WK_CATS[a[0]] || '').localeCompare(WK_CATS[b[0]] || ''))
    .map(([c, list]) => ({ key: 'cat:' + (c || 'other'), title: WK_CATS[c] || 'Other pages', kids: list })) : [{ key: '', title: '', kids: roots }] };
}
function wkOpenSet() {
  if (!WK.open) { try { WK.open = new Set(JSON.parse(localStorage.getItem('wiki-tree-open') || '[]')); } catch (e) { WK.open = new Set(); } }
  return WK.open;
}
const wkSaveOpen = () => { try { localStorage.setItem('wiki-tree-open', JSON.stringify([...wkOpenSet()].slice(-300))); } catch (e) {} };
function wkTreeHTML(tree, current) {
  const open = wkOpenSet();
  // the path to the current page is always open
  for (let n = tree.by.get(current); n; n = n.parent && tree.by.get(n.parent)) { if (n.parent) open.add(n.parent); open.add('cat:' + (((n.tags || []).find(t => WK_CATS[t])) || 'other')); }
  const node = (n, depth) => {
    const kids = n.kids.sort((a, b) => a.title.localeCompare(b.title, DISPLAY_LOCALE));
    const isOpen = open.has(n.slug);
    return `<li><div class="wk-node${n.slug === current ? ' cur' : ''}" style="--d:${depth}">
        ${kids.length ? `<button class="wk-tw${isOpen ? ' open' : ''}" data-tw="${esc(n.slug)}" aria-label="${isOpen ? 'Collapse' : 'Expand'}">${wkI('caret')}</button>` : '<span class="wk-tw"></span>'}
        <a href="${wkHref({ p: n.slug })}"${n.status === 'flagged' ? ' class="flag"' : ''}>${esc(n.title)}</a></div>
      ${kids.length && isOpen ? `<ul>${kids.map(k => node(k, depth + 1)).join('')}</ul>` : ''}</li>`;
  };
  return tree.groups.map(g => {
    const kids = g.kids.sort((a, b) => a.title.localeCompare(b.title, DISPLAY_LOCALE));
    if (!g.key) return `<ul class="wk-tree">${kids.map(k => node(k, 0)).join('')}</ul>`;
    const isOpen = open.has(g.key);
    return `<div class="wk-cat"><button class="wk-cat-h" data-tw="${esc(g.key)}">${`<span class="wk-tw${isOpen ? ' open' : ''}">${wkI('caret')}</span>`}${wkI('folder')}<span>${esc(g.title)}</span><small>${kids.length}</small></button>
      ${isOpen ? `<ul class="wk-tree">${kids.map(k => node(k, 1)).join('')}</ul>` : ''}</div>`;
  }).join('');
}

CM.views.wiki = async (el, params) => {
  el.innerHTML = `<div class="wk">
    <aside class="wk-side" aria-label="Wiki navigation">
      <form class="wk-search" id="wk-sform" role="search"><input class="cm-input" type="search" id="wk-q" placeholder="Search the wiki" autocomplete="off" maxlength="200" aria-label="Search the wiki"></form>
      <nav class="wk-links">
        <a href="${wkHref({})}" data-v="home">${wkI('home')}Overview</a>
        <a href="${wkHref({ view: 'recent' })}" data-v="recent">${wkI('clock')}Recently updated</a>
        <a href="${wkHref({ view: 'all' })}" data-v="all">${wkI('list')}All pages</a>
        <a href="${wkHref({ f: 'flagged' })}" data-v="flagged">${wkI('flag')}Flagged by the agent<span class="wk-n" id="wk-nflag"></span></a>
      </nav>
      <div class="wk-side-h"><span>Pages</span>${wkCanEdit() ? `<a class="wk-add" href="${wkHref({ new: 1 })}" title="New page (n)">+ New</a>` : ''}</div>
      <div class="wk-treebox" id="wk-tree"></div>
      <a class="wk-trash" href="${wkHref({ f: 'deleted' })}">${wkI('trash')}Deleted pages</a>
    </aside>
    <div class="wk-main" id="wk-main"></div></div>`;
  const q = $('#wk-q');
  let p = {}, editor = null, spy = null, list = null;

  async function tree() {
    const t = wkTree(await wkTitles());
    $('#wk-tree').innerHTML = wkTreeHTML(t, p.p) || '<p class="cm-muted" style="padding:0 14px;font-size:13px">No pages yet.</p>';
    $('#wk-tree').querySelector('.wk-node.cur')?.scrollIntoView({ block: 'nearest' });
    const v = p.p ? '' : p.view || (p.f === 'flagged' ? 'flagged' : p.q || p.tag || p.new || p.f ? '' : 'home');
    for (const a of el.querySelectorAll('.wk-links a')) a.setAttribute('aria-current', String(a.dataset.v === v));
  }
  $('#wk-tree').addEventListener('click', e => {
    const b = e.target.closest('[data-tw]'); if (!b) return;
    e.preventDefault();
    const o = wkOpenSet(), k = b.dataset.tw;
    o.has(k) ? o.delete(k) : o.add(k); wkSaveOpen(); tree();
  });
  async function lists(force) {
    if (!list || force) list = await cmData('wiki_list', p.f || (p.tag ? 'tag:' + p.tag : ''), true);
    const n = $('#wk-nflag'); if (n) n.textContent = list.counts?.flagged || '';
    return list;
  }
  const main = () => $('#wk-main');
  const setCrumb = t => { $('#cm-crumb').textContent = t ? '/ ' + t : ''; };

  // ------------------------------------------------ overview (space home)
  async function home() {
    const l = await lists(), c = l.counts || {}, ag = l.agent || {}, titles = await wkTitles();
    const recent = (l.pages || []).slice(0, 10);
    const tree = wkTree(titles);
    setCrumb(''); document.title = 'Wiki · Syndex';
    main().innerHTML = `<div class="wk-page wk-wide">
      <div class="wk-hero"><div><h1>Homelab wiki</h1>
        <p>Runbooks, service notes and how-tos for the lab, linked to the CMDB. Link pages with <code>[[Page name]]</code> and CMDB items with
        <code>[[ci:&lt;key&gt;]]</code>; ${wkCanEdit() ? 'press <span class="cm-kbd">n</span> for a new page, ' : ''}<span class="cm-kbd">/</span> to search.</p></div></div>
      <div class="wk-stats">
        <a href="${wkHref({ view: 'all' })}"><b>${num(c.pages || 0)}</b><span>pages</span></a>
        <a href="${wkHref({ f: 'flagged' })}"${c.flagged ? ' class="warn"' : ''}><b>${num(c.flagged || 0)}</b><span>flagged by the wiki agent</span></a>
        <a href="/settings.html#wiki"><b>${ag.enabled ? num(ag.d1 || 0) : 'off'}</b><span>${ag.enabled ? 'checked by the wiki agent today' : 'wiki agent (Settings)'}</span></a>
      </div>
      <div class="wk-cols">
        <section><h2>Recently updated</h2><div class="wk-feed">${recent.map(x => `<a href="${wkHref({ p: x.slug })}">${wkI('page')}<span><b>${esc(x.title)}</b><small>${wkWhen(x.updated_at, x.updated_by)}</small></span>${wkReview(x)}</a>`).join('')
          || (wkCanEdit() ? `<a href="${wkHref({ new: 1 })}">${wkI('page')}<span><b>Write the first page</b></span></a>` : '<p class="cm-muted">No pages yet.</p>')}</div></section>
        <section><h2>Browse</h2><div class="wk-browse">${tree.groups.filter(g => g.key).map(g => `<div><h3>${wkI('folder')}${esc(g.title)} <small>${g.kids.length}</small></h3>
            ${g.kids.sort((a, b) => a.title.localeCompare(b.title, DISPLAY_LOCALE)).slice(0, 8).map(k => `<a href="${wkHref({ p: k.slug })}">${esc(k.title)}</a>`).join('')}
            ${g.kids.length > 8 ? `<a class="more" href="${wkHref({ view: 'all' })}">all ${g.kids.length}…</a>` : ''}</div>`).join('')
          || `<p class="cm-muted">Tag pages with a category (infra, network, storage, media, home, ai, monitoring, security, dev, game) to group them here and in the tree.</p>`}</div>
          ${(l.tags || []).length ? `<h2 style="margin-top:22px">Labels</h2><div class="wk-labels">${l.tags.slice(0, 40).map(t => `<a href="${wkHref({ tag: t.tag })}">${esc(t.tag)} <small>${t.n}</small></a>`).join('')}</div>` : ''}</section>
      </div></div>`;
  }

  // ------------------------------------------------ lists: all (A-Z), recent, label, flagged, deleted, search
  async function listView() {
    let rows, title, sub = '';
    if (p.q) {
      rows = await cmData('wiki_search', p.q, true); title = `Search: “${p.q}”`; sub = `${rows.length} page${rows.length === 1 ? '' : 's'}`;
    } else {
      const l = await lists(true); rows = l.pages || [];
      title = p.f === 'flagged' ? 'Flagged by the wiki agent' : p.f === 'deleted' ? 'Deleted pages' : p.tag ? `Label: ${p.tag}` : p.view === 'recent' ? 'Recently updated' : 'All pages';
      if (p.view === 'all' && !p.f && !p.tag) rows = [...rows].sort((a, b) => a.title.localeCompare(b.title, DISPLAY_LOCALE));
      sub = `${rows.length} page${rows.length === 1 ? '' : 's'}`;
    }
    setCrumb(title); document.title = title + ' · Wiki · Syndex';
    const row = x => `<a class="wk-row" href="${wkHref({ p: x.slug })}">${wkI('page')}<span class="t"><b>${esc(x.title)}</b>
        ${x.snippet ? `<small class="snip">${wkSnippet(x.snippet)}</small>` : p.f === 'flagged' && x.review_note ? `<small class="snip">${esc(x.review_note)}</small>` : ''}</span>
        <span class="m">${(x.tags || []).slice(0, 3).map(t => `<span class="wk-label">${esc(t)}</span>`).join('')}${wkReview(x)}<small>${wkWhen(x.updated_at, x.updated_by)}</small></span></a>`;
    let body;
    if (p.view === 'all' && !p.q && !p.f && !p.tag) {
      const by = {};
      for (const x of rows) { const k = /^[a-z]/i.test(x.title) ? x.title[0].toUpperCase() : '#'; (by[k] = by[k] || []).push(x); }
      const keys = Object.keys(by).sort();
      body = `<nav class="wk-az">${keys.map(k => `<a href="#" data-az="${k}">${k}</a>`).join('')}</nav>`
        + keys.map(k => `<h2 class="wk-az-h" id="az-${k}">${k}</h2><div class="wk-rows">${by[k].map(row).join('')}</div>`).join('');
    } else body = rows.length ? `<div class="wk-rows">${rows.map(row).join('')}</div>`
      : `<div class="cm-empty">${p.q ? `No page matches “${esc(p.q)}”.` : 'Nothing here.'}${p.q && wkCanEdit() ? `<br><a class="btn" style="margin-top:10px" href="${wkHref({ new: 1, title: p.q })}">Create “${esc(p.q)}”</a>` : ''}</div>`;
    main().innerHTML = `<div class="wk-page wk-wide"><div class="wk-crumbs"><a href="${wkHref({})}">Wiki</a></div>
      <header class="wk-head"><div><h1>${esc(title)}</h1><div class="wk-byline">${sub}</div></div></header>${body}</div>`;
    main().querySelector('.wk-az')?.addEventListener('click', e => { const a = e.target.closest('[data-az]'); if (a) { e.preventDefault(); $('#az-' + a.dataset.az)?.scrollIntoView({ behavior: 'smooth' }); } });
  }

  // ------------------------------------------------ page
  async function page() {
    let d;
    try { d = await cmData('wiki_page', p.p, true); }
    catch (e) {
      if (!/No such page/.test(e.message)) throw e;
      const title = (p.p || '').replace(/-/g, ' ');
      setCrumb(title);
      main().innerHTML = `<div class="wk-page"><div class="wk-crumbs"><a href="${wkHref({})}">Wiki</a></div><header class="wk-head"><div><h1>${esc(title)}</h1>
        <div class="wk-byline">This page does not exist yet.</div></div></header>
        ${wkCanEdit() ? `<a class="btn primary" href="${wkHref({ new: 1, title: title.charAt(0).toUpperCase() + title.slice(1) })}">Create it</a>` : ''}</div>`;
      return;
    }
    let shown = d, old = null;
    if (p.rev && +p.rev !== d.rev) { old = await cmData('wiki_rev', `${d.slug}@${p.rev}`, true); shown = { ...d, ...old, body: old.body }; }
    const compareRev = Number(p.compare);
    const previous = Number.isSafeInteger(compareRev) && compareRev > 0 && compareRev < shown.rev
      ? await cmData('wiki_rev', `${d.slug}@${compareRev}`, true).catch(() => null) : null;
    if (p.view === 'history') return history(d);
    setCrumb(d.title); document.title = d.title + ' · Wiki · Syndex';
    const ci = (d.links || []).filter(l => l.key), pages = (d.links || []).filter(l => l.slug);
    await cmCIs().catch(() => {});
    main().innerHTML = `<div class="wk-pagegrid"><article class="wk-page" id="wk-art">
      <div class="wk-crumbs"><a href="${wkHref({})}">Wiki</a>${(d.breadcrumbs || []).map(b => `<a href="${wkHref({ p: b.slug })}">${esc(b.title)}</a>`).join('')}</div>
      <header class="wk-head">
        <div><h1>${esc(shown.title)}</h1>
          <div class="wk-byline">${old ? `Revision ${num(old.rev)} · ${wkWhen(old.at, old.by)}` : `Updated ${wkWhen(d.updated_at, d.updated_by)} · rev ${num(d.rev)}`}
            ${old ? '' : wkReview(d)}${d.agent_locked ? '<span class="wk-lozenge" title="The wiki agent reads this page but never edits it">agent locked</span>' : ''}${d.deleted ? '<span class="wk-lozenge bad">deleted</span>' : ''}</div>
          ${(shown.tags || []).length ? `<div class="wk-labels sm">${shown.tags.map(t => `<a href="${wkHref({ tag: t })}">${wkI('tag')}${esc(t)}</a>`).join('')}</div>` : ''}</div>
        <div class="wk-actions">
          ${wkCanEdit() && !old ? `<a class="btn primary" href="${wkHref({ p: d.slug, edit: 1 })}" title="Edit (e)">${cmI('edit')} Edit</a>` : ''}
          <div class="wk-menu"><button class="btn" id="wk-more" aria-haspopup="true" aria-expanded="false" title="More">${wkI('more')}</button>
            <div class="wk-pop" id="wk-pop" hidden>
              ${wkCanEdit() ? `<a href="${wkHref({ new: 1, parent: d.slug })}">Add child page</a><button data-a="move">Move…</button>` : ''}
              <a href="${wkHref({ p: d.slug, view: 'history' })}">Page history</a>
              <button data-a="copy">Copy link</button><button data-a="copymd">Copy as markdown</button>
              ${wkCanEdit() ? `<button data-a="lock">${d.agent_locked ? 'Let the wiki agent edit it' : 'Lock from the wiki agent'}</button>
              ${d.deleted ? '' : '<button data-a="del" class="bad">Delete…</button>'}` : ''}
            </div></div>
        </div>
      </header>
      ${old ? `<div class="wk-callout info"><b class="wk-callout-t">Old revision</b><div>Revision ${num(old.rev)}${old.note ? ' — ' + esc(old.note) : ''}.
        <a href="${wkHref({ p: d.slug })}">Back to current</a>${wkCanEdit() ? ' · <button class="btn sm" id="wk-revert">Restore this revision</button>' : ''}
        <details class="wk-diff"><summary>What changed since</summary>${wkDiff(old.body, d.body)}</details></div></div>` : ''}
      ${previous?.rev ? `<details class="wk-diff" open><summary>Changes from revision ${num(previous.rev)} to ${num(shown.rev)}</summary>${wkDiff(previous.body, shown.body)}</details>` : ''}
      ${!old && d.review_status === 'flagged' && d.review_note ? `<div class="wk-callout warning"><b class="wk-callout-t">Wiki agent</b><div>${esc(d.review_note)}</div></div>` : ''}
      <div class="wk-body" id="wk-body">${md(shown.body, { wiki: true }) || '<p class="cm-muted">This page is empty.</p>'}</div>
      ${(d.children || []).length ? `<section class="wk-sec"><h2>Child pages</h2><div class="wk-cards">${d.children.map(c => `<a href="${wkHref({ p: c.slug })}">
          <b>${wkI('page')}${esc(c.title)}</b><small>${esc((c.excerpt || '').trim())}</small></a>`).join('')}</div></section>` : ''}
      ${ci.length ? `<section class="wk-sec"><h2>CMDB items</h2><div class="wk-cis">${ci.map(l => { const c = cmCI(l.key), s = c ? cmHealth(c) : 'unchecked';
          return `<a href="#" data-ci="${esc(l.key)}" class="${l.exists ? '' : 'missing'}">${cmIco(cmType(l.key))}<span><b>${esc(l.name || cmFallbackName(l.key))}</b>
            <small>${esc(cmT(cmType(l.key)).label)}${c?.address ? ' · ' + esc(c.address) : ''}${l.exists ? '' : ' · not in the CMDB'}</small></span>
            ${s !== 'unchecked' ? cmState(s, CM_HEALTH_LABEL[s]) : ''}</a>`; }).join('')}</div></section>` : ''}
      ${pages.length || (d.backlinks || []).length ? `<section class="wk-sec wk-rel">
        ${pages.length ? `<div><h2>Links to</h2>${pages.map(l => `<a href="${wkHref({ p: l.slug })}" class="${l.title ? '' : 'missing'}">${wkI('page')}${esc(l.title || l.slug)}</a>`).join('')}</div>` : ''}
        ${(d.backlinks || []).length ? `<div><h2>Linked from</h2>${d.backlinks.map(l => `<a href="${wkHref({ p: l.slug })}">${wkI('page')}${esc(l.title)}</a>`).join('')}</div>` : ''}
      </section>` : ''}
      <footer class="wk-pagefoot">Created ${wkWhen(d.created_at, d.created_by)} · <a href="${wkHref({ p: d.slug, view: 'history' })}">${num(d.revisions.length)} revision${d.revisions.length === 1 ? '' : 's'}</a>
        ${d.reviews?.length ? ` · last agent check ${esc(ago(d.reviews[0].at))}: ${esc(d.reviews[0].status)}` : ''}</footer>
    </article><aside class="wk-toc" id="wk-toc"></aside></div>`;
    wkDecorate($('#wk-body'));
    wkMarkMissing(main());
    toc();
    const pop = $('#wk-pop'), more = $('#wk-more');
    more.onclick = e => { e.stopPropagation(); pop.hidden = !pop.hidden; more.setAttribute('aria-expanded', String(!pop.hidden)); };
    pop.onclick = async e => {
      const b = e.target.closest('[data-a]'); if (!b) return;
      pop.hidden = true;
      const a = b.dataset.a;
      try {
        if (a === 'copy') { await navigator.clipboard.writeText(location.origin + '/cmdb.html' + wkHref({ p: d.slug })); toast('Link copied'); }
        else if (a === 'copymd') { await navigator.clipboard.writeText(d.body); toast('Markdown copied'); }
        else if (a === 'lock') { await cmAct({ action: 'wiki_lock', slug: d.slug, locked: !d.agent_locked }); render(); }
        else if (a === 'move') wkMove(d, () => { wkFresh(); render(); });
        else if (a === 'del') {
          if (!confirm(`Delete “${d.title}”? It stays restorable under Deleted pages.${(d.children || []).length ? ' Its child pages move to the top level.' : ''}`)) return;
          for (const c of d.children || []) await cmAct({ action: 'wiki_move', slug: c.slug, parent: d.parent || '' });
          await cmAct({ action: 'wiki_delete', slug: d.slug, by: '' }); wkFresh(); list = null; cmGo('wiki');
        }
      } catch (err) { toast(err.message); }
    };
    $('#wk-revert')?.addEventListener('click', async () => {
      await cmAct({ action: 'wiki_revert', slug: d.slug, rev: +p.rev, by: '' }); toast('Restored'); list = null; cmPatch({ rev: null });
    });
  }
  document.addEventListener('click', e => { if (!e.target.closest('.wk-menu')) { const pop = $('#wk-pop'); if (pop) pop.hidden = true; } });

  function toc() {
    const body = $('#wk-body'), box = $('#wk-toc'); if (!body || !box) return;
    const hs = [...body.querySelectorAll('h2.wk-h, h3.wk-h')];
    if (hs.length < 3) { box.innerHTML = ''; box.hidden = true; return; }
    box.hidden = false;
    box.innerHTML = `<div class="wk-toc-in"><h4>On this page</h4>${hs.map(h => `<a href="#" data-h="${h.id}" class="l${h.tagName[1]}">${esc([...h.childNodes].filter(n => !n.classList?.contains('wk-anchor')).map(n => n.textContent).join('').trim())}</a>`).join('')}</div>`;
    box.onclick = e => { const a = e.target.closest('[data-h]'); if (a) { e.preventDefault(); document.getElementById(a.dataset.h)?.scrollIntoView({ behavior: 'smooth', block: 'start' }); } };
    spy?.disconnect();
    const links = new Map([...box.querySelectorAll('[data-h]')].map(a => [a.dataset.h, a]));
    spy = new IntersectionObserver(es => {
      for (const en of es) if (en.isIntersecting) { for (const a of links.values()) a.classList.remove('on'); links.get(en.target.id)?.classList.add('on'); }
    }, { root: $('#wk-main'), rootMargin: '0px 0px -70% 0px' });
    hs.forEach(h => spy.observe(h));
  }

  // ------------------------------------------------ history
  function history(d) {
    setCrumb(d.title + ' / history');
    main().innerHTML = `<div class="wk-page wk-wide"><div class="wk-crumbs"><a href="${wkHref({})}">Wiki</a>${(d.breadcrumbs || []).map(b => `<a href="${wkHref({ p: b.slug })}">${esc(b.title)}</a>`).join('')}<a href="${wkHref({ p: d.slug })}">${esc(d.title)}</a></div>
      <header class="wk-head"><div><h1>Page history</h1><div class="wk-byline">${esc(d.title)} · ${num(d.revisions.length)} revisions</div></div></header>
      <table class="wk-hist"><thead><tr><th>Rev</th><th>When</th><th>By</th><th>Note</th><th></th></tr></thead><tbody>
      ${d.revisions.map((r, i) => `<tr${r.rev === d.rev ? ' class="cur"' : ''}><td><b>${num(r.rev)}</b>${r.rev === d.rev ? ' <span class="wk-lozenge good">current</span>' : ''}</td>
        <td>${esc(clock(r.at))}</td><td>${esc(r.by || '')}</td><td>${esc(r.note || '')}</td>
        <td class="act">${r.rev === d.rev ? '' : `<a href="${wkHref({ p: d.slug, rev: r.rev })}">View &amp; compare</a>`}</td></tr>`).join('')}</tbody></table>
      ${d.reviews?.length ? `<h2 style="margin-top:26px">Wiki agent checks</h2><table class="wk-hist"><tbody>${d.reviews.map(r => `<tr><td>${esc(clock(r.at))}</td><td><span class="wk-lozenge ${r.status === 'flagged' ? 'warn' : 'good'}">${esc(r.status)}</span></td><td>${esc(r.note || '')}</td></tr>`).join('')}</tbody></table>` : ''}</div>`;
  }

  // ------------------------------------------------ editor
  async function edit(isNew) {
    let d = null;
    if (!isNew) d = await cmData('wiki_page', p.p, true);
    const titles = await wkTitles().catch(() => []);
    const key = WK_DRAFT(isNew ? null : d.slug), draft = wkLoad(key);
    const base = isNew ? { title: p.title || '', body: p.link ? `**CMDB:** [[ci:${p.link}]]\n\n## Overview\n\n` : '', tags: [], parent: p.parent || '' } : { ...d, parent: d.parent || '' };
    const useDraft = draft && draft.base_rev === (d?.rev ?? 0) && (draft.body !== base.body || draft.title !== base.title);
    const cur = useDraft ? { ...base, ...draft } : base;
    setCrumb(isNew ? 'new page' : d.title + ' / edit');
    const parentOpts = titles.filter(t => !d || t.slug !== d.slug).map(t => `<option value="${esc(t.slug)}"${t.slug === cur.parent ? ' selected' : ''}>${esc(t.title)}</option>`).join('');
    main().innerHTML = `<form class="wk-edit" id="wk-form" autocomplete="off">
      <div class="wk-edit-bar">
        <input class="wk-title" id="wk-title" placeholder="Page title" maxlength="160" required value="${esc(cur.title)}" aria-label="Page title">
        <span class="spacer"></span><span class="cm-muted" id="wk-state" style="font-size:12px"></span>
        <a class="btn" href="${isNew ? wkHref(p.parent ? { p: p.parent } : {}) : wkHref({ p: d.slug })}">Cancel</a>
        <button class="btn primary" type="submit" id="wk-save">${isNew ? 'Publish' : 'Update'} <span class="cm-kbd">Ctrl S</span></button>
      </div>
      <div class="wk-edit-meta">
        <label>Parent<select class="cm-input" id="wk-parent"><option value="">— top level —</option>${parentOpts}</select></label>
        <label class="grow">Labels<input class="cm-input" id="wk-tags" placeholder="e.g. media, runbook" value="${esc((cur.tags || []).join(', '))}"></label>
        <label class="grow">Change note<input class="cm-input" id="wk-note" placeholder="What changed? (optional)" maxlength="300"></label>
      </div>
      ${useDraft ? `<div class="wk-callout info"><b class="wk-callout-t">Draft</b><div>Restored your unsaved draft. <button type="button" class="btn sm" id="wk-discard">Discard draft</button></div></div>` : ''}
      <div class="wk-toolbar" role="toolbar" aria-label="Formatting">
        <button type="button" data-l="## " title="Heading">H2</button><button type="button" data-l="### " title="Sub-heading">H3</button><i></i>
        <button type="button" data-w="**|**" title="Bold (Ctrl+B)"><b>B</b></button><button type="button" data-w="*|*" title="Italic (Ctrl+I)"><i>I</i></button>
        <button type="button" data-w="~~|~~" title="Strikethrough"><s>S</s></button><button type="button" data-w="\`|\`" title="Inline code">&lt;/&gt;</button><i></i>
        <button type="button" data-l="- " title="Bullet list">• List</button><button type="button" data-l="1. " title="Numbered list">1. List</button><button type="button" data-l="- [ ] " title="Task">☐ Task</button><i></i>
        <button type="button" data-w="[[|]]" title="Link a page: type [[">Page link</button><button type="button" data-w="[[ci:|]]" title="Link a CMDB item">CMDB link</button>
        <button type="button" data-w="[|](https://)" title="Web link (Ctrl+K)">Web link</button><i></i>
        <button type="button" data-b="\`\`\`bash\\n|\\n\`\`\`" title="Code block">Code</button>
        <button type="button" data-b="| Column | Column |\\n|---|---|\\n| | |\\n|" title="Table">Table</button>
        <select class="wk-callsel" id="wk-callout" title="Callout panel"><option value="">Panel…</option><option>NOTE</option><option>TIP</option><option>INFO</option><option>WARNING</option><option>DANGER</option></select>
        <span class="spacer"></span><button type="button" id="wk-prev-t" class="wk-prev-t" aria-pressed="false">Preview</button>
      </div>
      <div class="wk-panes" id="wk-panes">
        <div class="wk-src"><textarea id="wk-body" spellcheck="true" placeholder="Write in markdown. [[ links a page, [[ci: a CMDB item, > [!NOTE] makes a panel.">${esc(cur.body)}</textarea><div class="wk-ac" id="wk-ac" hidden></div></div>
        <div class="wk-body wk-preview" id="wk-preview"></div>
      </div>
    </form>`;
    const ta = $('#wk-body'), prev = $('#wk-preview'), title = $('#wk-title'), tags = $('#wk-tags'), parent = $('#wk-parent');
    let pt;
    const preview = () => { prev.innerHTML = md(ta.value, { wiki: true }) || '<p class="cm-muted">Preview</p>'; wkDecorate(prev); wkMarkMissing(prev); };
    const saveDraft = () => wkStore(key, { title: title.value, body: ta.value, tags: wkTagList(tags.value), parent: parent.value, base_rev: d?.rev ?? 0 });
    const changed = () => title.value !== base.title || ta.value !== base.body || wkTagList(tags.value).join() !== (base.tags || []).join() || parent.value !== (base.parent || '');
    const onInput = () => { clearTimeout(pt); pt = setTimeout(() => { preview(); saveDraft(); $('#wk-state').textContent = changed() ? 'Unsaved changes · draft kept' : ''; }, 180); };
    for (const x of [ta, title, tags]) x.addEventListener('input', onInput);
    parent.addEventListener('change', onInput);
    preview(); cmCIs().catch(() => {});
    $('#wk-discard')?.addEventListener('click', () => { wkStore(key, null); editor = null; render(); });
    $('#wk-prev-t').onclick = e => { const on = $('#wk-panes').classList.toggle('show-prev'); e.currentTarget.setAttribute('aria-pressed', String(on)); };
    $('#wk-callout').onchange = e => { if (e.target.value) { wkLinePrefix(ta, `> [!${e.target.value}] `); e.target.value = ''; ta.dispatchEvent(new Event('input')); } };
    $('#wk-form').querySelector('.wk-toolbar').addEventListener('click', e => {
      const b = e.target.closest('button[data-w],button[data-l],button[data-b]'); if (!b) return;
      if (b.dataset.l) wkLinePrefix(ta, b.dataset.l); else wkWrap(ta, ...(b.dataset.w || b.dataset.b.replace(/\\n/g, '\n')).split('|'));
      ta.dispatchEvent(new Event('input')); if (b.dataset.w?.startsWith('[[')) wkAutocomplete(ta);
    });
    ta.addEventListener('keydown', e => {
      if (wkAcKey(e, ta)) return;
      const k = e.key.toLowerCase();
      if ((e.ctrlKey || e.metaKey) && k === 'b') { e.preventDefault(); wkWrap(ta, '**', '**'); ta.dispatchEvent(new Event('input')); }
      else if ((e.ctrlKey || e.metaKey) && k === 'i') { e.preventDefault(); wkWrap(ta, '*', '*'); ta.dispatchEvent(new Event('input')); }
      else if ((e.ctrlKey || e.metaKey) && k === 'k') { e.preventDefault(); e.stopPropagation(); wkWrap(ta, '[', '](https://)'); ta.dispatchEvent(new Event('input')); }
      else if (e.key === 'Enter' && !e.shiftKey) wkContinueList(e, ta);
      else if (e.key === 'Tab') { e.preventDefault(); wkWrap(ta, '  ', ''); }
    });
    ta.addEventListener('input', () => wkAutocomplete(ta));
    ta.addEventListener('blur', () => setTimeout(() => { $('#wk-ac').hidden = true; }, 150));
    // keep the preview scrolled with the source
    ta.addEventListener('scroll', () => { const r = ta.scrollTop / Math.max(1, ta.scrollHeight - ta.clientHeight); prev.scrollTop = r * (prev.scrollHeight - prev.clientHeight); });
    const save = async e => {
      e?.preventDefault();
      const btn = $('#wk-save'); btn.disabled = true;
      try {
        const r = await cmAct({ action: 'wiki_save', slug: isNew ? '' : d.slug, title: title.value, body: ta.value, tags: wkTagList(tags.value),
                                parent: parent.value, base_rev: isNew ? null : d.rev, note: $('#wk-note').value, by: '' });
        wkStore(key, null); editor = null; list = null; wkFresh();
        toast(r.unchanged ? 'No changes' : r.warning ? 'Saved, but ' + r.warning : isNew ? 'Published' : 'Updated');
        cmGo('wiki', { p: r.page.slug });
      } catch (err) { $('#wk-state').textContent = err.message; btn.disabled = false; }
    };
    $('#wk-form').addEventListener('submit', save);
    editor = { save, changed };
    (isNew && !cur.title ? title : ta).focus();
  }

  async function render() {
    spy?.disconnect();
    const view = p.new || (p.p && p.edit && wkCanEdit()) ? 'edit' : p.p ? 'page' : p.q || p.view || p.f || p.tag ? 'list' : 'home';
    await Promise.all([tree(), lists()]);
    if (view === 'edit') return edit(!!p.new);
    editor = null;
    if (view === 'page') return page();
    if (view === 'list') return listView();
    return home();
  }
  async function load(np) {
    p = { ...np };
    q.value = p.q || '';
    await render();
    if (!p.rev) $('#wk-main').scrollTop = 0;
  }
  $('#wk-sform').addEventListener('submit', e => { e.preventDefault(); const t = q.value.trim(); cmGo('wiki', t ? { q: t } : {}); });
  let qt; q.addEventListener('input', () => { clearTimeout(qt); const t = q.value.trim(); if (t.length >= 2) qt = setTimeout(() => cmGo('wiki', { q: t }, true), 350); });
  const keys = e => {
    if (e.target.closest('input, textarea, select') || e.ctrlKey || e.metaKey || e.altKey) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && editor) { e.preventDefault(); editor.save(); }
      return;
    }
    if (e.key === '/') { e.preventDefault(); e.stopImmediatePropagation(); q.focus(); q.select(); }
    else if (e.key === 'n' && wkCanEdit() && !editor) cmGo('wiki', { new: 1, parent: p.p && !p.edit ? p.p : undefined });
    else if (e.key === 'e' && wkCanEdit() && p.p && !p.edit) cmPatch({ edit: 1, rev: null, view: null }, false);
  };
  document.addEventListener('keydown', keys, true);
  await load(params);
  return {
    update: np => load(np).catch(e => { main().innerHTML = cmErr(e); }),
    destroy: () => { document.removeEventListener('keydown', keys, true); spy?.disconnect(); },
  };
};

// ------------------------------------------------ helpers
/* code blocks get a language label and a copy button; headings get an anchor */
function wkDecorate(root) {
  for (const box of root.querySelectorAll('.wk-code')) {
    if (box.querySelector('.wk-copy')) continue;
    box.insertAdjacentHTML('afterbegin', `<div class="wk-code-h"><span>${esc(box.dataset.lang || 'code')}</span><button type="button" class="wk-copy">${wkI('copy')}Copy</button></div>`);
    box.querySelector('.wk-copy').onclick = async () => {
      try { await navigator.clipboard.writeText(box.querySelector('pre').textContent); toast('Copied'); } catch (e) { toast('Copy failed'); }
    };
  }
  for (const h of root.querySelectorAll('.wk-h[id]')) {
    if (h.querySelector('.wk-anchor')) continue;
    h.insertAdjacentHTML('beforeend', `<a class="wk-anchor" href="#" title="Scroll here">#</a>`);
    h.querySelector('.wk-anchor').onclick = e => { e.preventDefault(); h.scrollIntoView({ behavior: 'smooth' }); };
  }
}
function wkMove(d, done) {
  const dlg = document.createElement('dialog');
  dlg.className = 'wk-dlg';
  dlg.innerHTML = `<h3>Move “${esc(d.title)}”</h3><p class="small">Pick its new parent page. Child pages move with it.</p>
    <input class="cm-input" id="wk-mv-q" placeholder="Filter pages" style="width:100%"><div class="wk-mv-list" id="wk-mv-list"></div>
    <div class="btnrow"><button class="btn" id="wk-mv-top">Move to top level</button><span class="spacer"></span><button class="btn" id="wk-mv-c">Cancel</button></div>`;
  document.body.appendChild(dlg); dlg.showModal();
  const draw = async () => {
    const t = (await wkTitles()).filter(x => x.slug !== d.slug), f = $('#wk-mv-q').value.toLowerCase();
    $('#wk-mv-list').innerHTML = t.filter(x => !f || x.title.toLowerCase().includes(f)).slice(0, 60)
      .map(x => `<button data-s="${esc(x.slug)}"${x.slug === d.parent ? ' aria-current="true"' : ''}>${wkI('page')}${esc(x.title)}</button>`).join('');
  };
  const go = async par => {
    try { await cmAct({ action: 'wiki_move', slug: d.slug, parent: par }); toast(par ? 'Moved' : 'Moved to the top level'); dlg.close(); done(); }
    catch (e) { toast(e.message); }
  };
  $('#wk-mv-q').oninput = draw; draw();
  $('#wk-mv-list').onclick = e => { const b = e.target.closest('[data-s]'); if (b) go(b.dataset.s); };
  $('#wk-mv-top').onclick = () => go('');
  $('#wk-mv-c').onclick = () => dlg.close();
  dlg.addEventListener('close', () => dlg.remove());
}
async function wkMarkMissing(root) {
  const links = root.querySelectorAll('a.wk-link[data-slug]');
  if (links.length) {
    const have = new Set((await wkTitles().catch(() => [])).map(t => t.slug));
    for (const a of links) a.classList.toggle('missing', !have.has(a.dataset.slug));
  }
  const cis = root.querySelectorAll('a.wk-ci[data-ci]');
  if (cis.length) { await cmCIs().catch(() => {}); for (const a of cis) { const c = cmCI(a.dataset.ci); a.classList.toggle('missing', !c); if (c && a.textContent === a.dataset.ci) a.textContent = c.name; } }
}
function wkWrap(ta, a, b) {
  const s = ta.selectionStart, e = ta.selectionEnd, sel = ta.value.slice(s, e);
  ta.setRangeText(a + sel + b, s, e, 'end');
  if (!sel) ta.setSelectionRange(s + a.length, s + a.length);
  ta.focus();
}
function wkLinePrefix(ta, pre) {
  const s = ta.value.lastIndexOf('\n', ta.selectionStart - 1) + 1;
  ta.setRangeText(pre, s, s, 'end'); ta.focus();
}
function wkContinueList(e, ta) {
  const s = ta.selectionStart, ls = ta.value.lastIndexOf('\n', s - 1) + 1, line = ta.value.slice(ls, s);
  const m = line.match(/^(\s*)([-*]|\d+[.)]|>)\s+(\[[ xX]\]\s+|\[![A-Z]+\]\s*)?(.*)$/);
  if (!m) return;
  e.preventDefault();
  if (!m[4] && !(m[3] || '').startsWith('[!')) { ta.setRangeText('', ls, s, 'end'); return; }   // empty item ends the list
  const bullet = m[2] === '>' ? '>' : /\d/.test(m[2]) ? (parseInt(m[2], 10) + 1) + m[2].slice(-1) : m[2];
  ta.setRangeText('\n' + m[1] + bullet + ' ' + (m[3] && !m[3].startsWith('[!') ? '[ ] ' : ''), s, ta.selectionEnd, 'end');
  ta.dispatchEvent(new Event('input'));
}

/* [[ autocomplete: pages, and CMDB items after [[ci: */
const WK_AC = { items: [], sel: 0, start: -1 };
function wkAutocomplete(ta) {
  const box = $('#wk-ac'); if (!box) return;
  const before = ta.value.slice(0, ta.selectionStart), m = before.match(/\[\[([^\[\]\n|]{0,60})$/);
  if (!m) { box.hidden = true; return; }
  const term = m[1].toLowerCase(), isCi = term.startsWith('ci:'), t = isCi ? term.slice(3) : term;
  WK_AC.start = ta.selectionStart - m[1].length;
  let items;
  if (isCi) items = (CM.cache.cis?.items || []).filter(c => !t || c.name.toLowerCase().includes(t) || c.key.toLowerCase().includes(t))
    .slice(0, 8).map(c => ({ ins: 'ci:' + c.key, label: c.name, sub: c.key }));
  else items = [...(WK.titles || []).filter(x => !t || x.title.toLowerCase().includes(t)).slice(0, 7).map(x => ({ ins: x.title, label: x.title, sub: 'page' })),
                ...(t ? [] : [{ ins: 'ci:', label: 'CMDB item…', sub: 'ci:<key>', keep: true }])];
  if (t && !isCi && !items.some(i => i.label.toLowerCase() === t)) items.push({ ins: m[1], label: `New page “${m[1]}”`, sub: 'creates a red link' });
  WK_AC.items = items; WK_AC.sel = 0;
  if (!items.length) { box.hidden = true; return; }
  box.innerHTML = items.map((i, k) => `<button type="button" data-k="${k}" aria-selected="${k === 0}"><b>${esc(i.label)}</b><small>${esc(i.sub)}</small></button>`).join('');
  box.hidden = false;
  box.onmousedown = e => { const b = e.target.closest('[data-k]'); if (b) { e.preventDefault(); wkAcPick(ta, +b.dataset.k); } };
}
function wkAcPick(ta, k) {
  const i = WK_AC.items[k]; if (!i) return;
  const after = ta.value.slice(ta.selectionStart), close = after.startsWith(']]') ? '' : ']]';
  ta.setRangeText(i.ins + (i.keep ? '' : close), WK_AC.start, ta.selectionStart, 'end');
  if (!i.keep && !close) ta.setSelectionRange(ta.selectionStart + 2, ta.selectionStart + 2);
  $('#wk-ac').hidden = true;
  ta.dispatchEvent(new Event('input'));
  if (i.keep) wkAutocomplete(ta);
}
function wkAcKey(e, ta) {
  const box = $('#wk-ac'); if (!box || box.hidden) return false;
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault(); const n = WK_AC.items.length;
    WK_AC.sel = (WK_AC.sel + (e.key === 'ArrowDown' ? 1 : n - 1)) % n;
    box.querySelectorAll('[data-k]').forEach(b => b.setAttribute('aria-selected', String(+b.dataset.k === WK_AC.sel)));
    return true;
  }
  if (e.key === 'Enter' || e.key === 'Tab') { e.preventDefault(); wkAcPick(ta, WK_AC.sel); return true; }
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); box.hidden = true; return true; }
  return false;
}

/* line diff (LCS) between two revisions */
function wkDiff(a, b) {
  const x = String(a || '').split('\n'), y = String(b || '').split('\n');
  if (x.length * y.length > 400000) return '<p class="cm-muted">Too large to compare here.</p>';
  const n = x.length, m = y.length, L = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = x[i] === y[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = []; let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && x[i] === y[j]) { out.push([' ', x[i]]); i++; j++; }
    else if (j < m && (i >= n || L[i][j + 1] >= L[i + 1][j])) out.push(['+', y[j++]]);
    else out.push(['-', x[i++]]);
  }
  const keep = out.map((r, k) => r[0] !== ' ' || out.slice(Math.max(0, k - 2), k + 3).some(z => z[0] !== ' '));
  let html = '', gap = false;
  out.forEach((r, k) => {
    if (!keep[k]) { if (!gap) html += '<div class="wk-d gap">…</div>'; gap = true; return; }
    gap = false; html += `<div class="wk-d ${r[0] === '+' ? 'add' : r[0] === '-' ? 'del' : ''}"><span>${r[0]}</span>${esc(r[1]) || '&nbsp;'}</div>`;
  });
  return out.some(r => r[0] !== ' ') ? `<div class="wk-diffbox">${html}</div>` : '<p class="cm-muted">No differences.</p>';
}
