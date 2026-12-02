/* Syndicate look shared by Overview and Agents: the live map, the status sentence, duty states.
   Loads after common.js (uses esc, dur, ICONS, PAGE_FOR, agentBy). */
const SYN = {
  short: { wazuh: 'Wazuh', kuma: 'Kuma', matrix: 'Matrix', dispatcher: 'Dispatcher', overseer: 'Overseer', scout: 'Scout', wiki: 'Wiki' },
  role: { wazuh: 'Security triage', kuma: 'Uptime responder', matrix: 'Chat assistant', dispatcher: 'Fixer you send', overseer: 'CMDB steward', scout: 'Night scout', wiki: 'Wiki editor' },
  source: { wazuh: 'Wazuh alerts', kuma: 'Kuma alerts', matrix: 'Matrix chat', dispatcher: 'Your Inbox', overseer: 'CMDB gaps', scout: 'Nightly sweep', wiki: 'Wiki pages' },
};
const synShort = a => SYN.short[a.slug] || a.name.replace(/ agent$| troubleshooter$/i, '');
const synRole = a => SYN.role[a.slug] || a.description || '';
const synRunning = a => ((a.meta || {}).running || []);
function synDuty(a) {
  if (synRunning(a).length) return ['work', 'Working'];
  return (a.meta || {}).active ? ['on', 'On duty'] : ['off', 'Off duty'];
}
const WORDS = ['No', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten'];
const word = n => WORDS[n] || String(n);
const listJoin = xs => xs.length < 2 ? xs.join('') : xs.slice(0, -1).join(', ') + ' and ' + xs[xs.length - 1];

// per-agent counts that need the owner: open Inbox items + approvals
function synNeeds(ov) {
  const n = {};
  (ov.attention || []).filter(x => x.kind !== 'approval' && x.kind !== 'wazuh_bundle').forEach(x => n[x.slug] = (n[x.slug] || 0) + 1);
  return n;
}

/* "Your syndicate" + three plain sentences built from the data */
function synSentence(ov) {
  const A = ov.agents || [], on = A.filter(a => (a.meta || {}).active).length;
  const busy = A.filter(a => synRunning(a).length);
  const pend = (ov.pending || []).length, open = (ov.attention || []).filter(x => x.kind !== 'approval' && x.kind !== 'wazuh_bundle').length;
  const s1 = on === A.length ? `${word(on)} agent${on === 1 ? '' : 's'} on duty.` : `${word(on)} of ${A.length} agents on duty.`;
  const s2 = busy.length ? `${listJoin(busy.map(synShort))} ${busy.length > 1 ? 'are' : 'is'} working right now.` : 'Nobody is working a case right now.';
  const s3 = pend ? `<a href="#approvals">${word(pend)} plan${pend > 1 ? 's wait' : ' waits'} for your yes.</a>`
    : open ? `<a href="/#inbox">${word(open)} Inbox item${open > 1 ? 's are' : ' is'} open.</a>` : 'Nothing waits for you.';
  return `<p class="s1">${s1}</p><p class="s2">${s2}</p><p class="s3 ${pend ? 'hot' : ''}">${s3}</p>`;
}

/* small hex chips: the map on a phone */
function synChips(ov) {
  return (ov.agents || []).map(a => {
    const [k] = synDuty(a);
    return `<a class="synchip ${k}" href="${PAGE_FOR(a)}" style="--c:var(${a.color})" title="${esc(a.name)}: ${esc(synDuty(a)[1])}"><span class="hexav sm">${ICONS[a.icon] || ICONS.bot}</span>${esc(synShort(a))}</a>`;
  }).join('');
}

// ---------------------------------------------------------------- SVG helpers
const hexPts = (cx, cy, r) => [0, 1, 2, 3, 4, 5].map(i => { const t = Math.PI / 180 * (60 * i - 90); return `${(cx + r * Math.cos(t)).toFixed(1)},${(cy + r * Math.sin(t)).toFixed(1)}`; }).join(' ');
const icon = (name, cx, cy, s) => (ICONS[name] || ICONS.bot).replace('<svg ', `<svg x="${cx - s / 2}" y="${cy - s / 2}" width="${s}" height="${s}" `);
function agentNode(a, x, y, need, opt = {}) {
  const run = synRunning(a), [k, label] = synDuty(a), r = opt.r || 27;
  const href = run.length ? `${location.pathname}${location.search}#live=${a.slug}:${run[0].id}` : PAGE_FOR(a);
  const lx = opt.label === 'left' ? x - r - 10 : opt.label === 'right' ? x + r + 10 : x;
  const anchor = opt.label === 'left' ? 'end' : opt.label === 'right' ? 'start' : 'middle';
  const ly = opt.label === 'below' ? y + r + 18 : y - 3;
  return `<a class="sn ${k}" href="${href}" style="--c:var(${a.color})"><title>${esc(a.name)}: ${esc(label)}${run.length ? ' (open the live replay)' : ''}</title>
    <polygon class="halo" points="${hexPts(x, y, r + 7)}"/><polygon class="body" points="${hexPts(x, y, r)}"/>${icon(a.icon, x, y, r * .8)}
    <text class="nm" x="${lx}" y="${ly}" text-anchor="${anchor}">${esc(synShort(a))}</text>
    <text class="st" x="${lx}" y="${ly + 15}" text-anchor="${anchor}" ${run.length ? `data-run-since="${esc(run[0].started)}"` : ''}>${run.length ? dur((Date.now() - new Date(run[0].started)) / 1000) : esc(label.toLowerCase())}</text>
    ${need ? `<g class="need"><circle cx="${x + r * .78}" cy="${y - r * .72}" r="9"/><text x="${x + r * .78}" y="${y - r * .72 + 4}" text-anchor="middle">${need}</text></g>` : ''}</a>`;
}
const edge = (x1, y1, x2, y2, live, cls = '') => `<path class="wire ${live ? 'live' : ''} ${cls}" d="M${x1},${y1} L${x2},${y2}"/>`;
const curve = (x1, y1, x2, y2, live, cls = '') => { const mx = (x1 + x2) / 2; return `<path class="wire ${live ? 'live' : ''} ${cls}" d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}"/>`; };
const defs = id => `<defs><radialGradient id="${id}"><stop offset="0" stop-color="var(--syn)" stop-opacity=".28"/><stop offset="1" stop-color="var(--syn)" stop-opacity="0"/></radialGradient></defs>`;

/* Overview: the hub (Syndex) with every agent on a ring and its trigger outside it */
function synMap(ov) {
  const A = ov.agents || [], need = synNeeds(ov), pend = (ov.pending || []).length;
  const W = 760, H = 396, cx = 380, cy = 188;
  let wires = '', nodes = '', srcs = '';
  A.forEach((a, i) => {
    const t = Math.PI / 180 * (-90 + 360 / A.length * i);
    const ax = cx + 172 * Math.cos(t), ay = cy + 128 * Math.sin(t) - (Math.sin(t) < -0.9 ? 6 : 0);
    const sx = cx + 268 * Math.cos(t), sy = cy + 172 * Math.sin(t);
    const live = synRunning(a).length > 0, side = Math.cos(t) < -0.2 ? 'end' : Math.cos(t) > 0.2 ? 'start' : 'middle';
    wires += edge(sx, sy, ax, ay, live, 'in') + edge(ax, ay, cx, cy, live);
    srcs += `<g class="src ${live ? 'live' : ''}" style="--c:var(${a.color})"><circle cx="${sx}" cy="${sy}" r="3.5"/><text x="${sx + (side === 'end' ? -8 : side === 'start' ? 8 : 0)}" y="${sy + (side === 'middle' ? (Math.sin(t) < 0 ? -9 : 17) : 4)}" text-anchor="${side}">${esc(SYN.source[a.slug] || '')}</text></g>`;
    nodes += agentNode(a, ax, ay, need[a.slug], { label: Math.abs(Math.sin(t)) > 0.9 ? 'right' : 'below' });
  });
  const hub = `<a class="hub" href="${pend ? '#approvals' : '/agents.html'}"><title>${pend ? word(pend) + ' plan(s) wait for your approval' : 'Syndex: how the agents are wired'}</title>
    <circle cx="${cx}" cy="${cy}" r="92" fill="url(#synglow)"/><polygon class="hb" points="${hexPts(cx, cy, 40)}"/><polygon class="hi" points="${hexPts(cx, cy, 31)}"/>
    <text class="hn" x="${cx}" y="${cy + 5}" text-anchor="middle">Syndex</text>
    ${pend ? `<g class="pend"><rect x="${cx - 46}" y="${cy + 48}" width="92" height="22" rx="11"/><text x="${cx}" y="${cy + 63}" text-anchor="middle">${pend} waiting</text></g>` : ''}</a>`;
  return `<svg class="synmap" viewBox="0 0 ${W} ${H}" role="img" aria-label="The agents, what starts them, and which are working">${defs('synglow')}<g>${wires}</g><g>${srcs}</g>${hub}<g>${nodes}</g></svg>`;
}
