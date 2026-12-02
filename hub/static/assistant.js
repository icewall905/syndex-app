/* Assistant: chat with an agent that has a ~64k-token snapshot of the lab loaded (server.py assistant_*, n8n syndex-assistant). */
shell('assistant');
bootAgents();

const AS = { chats: [], chat: null, poll: null, t0: 0 };
const AAPI = '/api/assistant';

function asHashId() { const m = location.hash.match(/c=([a-z0-9]{12})/); return m ? m[1] : null; }
function asSetHash(id) { history.replaceState(null, '', id ? '#c=' + id : location.pathname); }

async function asLoadList() {
  const r = await api(AAPI);
  AS.chats = r.chats || [];
  asRenderList();
  return AS.chats;
}

function asRenderList() {
  const cur = AS.chat && AS.chat.id;
  $('#chats').innerHTML = AS.chats.length ? AS.chats.map(c => `<a href="#c=${c.id}" data-id="${c.id}" ${c.id === cur ? 'aria-current="true"' : ''}>
      <b>${esc(c.title || 'New chat')}</b><span>${ago(c.updated)} · ${c.messages} message${c.messages === 1 ? '' : 's'}</span></a>`).join('')
    : '<div class="empty">No chats yet.</div>';
  $('#chatsel').innerHTML = AS.chats.map(c => `<option value="${c.id}" ${c.id === cur ? 'selected' : ''}>${esc(c.title || 'New chat')} · ${ago(c.updated)}</option>`).join('');
}

async function asOpen(id) {
  clearInterval(AS.poll);
  try {
    AS.chat = await api(`${AAPI}?id=${id}`);
  } catch (e) {
    asSetHash(null); AS.chat = null; asRender(); return;
  }
  asSetHash(id);
  asRenderList();
  asRender();
  if (AS.chat.job) asWatch(AS.chat.job);
}

async function asNew() {
  clearInterval(AS.poll);
  $('#newchat').disabled = true;
  try {
    AS.chat = await api(AAPI, { op: 'start' });
    asSetHash(AS.chat.id);
    AS.chats.unshift({ id: AS.chat.id, title: AS.chat.title, updated: AS.chat.updated, messages: 0 });
    asRenderList(); asRender();
    asWatch(AS.chat.job);
  } catch (e) { toast('Could not start a chat: ' + e.message, { err: true }); }
  finally { $('#newchat').disabled = false; }
}

function asBusy() { const j = AS.chat && AS.chat.job; return !!(j && !['done', 'error', 'gone'].includes(j.status)); }

function asMsgHTML(m) {
  if (m.role === 'user') return m.hidden ? '' : `<div class="msg user">${esc(m.text)}<div class="meta">${clock(m.at)}</div></div>`;
  if (m.role === 'event') return `<div class="msg event">— ${esc(m.text)} —</div>`;
  if (m.role === 'error') return `<div class="msg bot err"><div class="bub md"><p><b>Something went wrong.</b> ${esc(m.text)}</p></div><div class="meta">${clock(m.at)}</div></div>`;
  const steps = m.steps || [];
  return `<div class="msg bot">${m.greeting ? '<span class="greet">Expert ready</span>' : ''}<div class="bub md">${md(m.text)}</div>
    ${steps.length ? `<details class="steps"><summary>${steps.length} tool call${steps.length > 1 ? 's' : ''}: ${esc([...new Set(steps.map(s => s.tool))].slice(0, 5).join(', '))}</summary>${steps.map((s, i) => stepHTML(s, i, 0, false)).join('')}</details>` : ''}
    <div class="meta">${clock(m.at)}${m.ms ? ` · ${decimal(m.ms / 1000, 1)} s` : ''}</div></div>`;
}

function asPendingHTML(job) {
  if (!job) return '';
  if (job.status === 'loading' || job.status === 'warming') {
    return `<div class="as-loading" id="pending"><div class="as-orb"></div><b>Loading expert...</b><div class="stage" id="stage">${esc(job.stage || 'Reading the lab')}</div>
      <div class="small">Live state, CMDB, health checks, incidents and the wiki go into its context. The first answer takes a while; later ones are quick.</div></div>`;
  }
  return `<div class="msg bot" id="pending"><div class="bub"><span class="typing"><i></i><i></i><i></i></span> <span class="small" id="stage">thinking</span></div>
    <div class="meta" id="pendmeta"></div></div>`;
}

function asRender() {
  const c = AS.chat, busy = asBusy();
  const tools = ['#refresh', '#rename', '#del'];
  tools.forEach(s => $(s).hidden = !c);
  $('#title').textContent = c ? c.title || 'New chat' : 'Assistant';
  const meta = c && c.meta || {};
  $('#chip').hidden = !meta.tokens;
  if (meta.tokens) {
    $('#chiptxt').textContent = `Expert · ~${Math.round(meta.tokens / 1000)}k tokens · ${String(meta.taken || '').slice(11, 16)}`;
    $('#srcpop').innerHTML = `<div class="small" style="margin-bottom:6px">Snapshot taken ${esc(meta.taken)} in ${meta.secs}s. Answers lean on it; the agent re-checks live before acting.</div>`
      + (meta.sources || []).map(s => `<div class="row"><span>${esc(s.title)}</span><span class="st ${['failed', 'empty', 'skipped'].includes(s.status) ? 'bad' : s.status === 'trimmed' ? 'trim' : ''}" title="${esc(s.note || '')}">${s.status === 'ok' ? Math.round(s.chars / 1000) + 'k' : s.status === 'trimmed' ? `${Math.round(s.chars / 1000)}k of ${Math.round(s.full / 1000)}k` : esc(s.status)}</span></div>`).join('');
  }
  $('#refresh').disabled = busy;
  if (!c) {
    $('#log').innerHTML = `<div class="as-empty"><div class="as-orb" style="animation:none"></div><b>Ask the lab anything</b>
      <div>A new chat loads the whole lab into the agent's context first.</div><button class="btn primary" type="button" onclick="asNew()">Start a chat</button></div>`;
  } else {
    const msgs = c.messages.map(asMsgHTML).join('');
    $('#log').innerHTML = msgs + asPendingHTML(busy ? c.job : null);
  }
  $('#text').disabled = !c || busy || !(c && meta.tokens);
  $('#send').disabled = $('#text').disabled;
  if (c && !busy && !$('#text').disabled) $('#text').focus({ preventScroll: true });
  const log = $('#log'); requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
}

function asWatch(job) {
  clearInterval(AS.poll);
  if (!job) return;
  AS.t0 = job.started ? job.started * 1000 : Date.now();
  const tick = async () => {
    let j;
    try { j = await api(`${AAPI}?job=${job.id}`); } catch (e) { return; }
    if (!AS.chat || AS.chat.id !== job.chat) { clearInterval(AS.poll); return; }
    const secs = (Date.now() - AS.t0) / 1000;
    if (j.status === 'done' || j.status === 'error' || j.status === 'gone') {
      clearInterval(AS.poll);
      await asOpen(job.chat);
      asLoadList().catch(() => {});
      return;
    }
    const was = AS.chat.job && AS.chat.job.status;
    AS.chat.job = j;
    if (was !== j.status) return asRender();
    if ($('#stage')) $('#stage').textContent = j.status === 'thinking' ? `thinking · ${dur(secs)}` : (j.stage || '') + (j.status === 'warming' ? ` · ${dur(secs)}` : '');
    if ($('#pendmeta')) $('#pendmeta').textContent = secs > 45 ? 'Working through tools. If it asked to change something, approve it on your phone.' : '';
  };
  AS.poll = setInterval(tick, 1500);
  tick();
}

async function asSend(e) {
  e && e.preventDefault();
  const t = $('#text').value.trim();
  if (!t || !AS.chat || asBusy()) return;
  $('#send').disabled = true;
  try {
    AS.chat = await api(AAPI, { op: 'say', id: AS.chat.id, text: t });
    $('#text').value = ''; asGrow();
    asRender(); asWatch(AS.chat.job);
  } catch (err) { toast(err.message, { err: true }); $('#send').disabled = false; }
}

function asGrow() { const t = $('#text'); t.style.height = 'auto'; t.style.height = Math.min(t.scrollHeight + 2, 220) + 'px'; }

$('#form').onsubmit = asSend;
$('#text').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) asSend(e); });
$('#text').addEventListener('input', asGrow);
$('#newchat').onclick = asNew;
$('#chats').onclick = e => { const a = e.target.closest('a[data-id]'); if (!a) return; e.preventDefault(); asOpen(a.dataset.id); };
$('#chatsel').onchange = e => asOpen(e.target.value);
$('#refresh').onclick = async () => {
  if (!AS.chat || asBusy()) return;
  try { AS.chat = await api(AAPI, { op: 'refresh', id: AS.chat.id }); asRender(); asWatch(AS.chat.job); }
  catch (e) { toast(e.message, { err: true }); }
};
$('#rename').onclick = async () => {
  const t = await ask('Rename chat', '', AS.chat.title, 'Rename', true);
  if (!t) return;
  try { AS.chat = await api(AAPI, { op: 'rename', id: AS.chat.id, title: t }); asRender(); asLoadList(); } catch (e) { toast(e.message, { err: true }); }
};
$('#del').onclick = async () => {
  const ok = await ask('Delete this chat?', `"${AS.chat.title}" and its messages are removed from the hub.`, '', 'Delete', false, '', true);
  if (ok === null) return;
  try { await api(AAPI, { op: 'delete', id: AS.chat.id }); AS.chat = null; asSetHash(null); await asLoadList(); AS.chats.length ? asOpen(AS.chats[0].id) : asRender(); }
  catch (e) { toast(e.message, { err: true }); }
};

(async () => {
  try {
    const chats = await asLoadList();
    const id = asHashId();
    if (id) return asOpen(id);
    if (chats.length) return asOpen(chats[0].id);
    asNew();
  } catch (e) {
    $('#err').hidden = false; $('#err').textContent = 'Could not load the assistant: ' + e.message; oops(e, 'assistant boot');
  }
})();
