/* Syndex Assistant chat and monitoring overview. */
shell('assistant');
bootAgents();

const AS = { chats: [], chat: null, poll: null };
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
  } catch (e) { toast('Could not start a chat: ' + e.message, { err: true }); }
  finally { $('#newchat').disabled = false; }
}

function asBusy() { const j = AS.chat && AS.chat.job; return !!(j && !['done', 'error', 'gone', 'canceled'].includes(j.status)); }

function asWikiProposal(p) {
  if (!p) return '';
  const pending = p.status === 'pending';
  return `<section class="bub as-approval" aria-label="Wiki edit proposal">
    <strong>${esc(p.title)}</strong> · Revision ${esc(p.rev)}
    <div><del><pre>${esc(p.find)}</pre></del><ins><pre>${esc(p.replacement)}</pre></ins></div>
    ${pending ? `<div class="actions">
      <button type="button" class="btn primary" data-proposal="${esc(p.id)}" data-wiki-decision="approve">Approve and save</button>
      <button type="button" class="btn" data-proposal="${esc(p.id)}" data-wiki-decision="deny">Deny</button>
    </div>` : `<p>${p.status === 'approved' ? 'Saved to the wiki' : 'Edit denied'}</p>`}
  </section>`;
}

function asMsgHTML(m) {
  const replay = m.run_id ? ` · <a href="/history.html#replay=assistant:${esc(m.run_id)}">Replay</a>` : '';
  const repair = Number.isSafeInteger(m.repair_request) && m.repair_request > 0
    ? ` · <a href="/#approvals">Repair request #${m.repair_request}</a>` : '';
  if (m.role === 'user') return m.hidden ? '' : `<div class="msg user">${esc(m.text)}<div class="meta">${clock(m.at)}</div></div>`;
  if (m.role === 'event') return `<div class="msg event">${esc(m.text)}${replay}${repair}</div>`;
  if (m.role === 'error') return `<div class="msg bot err"><div class="bub md"><p><b>Something went wrong.</b> ${esc(m.text)}</p></div><div class="meta">${clock(m.at)}${replay}${repair}</div></div>`;
  const steps = m.steps || [];
  return `<div class="msg bot">${m.greeting ? '<span class="greet">Expert ready</span>' : ''}<div class="bub md">${md(m.text)}</div>
    ${steps.length ? `<details class="steps"><summary>${steps.length} tool call${steps.length > 1 ? 's' : ''}: ${esc([...new Set(steps.map(s => s.tool))].slice(0, 5).join(', '))}</summary>${steps.map((s, i) => stepHTML(s, i, 0, false)).join('')}</details>` : ''}
    ${asWikiProposal(m.proposal)}
    <div class="meta">${clock(m.at)}${m.ms ? ` · ${decimal(m.ms / 1000, 1)} s` : ''}${replay}${repair}</div></div>`;
}

function asPendingHTML(job) {
  if (!job) return '';
  return `<div class="msg bot" id="pending"><div class="bub"><span class="typing"><i></i><i></i><i></i></span> <span class="small" id="stage">${job.status === 'checking' ? 'Checking monitoring' : 'Working on your question'}</span></div><div id="chat-approvals"></div>
    </div>`;
}

function asRender() {
  const c = AS.chat, busy = asBusy();
  const tools = ['#overview', '#rename', '#del'];
  tools.forEach(s => $(s).hidden = !c);
  $('#title').textContent = c ? c.title || 'New chat' : 'Assistant';
  $('#overview').disabled = busy;
  $('#mode-row').hidden = !c?.native;
  asModeHint();
  $('#assistant-mode').disabled = busy;
  $('#native-stop').hidden = !(busy && c.job?.run_id);
  if (!c) {
    $('#log').innerHTML = '<div class="as-empty"><button class="btn primary" type="button" onclick="asNew()">Start a chat</button></div>';
  } else {
    const msgs = c.messages.map(asMsgHTML).join('');
    $('#log').innerHTML = msgs + asPendingHTML(busy ? c.job : null);
  }
  $('#text').disabled = !c || busy;
  $('#send').disabled = $('#text').disabled;
  if (c && !busy && !$('#text').disabled) $('#text').focus({ preventScroll: true });
  const log = $('#log'); requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
}

function asModeHint() {
  const wikiEdit = AS.chat?.native && $('#assistant-mode').value === 'wiki_edit';
  $('#wiki-edit-page').hidden = !wikiEdit;
  $('#wiki-edit-page').disabled = asBusy();
  const readOnly = AS.chat?.native && $('#assistant-mode').value === 'read_only';
  $('#text').placeholder = wikiEdit ? 'Describe the edit you want…' : readOnly ? 'Ask about health, incidents, inventory, or the wiki…' : 'Ask about the lab or request a fix…';
  $('#mode-hint').textContent = wikiEdit ? 'Review the proposed edit before saving.' : readOnly ? 'Reads Syndex data. Switch modes to request a change.' : 'Review requested host changes here or on your phone.';
}

function asApprovals(requests) {
  const panel = $('#chat-approvals');
  if (!panel) return;
  const signature = JSON.stringify(requests);
  if (panel.dataset.requests === signature) return;
  panel.dataset.requests = signature;
  panel.innerHTML = requests.map(r => `<section class="bub as-approval" aria-label="Change approval">
    <strong>Approval required</strong>
    <div>${esc(r.host || 'Host change')}</div>
    ${r.reason ? `<p>${esc(r.reason)}</p>` : ''}
    <pre>${esc(r.command)}</pre>
    <div class="actions">
      <button class="btn primary" type="button" data-request="${r.id}" data-decision="approve">Approve</button>
      <button class="btn" type="button" data-request="${r.id}" data-decision="deny">Deny</button>
    </div>
  </section>`).join('');
  if (requests.length) panel.scrollIntoView({ block: 'nearest' });
  panel.onclick = async e => {
    const button = e.target.closest('button[data-decision]');
    if (!button) return;
    const chat = AS.chat;
    const buttons = button.closest('section').querySelectorAll('button');
    buttons.forEach(b => { b.disabled = true; });
    try {
      await api(AAPI, { op: 'approval', id: chat.id, request: Number(button.dataset.request),
        decision: button.dataset.decision });
      toast(button.dataset.decision === 'approve' ? 'Change approved' : 'Change denied');
    } catch (err) {
      toast(err.message, { err: true });
      buttons.forEach(b => { b.disabled = false; });
    }
  };
}

function asWatch(job) {
  clearInterval(AS.poll);
  if (!job) return;
  let fetching = false;
  const tick = async () => {
    if (fetching) return;
    fetching = true;
    let j;
    try { j = await api(`${AAPI}?job=${job.id}`); } catch (e) { return; }
    finally { fetching = false; }
    if (!AS.chat || AS.chat.job?.id !== job.id) return;
    if (['done', 'error', 'gone', 'canceled'].includes(j.status)) {
      clearInterval(AS.poll);
      await asOpen(job.chat);
      asLoadList().catch(() => {});
      return;
    }
    asApprovals(j.approvals || []);
    const secs = Math.max(0, Date.now() / 1000 - j.started);
    const label = j.status === 'checking' ? 'Checking monitoring' : 'Working on your question';
    if ($('#stage')) $('#stage').textContent = `${label} · ${dur(secs)}`;
  };
  AS.poll = setInterval(tick, 750);
  tick();
}

async function asSend(e) {
  e && e.preventDefault();
  const t = $('#text').value.trim();
  if (!t || !AS.chat || asBusy()) return;
  $('#send').disabled = true;
  try {
    const mode = $('#assistant-mode').value;
    const page = $('#wiki-edit-page').value.trim();
    if (mode === 'wiki_edit' && !page) {
      $('#wiki-edit-page').focus(); $('#send').disabled = false; return;
    }
    AS.chat = await api(AAPI, { op: 'say', id: AS.chat.id, text: t, page,
      ...(AS.chat.native ? { mode: $('#assistant-mode').value } : {}) });
    $('#text').value = ''; asGrow();
    asRender(); asWatch(AS.chat.job);
  } catch (err) { toast(err.message, { err: true }); $('#send').disabled = false; }
}

function asGrow() { const t = $('#text'); t.style.height = 'auto'; t.style.height = Math.min(t.scrollHeight + 2, 220) + 'px'; }

$('#log').addEventListener('click', async e => {
  const button = e.target.closest('button[data-wiki-decision]');
  if (!button || !AS.chat) return;
  const chat = AS.chat;
  button.disabled = true;
  try {
    await api(AAPI, { op: 'wiki_decision', id: chat.id, proposal: button.dataset.proposal,
      decision: button.dataset.wikiDecision });
    if (AS.chat?.id === chat.id) await asOpen(chat.id);
  } catch (err) {
    toast(err.message, { err: true });
    button.disabled = false;
  }
});

$('#form').onsubmit = asSend;
$('#assistant-mode').onchange = asModeHint;
$('#native-stop').onclick = async () => {
  const c = AS.chat;
  if (!c?.job?.run_id) return;
  $('#native-stop').disabled = true;
  try {
    const updated = await api(AAPI, { op: 'cancel', id: c.id });
    if (AS.chat?.id === c.id) { clearInterval(AS.poll); AS.chat = updated; asRender(); }
  } catch (e) { toast(e.message, { err: true }); }
  finally { $('#native-stop').disabled = false; }
};
$('#text').addEventListener('keydown', e => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) asSend(e); });
$('#text').addEventListener('input', asGrow);
$('#newchat').onclick = asNew;
$('#chats').onclick = e => { const a = e.target.closest('a[data-id]'); if (!a) return; e.preventDefault(); asOpen(a.dataset.id); };
$('#chatsel').onchange = e => asOpen(e.target.value);
$('#overview').onclick = async () => {
  if (!AS.chat || asBusy()) return;
  const button = $('#overview');
  button.disabled = true;
  try { AS.chat = await api(AAPI, { op: 'refresh', id: AS.chat.id }); asRender(); asWatch(AS.chat.job); }
  catch (e) { toast(e.message, { err: true }); }
  finally { button.disabled = asBusy(); }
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
