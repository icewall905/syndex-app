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
  return `<div class="msg bot"><div class="bub"><span class="typing" aria-hidden="true"><i></i><i></i><i></i></span>
    <span class="small" id="as-stage">${job.status === 'checking' ? 'Checking monitoring' : 'Working on your question'}</span></div>
    <div id="as-approvals"></div></div>`;
}


/* The shared shell loads this for accounts that can use /api/assistant. */
(() => {
  const endpoint = '/api/assistant';
  const storageKey = 'syndex-assistant:' + LAB.me.user;
  const launcher = $('#assistant-launcher');
  const topBar = launcher.closest('header');
  const desktop = matchMedia('(min-width: 1000px)');
  const terminal = ['done', 'error', 'gone', 'canceled'];
  let state = readState(), chats = [], chat = null, working = false, poll, drag;
  const url = new URL(location.href);
  const requested = url.searchParams.get('assistant');
  if (requested !== null) {
    state.open = true;
    if (/^[a-z0-9]{12}$/.test(requested) && requested !== state.chat) {
      state.chat = requested;
      delete state.draft;
    }
    url.searchParams.delete('assistant');
    history.replaceState(history.state, '', url);
    saveState();
  }

  document.body.insertAdjacentHTML('beforeend', `
    <section class="assistant-window" id="assistant-window" aria-labelledby="as-heading" hidden>
      <header class="as-head">
        <h2 id="as-heading">${ICONS.bot} Assistant</h2>
        <button class="btn sm" id="as-dock" type="button"></button>
        <button class="iconbtn" id="as-close" type="button" aria-label="Minimize Assistant" title="Minimize Assistant">−</button>
      </header>
      <div class="as-chats">
        <select id="as-chats" aria-label="Open a chat"></select>
        <button class="btn sm" id="as-new" type="button">New chat</button>
      </div>
      <div class="as-tools">
        <button class="btn sm" id="as-status" type="button">Lab status</button>
        <button class="iconbtn" id="as-rename" type="button" aria-label="Rename chat" title="Rename chat">✎</button>
        <button class="iconbtn" id="as-delete" type="button" aria-label="Delete chat" title="Delete chat">🗑</button>
        <button class="btn sm" id="as-cancel" type="button" hidden>Cancel turn</button>
      </div>
      <div class="as-error small err" id="as-error" role="status" hidden></div>
      <div class="as-log" id="as-log" role="log" aria-label="Conversation"></div>
      <form class="as-composer" id="as-form" hidden>
        <div class="as-mode" id="as-mode-row">
          <label for="as-mode">Mode</label>
          <select id="as-mode">
            <option value="read_only">Read-only</option>
            <option value="wiki_edit">Propose wiki edit</option>
            <option value="approvals">With approvals</option>
          </select>
          <input id="as-wiki-page" aria-label="Wiki page title or slug" placeholder="Wiki page title or slug" hidden>
        </div>
        <div class="as-input">
          <textarea id="as-text" rows="2" aria-label="Message"></textarea>
          <button class="btn primary" id="as-send" type="submit">Send</button>
        </div>
        <p class="small as-foot" id="as-hint"></p>
      </form>
    </section>`);
  const panel = $('#assistant-window');
  const el = name => $('#as-' + name, panel);
  const log = el('log'), composer = el('text'), mode = el('mode'), wikiPage = el('wiki-page');
  const header = $('.as-head', panel);

  function readState() {
    try { return JSON.parse(sessionStorage.getItem(storageKey)) || {}; }
    catch (e) { return {}; }
  }
  function saveState() {
    try { sessionStorage.setItem(storageKey, JSON.stringify(state)); }
    catch (e) { /* the window still works without browser storage */ }
  }
  function rememberDraft() {
    if (!chat) return;
    state.draft = { text: composer.value, mode: mode.value, page: wikiPage.value };
    saveState();
  }
  function restoreDraft() {
    composer.value = state.draft?.text || '';
    mode.value = state.draft?.mode || 'read_only';
    wikiPage.value = state.draft?.page || '';
    grow();
  }
  function busy() { return !!chat?.job && !terminal.includes(chat.job.status); }
  function message(text = '') {
    el('error').textContent = text;
    el('error').hidden = !text;
  }

  function place(left, top) {
    const { width, height } = panel.getBoundingClientRect();
    const root = document.documentElement;
    const clamp = (n, limit) => Math.max(12, Math.min(n, limit - 12));
    panel.style.setProperty('--as-left', clamp(left, root.clientWidth - width) + 'px');
    panel.style.setProperty('--as-top', clamp(top, root.clientHeight - height) + 'px');
  }
  function layout() {
    panel.classList.toggle('as-docked', !!state.docked);
    document.body.classList.toggle('assistant-docked', !!state.open && !!state.docked);
    el('dock').textContent = state.docked ? 'Undock' : 'Dock';
    panel.style.removeProperty('--as-left');
    panel.style.removeProperty('--as-top');
    if (state.open && !state.docked && desktop.matches && state.position) place(...state.position);
  }
  function anchorToTopBar() {
    panel.style.setProperty('--as-bar-bottom', topBar.getBoundingClientRect().bottom + 'px');
  }
  function visibility(focus = false) {
    panel.hidden = !state.open;
    launcher.hidden = false;
    launcher.setAttribute('aria-expanded', String(!!state.open));
    anchorToTopBar();
    layout();
    if (focus) (state.open ? el('close') : launcher).focus({ preventScroll: true });
  }
  function open(focus = false) {
    state.open = true;
    saveState();
    visibility(focus);
    reload();
  }
  function close() {
    state.open = false;
    saveState();
    stopPolling();
    visibility(true);
  }

  function renderChats() {
    el('chats').innerHTML = chats.length ? chats.map(c =>
      `<option value="${esc(c.id)}" ${c.id === chat?.id ? 'selected' : ''}>${esc(c.title || 'New chat')} · ${ago(c.updated)}</option>`).join('')
      : '<option>No chats yet</option>';
    if (!chat && chats.length) el('chats').selectedIndex = -1;
  }
  function renderControls() {
    const disabled = !chat || working || busy();
    el('new').disabled = working;
    el('chats').disabled = working || !chats.length;
    $('.as-tools', panel).hidden = !chat;
    el('status').disabled = disabled;
    el('rename').disabled = disabled;
    el('delete').disabled = disabled;
    el('cancel').hidden = !(busy() && chat.job.run_id);
    el('cancel').disabled = working;
    el('form').hidden = !chat;
    el('mode-row').hidden = !chat?.native;
    for (const control of [composer, mode, wikiPage, el('send')]) control.disabled = disabled;
    renderMode();
  }
  function renderMode() {
    const wiki = chat?.native && mode.value === 'wiki_edit';
    const readOnly = chat?.native && mode.value === 'read_only';
    wikiPage.hidden = !wiki;
    wikiPage.required = !!wiki;
    composer.placeholder = wiki ? 'Describe the edit you want…' : readOnly
      ? 'Ask about health, incidents, inventory, or the wiki…' : 'Ask about the lab or request a fix…';
    el('hint').textContent = wiki ? 'Review the proposed edit before saving.' : readOnly
      ? 'Reads Syndex data. Switch modes to request a change.' : 'Review requested host changes here or on your phone.';
  }
  function render() {
    renderChats();
    renderControls();
    log.innerHTML = chat ? chat.messages.map(asMsgHTML).join('') + asPendingHTML(busy() ? chat.job : null)
      : `<div class="as-empty">${working ? 'Loading chats…' : 'Start a new chat or open a conversation.'}</div>`;
    requestAnimationFrame(() => { log.scrollTop = log.scrollHeight; });
  }
  function select(current) {
    stopPolling();
    if (current?.id !== state.chat) delete state.draft;
    chat = current;
    state.chat = chat?.id;
    saveState();
    restoreDraft();
    render();
  }

  async function loadChats() {
    chats = (await api(endpoint)).chats || [];
    renderChats();
  }
  async function fetchChat(id) { return api(endpoint + '?id=' + encodeURIComponent(id)); }

  // Keep selection and chat mutations in order, even while a turn is finishing.
  async function run(action) {
    if (working) return;
    working = true;
    message();
    renderControls();
    try { await action(); }
    catch (e) { message(e.message); renderChats(); }
    finally {
      working = false;
      if (!chat) render();
      else renderControls();
      if (state.open && busy() && !poll) watch();
    }
  }

  function reload() {
    run(async () => {
      if (!chat) render();
      await loadChats();
      const id = chats.find(c => c.id === state.chat)?.id || chats[0]?.id;
      select(id ? await fetchChat(id) : null);
    });
  }
  function stopPolling() {
    clearInterval(poll);
    poll = null;
  }
  function watch() {
    const job = chat.job;
    let fetching = false;
    const timer = poll = setInterval(tick, 750);
    tick();
    async function tick() {
      if (fetching || working || poll !== timer) return;
      fetching = true;
      let status;
      try { status = await api(endpoint + '?job=' + encodeURIComponent(job.id)); }
      catch (e) { return; }
      finally { fetching = false; }
      if (working || poll !== timer || chat?.job?.id !== job.id) return;
      if (terminal.includes(status.status)) {
        await run(async () => {
          select(await fetchChat(chat.id));
          await loadChats();
        });
        return;
      }
      approvals(status.approvals || []);
      const stage = el('stage');
      if (stage) {
        const label = status.status === 'checking' ? 'Checking monitoring' : 'Working on your question';
        stage.textContent = `${label} · ${dur(Math.max(0, Date.now() / 1000 - status.started))}`;
      }
    }
  }
  function approvals(requests) {
    const target = el('approvals');
    if (!target) return;
    const signature = JSON.stringify(requests);
    if (target.dataset.requests === signature) return;
    target.dataset.requests = signature;
    target.innerHTML = requests.map(r => `<section class="bub as-approval" aria-label="Change approval">
      <strong>Approval required</strong>
      <div>${esc(r.host || 'Host change')}</div>
      ${r.reason ? `<p>${esc(r.reason)}</p>` : ''}
      <pre>${esc(r.command)}</pre>
      <div class="actions">
        <button class="btn primary" type="button" data-request="${r.id}" data-decision="approve">Approve</button>
        <button class="btn" type="button" data-request="${r.id}" data-decision="deny">Deny</button>
      </div>
    </section>`).join('');
    if (requests.length) log.scrollTop = log.scrollHeight;
  }

  const update = (op, fields) => api(endpoint, { op, id: chat.id, ...fields });
  function send(e) {
    e.preventDefault();
    const text = composer.value.trim();
    if (!text || !chat || busy() || !el('form').reportValidity()) return;
    run(async () => {
      const updated = await update('say', { text, page: wikiPage.value.trim(), ...(chat.native ? { mode: mode.value } : {}) });
      if (state.draft) state.draft.text = '';
      select(updated);
    });
  }
  function grow() {
    composer.style.height = 'auto';
    if (composer.clientWidth) composer.style.height = composer.scrollHeight + 2 + 'px';
  }

  launcher.onclick = () => state.open ? close() : open(true);
  el('close').onclick = close;
  el('dock').onclick = () => {
    state.docked = !state.docked;
    saveState();
    layout();
    grow();
  };
  panel.addEventListener('keydown', e => {
    if (e.key !== 'Escape' || e.isComposing || e.defaultPrevented) return;
    e.preventDefault();
    e.stopPropagation();
    close();
  });

  header.addEventListener('pointerdown', e => {
    if (state.docked || !desktop.matches || e.button !== 0 || !e.isPrimary || e.target.closest('button')) return;
    const { left, top } = panel.getBoundingClientRect();
    drag = { x: e.clientX - left, y: e.clientY - top };
    header.setPointerCapture(e.pointerId);
  });
  header.addEventListener('pointermove', e => {
    if (!drag || !header.hasPointerCapture(e.pointerId)) return;
    place(e.clientX - drag.x, e.clientY - drag.y);
  });
  header.addEventListener('lostpointercapture', () => {
    if (!drag) return;
    drag = null;
    const { left, top } = panel.getBoundingClientRect();
    state.position = [left, top];
    saveState();
  });
  window.addEventListener('resize', () => {
    if (!state.open) return;
    layout();
    grow();
  });
  new ResizeObserver(anchorToTopBar).observe(topBar);

  el('form').onsubmit = send;
  composer.addEventListener('input', () => { grow(); rememberDraft(); });
  composer.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) send(e);
  });
  wikiPage.addEventListener('input', rememberDraft);
  mode.onchange = () => { renderMode(); rememberDraft(); };
  el('chats').onchange = e => {
    const id = e.target.value;
    run(async () => select(await fetchChat(id)));
  };
  el('new').onclick = () => run(async () => {
    const created = await api(endpoint, { op: 'start' });
    chats.unshift({ id: created.id, title: created.title, updated: created.updated });
    select(created);
  });
  el('status').onclick = () => run(async () => select(await update('refresh')));
  el('cancel').onclick = () => run(async () => select(await update('cancel')));
  el('rename').onclick = () => run(async () => {
    const title = await ask('Rename chat', '', chat.title, 'Rename', true);
    if (title) {
      select(await update('rename', { title }));
      await loadChats();
    }
  });
  el('delete').onclick = () => run(async () => {
    const confirmed = await ask('Delete this chat?', `“${chat.title}” and its messages are removed from the hub.`, '', 'Delete', false, '', true);
    if (confirmed === null) return;
    await update('delete');
    chats = chats.filter(c => c.id !== chat.id);
    select(null);
    if (chats.length) select(await fetchChat(chats[0].id));
  });
  log.addEventListener('click', e => {
    const button = e.target.closest('button[data-decision], button[data-wiki-decision]');
    if (!button || !chat || working) return;
    run(async () => {
      const buttons = button.closest('section').querySelectorAll('button');
      buttons.forEach(b => { b.disabled = true; });
      try {
        if (button.dataset.wikiDecision) {
          await api(endpoint, { op: 'wiki_decision', id: chat.id, proposal: button.dataset.proposal,
            decision: button.dataset.wikiDecision });
          select(await fetchChat(chat.id));
        } else {
          await api(endpoint, { op: 'approval', id: chat.id, request: Number(button.dataset.request),
            decision: button.dataset.decision });
          toast(button.dataset.decision === 'approve' ? 'Change approved' : 'Change denied');
        }
      } catch (e) {
        buttons.forEach(b => { b.disabled = false; });
        throw e;
      }
    });
  });

  window.addEventListener('pageshow', e => {
    if (!e.persisted) return;
    state = readState();
    stopPolling();
    visibility();
    if (state.open) reload();
  });
  if (state.open) open();
  else visibility();
})();
