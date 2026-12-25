/* Shared settings controls for the general and agent settings pages. */
shell('settings');
const agentPage = !!document.querySelector('.agent-settings');
const AGENT_SECTIONS = new Set(['llm', 'scout', 'overseer', 'kuma', 'hosts', 'wazuh', 'wiki', 'maintenance', 'hooks']);
const legacySection = location.hash.match(/^#f=(\w+)/)?.[1];
if (!agentPage && AGENT_SECTIONS.has(legacySection)) location.replace('/agent-settings.html' + location.hash);
let data = null, me = null, people = null, toks = null, ntfy = null, ntfyError = null, llm = null, llmError = null, hooks = null;
let sshSettings = null;

const SECTIONS = {
  appearance: { group: 'You', title: 'Appearance', lede: 'Colors for this browser only. Pick a light and a dark theme; the ◐ button in the top bar switches between them.' },
  llm: { group: 'Models and runtime', title: 'AI models', lede: 'Which model each agent uses. The agents call Syndex, Syndex calls the model you pick here: change it here. When the primary model cannot answer, the fallback is tried. Put a big model on Hard tasks for the work the local model cannot do.', admin: true },
  scout: { group: 'Models and runtime', title: 'Scout', slug: 'scout', lede: 'Keeps the device inventory: watches the router\'s ARP, DHCP and WireGuard tables every 5 minutes, identifies new and changed devices with one careful scan each, sweeps the LAN every night, flags devices that went quiet and fills in missing names. It only looks at hosts; it never changes them.' },
  overseer: { group: 'Models and runtime', title: 'Overseer', slug: 'overseer', lede: 'Checks one CMDB item at a time against the real hosts and proposes a change set you approve on your phone.' },
  kuma: { group: 'Models and runtime', title: 'Repair approvals', slug: 'kuma', lede: 'Approval and automation settings for agent repair plans.' },
  hosts: { group: 'Models and runtime', title: 'Protected hosts', slug: 'kuma', lede: 'On a protected host agents only prepare a repair and wait for your approval. On other hosts they fix standard faults themselves: starting a crashed workload or restarting an unhealthy one.', admin: true },
  wazuh: { group: 'Models and runtime', title: 'Security triage', slug: 'wazuh', lede: 'Triages Wazuh alerts of level 10 and up.' },
  wiki: { group: 'Models and runtime', title: 'Wiki agent', slug: 'wiki', lede: 'Checks wiki pages against the CMDB and the live lab (read-only lookups) and corrects what is wrong; every change is a revision you can revert, and locked pages are only flagged. Its model is the Wiki agent role under AI models, which by default waits for the other agents and runs one call at a time.' },
  monitoring: { group: 'Operations', title: 'Monitoring pause', lede: 'Hold back new health alerts while you work on the lab, or resume them early.', admin: true },
  ssh: { group: 'Operations', title: 'Agent SSH', lede: 'Connect native agents to local servers through a jumphost running the Syndex SSH gate.', admin: true },
  maintenance: { group: 'Operations', title: 'Maintenance window', lede: 'Pause automatic agent runs during backups and updates. Use 24-hour time (HH:MM). The window can cross midnight.' },
  hooks: { group: 'Operations', title: 'Inbound webhooks', lede: 'Where outside senders deliver to Syndex. Give these addresses to the Matrix bridge and the Wazuh manager; keep the secret private.', admin: true },
  ntfy: { group: 'Operations', title: 'ntfy notifications', lede: 'Get a summary when new approvals or Inbox items need your attention.', admin: true },
  accounts: { group: 'People', title: 'Accounts', lede: 'Who can sign in to Syndex and the Android app. Admins can do everything; view-only accounts can look but not approve, change or run anything.', admin: true },
  me: { group: 'You', title: 'My account', lede: '' },
  tokens: { group: 'People', title: 'API tokens', lede: 'For shell agents and scripts: send Authorization: Bearer <token> to the /api/... endpoints, or add Syndex as an MCP server at /mcp. Read tokens see everything but change nothing; write tokens can also dispatch, acknowledge, add notes and close findings. No token can approve a repair plan or change settings or accounts.', admin: true },
};
const ROLE = { admin: 'Admin', viewer: 'View only' };
const ICON_PEOPLE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.6 3.4-5.5 6.5-5.5s5.7 1.9 6.5 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18.5 14.8c1.6.8 2.7 2.5 3 5.2"/></svg>';
const ICON_ME = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21c1-4.2 4-6.5 8-6.5s7 2.3 8 6.5"/></svg>';
const ICON_PALETTE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a9 9 0 1 0 0 18c1.1 0 1.7-.8 1.7-1.7 0-.5-.2-.9-.5-1.2-.3-.3-.5-.7-.5-1.2 0-.9.8-1.7 1.7-1.7H16a5 5 0 0 0 5-5c0-4-4-7.2-9-7.2z"/><circle cx="7.5" cy="11" r="1"/><circle cx="10" cy="7" r="1"/><circle cx="15" cy="7" r="1"/></svg>';
const ICON_CHIP = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M10 10h4v4h-4zM9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/></svg>';
const ICON_MAINTENANCE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3 2"/></svg>';
const ICON_HOOK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 16.98h-5.99c-1.1 0-1.95.94-2.48 1.9A4 4 0 0 1 2 17c.01-.7.2-1.4.57-2"/><path d="m6 17 3.13-5.78c.53-.97.1-2.18-.5-3.1a4 4 0 1 1 6.89-4.06"/><path d="m12 6 3.13 5.73C15.66 12.7 16.9 13 18 13a4 4 0 0 1 0 8"/></svg>';
const ICON_MONITORING = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h4l3-8 5 16 3-8h5"/></svg>';

async function load(fresh) {
  try {
    me = await LAB.meP || { user: '?', role: 'viewer' };
    const admin = me.role === 'admin';
    const [d, o, u, t] = await Promise.all([view('settings', null, fresh), bootAgents(),
      admin && !agentPage ? api('/api/users') : null, admin && !agentPage ? api('/api/tokens').catch(() => null) : null]);
    data = d; people = u && u.users; toks = t && t.tokens; LAB.last = Date.now(); LAB.failed = false; $('#err').hidden = true;
    ntfy = null; ntfyError = null;
    if (admin && !agentPage) {
      [ntfy, sshSettings] = await Promise.all([
        api('/api/ntfy').catch(e => { ntfyError = e; return null; }),
        api('/api/ssh-settings').catch(() => null),
      ]);
    } else if (admin) {
      [hooks, llm] = await Promise.all([api('/api/hooks').catch(() => null), api('/api/llm').catch(e => {
        llmError = e;
        return null;
      })]);
      if (llm) llmError = null;
    }
    render(o);
  } catch (e) {
    LAB.failed = true; oops(e, 'Settings page');
    $('#err').textContent = 'Could not load settings: ' + e.message; $('#err').hidden = false;
  }
}
LAB.refresh = () => load(true);

/* ---------------------------------------------------------------- agent settings */
const sid = s => 'set-' + s.key.replace(/\W/g, '-');
function control(s, ro) {
  const id = sid(s), v = s.value, dis = ro ? 'disabled' : '';
  if (s.kind === 'bool') return `<label class="switch"><input type="checkbox" role="switch" id="${id}" ${v ? 'checked' : ''} ${dis}><span aria-hidden="true"></span><b>${v ? 'On' : 'Off'}</b></label>`;
  if (s.kind === 'int') return `<input type="number" id="${id}" inputmode="numeric" min="${s.opts.min}" max="${s.opts.max}" step="1" value="${esc(v)}" ${dis}>`;
  if (s.kind === 'time') return `<input type="text" id="${id}" value="${esc(v)}" placeholder="HH:MM" pattern="${TIME_24_HOUR_PATTERN}" required autocomplete="off" spellcheck="false" ${dis}>`;
  if (s.kind === 'enum' && s.opts.select) return `<select id="${id}" ${dis}>${s.opts.choices.map(([choice, label]) =>
    `<option value="${esc(choice)}" ${choice === v ? 'selected' : ''}>${esc(label)}</option>`).join('')}</select>
    ${s.key === 'maintenance.timezone' ? '<small class="maintenance-clock">Current time <time></time></small>' : ''}`;
  if (s.kind === 'enum') return `<div class="seg" role="radiogroup" id="${id}" aria-label="${esc(s.label)}">${s.opts.choices.map(([c, l]) =>
    `<label><input type="radio" name="${id}" value="${esc(c)}" ${c === v ? 'checked' : ''} ${dis}><span>${esc(l)}</span></label>`).join('')}</div>`;
  return `<textarea id="${id}" rows="${Math.min(8, Math.max(2, (v || []).length + 1))}" spellcheck="false" placeholder="${s.kind === 'cidrs' ? '198.51.100.0/24' : 'one per line'}" ${dis}>${esc((v || []).join('\n'))}</textarea>
    ${ro ? '' : '<div class="ta-act"><button class="btn" type="button" data-save>Save list</button></div>'}`;
}

function row(s, ro) {
  const who = s.updated_by ? `Changed ${ago(s.updated_at)} by ${esc(s.updated_by)}` : '';
  const dflt = JSON.stringify(s.value) !== JSON.stringify(s.default) && s.kind !== 'list'
    ? `<span>Default: ${esc(s.kind === 'enum' ? (s.opts.choices.find(c => c[0] === s.default) || [, s.default])[1] : s.kind === 'bool' ? (s.default ? 'on' : 'off') : Array.isArray(s.default) ? s.default.join(', ') : s.default)}</span>` : '';
  return `<div class="setrow k-${s.kind}" data-key="${esc(s.key)}" data-find="${esc([s.label, s.help, s.key].join(' ').toLowerCase())}">
    <div class="lbl"><label for="${sid(s)}">${esc(s.label)}</label><p>${esc(s.help)}</p><div class="meta">${dflt}${who ? `<span>${who}</span>` : ''}<span class="sv" role="status" aria-live="polite"></span></div></div>
    <div class="ctl">${control(s, ro)}</div></div>`;
}

function scoutHead(ro) {
  const b = data.scout || {}, r = b.last_run;
  const sum = r ? Object.entries(r.summary || {}).map(([k, n]) => `${n} ${k}`).join(', ') : '';
  const last = !r ? 'The Scout has not run yet.'
    : r.status === 'running' ? `Running since ${clock(r.started_at)}.`
    : `Last run ${ago(r.started_at)}${r.manual ? ' (manual)' : ''}: ${r.status === 'error' ? 'failed' : `${r.swept ?? '?'} addresses answered`}${sum ? '; ' + esc(sum) : ''}.`;
  return `<div class="runbar"><div><b>${last}</b><span>${b.next_run ? 'Next nightly run ' + clock(b.next_run) + '.' : 'Nightly run is off.'} Findings land in the <a href="/#inbox">Inbox</a> and the <a href="/agents.html#scout">Scout log</a>.</span></div>
    ${ro ? '' : `<button class="btn primary" id="runnow" type="button" ${b.running ? 'disabled' : ''}>${b.running ? 'Running…' : 'Run now'}</button>`}</div>`;
}

/* ---------------------------------------------------------------- accounts */
function newPassword() {  // readable: three groups of four, no look-alike letters
  const a = 'abcdefghjkmnpqrstuvwxyz23456789', r = crypto.getRandomValues(new Uint32Array(12));
  return [0, 4, 8].map(i => Array.from(r.slice(i, i + 4), x => a[x % a.length]).join('')).join('-');
}
const roleSeg = (name, role, dis) => `<div class="seg" role="radiogroup" aria-label="Role of ${esc(name)}">${Object.entries(ROLE).map(([r, l]) =>
  `<label><input type="radio" name="role-${esc(name)}" value="${r}" ${r === role ? 'checked' : ''} ${dis ? 'disabled' : ''}><span>${l}</span></label>`).join('')}</div>`;

function accountsBody() {
  const list = people || [];
  return `<div class="acclist">${list.map(u => {
    const self = u.name === me.user, lock = u.owner || self;
    return `<div class="setrow acc" data-user="${esc(u.name)}" data-find="${esc([u.name, ROLE[u.role], 'account user password role'].join(' ').toLowerCase())}">
      <div class="lbl"><label>${esc(u.name)}${u.owner ? ' <span class="tag">owner</span>' : ''}${self ? ' <span class="tag">you</span>' : ''}</label>
        <p>${u.owner ? 'Signs in with the password in the hub’s .env. Always an admin.' : `${u.last_login ? 'Last signed in ' + ago(u.last_login) : 'Has not signed in yet'} · added ${u.created_at ? ago(u.created_at) : '?'}${u.created_by ? ' by ' + esc(u.created_by) : ''}`}</p>
        <div class="meta"><span class="sv" role="status" aria-live="polite"></span></div></div>
      <div class="ctl">${roleSeg(u.name, u.role, lock)}${lock ? '' : `<div class="accbtns"><button class="btn sm" type="button" data-reset>Reset password</button><button class="btn sm danger" type="button" data-remove>Remove</button></div>`}</div></div>`;
  }).join('')}</div>
  <form class="setrow accadd" id="accadd" data-find="add account new user family password admin view only">
    <div class="lbl"><label for="nu-name">Add an account</label><p>Give them the username and password. They sign in on the web or in the Android app, and can change the password under My account.</p></div>
    <div class="ctl addgrid">
      <input id="nu-name" name="name" placeholder="username" autocomplete="off" autocapitalize="none" spellcheck="false" required pattern="[a-z0-9][a-z0-9._\\-]{1,31}" title="2-32 lowercase letters, digits, dot, dash or underscore">
      ${roleSeg('new', 'viewer', false).replace(/name="role-new"/g, 'name="role"')}
      <div class="pwrow"><input id="nu-pw" name="password" type="text" minlength="8" placeholder="password" autocomplete="new-password" spellcheck="false" required><button class="btn sm" type="button" id="nu-gen">Generate</button></div>
      <button class="btn primary" type="submit">Add account</button><span class="sv" role="status" aria-live="polite"></span></div>
  </form>`;
}

const SCOPE = { read: 'Read', write: 'Read + write' };
function tokensBody() {
  return `<div class="toklist">${(toks || []).map(t => `<div class="setrow tok" data-tok="${esc(t.name)}" data-find="${esc([t.name, t.scope, 'api token mcp agent'].join(' ').toLowerCase())}">
      <div class="lbl"><label>${esc(t.name)} <span class="tag">${SCOPE[t.scope] || esc(t.scope)}</span></label>
        <p>${t.last_used ? 'Last used ' + ago(t.last_used) : 'Not used yet'} · made ${t.created_at ? ago(t.created_at) : '?'}${t.created_by ? ' by ' + esc(t.created_by) : ''}</p>
        <div class="meta"><span class="sv" role="status" aria-live="polite"></span></div></div>
      <div class="ctl"><button class="btn sm danger" type="button" data-revoke>Revoke</button></div></div>`).join('')}</div>
  <form class="setrow tokadd" id="tokadd" data-find="add api token mcp agent claude shell">
    <div class="lbl"><label for="nt-name">New token</label><p>The token is shown once. MCP for Claude Code:<br><code class="mono">claude mcp add --scope user --transport http syndex ${esc(location.origin)}/mcp --header "Authorization: Bearer &lt;token&gt;"</code></p></div>
    <div class="ctl addgrid">
      <input id="nt-name" name="name" placeholder="name, e.g. claude-laptop" autocomplete="off" autocapitalize="none" spellcheck="false" required pattern="[a-z0-9][a-z0-9._\\-]{1,31}" title="2-32 lowercase letters, digits, dot, dash or underscore">
      <div class="seg" role="radiogroup" aria-label="Token scope">${Object.entries(SCOPE).map(([k, l]) => `<label><input type="radio" name="scope" value="${k}" ${k === 'read' ? 'checked' : ''}><span>${l}</span></label>`).join('')}</div>
      <button class="btn primary" type="submit">Make token</button><span class="sv" role="status" aria-live="polite"></span></div>
  </form>`;
}
function redrawTokens(shown) {
  const s = $('#sec-tokens'); if (!s) return;
  s.querySelectorAll('.toklist, #tokadd').forEach(x => x.remove());
  s.insertAdjacentHTML('beforeend', tokensBody()); wireTokens(); filter();
  if (shown) {
    const st = s.querySelector(`.tok[data-tok="${CSS.escape(shown.name)}"] .sv`); if (!st) return;
    const cmd = `claude mcp add --scope user --transport http syndex ${location.origin}/mcp --header "Authorization: Bearer ${shown.token}"`;
    status(st, 'ok', 'Copy it now, it is not shown again: ');
    st.insertAdjacentHTML('beforeend', `<code class="mono" style="user-select:all;word-break:break-all">${esc(shown.token)}</code>
      <span class="accbtns"><button class="btn sm" type="button" data-copy="token">Copy token</button><button class="btn sm" type="button" data-copy="cmd">Copy Claude Code command</button></span>`);
    st.querySelectorAll('[data-copy]').forEach(b => b.onclick = () => copyText(b.dataset.copy === 'cmd' ? cmd : shown.token, b));
  }
}
async function copyText(text, btn) {
  const label = btn.textContent;
  try { await navigator.clipboard.writeText(text); }
  catch (e) {   // no clipboard API (plain http): select-and-copy fallback
    const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove();
    if (!ok) { toast('Copy failed: select the text and copy it by hand', { err: true }); return; }
  }
  btn.textContent = 'Copied'; setTimeout(() => { btn.textContent = label; }, 1500);
}
function wireTokens() {
  document.querySelectorAll('.tok').forEach(el => el.querySelector('[data-revoke]').addEventListener('click', async () => {
    const name = el.dataset.tok;
    const ok = await ask(`Revoke ${name}?`, 'Anything using this token stops working at once.', '', 'Revoke', false, '', true);
    if (ok == null) return;
    try { await api('/api/tokens', { op: 'revoke', name }); toks = toks.filter(t => t.name !== name); toast(`${name} revoked`); redrawTokens(); }
    catch (e) { status(el.querySelector('.sv'), 'bad', e.message); }
  }));
  const f = $('#tokadd'); if (!f) return;
  f.onsubmit = async e => {
    e.preventDefault();
    const name = f.elements.name.value.trim().toLowerCase(), scope = f.querySelector('input[name=scope]:checked').value;
    try { const r = await api('/api/tokens', { op: 'create', name, scope }); toks = (await api('/api/tokens')).tokens; redrawTokens(r); }
    catch (err) { status(f.querySelector('.sv'), 'bad', err.message); }
  };
}

function meBody() {
  const owner = me.owner;
  return `<div class="setrow" data-find="my account password sign out ${esc(me.user)}">
      <div class="lbl"><label>Signed in as ${esc(me.user)}</label><p>${ROLE[me.role] || me.role}${me.role === 'viewer' ? ': you can look at everything, but not approve, change or run anything. Ask an admin if you need more.' : ': you can change anything, including who can sign in.'}</p></div>
      <div class="ctl"><a class="btn" href="/logout">Sign out</a></div></div>
    ${owner ? `<div class="setrow" data-find="password owner env"><div class="lbl"><label>Password</label><p>The owner password is DASHBOARD_PASSWORD in the hub’s .env. Changing it there signs everyone out.</p></div><div class="ctl"></div></div>`
    : `<form class="setrow" id="mypw" data-find="change my password">
      <div class="lbl"><label for="pw-cur">Change password</label><p>At least 8 characters. Your other sign-ins (another browser, the Android app) need the new one.</p></div>
      <div class="ctl addgrid"><input id="pw-cur" name="current" type="password" placeholder="current password" autocomplete="current-password" required>
        <input name="password" type="password" minlength="8" placeholder="new password" autocomplete="new-password" required>
        <button class="btn primary" type="submit">Change password</button><span class="sv" role="status" aria-live="polite"></span></div></form>`}`;
}

/* ---------------------------------------------------------------- AI models (hub/server.py /api/llm, gateway at /v1) */
let llmEdit = null;   // model id being edited, '' = new
const llmStats = st => !st ? 'Not used yet.'
  : `${st.calls} call${st.calls === 1 ? '' : 's'}${st.errors ? `, ${st.errors} failed` : ''}${st.fallbacks ? `, ${st.fallbacks} on the fallback` : ''} · last ${ago(st.last_at)}${st.last_ms != null ? ` (${decimal(st.last_ms / 1000, 1)} s)` : ''}${st.last_error ? ` · last error: ${st.last_error}` : ''}`;
const llmName = id => ((llm.models || []).find(m => m.id === id) || {}).name || id || '–';
function llmModelOpts(sel, none) {
  return (none ? `<option value="" ${!sel ? 'selected' : ''}>None</option>` : '') + llm.models.map(m =>
    `<option value="${esc(m.id)}" ${m.id === sel ? 'selected' : ''}>${esc(m.name)}${m.big ? ' (big)' : ''}</option>`).join('');
}
function llmForm() {
  const m = llmEdit ? llm.models.find(x => x.id === llmEdit) || {} : {};
  const isNew = !llmEdit;
  return `<form class="setrow llmform" id="llmform" data-find="ai model llm add edit base url api key provider openai anthropic openrouter opencode go big model timeout">
    <div class="lbl"><label for="lm-name">${isNew ? 'Add a model' : `Edit ${esc(m.name)}`}</label>
      <p>Any OpenAI-compatible endpoint: llama.cpp, vLLM, Ollama (/v1), OpenAI, OpenRouter, Groq, Together, DeepSeek, or Anthropic's OpenAI-compatible endpoint. The API key stays on the Syndex server; the browser never sees it again.</p></div>
    <div class="ctl llmgrid">
      <label>Name<input id="lm-name" name="name" value="${esc(m.name || '')}" placeholder="e.g. Claude for hard tasks" required maxlength="80"></label>
      <label>Id<input name="id" value="${esc(m.id || '')}" ${isNew ? '' : 'readonly'} placeholder="e.g. big" pattern="[a-z0-9][a-z0-9-]{0,31}" required title="1-32 lowercase letters, digits or dashes"></label>
      <label class="wide">Base URL<input name="base_url" type="url" value="${esc(m.base_url || '')}" placeholder="https://openrouter.ai/api/v1" aria-describedby="lm-go" required><small id="lm-go">For OpenCode Go, use <code>https://opencode.ai/inference/go/openai/v1</code>.</small></label>
      <label class="wide"><span class="key-label">API key <span class="tag">${m.has_key ? 'saved' : 'optional'}</span></span><input name="api_key" type="password" autocomplete="new-password" placeholder="${m.has_key ? 'Unchanged unless entered' : 'Leave empty for local servers'}"></label>
      ${m.has_key ? '<label class="chk wide"><input type="checkbox" name="remove_key"> Remove the saved key</label>' : ''}
      <label class="wide">Model name<span class="pwrow"><input name="model" list="lm-models" value="${esc(m.model || '')}" placeholder="e.g. anthropic/claude-sonnet-4.5" required><button class="btn sm" type="button" id="lm-fetch">List models</button></span><datalist id="lm-models"></datalist></label>
      <label>Timeout (s)<input name="timeout" type="number" min="10" max="3600" value="${esc(m.timeout || 300)}"></label>
      <label>At once<input name="max_concurrent" type="number" min="0" max="32" value="${esc(m.max_concurrent || 0)}" aria-describedby="lm-cap"><small id="lm-cap">Calls at once to this endpoint (host:port), across every role and every model on it. 0 = no limit.</small></label>
      <label class="chk"><input type="checkbox" name="big" ${m.big ? 'checked' : ''}> Big model (for hard tasks)</label>
      <label class="chk wide"><input type="checkbox" name="thinking_switch" ${m.thinking_switch ? 'checked' : ''}> Thinking switch: a local reasoning model (Qwen3, llama.cpp/vLLM) that accepts <code>chat_template_kwargs.enable_thinking</code>; the roles' Thinking and Step cap settings apply</label>
      <div class="wide accbtns" style="justify-content:flex-start"><button class="btn primary" type="submit">${isNew ? 'Add model' : 'Save'}</button>${isNew ? '' : '<button class="btn" type="button" id="lm-cancel">Cancel</button>'}<span class="sv" role="status" aria-live="polite"></span></div>
    </div></form>`;
}
function llmBody() {
  if (llmError || !llm) return `<div class="setrow" data-find="ai model llm"><div class="lbl"><label>AI model settings unavailable</label><p>Could not load them. Reload the page to try again.</p></div>
    <div class="ctl"><span class="sv bad" role="status">${esc(llmError ? llmError.message : 'Not loaded')}</span></div></div>`;
  const base = `${location.origin}${llm.endpoint}`;
  const roles = llm.roles.map(r => `<div class="setrow llmrole${r.slug === 'hard' ? ' hard' : ''}" data-role="${esc(r.slug)}" data-find="${esc(['ai model role', r.slug, r.label, r.help, llmName(r.primary), llmName(r.fallback)].join(' ').toLowerCase())}">
      <div class="lbl"><label>${esc(r.label)} <code class="tag mono">${esc(llm.role_prefix + r.slug)}</code></label><p>${esc(r.help)}</p>
        <div class="meta"><span>${esc(llmStats(r.stats))}</span><span class="sv" role="status" aria-live="polite"></span></div></div>
      <div class="ctl llmpick"><label>Primary<select data-k="primary">${llmModelOpts(r.primary)}</select></label>
        <label>Fallback<select data-k="fallback">${llmModelOpts(r.fallback, true)}</select></label>
        <button class="btn sm" type="button" data-test-role>Test</button>
        <div class="llmlim" title="Keeps one role from taking the whole model endpoint">
          <label>At once<input type="number" data-lim="max_concurrent" min="0" max="32" value="${esc(r.max_concurrent || 0)}" aria-describedby="lim-${esc(r.slug)}"></label>
          <label>Priority<select data-lim="priority">${['First', 'High', 'Normal', 'Low', 'Background'].map((t, i) => `<option value="${i}" ${r.priority === i ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
          <label>Wait up to<input type="number" data-lim="queue_seconds" min="5" max="3600" value="${esc(r.queue_seconds || 600)}"> s</label>
          <label>Thinking<select data-lim="thinking">${[['first', 'First call only'], ['off', 'Off'], ['on', 'Every call']].map(([v, t]) => `<option value="${v}" ${r.thinking === v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
          <label>Effort<select data-lim="effort">${[['', 'Model default (xhigh)'], ['low', 'Low'], ['medium', 'Medium'], ['xhigh', 'High (xhigh)']].map(([v, t]) => `<option value="${v}" ${(r.effort || '') === v ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
          <label>Step cap<input type="number" data-lim="step_max_tokens" min="0" max="65536" step="256" value="${esc(r.step_max_tokens ?? 4096)}"> tokens</label>
          <small id="lim-${esc(r.slug)}">${r.in_flight ? esc(r.in_flight) + ' running now · ' : ''}At once 0 = no limit. A role waits while a higher-priority role is working (and up to 2 min between its steps). Thinking, effort and step cap apply to models marked “thinking switch”; “first call only” thinks while planning and answers tool steps directly; effort low keeps the thinking short.</small></div></div></div>`).join('');
  const models = llm.models.map(m => `<div class="setrow llmmodel" data-model="${esc(m.id)}" data-find="${esc(['ai model llm', m.id, m.name, m.base_url, m.model, m.big ? 'big hard' : ''].join(' ').toLowerCase())}">
      <div class="lbl"><label>${esc(m.name)}${m.big ? ' <span class="tag">big</span>' : ''}${m.has_key ? ' <span class="tag">key saved</span>' : ''}</label>
        <p class="mono">${esc(m.model)} @ ${esc(m.base_url)}</p>
        <div class="meta"><span>Used by ${esc(llm.roles.filter(r => r.primary === m.id || r.fallback === m.id).map(r => r.label + (r.fallback === m.id ? ' (fallback)' : '')).join(', ') || 'no role')}</span><span>${esc(llmStats(m.stats))}</span>${m.endpoint_cap ? `<span>Endpoint: ${esc(m.endpoint_cap)} at once${m.endpoint_in_flight ? ` · ${esc(m.endpoint_in_flight)} running now` : ''}</span>` : ''}<span class="sv" role="status" aria-live="polite"></span></div></div>
      <div class="ctl"><div class="accbtns"><button class="btn sm" type="button" data-test>Test</button><button class="btn sm" type="button" data-edit>Edit</button><button class="btn sm danger" type="button" data-del>Delete</button></div></div></div>`).join('');
  return `<div class="setrow" data-find="ai model llm gateway openai base url token">
      <div class="lbl"><label>OpenAI-compatible endpoint</label><p>External clients can connect to <code class="mono">${esc(base)}</code> ${SITE.hub_internal ? `(from inside the lab: <code class="mono">${esc(SITE.hub_internal)}/v1</code>) ` : ''}with a <b>write</b> API token as the key. Each model node asks for its role, e.g. <code class="mono">syndex-wazuh</code>; anything else uses Default.</p></div>
      <div class="ctl"></div></div>
    <h3 class="llmh">Roles</h3>${roles}
    <h3 class="llmh">Models</h3>${models}${llmForm()}`;
}
function llmTestText(r) {
  if (!r.ok) return [false, `Failed after ${decimal(r.ms / 1000, 1)} s: ${r.error}`];
  return [true, `${r.fell_back ? `Primary failed (${r.primary_error}); fallback ${llmName(r.model_id)}` : llmName(r.model_id)} answered in ${decimal(r.ms / 1000, 1)} s: “${(r.reply || '').slice(0, 80)}”${r.served_by ? ` (${r.served_by})` : ''}`];
}
function redrawLlm() {
  const s = $('#sec-llm'); if (!s) return;
  s.querySelectorAll('.setrow, .llmh').forEach(x => x.remove());
  s.insertAdjacentHTML('beforeend', llmBody()); wireLlm(); filter();
}
function wireLlm() {
  const sec = $('#sec-llm'); if (!sec || !llm) return;
  sec.querySelectorAll('.llmrole').forEach(el => {
    const st = el.querySelector('.sv'), slug = el.dataset.role;
    el.querySelectorAll('select').forEach(sel => sel.addEventListener('change', async () => {
      status(st, '', 'Saving…');
      try {
        llm = await api('/api/llm', { op: 'set_role', role: slug, primary: el.querySelector('[data-k=primary]').value, fallback: el.querySelector('[data-k=fallback]').value || null });
        redrawLlm(); const n = $(`#sec-llm .llmrole[data-role="${CSS.escape(slug)}"] .sv`); if (n) status(n, 'ok', 'Saved');
      } catch (e) { status(st, 'bad', e.message); }
    }));
    el.querySelectorAll('[data-lim]').forEach(inp => inp.addEventListener('change', async () => {
      status(st, '', 'Saving…');
      const v = k => el.querySelector(`[data-lim=${k}]`);
      try {
        llm = await api('/api/llm', { op: 'set_limits', role: slug, max_concurrent: +v('max_concurrent').value || 0,
                                      priority: +v('priority').value, queue_seconds: +v('queue_seconds').value || 600,
                                      thinking: v('thinking').value, effort: v('effort').value, step_max_tokens: +v('step_max_tokens').value || 0 });
        status(st, 'ok', 'Saved');
      } catch (e) { status(st, 'bad', e.message); }
    }));
    el.querySelector('[data-test-role]').addEventListener('click', async ev => {
      ev.target.disabled = true; status(st, '', 'Asking the model…');
      try { const [ok, t] = llmTestText(await api('/api/llm', { op: 'test', role: slug })); status(st, ok ? 'ok' : 'bad', t); }
      catch (e) { status(st, 'bad', e.message); }
      ev.target.disabled = false;
    });
  });
  sec.querySelectorAll('.llmmodel').forEach(el => {
    const st = el.querySelector('.sv'), id = el.dataset.model;
    el.querySelector('[data-test]').addEventListener('click', async ev => {
      ev.target.disabled = true; status(st, '', 'Asking the model…');
      try { const [ok, t] = llmTestText(await api('/api/llm', { op: 'test', id })); status(st, ok ? 'ok' : 'bad', t); }
      catch (e) { status(st, 'bad', e.message); }
      ev.target.disabled = false;
    });
    el.querySelector('[data-edit]').addEventListener('click', () => { llmEdit = id; redrawLlm(); $('#llmform')?.scrollIntoView({ block: 'center' }); $('#lm-name')?.focus(); });
    el.querySelector('[data-del]').addEventListener('click', async () => {
      const ok = await ask(`Delete ${llmName(id)}?`, 'Roles that use it as their fallback lose the fallback. Its saved API key is deleted too.', '', 'Delete', false, '', true);
      if (ok == null) return;
      try { llm = await api('/api/llm', { op: 'delete_model', id }); toast(`${llmName(id)} deleted`); redrawLlm(); }
      catch (e) { status(st, 'bad', e.message); }
    });
  });
  const f = $('#llmform'); if (!f) return;
  const fst = f.querySelector('.sv');
  $('#lm-cancel')?.addEventListener('click', () => { llmEdit = null; redrawLlm(); });
  $('#lm-fetch').addEventListener('click', async () => {
    status(fst, '', 'Asking the server for its models…');
    try {
      const r = await api('/api/llm', { op: 'upstream_models', id: llmEdit || undefined, base_url: f.elements.base_url.value.trim(), api_key: f.elements.api_key.value });
      $('#lm-models').innerHTML = r.models.map(n => `<option value="${esc(n)}">`).join('');
      status(fst, 'ok', `${r.models.length} model${r.models.length === 1 ? '' : 's'} found: pick one in the Model name box.`);
      f.elements.model.focus();
    } catch (e) { status(fst, 'bad', e.message); }
  });
  f.onsubmit = async e => {
    e.preventDefault();
    const el = f.elements, isNew = !llmEdit;
    status(fst, '', 'Saving…');
    try {
      llm = await api('/api/llm', { op: 'save_model', new: isNew, api_key: el.api_key.value, remove_key: !!(el.remove_key && el.remove_key.checked),
        model: { id: el.id.value.trim().toLowerCase(), name: el.name.value.trim(), base_url: el.base_url.value.trim(), model: el.model.value.trim(), timeout: Number(el.timeout.value) || 300, big: el.big.checked, thinking_switch: el.thinking_switch.checked,
          max_concurrent: Number(el.max_concurrent.value) || 0 } });
      const id = el.id.value.trim().toLowerCase();
      llmEdit = null; redrawLlm(); toast(isNew ? 'Model added. Test it, then pick it for a role.' : 'Model saved');
      const n = $(`#sec-llm .llmmodel[data-model="${CSS.escape(id)}"] .sv`); if (n) status(n, 'ok', 'Saved');
    } catch (err) { status(fst, 'bad', err.message); }
  };
}

/* ---------------------------------------------------------------- inbound webhooks (/api/hooks, admins only) */
function hooksBody() {
  const m = hooks.matrix || {}, w = hooks.wazuh || {};
  const matrix = m.configured
    ? `<div class="lbl"><label for="hk-matrix">Matrix (hookshot outbound webhook)</label><p>Paste this URL as the room's outbound webhook. hookshot sends each message with ${esc(m.method)}; the last part of the address is the secret.</p></div>
       <div class="ctl hookctl"><input id="hk-matrix" type="password" value="${esc(m.url)}" readonly spellcheck="false">
         <span class="accbtns"><button class="btn sm" type="button" data-hk-show>Show</button><button class="btn sm" type="button" data-hk-copy="url">Copy URL</button><button class="btn sm" type="button" data-hk-copy="secret">Copy secret</button></span></div>`
    : `<div class="lbl"><label>Matrix (hookshot outbound webhook)</label><p>Not set up: set SYNDEX_MATRIX_HOOK_SECRET (24 or more characters) in the hub's .env and recreate the hub container.</p></div><div class="ctl"></div>`;
  return `<div class="setrow hookrow" data-find="matrix hookshot webhook secret url inbound bridge chat">${matrix}</div>
    <div class="setrow hookrow" data-find="wazuh manager webhook integration hook_url alert token inbound">
      <div class="lbl"><label for="hk-wazuh">Wazuh manager (integration hook_url)</label><p>Set as hook_url of the custom integration; it must send the ${esc(w.header || 'X-Wazuh-Token')} header with the hub's Wazuh token.</p></div>
      <div class="ctl hookctl"><input id="hk-wazuh" type="text" value="${esc(w.url || '')}" readonly spellcheck="false">
        <span class="accbtns"><button class="btn sm" type="button" data-hk-copy="wazuh">Copy URL</button></span></div></div>`;
}
function wireHooks() {
  const box = $('#sec-hooks'); if (!box || !hooks) return;
  const show = box.querySelector('[data-hk-show]'), input = $('#hk-matrix');
  if (show) show.onclick = () => { const hidden = input.type === 'password'; input.type = hidden ? 'text' : 'password'; show.textContent = hidden ? 'Hide' : 'Show'; };
  box.querySelectorAll('[data-hk-copy]').forEach(b => b.onclick = () => copyText(
    { url: hooks.matrix.url, secret: hooks.matrix.secret, wazuh: hooks.wazuh.url }[b.dataset.hkCopy], b));
}

function sshBody() {
  if (!sshSettings) return '<div class="setrow"><p role="status">Could not load Agent SSH settings. Reload this page to try again.</p></div>';
  return `<form class="setrow ntfyform" id="ssh-form" autocomplete="off" data-find="ssh jumphost private key host public key credentials port gate">
    <div class="lbl"><label for="ssh-mode">Connection</label><p id="ssh-deployment"></p></div>
    <div class="ctl ntfyctl"><select id="ssh-mode" name="mode">
      <option value="deployment">Use deployment configuration</option>
      <option value="settings">Configure a jumphost here</option>
      <option value="disabled">Disable agent SSH</option>
    </select></div>
    <div class="lbl" data-ssh-gate><label for="ssh-host">Jumphost</label></div>
    <div class="ctl ntfyctl" data-ssh-gate><input id="ssh-host" name="host" type="text" placeholder="gate.example.net" spellcheck="false" maxlength="253" required></div>
    <div class="lbl" data-ssh-gate><label for="ssh-user">SSH username</label></div>
    <div class="ctl ntfyctl" data-ssh-gate><input id="ssh-user" name="user" type="text" spellcheck="false" maxlength="64" required></div>
    <div class="lbl" data-ssh-gate><label for="ssh-port">SSH port</label></div>
    <div class="ctl ntfyctl" data-ssh-gate><input id="ssh-port" name="port" type="number" min="1" max="65535" required></div>
    <div class="lbl" data-ssh-gate><label for="ssh-host-key">Jumphost public host key</label><p>Copy a trusted host public key from the jumphost, such as /etc/ssh/ssh_host_ed25519_key.pub.</p></div>
    <div class="ctl ntfyctl" data-ssh-gate><textarea id="ssh-host-key" name="host_key" rows="2" maxlength="8192" spellcheck="false" required></textarea></div>
    <div class="lbl" data-ssh-gate><label for="ssh-private-key">Private key</label><p id="ssh-key-help"></p></div>
    <div class="ctl ntfyctl" data-ssh-gate><textarea id="ssh-private-key" name="private_key" rows="4" maxlength="16384" spellcheck="false" autocapitalize="off" autocomplete="off" aria-describedby="ssh-key-help"></textarea></div>
    <div class="lbl"><p>Switching to deployment configuration or disabling SSH removes the key saved here.</p></div>
    <div class="ctl ntfyctl ntfy-actions"><button class="btn primary" type="submit">Save SSH settings</button><span class="sv" role="status" aria-live="polite"></span></div>
  </form>`;
}

function wireSsh() {
  const form = $('#ssh-form');
  if (!form) return;
  const fields = form.elements;
  const submit = form.querySelector('button');
  const message = form.querySelector('[role="status"]');
  const syncMode = () => {
    const managed = fields.mode.value === 'settings';
    form.querySelectorAll('[data-ssh-gate]').forEach(row => {
      row.hidden = !managed;
      const input = row.querySelector('input, textarea');
      if (input) input.disabled = !managed;
    });
  };
  const showSaved = () => {
    const { mode, host, user, port, host_key, has_private_key, deployment_target } = sshSettings;
    fields.mode.value = mode;
    fields.host.value = host;
    fields.user.value = user;
    fields.port.value = port;
    fields.host_key.value = host_key;
    fields.private_key.value = '';
    fields.private_key.required = !has_private_key;
    $('#ssh-deployment').textContent = deployment_target ? `Deployment jumphost · ${deployment_target}` : 'No deployment jumphost is configured.';
    $('#ssh-key-help').textContent = has_private_key
      ? 'A private key is saved. Leave this blank to keep it. Re-enter a key if you change the jumphost, username, or port.'
      : 'Paste the private key for the forced-command account on the jumphost. Use a key without a passphrase.';
    syncMode();
  };
  showSaved();
  fields.mode.addEventListener('change', syncMode);
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const body = Object.fromEntries(new FormData(form));
    if (body.mode === 'settings') body.port = fields.port.valueAsNumber;
    body.revision = sshSettings.revision;
    submit.disabled = true;
    try {
      sshSettings = await api('/api/ssh-settings', body);
      showSaved();
      status(message, 'ok', 'Saved.');
    } catch (error) {
      status(message, 'bad', error.message);
    } finally {
      submit.disabled = false;
    }
  });
}

/* ---------------------------------------------------------------- ntfy notifications */
function ntfyBody() {
  if (ntfyError || !ntfy) return `<div class="setrow" data-find="ntfy notification server topic token enabled">
    <div class="lbl"><label>ntfy settings unavailable</label><p>Could not load the ntfy configuration. Other settings are still available; reload this page to try again.</p></div>
    <div class="ctl"><span class="sv bad" role="status">${esc(ntfyError ? ntfyError.message : 'Not loaded')}</span></div></div>`;
  return `<form class="setrow ntfyform" id="ntfyform" data-find="ntfy notifications server url topic token password access automatic inbox summary test">
    <div class="lbl"><label for="nt-server">Server URL</label><p>Enter the base URL of your ntfy server.</p></div>
    <div class="ctl ntfyctl"><input id="nt-server" name="server" type="url" value="${esc(ntfy.server)}" autocomplete="url" required></div>
    <div class="lbl"><label for="nt-topic">Topic</label><p>The ntfy topic to publish to.</p></div>
    <div class="ctl ntfyctl"><input id="nt-topic" name="topic" type="text" value="${esc(ntfy.topic || '')}" autocomplete="off" spellcheck="false" required></div>
    <div class="lbl"><label for="nt-enabled">Automatic notifications</label><p>Check for new approvals and Inbox items once a minute.</p></div>
    <div class="ctl ntfyctl"><label class="switch"><input id="nt-enabled" name="enabled" type="checkbox" role="switch" ${ntfy.enabled ? 'checked' : ''}><span aria-hidden="true"></span><b>${ntfy.enabled ? 'On' : 'Off'}</b></label></div>
    <div class="lbl"><label for="nt-digest">Wazuh hourly digest</label><p>Send alert counts and a link to the Inbox.</p></div>
    <div class="ctl ntfyctl"><input id="nt-digest" name="wazuh_digest" type="checkbox" ${ntfy.wazuh_digest ? 'checked' : ''}></div>
    <div class="lbl"><label for="nt-token">Access token <span class="tag">optional</span></label><p class="ntfy-token-help">${ntfy.has_token ? 'A token is saved.' : 'No token is saved.'} Leave blank to keep the current token for this server. Changing the server clears it unless you enter a replacement; explicitly remove it below.</p></div>
    <div class="ctl ntfyctl"><input id="nt-token" name="token" type="password" autocomplete="new-password" placeholder="Unchanged unless entered"><label class="nt-remove"><input id="nt-remove" type="checkbox"> Remove saved token</label></div>
    <div class="lbl"><label>Apply</label><p>Save first, then test uses this saved server, topic and token. Automatic notifications may stay off while testing.</p></div>
    <div class="ctl ntfyctl ntfy-actions"><button class="btn primary" type="submit" id="nt-save">Save</button><button class="btn" type="button" id="nt-test">Send test notification</button><button class="btn" type="button" id="nt-digest-test">Send test digest</button><span class="sv" id="nt-status" role="status" aria-live="polite"></span></div>
  </form>`;
}
function wireNtfy() {
  const f = $('#ntfyform'); if (!f) return;
  const server = f.elements.server, enabled = f.elements.enabled, token = f.elements.token, remove = $('#nt-remove');
  enabled.onchange = () => { f.querySelector('.switch b').textContent = enabled.checked ? 'On' : 'Off'; };
  remove.onchange = () => { token.disabled = remove.checked; if (remove.checked) token.value = ''; };
  const setBusy = busy => f.querySelectorAll('input, button').forEach(x => { x.disabled = busy || (x === token && remove.checked); });
  const st = $('#nt-status');
  f.onsubmit = async e => {
    e.preventDefault();
    if (!f.reportValidity()) return;
    const body = { op: 'save', server: server.value.trim(), topic: f.elements.topic.value.trim(), enabled: enabled.checked, wazuh_digest: f.elements.wazuh_digest.checked };
    if (remove.checked) body.token = ''; else if (token.value) body.token = token.value;
    setBusy(true); status(st, '', 'Saving…');
    try {
      ntfy = await api('/api/ntfy', body);
      status(st, 'ok', `Saved. Effective target: ${ntfy.server}/${ntfy.topic}`);
      server.value = ntfy.server;
      f.elements.topic.value = ntfy.topic || '';
      enabled.checked = !!ntfy.enabled;
      f.elements.wazuh_digest.checked = !!ntfy.wazuh_digest;
      f.querySelector('.switch b').textContent = enabled.checked ? 'On' : 'Off';
      f.querySelector('.ntfy-token-help').textContent = `${ntfy.has_token ? 'A token is saved.' : 'No token is saved.'} Leave blank to keep the current token for this server. Changing the server clears it unless you enter a replacement; explicitly remove it below.`;
      token.value = ''; remove.checked = false;
      setBusy(false);
    } catch (e) { status(st, 'bad', e.message); setBusy(false); }
  };
  const test = async op => {
    setBusy(true); status(st, '', 'Sending test…');
    try {
      const r = await api('/api/ntfy', { op });
      status(st, r.ok ? 'ok' : 'bad', `${r.ok ? 'Test sent' : 'Test failed'}${r.server && r.topic ? `. Destination: ${r.server}/${r.topic}` : ''}`);
    } catch (e) { status(st, 'bad', `Test failed: ${e.message}`); }
    setBusy(false);
  };
  $('#nt-test').onclick = () => test('test');
  $('#nt-digest-test').onclick = () => test('test_wazuh_digest');
}

/* ---------------------------------------------------------------- monitoring pause (common.js setMonitoringPause, hub header) */
function monitoringBody() {
  return `<div class="setrow monrow" data-find="pause monitoring health alerts hold quiet resume">
    <div class="lbl"><label>New health alerts</label>
      <p>Checks keep running and findings still reach the CMDB; pausing holds back new alerts only, and lifts by itself when the time is up.</p>
      <div class="meta"><span class="monstate">Checking the current pause…</span><span class="sv" role="status" aria-live="polite"></span></div></div>
    <div class="ctl"><div class="chips" role="group" aria-label="Pause new health alerts">
        ${[5, 15, 30, 60].map(minutes => `<button class="chip" type="button" data-pause-minutes="${minutes}">${minutes} min</button>`).join('')}
      </div>
      <button class="btn" type="button" data-pause-minutes="0" hidden>Resume now</button></div></div>`;
}
function drawMonitoring() {
  const row = $('.monrow');
  if (!row) return;
  if (!LAB.monitoringPause && !LAB.monitoringAt) LAB.monitoringAt = Date.now();
  const until = Date.parse(LAB.monitoringPause?.until), seconds = Math.ceil((until - Date.now()) / 1000), active = seconds > 0;
  const state = row.querySelector('.monstate');
  state.classList.toggle('paused', active);
  state.textContent = LAB.monitoringPause
    ? active ? `Paused until ${clockTime(until)} · ${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')} left`
             : 'Not paused. New health alerts reach the Inbox as they come in.'
    : Date.now() - LAB.monitoringAt > 10000 ? 'Could not read the current pause. Reload the page to try again.'
    : 'Checking the current pause…';
  row.querySelector('[data-pause-minutes="0"]').hidden = !active;
}
function wireMonitoring() {
  const row = $('.monrow');
  if (!row) return;
  const buttons = [...row.querySelectorAll('[data-pause-minutes]')], st = row.querySelector('.sv');
  for (const button of buttons) button.onclick = async () => {
    const minutes = Number(button.dataset.pauseMinutes);
    for (const choice of buttons) choice.disabled = true;
    status(st, '', 'Saving…');
    try {
      const result = await act({ action: 'health_monitoring_pause', minutes, by: me.user });
      if (!result?.ok || !result.monitoring_pause) throw new Error(result?.error || 'Could not change the monitoring pause.');
      setMonitoringPause(result.monitoring_pause);
      status(st, '', '');
      toast(minutes ? `Health alerts paused for ${minutes} min` : 'Monitoring resumed');
    } catch (e) {
      status(st, 'bad', e.message);
    } finally {
      for (const choice of buttons) choice.disabled = false;
    }
  };
}
document.addEventListener('lab-monitoring', drawMonitoring);   // header snapshots and the action land here
setInterval(drawMonitoring, 1000);                            // countdown

/* ---------------------------------------------------------------- appearance (localStorage, common.js THEMES) */
const MODES = [[null, 'Match system'], ['light', 'Light'], ['dark', 'Dark']];
function appearanceBody() {
  const t = themeNow();
  const card = (m, th) => `<button type="button" class="thcard" data-mode="${m}" data-id="${th.id}" aria-pressed="${t[m] === th.id}" title="${esc(th.name)} · ${esc(th.from)}">
      <span class="thprev" data-palette="${th.id}" aria-hidden="true"><i class="bar"></i><i class="pane"><b></b><b></b><b></b></i><i class="dots">${[1, 2, 3, 4, 5, 6].map(n => `<em style="background:var(--s${n})"></em>`).join('')}</i></span>
      <span class="thname">${esc(th.name)}</span><span class="thfrom">${esc(th.from)}</span></button>`;
  const grid = m => `<div class="setrow throw" data-find="${esc(['theme color colour palette', m, ...THEMES[m].map(x => x.name + ' ' + x.from)].join(' ').toLowerCase())}">
      <div class="lbl"><label>${m === 'dark' ? 'Dark theme' : 'Light theme'}</label><p>Used ${m === 'dark' ? 'at night, or when the mode is Dark' : 'by day, or when the mode is Light'}.${t.mode === m ? ' <b>Showing now.</b>' : ''}</p></div>
      <div class="thgrid" role="group" aria-label="${m} themes">${THEMES[m].map(th => card(m, th)).join('')}</div></div>`;
  return `<div class="setrow k-enum" data-find="appearance mode light dark system theme">
      <div class="lbl"><label>Mode</label><p>Match system follows your device’s light or dark setting.</p></div>
      <div class="ctl"><div class="seg" role="radiogroup" aria-label="Color mode">${MODES.map(([v, l]) =>
        `<label><input type="radio" name="thmode" value="${v || ''}" ${t.pref === v ? 'checked' : ''}><span>${l}</span></label>`).join('')}</div></div></div>
    ${grid('dark')}${grid('light')}`;
}
function redrawAppearance() {
  const s = $('#sec-appearance'); if (!s) return;
  s.querySelectorAll('.setrow').forEach(x => x.remove());
  s.insertAdjacentHTML('beforeend', appearanceBody()); wireAppearance(); filter();
}
function wireAppearance() {
  document.querySelectorAll('input[name=thmode]').forEach(i => i.addEventListener('change', () => setTheme(i.value || null)));
  document.querySelectorAll('.thcard').forEach(b => b.addEventListener('click', () => {
    const m = b.dataset.mode, t = themeNow();
    setTheme(t.pref && t.pref !== m ? m : undefined, m, b.dataset.id);   // picking a theme of the other mode shows it, unless following the OS
  }));
}
document.addEventListener('lab-theme', redrawAppearance);

/* ---------------------------------------------------------------- page */
async function loadRecurringRepairs() {
  const panel = $('#recurring-repairs');
  if (!panel) return;
  try {
    const { rules } = await act({ action: 'recurring_repair_rules' });
    panel.innerHTML = rules.map((rule, index) => `<div class="command-rule">
      <code>${esc(rule.check_id)} · ${esc(rule.template)} · ${esc(rule.host)}</code>
      ${rule.current_check ? '' : '<span class="tag">Health check changed</span>'}
      ${rule.site_managed ? '<span class="tag">Site configuration</span>' :
        `<button class="btn" type="button" data-recurring-index="${index}">Turn off</button>`}</div>`).join('')
      || '<p>No recurring fixes enabled.</p>';
    panel.querySelectorAll('[data-recurring-index]').forEach(button => button.onclick = async () => {
      const rule = rules[button.dataset.recurringIndex];
      button.disabled = true;
      const result = await doAct({ action: 'recurring_repair_set', check_id: rule.check_id,
        command_id: rule.command_id, enabled: false }, 'Automatic fix turned off');
      if (result) loadRecurringRepairs();
      else button.disabled = false;
    });
  } catch (error) {
    panel.textContent = error.message;
  }
}

const HOST_REPAIRS = {
  automatic: 'Agents fix standard faults here without asking.',
  approval: 'Agents prepare a repair plan. You approve it.',
  steps: 'Agents write the repair steps. You carry them out.',
  none: 'Agents only report here until you choose.',
};
function drawProtectedHosts(panel, hosts) {
  panel.innerHTML = hosts.map(h => {
    const chosen = h.repairs !== 'none' || h.protected;
    const option = (value, label) => `<label><input type="radio" name="protect-${esc(h.host)}" value="${value}" ${chosen && h.protected === (value === 'yes') ? 'checked' : ''}><span>${label}</span></label>`;
    return `<div class="setrow" data-host="${esc(h.host)}" data-find="${esc(['protected host', h.host, h.name].join(' ').toLowerCase())}">
      <div class="lbl"><label>${esc(h.name || h.host)}</label><p>${HOST_REPAIRS[h.protected && h.repairs === 'none' ? 'approval' : h.repairs]}</p>
        <div class="meta">${h.name ? `<span>${esc(h.host)}</span>` : ''}${h.why ? `<span>${esc(h.why)}</span>` : ''}${h.changed_by ? `<span>Changed ${ago(h.changed_at)} by ${esc(h.changed_by)}</span>` : ''}</div></div>
      <div class="ctl"><div class="seg" role="radiogroup" aria-label="Protection of ${esc(h.name || h.host)}">${option('yes', 'Protected')}${option('no', 'Not protected')}</div></div></div>`;
  }).join('') || '<p>No hosts are set up for the agents yet.</p>';
  panel.querySelectorAll('input').forEach(input => input.onchange = async () => {
    const host = input.closest('[data-host]').dataset.host;
    panel.querySelectorAll('input').forEach(x => x.disabled = true);
    try {
      const saved = await act({ action: 'host_protection_set', host, protected: input.value === 'yes', by: me.user });
      hosts = saved.hosts;
      toast(input.value === 'yes' ? 'Protected: agents ask first' : 'Not protected');
    } catch (error) { toast(error.message, { err: true }); }
    drawProtectedHosts(panel, hosts);
    panel.querySelector(`[data-host="${host}"] input:checked`)?.focus();
  });
  filter();
}
async function loadProtectedHosts() {
  const panel = $('#protected-hosts');
  if (!panel) return;
  try { drawProtectedHosts(panel, (await act({ action: 'host_protection' })).hosts); }
  catch (error) { panel.textContent = error.message; }
}

function wireCommandReview() {
  const panel = $('#command-review');
  if (!panel) return;
  const agent = panel.querySelector('select');
  const history = panel.querySelector('[data-history]');
  const rules = panel.querySelector('[data-rules]');
  const message = panel.querySelector('[role=status]');
  const more = panel.querySelector('[data-more]');
  let before = null;
  let request = 0;
  const header = row => [row.agent, row.host, row.status, row.requested_at && clock(row.requested_at)].filter(Boolean).join(' · ');
  const scope = row => row.host ? `<label class="command-scope"><input type="checkbox" data-scope> only on ${esc(row.host)}</label>` : '';
  // what a rejected row can become: template plan permission, read-only rule (editable prefix) or exact-command rule
  const allowForm = row => row.allow === 'template'
    ? `<button class="btn" type="button" data-action="command_allow" data-id="${row.id}">${row.policy.endsWith('_restart') ? 'Allow restart and start for this target' : 'Allow this plan for this target'}</button>`
    : row.allow === 'readonly'
    ? `<div class="command-allow">
        <label>Allow commands starting with <input type="text" data-prefix value="${esc(row.piece || '')}" placeholder="e.g. systemd-analyze blame" spellcheck="false"></label>
        ${scope(row)}<button class="btn" type="button" data-action="command_allow" data-id="${row.id}">Allow read-only</button>
        <p class="hint">Trim it to the part that is always safe. The rest of the line is still checked: redirects, secrets and words such as rm, restart, set or exec stay blocked.</p></div>`
    : row.allow === 'change'
    ? `<div class="command-allow">${scope(row)}<button class="btn" type="button" data-action="command_allow" data-id="${row.id}">Always allow this exact command</button>
        <p class="hint">Runs without asking next time, within the limit of six automatic repairs per hour.</p></div>`
    : '<p class="hint">Stopped by a limit (command budget, time or a hard rule), not by the command itself: nothing to allow.</p>';
  const entries = rows => rows.map(row => `<details class="command-review-entry"><summary>${esc(header(row) || 'Command')}</summary>
      ${row.reason ? `<p>${esc(row.reason)}</p>` : ''}
      <pre>${esc(row.command || '(empty command)')}</pre>
      ${allowForm(row)}
    </details>`).join('');
  const RULE_KIND = { readonly: 'Read-only, starts with', change: 'Exact command', never: 'Never automatic' };
  const ruleList = (rules, plans) => [
    ...rules.map(r => `<div class="command-rule"><span class="tag">${esc(RULE_KIND[r.kind] || r.kind)}</span> <span class="tag">${esc(r.host || 'any host')}</span>
        <code>${esc(r.command.length > 300 ? r.command.slice(0, 300) + '…' : r.command)}</code>
        <button class="btn" type="button" data-action="command_unallow" data-rule="${r.id}">Remove</button></div>`),
    ...plans.map(p => `<div class="command-rule"><span class="tag">${esc(p.policy)}</span> <span class="tag">${esc(p.agent)} · ${esc(p.host)}</span>
        <code>${esc(String(p.command || '').split('\n')[0].slice(0, 200))}</code>
        <button class="btn" type="button" data-action="command_unallow" data-id="${p.id}">Remove</button></div>`),
  ].join('');
  async function loadReview(append = false) {
    const version = ++request;
    const selected = agent.value;
    more.disabled = true;
    message.textContent = 'Loading…';
    try {
      const result = await act({ action: 'command_review', agent: selected, before: append ? before : null });
      if (version !== request) return;
      agent.innerHTML = '<option value="">All agents</option>' + result.agents.map(name => `<option value="${esc(name)}">${esc(name)}</option>`).join('');
      agent.value = selected;
      const rows = entries(result.rows);
      if (append) history.insertAdjacentHTML('beforeend', rows);
      else history.innerHTML = rows || '<p>No recorded rejections for this selection.</p>';
      rules.innerHTML = ruleList(result.rules || [], result.allowlist || []) || '<p>No rules yet. Allow a command from the list above.</p>';
      before = result.rows.at(-1)?.id;
      more.hidden = result.rows.length < 50;
      message.textContent = '';
    } catch (e) {
      if (version === request) message.textContent = e.message;
    } finally {
      if (version === request) more.disabled = false;
    }
  }
  agent.onchange = () => loadReview();
  more.onclick = () => loadReview(true);
  panel.onclick = async event => {
    const button = event.target.closest('button[data-action]');
    if (!button) return;
    const box = button.closest('details, .command-rule');
    const body = { action: button.dataset.action, id: Number(button.dataset.id) || null, rule: Number(button.dataset.rule) || null, by: me.user };
    const prefix = box?.querySelector('[data-prefix]');
    if (prefix) body.prefix = prefix.value.trim();
    if (box?.querySelector('[data-scope]')?.checked) body.scope = 'host';
    button.disabled = true;
    try {
      await act(body);
      toast(body.action === 'command_unallow' ? 'Rule removed' : 'Allowed - agents can use it from their next command');
      await loadReview();
    } catch (e) {
      message.textContent = e.message;
    } finally {
      button.disabled = false;
    }
  };
  loadReview();
}

function render(o) {
  const ro = me.role !== 'admin';
  const by = {};
  data.settings.forEach(s => (by[s.section] = by[s.section] || []).push(s));
  const keys = Object.keys(SECTIONS).filter(k => AGENT_SECTIONS.has(k) === agentPage
    && (k === 'me' || k === 'appearance' || (k === 'accounts' ? !ro && people : k === 'tokens' ? !ro && toks : k === 'ntfy' || k === 'ssh' || k === 'llm' || k === 'monitoring' || k === 'hosts' ? !ro : k === 'hooks' ? !ro && hooks : by[k])));
  const ag = slug => ((o && o.agents) || []).find(a => a.slug === slug) || agentBy(slug);
  const groups = [...new Set(keys.map(k => SECTIONS[k].group))];
  $('#setnav').innerHTML = groups.map(g => `<div class="setgrp"><h2>${g}</h2>${keys.filter(k => SECTIONS[k].group === g).map(k =>
    `<a href="#f=${k}" data-sec="${k}"><span>${esc(SECTIONS[k].title)}</span><small data-n="${k}"></small></a>`).join('')}</div>`).join('');
  $('#sections').innerHTML = (ro ? '<div class="card roinfo">This is a view-only account: you can see every setting, but only an admin can change them.</div>' : '')
    + keys.map(k => {
      const S = SECTIONS[k], a = S.slug ? ag(S.slug) : null;
      const color = a ? `var(${a.color})` : 'var(--syn)', icon = a ? (ICONS[a.icon] || ICONS.bot) : k === 'me' ? ICON_ME : k === 'appearance' ? ICON_PALETTE : k === 'monitoring' ? ICON_MONITORING : k === 'maintenance' ? ICON_MAINTENANCE : k === 'llm' ? ICON_CHIP : k === 'hooks' ? ICON_HOOK : k === 'ntfy' ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 9a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></svg>' : ICON_PEOPLE;
      const body = k === 'appearance' ? appearanceBody() : k === 'accounts' ? accountsBody() : k === 'tokens' ? tokensBody() : k === 'me' ? meBody() : k === 'monitoring' ? monitoringBody() : k === 'hosts' ? '<div id="protected-hosts" aria-live="polite">Loading…</div>' : k === 'ntfy' ? ntfyBody() : k === 'ssh' ? sshBody() : k === 'hooks' ? hooksBody() : k === 'llm' ? llmBody() : (k === 'scout' ? scoutHead(ro) : '') + by[k].map(s => row(s, ro)).join('');
      const review = k === 'kuma' && !ro ? `<div id="command-review" class="command-review" data-find="rejected commands allowlist">
        <h3>Recurring fixes</h3>
        <div id="recurring-repairs" aria-live="polite">Loading…</div>
        <h3>Rejected commands</h3>
        <label>Agent <select><option value="">All agents</option></select></label>
        <p role="status" aria-live="polite"></p>
        <div data-history></div>
        <button class="btn" type="button" data-more hidden>Load older commands</button>
        <h3>Command rules</h3>
        <p>Read-only rules let investigations use a command; exact-command rules let a flagged command run without asking; never rules keep the safety judge away from a command. Plan permissions cover one agent, host and workload (a restart permission also covers a checked start).</p>
        <div data-rules></div>
      </div>` : '';
      return `<section class="card setsec" id="sec-${k}" data-sec="${k}" style="--c:${color}" aria-labelledby="h-${k}">
        <header><span class="secav">${icon}</span><div><h2 id="h-${k}">${esc(S.title)}</h2>${S.lede ? `<p>${esc(S.lede)}</p>` : ''}</div></header>${body}${review}</section>`;
    }).join('') + '<p class="setempty" id="noresult" hidden></p>';
  wire(); wireSsh(); wireNtfy(); wireHooks(); wireMonitoring(); drawMonitoring();
  wireCommandReview();
  loadRecurringRepairs();
  loadProtectedHosts();
  updateMaintenanceClock();
  filter();
  focusSection(true);
}

let maintenanceClockTimer;
function updateMaintenanceClock() {
  clearInterval(maintenanceClockTimer);
  const clock = $('.maintenance-clock time');
  if (!clock) return;
  const timeZone = data.settings.find(s => s.key === 'maintenance.timezone').value;
  let format;
  try {
    format = new Intl.DateTimeFormat('en-GB', { timeZone, hour: '2-digit', minute: '2-digit', second: '2-digit',
      hourCycle: 'h23', timeZoneName: 'shortOffset' });
  } catch (e) {
    if (!(e instanceof RangeError)) throw e;
    clock.textContent = 'unavailable for this time zone in this browser';
    return;
  }
  const tick = () => {
    const now = new Date();
    clock.dateTime = now.toISOString();
    clock.textContent = format.format(now);
  };
  tick();
  maintenanceClockTimer = setInterval(tick, 1000);
}

function readValue(s, rowEl) {
  if (s.kind === 'bool') return rowEl.querySelector('input').checked;
  if (s.kind === 'int') { const v = rowEl.querySelector('input').value.trim(); return /^-?\d+$/.test(v) ? Number(v) : v; }
  if (s.kind === 'time') return rowEl.querySelector('input').value;
  if (s.kind === 'enum' && s.opts.select) return rowEl.querySelector('select').value;
  if (s.kind === 'enum') return (rowEl.querySelector('input:checked') || {}).value;
  return rowEl.querySelector('textarea').value.split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
}
const status = (el, cls, txt) => { el.className = 'sv' + (cls ? ' ' + cls : ''); el.textContent = txt; };

async function save(s, rowEl) {
  const st = rowEl.querySelector('.sv'), value = readValue(s, rowEl);
  if (s.kind === 'time') {
    const time = rowEl.querySelector('input');
    if (!time.validity.valid) {
      time.setAttribute('aria-invalid', 'true');
      status(st, 'bad', 'Use 24-hour time in HH:MM format, such as 23:00.');
      return;
    }
    time.removeAttribute('aria-invalid');
  }
  const select = rowEl.querySelector('select');
  if (select) select.disabled = true;
  status(st, '', 'Saving…');
  try {
    const r = await act({ action: 'settings_set', key: s.key, value, by: me.user });
    s.value = r.value; s.updated_at = new Date().toISOString(); s.updated_by = me.user;
    status(st, 'ok', 'Saved');
    if (s.kind === 'bool') rowEl.querySelector('.switch b').textContent = r.value ? 'On' : 'Off';
    if (s.kind === 'list' || s.kind === 'cidrs') rowEl.querySelector('textarea').value = (r.value || []).join('\n');
    if (s.key === 'maintenance.timezone') updateMaintenanceClock();
    if (s.key.startsWith('scout.enabled') || s.key === 'scout.run_at') { data = await view('settings', null, true); const sec = $('#sec-scout .runbar'); if (sec) sec.outerHTML = scoutHead(false); wireRun(); }
  } catch (e) {
    if (s.section === 'maintenance' || s.key.startsWith('kuma.auto_')) {
      const input = rowEl.querySelector('input, select');
      if (s.kind === 'bool') {
        input.checked = s.value;
        rowEl.querySelector('.switch b').textContent = s.value ? 'On' : 'Off';
      } else {
        input.value = s.value;
      }
    }
    status(st, 'bad', e.message);
  } finally {
    if (select) select.disabled = false;
  }
}

async function userOp(body, st, okMsg) {
  if (st) status(st, '', 'Saving…');
  try {
    const r = await api('/api/users', body);
    if (r.users && r.users.length) people = r.users;
    toast(okMsg);
    return true;
  } catch (e) { if (st) status(st, 'bad', e.message); else toast(e.message, { err: true }); return false; }
}
function redrawAccounts() {
  const s = $('#sec-accounts'); if (!s) return;
  s.querySelectorAll('.acclist, #accadd').forEach(x => x.remove());
  s.insertAdjacentHTML('beforeend', accountsBody()); wireAccounts(); filter();
}

function wireAccounts() {
  document.querySelectorAll('.acc').forEach(el => {
    const name = el.dataset.user, st = el.querySelector('.sv');
    el.querySelectorAll('input[type=radio]').forEach(i => i.addEventListener('change', async () => {
      if (await userOp({ op: 'role', name, role: i.value }, st, `${name} is now ${ROLE[i.value].toLowerCase()}. They need to sign in again.`)) redrawAccounts();
    }));
    el.querySelector('[data-reset]')?.addEventListener('click', async () => {
      const asking = ask(`New password for ${name}`, 'At least 8 characters. They are signed out everywhere and use this one from now on.', 'new password', 'Set password', true);
      $('#dlgi').value = newPassword();
      const pw = await asking;
      if (pw && await userOp({ op: 'password', name, password: pw.trim() }, st, `Password changed for ${name}`)) { status(st, 'ok', `New password: ${pw.trim()}`); }
    });
    el.querySelector('[data-remove]')?.addEventListener('click', async () => {
      const ok = await ask(`Remove ${name}?`, `${name} is signed out and can no longer sign in. You can add them again later.`, '', 'Remove', false, '', true);
      if (ok != null && await userOp({ op: 'delete', name }, st, `${name} removed`)) redrawAccounts();
    });
  });
  const f = $('#accadd'); if (!f) return;
  $('#nu-gen').onclick = () => { f.elements.password.value = newPassword(); f.elements.password.select(); };
  f.onsubmit = async e => {
    e.preventDefault();
    const name = f.elements.name.value.trim().toLowerCase(), pw = f.elements.password.value, role = f.querySelector('input[name=role]:checked').value;
    if (await userOp({ op: 'create', name, role, password: pw }, f.querySelector('.sv'), `${name} added as ${ROLE[role].toLowerCase()}`)) {
      redrawAccounts();
      const st = document.querySelector(`.acc[data-user="${CSS.escape(name)}"] .sv`);
      if (st) status(st, 'ok', `Added. Password: ${pw}`);
    }
  };
}

function wire() {
  document.querySelectorAll('.setrow[data-key]').forEach(el => {
    const s = data.settings.find(x => x.key === el.dataset.key);
    if (s.kind === 'list' || s.kind === 'cidrs') {
      el.querySelector('[data-save]')?.addEventListener('click', () => save(s, el));
      el.querySelector('textarea').addEventListener('input', () => status(el.querySelector('.sv'), '', 'Not saved yet'));
    } else {
      el.querySelectorAll('input, select').forEach(i => i.addEventListener('change', () => save(s, el)));
      if (s.kind === 'time') el.querySelector('input').addEventListener('keydown', e => {
        if (e.key === 'Enter') e.currentTarget.blur();
      });
    }
  });
  wireRun(); wireAccounts(); wireTokens(); wireAppearance(); wireLlm();
  const pf = $('#mypw');
  if (pf) pf.onsubmit = async e => {
    e.preventDefault();
    if (await userOp({ op: 'password', name: me.user, current: pf.elements.current.value, password: pf.elements.password.value }, pf.querySelector('.sv'), 'Password changed')) {
      pf.reset(); status(pf.querySelector('.sv'), 'ok', 'Changed');
    }
  };
  if (!agentPage) $('#setnav').querySelectorAll('a').forEach(a => a.onclick = e => {
    e.preventDefault(); history.replaceState(null, '', a.getAttribute('href')); focusSection();
  });
}

function wireRun() {
  const b = $('#runnow'); if (!b) return;
  b.onclick = async () => {
    b.disabled = true; b.textContent = 'Starting…';
    try { await act({ action: 'scout_run' }); toast('Scout started. It takes a minute or two; findings appear in the Inbox.'); b.textContent = 'Running…'; setTimeout(() => load(true), 4000); }
    catch (e) { toast('Failed: ' + e.message, { err: true }); b.disabled = false; b.textContent = 'Run now'; }
  };
}

/* ---------------------------------------------------------------- find */
function filter() {
  const q = $('#q').value.trim().toLowerCase(), words = q.split(/\s+/).filter(Boolean);
  const section = agentPage ? location.hash.match(/^#f=(\w+)/)?.[1] : '';
  if (agentPage) $('#sections').hidden = !section && !words.length;
  let total = 0;
  $('#sections').querySelectorAll('.setsec').forEach(sec => {
    const head = (sec.querySelector('header').textContent || '').toLowerCase();
    const headHit = words.length && words.every(w => head.includes(w));
    let n = 0;
    sec.querySelectorAll('.setrow').forEach(r => {
      const hit = !words.length || headHit || words.every(w => r.dataset.find.includes(w));
      r.hidden = !hit; if (hit) n++;
    });
    const rb = sec.querySelector('.runbar'); if (rb) rb.hidden = !!words.length && !headHit;
    sec.hidden = words.length ? !n && !headHit : !!section && section !== sec.dataset.sec;
    total += n;
    const c = document.querySelector(`[data-n="${sec.dataset.sec}"]`);
    if (c) c.textContent = words.length ? n : '';
    document.querySelector(`#setnav a[data-sec="${sec.dataset.sec}"]`)?.classList.toggle('none', !!words.length && !n);
  });
  const nr = $('#noresult');
  nr.hidden = !words.length || total > 0;
  nr.textContent = `Nothing matches “${q}”. Try a word from a setting's name, like “sweep”, “password” or “approval”.`;
}
$('#q').addEventListener('input', filter);
$('#q').addEventListener('keydown', e => { if (e.key === 'Escape') { e.target.value = ''; filter(); } });
document.addEventListener('keydown', e => {
  if (e.key === '/' && !e.target.closest('input, textarea, select, [contenteditable]')) { e.preventDefault(); $('#q').focus(); }
});

/* the side list marks the section in view; #f=<section> jumps to it */
function focusSection(initial) {
  const m = location.hash.match(/f=(\w+)/), k = m && m[1];
  if (agentPage) {
    filter();
    mark($('#q').value.trim() ? null : k);
    return;
  }
  if (k) mark(k);
  if (k && $('#sec-' + k)) $('#sec-' + k).scrollIntoView({ block: 'start', behavior: initial || matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}
const mark = k => $('#setnav').querySelectorAll('a').forEach(a => a.setAttribute('aria-current', String(a.dataset.sec === k)));
const spy = new IntersectionObserver(es => {
  const vis = es.filter(e => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top)[0];
  if (vis) mark(vis.target.dataset.sec);
}, { rootMargin: '-80px 0px -60% 0px' });
if (!agentPage) new MutationObserver(() => document.querySelectorAll('.setsec').forEach(s => spy.observe(s)))
  .observe($('#sections'), { childList: true });
window.addEventListener('hashchange', () => {
  if (agentPage) $('#q').value = '';
  else if (AGENT_SECTIONS.has(location.hash.match(/^#f=(\w+)/)?.[1])) location.replace('/agent-settings.html' + location.hash);
  focusSection();
});
if (agentPage) window.loadAgentControls = load;
else load();
