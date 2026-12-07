shell('settings');
bootAgents();

const endpoint = '/api/reporting/configs';
const assetForm = $('#reporting-asset'), checkBox = $('#reporting-check'), editor = $('#reporting-editor');
const statusMessage = $('#reporting-status'), editorMessage = $('#reporting-save-status');
const suggest = $('#reporting-suggest'), refresh = $('#reporting-reload'), files = $('#reporting-files');
const query = new URLSearchParams(location.search);
let entity, configuration, request = 0;

siteReady.then(async ({hub_url}) => {
  const command = $('#reporting-install-command');
  if (!command || !/^https:\/\/[a-z\d.-]+(?::\d+)?$/i.test(hub_url || '')) return;
  const [response, me] = await Promise.all([fetch('/reporting-client/manifest.json'), api('/api/me')]);
  if (!response.ok || me.role !== 'admin') return;
  const {sha256} = await response.json();
  if (!/^[a-f0-9]{64}$/.test(sha256)) return;
  const button = $('#reporting-generate-install'), message = $('#reporting-install-status');
  button.onclick = async () => {
    button.disabled = true;
    $('#reporting-command-block').hidden = true;
    command.textContent = '';
    message.textContent = '';
    try {
      const grant = await api('/api/reporting/enrollment/grant', {});
      if (grant.origin !== hub_url || !/^device-[a-f0-9]{24}\.\d{10}\.[a-f0-9]{64}$/.test(grant.code)) {
        throw new Error('The hub returned an invalid enrollment code.');
      }
      command.textContent = `curl -fsS ${hub_url}/syndexagent.sh | sh -s -- --enrollment-code ${grant.code}`;
      $('#reporting-command-block').hidden = false;
      message.textContent = `Client ID: ${grant.agent}. Keep this command private until it has been used.`;
    } catch (error) {
      message.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
  $('#reporting-quick-install').hidden = false;
}).catch(() => {});

function renderConfiguration(data) {
  configuration = data;
  $('#reporting-client-name').textContent = data.check.client;
  files.innerHTML = data.candidates.map(item => {
    const snapshot = item.snapshot;
    const descriptions = { missing: 'File missing', unavailable: 'File unavailable', unsupported: 'File could not be read' };
    const summary = snapshot ? descriptions[snapshot.report.state] || `Changed ${ago(snapshot.changed_at * 1000)}`
      : item.selected ? 'Waiting for first snapshot' : '';
    const rows = snapshot?.report.fields || [];
    return `<div class="reporting-file" data-file="${esc(item.id)}">
      <label><input type="checkbox" name="include" ${item.selected ? 'checked' : ''}>
        <code>${esc(item.path)}</code></label>
      ${summary ? `<small> · ${esc(summary)}</small>` : ''}
      <details><summary>Additional redactions</summary><div class="reporting-fields">
      ${data.fields.map(field => `<label><input type="checkbox" name="redact" value="${esc(field)}"
        ${item.redact.includes(field) ? 'checked' : ''}> ${esc(field)}</label>`).join('')}</div></details>
      ${rows.length ? `<details><summary>Redacted snapshot</summary><pre>${esc(
        rows.map(([field, value]) => `${field} = ${value}`).join('\n'))}</pre></details>` : ''}
    </div>`;
  }).join('') || '<p>No eligible files have been reported. Configure the local reporting policy and wait for the next client run.</p>';
  suggest.disabled = data.candidates.length === 0;
  editor.hidden = false;
}

async function openCheck() {
  const sequence = ++request;
  editor.hidden = true;
  configuration = null;
  editorMessage.textContent = '';
  if (!checkBox.value) return;
  statusMessage.textContent = 'Loading reporting configuration…';
  const params = new URLSearchParams({ entity, check: checkBox.value });
  try {
    const data = await api(endpoint + '?' + params);
    if (sequence !== request) return;
    renderConfiguration(data);
    history.replaceState(null, '', '/reporting-configs.html?' + params);
    statusMessage.textContent = '';
  } catch (error) {
    if (sequence === request) statusMessage.textContent = error.message;
  }
}

async function openAsset(key, selected) {
  const sequence = ++request;
  entity = key;
  statusMessage.textContent = 'Loading health checks…';
  editor.hidden = true;
  $('#reporting-check-label').hidden = true;
  try {
    const data = await api(endpoint + '?' + new URLSearchParams({ entity }));
    if (sequence !== request) return;
    const checks = data.checks.filter(row => row.client);
    checkBox.innerHTML = checks.map(row => `<option value="${esc(row.id)}">${esc(row.name)} · ${esc(row.kind)}</option>`).join('');
    if (!checks.length) {
      statusMessage.textContent = 'No enabled check on this item maps to a Reporting Client.';
      return;
    }
    if (checks.some(row => row.id === selected)) checkBox.value = selected;
    $('#reporting-check-label').hidden = false;
    await openCheck();
  } catch (error) {
    if (sequence === request) statusMessage.textContent = error.message;
  }
}

function draft() {
  return [...files.querySelectorAll('[data-file]')].filter(row => row.querySelector('[name=include]').checked)
    .map(row => ({ id: row.dataset.file, redact: [...row.querySelectorAll('[name=redact]:checked')].map(input => input.value) }));
}

async function edit(operation) {
  if (!configuration) return;
  const sequence = request, selected = draft();
  const controls = [...editor.querySelectorAll('input,button')];
  controls.forEach(control => { control.disabled = true; });
  editorMessage.textContent = operation === 'suggest' ? 'Finding relevant files…' : 'Saving…';
  try {
    const data = await api(endpoint, { op: operation, entity, check: configuration.check.id,
      revision: configuration.revision, files: selected });
    if (sequence !== request) return;
    if (operation === 'save') {
      renderConfiguration(data);
      editorMessage.textContent = 'Saved. The client will pick up the selection on its next run.';
      return;
    }
    const choices = Object.entries(data.suggested);
    const existing = new Set(selected.map(item => item.id));
    for (const [id, fields] of choices) {
      const row = [...files.querySelectorAll('[data-file]')].find(item => item.dataset.file === id);
      if (!row || (!existing.has(id) && existing.size >= 4)) continue;
      existing.add(id);
      row.querySelector('[name=include]').checked = true;
      row.querySelectorAll('[name=redact]').forEach(input => { if (fields.includes(input.value)) input.checked = true; });
      if (fields.length) row.querySelector('details').open = true;
    }
    editorMessage.textContent = choices.length ? 'Review the suggested files and redactions, then save.' : 'The agent found no relevant files.';
  } catch (error) {
    if (sequence === request) editorMessage.textContent = error.message;
  } finally {
    if (sequence === request) {
      controls.forEach(control => { if (control.isConnected) control.disabled = false; });
      suggest.disabled = configuration.candidates.length === 0;
    }
  }
}

assetForm.onsubmit = event => {
  event.preventDefault();
  openAsset(assetForm.elements.entity.value.trim());
};
checkBox.onchange = openCheck;
editor.onsubmit = event => { event.preventDefault(); edit('save'); };
suggest.onclick = () => edit('suggest');
refresh.onclick = openCheck;

LAB.meP.then(me => {
  if (me?.role !== 'admin') {
    assetForm.hidden = true;
    statusMessage.textContent = 'Reporting configurations are available to admins.';
    return;
  }
  const key = query.get('entity');
  if (key) {
    assetForm.elements.entity.value = key;
    openAsset(key, query.get('check'));
  }
  view('cmdb_cis').then(data => {
    $('#reporting-assets').innerHTML = data.items.filter(item => item.checks)
      .map(item => `<option value="${esc(item.key)}">${esc(item.name)}</option>`).join('');
  }).catch(() => {});
});
