const agentSettingsApi = '/api/agent-settings';
const agentList = $('#agent-list'), panels = $('#agent-panels'), pageStatus = $('#agent-settings-status');
let agents = [];

function selectAgent() {
  const showAgent = !location.hash.startsWith('#f=') && !$('#q').value.trim();
  const selected = agents.find(agent => '#' + agent.slug === location.hash) || agents[0];
  if (!selected) return;
  for (const link of agentList.querySelectorAll('a')) {
    link.setAttribute('aria-current', showAgent && link.hash === '#' + selected.slug ? 'true' : 'false');
  }
  panels.hidden = !showAgent;
  for (const panel of panels.children) panel.hidden = panel.id !== 'panel-' + selected.slug;
}

function toolList(agent) {
  const tools = Object.entries(agent.tools);
  if (!tools.length) return '<h3>Model tools</h3><p>This agent receives evidence collected by the worker.</p>';
  return `<fieldset class="agent-tool-list"><legend>Model tools</legend>
    <p>Choose which tools this agent can call. Normal tool permissions and approval rules apply.</p>
    ${tools.map(([name, description]) => `<label class="agent-tool">
      <input type="checkbox" name="tool" value="${esc(name)}">
      <span><code>${esc(name)}</code><small>${esc(description)}</small></span></label>`).join('')}
  </fieldset>`;
}

function panel(agent, limit) {
  return `<section class="card setsec agent-panel" id="panel-${esc(agent.slug)}" aria-labelledby="name-${esc(agent.slug)}" hidden>
    <header>
      <div><h2 id="name-${esc(agent.slug)}">${esc(agent.name)}</h2><p>${esc(agent.trigger)}</p></div>
      <div class="agentlinks">
        <a class="btn sm" href="#f=llm">Model assignment</a>
        <a class="btn sm" href="/history.html#agent=${encodeURIComponent(agent.slug)}">Run history</a>
        ${agent.section ? `<a class="btn sm" href="#f=${encodeURIComponent(agent.section)}">Operational settings</a>` : ''}
      </div>
    </header>
    <form class="agent-config">
      <div class="agent-block agent-instructions">
        <label for="instructions-${esc(agent.slug)}">Custom instructions</label>
        <p id="help-${esc(agent.slug)}">Add guidance to the built-in prompts for every mode of this agent.</p>
        <textarea id="instructions-${esc(agent.slug)}" name="instructions" maxlength="${limit}"
          aria-describedby="help-${esc(agent.slug)}"></textarea>
      </div>
      <div class="agent-block">
        ${toolList(agent)}
        ${agent.steps.length ? `<ul class="agent-steps">${agent.steps.map(step => `<li>${esc(step)}</li>`).join('')}</ul>` : ''}
      </div>
      <div class="agent-block">
        <div class="agentlinks">
          <button class="btn primary" type="submit">Save agent settings</button>
          <button class="btn" type="button" data-defaults>Restore defaults</button>
          <span class="sv" role="status"></span>
        </div>
        <p class="agent-saved small" hidden></p>
      </div>
    </form>
    <div class="agent-block">
      <h3>Built-in prompts</h3>
      <div class="agent-prompts">${Object.entries(agent.prompts).map(([name, prompt]) =>
        `<details><summary>${esc(name)}</summary><pre>${esc(prompt)}</pre></details>`).join('')}</div>
    </div>
  </section>`;
}

function wirePanel(agent) {
  const panel = $('#panel-' + agent.slug), form = panel.querySelector('.agent-config');
  const instructions = form.elements.instructions, tools = [...form.querySelectorAll('[name=tool]')];
  const save = form.querySelector('[type=submit]'), reset = form.querySelector('[data-defaults]');
  const message = form.querySelector('.sv'), changed = form.querySelector('.agent-saved');

  function showSaved() {
    instructions.value = agent.instructions;
    for (const tool of tools) tool.checked = !agent.disabled_tools.includes(tool.value);
    changed.hidden = !agent.updated_at;
    if (agent.updated_at) changed.textContent = `Last saved ${clock(agent.updated_at)} by ${agent.updated_by}`;
  }

  showSaved();
  reset.onclick = () => {
    instructions.value = '';
    for (const tool of tools) tool.checked = true;
    message.textContent = 'Save agent settings to restore the defaults.';
  };
  form.onsubmit = async event => {
    event.preventDefault();
    const body = { agent: agent.slug, revision: agent.revision, instructions: instructions.value,
      disabled_tools: tools.filter(tool => !tool.checked).map(tool => tool.value) };
    const controls = [instructions, ...tools, save, reset];
    for (const control of controls) control.disabled = true;
    message.textContent = 'Saving…';
    try {
      Object.assign(agent, await api(agentSettingsApi, body));
      showSaved();
      message.textContent = 'Saved. Applies to new runs.';
    } catch (error) {
      message.textContent = error.message;
    } finally {
      for (const control of controls) control.disabled = false;
    }
  };

}

async function loadAgentSettings() {
  try {
    const me = await LAB.meP;
    if (me?.role === 'viewer') {
      if (!location.hash.startsWith('#f=')) history.replaceState(null, '', '#f=scout');
      await window.loadAgentControls();
      pageStatus.textContent = 'Operational settings are read-only for your account.';
      $('#agent-layout').hidden = false;
      return;
    }
    const [settings] = await Promise.all([api(agentSettingsApi), window.loadAgentControls()]);
    agents = settings.agents;
    agentList.innerHTML = agents.map(agent => `<a href="#${esc(agent.slug)}">${esc(agent.name)}</a>`).join('');
    panels.innerHTML = agents.map(agent => panel(agent, settings.instructions_limit)).join('');
    agents.forEach(wirePanel);
    selectAgent();
    pageStatus.hidden = true;
    $('#agent-layout').hidden = false;
  } catch (error) {
    pageStatus.textContent = error.message;
  }
}

window.addEventListener('hashchange', selectAgent);
$('#q').addEventListener('input', selectAgent);
$('#q').addEventListener('keydown', event => { if (event.key === 'Escape') selectAgent(); });
loadAgentSettings();
