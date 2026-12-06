shell('settings');

const agentSettingsApi = '/api/agent-settings';
const agentList = $('#agent-list'), panels = $('#agent-panels'), pageStatus = $('#agent-settings-status');
let agents = [];

function selectAgent() {
  const selected = agents.find(agent => '#' + agent.slug === location.hash) || agents[0];
  if (!selected) return;
  for (const link of agentList.querySelectorAll('a')) {
    link.setAttribute('aria-current', link.hash === '#' + selected.slug ? 'true' : 'false');
  }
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

function roleForm(config, slug) {
  const role = config?.roles.find(item => item.slug === slug);
  if (!role) return '<p>Model settings are unavailable.</p>';
  if (!config.models.length) return '<p>Add a model in AI models to assign it here.</p>';
  const options = (selected, placeholder) =>
    `<option value="">${placeholder}</option>` + config.models.map(model =>
      `<option value="${esc(model.id)}" ${selected === model.id ? 'selected' : ''}>${esc(model.name || model.model)}</option>`).join('');
  return `<form class="agent-model" data-role="${esc(role.slug)}" aria-label="${esc(role.label)} model assignment">
    <label>${esc(role.label)} primary<select name="primary" required>${options(role.primary, 'Select a model')}</select></label>
    <label>Fallback<select name="fallback">${options(role.fallback, 'None')}</select></label>
    <button class="btn" type="submit">Save models</button><span class="sv" role="status"></span>
  </form>`;
}

function panel(agent, limit, config) {
  return `<section class="card setsec agent-panel" id="panel-${esc(agent.slug)}" aria-labelledby="name-${esc(agent.slug)}" hidden>
    <header>
      <div><h2 id="name-${esc(agent.slug)}">${esc(agent.name)}</h2><p>${esc(agent.trigger)}</p></div>
      <div class="agentlinks">
        <a class="btn sm" href="/history.html#agent=${encodeURIComponent(agent.slug)}">Run history</a>
        ${agent.section ? `<a class="btn sm" href="/settings.html#f=${encodeURIComponent(agent.section)}">Operational settings</a>` : ''}
      </div>
    </header>
    <div class="agent-block">
      <h3>Built-in prompts</h3>
      <div class="agent-prompts">${Object.entries(agent.prompts).map(([name, prompt]) =>
        `<details><summary>${esc(name)}</summary><pre>${esc(prompt)}</pre></details>`).join('')}</div>
    </div>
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
      <h3>Models</h3>
      <p><a href="/settings.html#f=llm">Manage providers and model tuning</a></p>
      ${agent.roles.map(role => roleForm(config, role)).join('')}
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

  for (const modelForm of panel.querySelectorAll('.agent-model')) {
    modelForm.onsubmit = async event => {
      event.preventDefault();
      const { primary, fallback } = modelForm.elements;
      const button = modelForm.querySelector('button'), result = modelForm.querySelector('.sv');
      const body = { op: 'set_role', role: modelForm.dataset.role, primary: primary.value, fallback: fallback.value };
      button.disabled = primary.disabled = fallback.disabled = true;
      result.textContent = 'Saving…';
      try {
        const config = await api('/api/llm', body);
        const role = config.roles.find(item => item.slug === body.role);
        primary.value = role.primary;
        fallback.value = role.fallback || '';
        result.textContent = 'Model assignment saved.';
      } catch (error) {
        result.textContent = error.message;
      } finally {
        button.disabled = primary.disabled = fallback.disabled = false;
      }
    };
  }
}

async function loadAgentSettings() {
  try {
    const me = await LAB.meP;
    if (me?.role === 'viewer') {
      pageStatus.textContent = 'Agent settings are available to admins.';
      return;
    }
    const [settings, llm] = await Promise.all([api(agentSettingsApi), api('/api/llm').catch(() => null)]);
    agents = settings.agents;
    agentList.innerHTML = agents.map(agent => `<a href="#${esc(agent.slug)}">${esc(agent.name)}</a>`).join('');
    panels.innerHTML = agents.map(agent => panel(agent, settings.instructions_limit, llm)).join('');
    agents.forEach(wirePanel);
    selectAgent();
    pageStatus.hidden = true;
    $('#agent-layout').hidden = false;
  } catch (error) {
    pageStatus.textContent = error.message;
  }
}

window.addEventListener('hashchange', selectAgent);
loadAgentSettings();
