/* Fictional cases keep the walkthrough available when the lab is quiet. */
const showcaseCases = [
  {
    title: 'A slow response cleared on inspection',
    beats: [
      ['Health check', 'The speech service answered in 1,752 ms. The alert threshold was 1,500 ms.'],
      ['Dispatcher', 'The model used the inventory to identify the service instance and chose to check its runtime. The container was healthy with zero restarts.'],
      ['Direct probe', 'A fresh request to the same instance completed in 4 ms.'],
      ['Decision', 'The spike did not reproduce. Dispatcher reported its findings and left the running service alone.'],
    ],
  },
  {
    title: 'An independent check confirmed recovery',
    beats: [
      ['Health check', 'A background worker repeatedly timed out during startup. The host was reachable.'],
      ['Dispatcher', 'The model checked service state and startup logs. It found an empty startup lock and proposed an enrolled repair.'],
      ['Operator and repair runner', 'The operator approved the proposal. The runner confirmed the precondition and applied the approved repair.'],
      ['Independent verification', 'The separate health check passed after the repair. This is the evidence for recovery.'],
    ],
  },
  {
    title: 'Scout found a host and Wiki documented it',
    beats: [
      ['Scout', 'The scheduled sweep observed a known host with no linked documentation.'],
      ['Syndex', 'The host’s inventory record was linked to a new Wiki stub, and the stub entered the review queue.'],
      ['Wiki agent', 'A later review used the linked inventory evidence to fill in the host’s purpose and observed services.'],
      ['Wiki revision', 'The resulting revision records the change. The original stub remains available in page history.'],
    ],
  },
];

function openShowcaseCase(entry) {
  const dialog = document.createElement('dialog');
  dialog.className = 'card showcase-dialog';
  dialog.setAttribute('aria-label', entry.title);
  dialog.innerHTML = `<p class="small">Simulated example</p><h2>${esc(entry.title)}</h2>
    <div aria-live="polite"><p class="small" data-position></p><h3 data-actor></h3><p data-evidence></p></div>
    <div class="showcase-controls">
      <button class="btn" data-back>Back</button><button class="btn" data-play>Play</button>
      <button class="btn" data-next>Next</button><button class="btn" data-restart>Restart</button>
      <form method="dialog"><button class="btn">Close</button></form>
    </div>`;
  let index = 0;
  let timer = null;
  const control = name => dialog.querySelector(`[data-${name}]`);
  const pause = () => {
    clearInterval(timer);
    timer = null;
    control('play').textContent = 'Play';
  };
  const render = () => {
    const [actor, evidence] = entry.beats[index];
    control('position').textContent = `Step ${index + 1} of ${entry.beats.length}`;
    control('actor').textContent = actor;
    control('evidence').textContent = evidence;
    control('back').disabled = index === 0;
    control('next').disabled = index === entry.beats.length - 1;
  };
  const move = next => {
    pause();
    index = Math.max(0, Math.min(entry.beats.length - 1, next));
    render();
  };
  control('back').onclick = () => move(index - 1);
  control('next').onclick = () => move(index + 1);
  control('restart').onclick = () => move(0);
  control('play').onclick = () => {
    if (timer !== null) return pause();
    if (index === entry.beats.length - 1) move(0);
    control('play').textContent = 'Pause';
    timer = setInterval(() => {
      if (index === entry.beats.length - 1) return pause();
      index++;
      render();
    }, 45000 / entry.beats.length);
  };
  dialog.addEventListener('keydown', event => {
    if (event.key === 'ArrowLeft') move(index - 1);
    if (event.key === 'ArrowRight') move(index + 1);
  });
  const trigger = document.activeElement;
  dialog.addEventListener('close', () => {
    pause();
    dialog.remove();
    trigger?.focus();
  });
  document.body.append(dialog);
  render();
  dialog.showModal();
}

for (const entry of showcaseCases) {
  const button = document.createElement('button');
  button.className = 'btn';
  button.textContent = entry.title;
  button.onclick = () => openShowcaseCase(entry);
  document.getElementById('showcase-cases').append(button);
}
