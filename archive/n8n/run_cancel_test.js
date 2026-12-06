const assert = require('node:assert/strict');
const workflow = require('./generated/labagent-hub.json');
const node = name => workflow.nodes.find(n => n.name === name);
const target = { slug: 'wazuh', id: '148', workflow_id: 'workflow-a' };

function decide(observed, stop) {
  const step = name => name === 'Find Cancel Agent' ? { first: () => ({ json: target }) }
    : { isExecuted: Boolean(stop), first: () => ({ json: stop }) };
  const code = node(stop ? 'Check Stop Result' : 'Check Cancel Execution').parameters.jsCode;
  return new Function('$', '$input', code)(step, { first: () => ({ json: observed }) })[0].json;
}

const execution = status => ({ statusCode: 200, body: { id: 148, workflowId: target.workflow_id, status } });
assert.deepEqual(decide(execution('running')), { stop: true });
assert.deepEqual(decide(execution('waiting')), { stop: true });
assert.deepEqual(decide(execution('success')), { ok: true, status: 'finished' });
assert.deepEqual(decide(execution('canceled')), { ok: true, status: 'canceled' });
assert.equal(decide(execution('unknown')).ok, false);
assert.equal(decide({ statusCode: 200, body: { ...execution('running').body, workflowId: 'other' } }).ok, false);
assert.equal(decide({ statusCode: 404 }).ok, false);
assert.deepEqual(decide(execution('canceled'), { statusCode: 404 }), { ok: true, status: 'canceled' });
assert.deepEqual(decide(execution('success'), { statusCode: 404 }), { ok: true, status: 'finished' });
assert.deepEqual(decide({ statusCode: 503 }, { statusCode: 200, body: { status: 'canceled' } }), { ok: true, status: 'canceled' });
assert.equal(decide(execution('running'), { statusCode: 200, body: { status: 'running' } }).ok, false);
assert.match(decide(execution('running'), { statusCode: 403 }).error, /permission/);
assert.equal(node('Stop Execution').parameters.method, 'POST');
assert.match(node('Stop Execution').parameters.url, /\/executions\/.*'\/stop'/);
assert.deepEqual(workflow.connections['Execution Stoppable?'].main[0].map(n => n.node), ['Stop Execution']);
assert.deepEqual(workflow.connections['Cancel Agent Found?'].main[1].map(n => n.node), ['Reject Cancel']);
console.log('Execution cancellation workflow checks passed');
