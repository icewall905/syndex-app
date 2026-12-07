#!/usr/bin/env python3
"""Check the native templates against the legacy JS and optionally emit SQL assertions."""
from ipaddress import ip_network
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'hub'))
from repair_templates import build_repair_preview, template_plan

HOST = '192.0.2.23'
PROTECTED = '192.0.2.60'
NETWORKS = (ip_network('192.0.2.0/24'), ip_network('198.51.100.0/24'))
CASES = [
    ('container_start:sample-web', HOST, '', 'container_start'),
    ('unit_start:sample-worker.service', HOST, '', 'unit_start'),
    ('unit_start_inactive:sample-worker@blue.service', HOST, '', 'unit_start'),
    ('container_restart:sample-web', HOST, 'a' * 64, 'container_restart'),
    ('unit_restart:sample-worker.service', HOST, 'b' * 32, 'unit_restart'),
    ('unit_restart:sample-worker.service', HOST, '0' * 32, None),
    ('container_restart:sample-web', HOST, 'a' * 63, None),
    ('container_start:sample@web', HOST, '', None),
    ('container_start:qdrant', HOST, '', None),
    ('unit_start_inactive:ssh.service', HOST, '', None),
    ('unit_start:sample.timer', HOST, '', None),
    ('unit_start:sample-worker.service', PROTECTED, '', None),
    ('container_start:sample-web', '203.0.113.23', '', None),
    ('container_start:sample-web', '192.0.2.0', '', None),
    ('container_start:sample-web', '192.0.2.255', '', None),
    ('container_start:sample-web', HOST, '', 'container_start'),
]
JS = """
const fs = require('node:fs');
const starts = fs.readFileSync('archive/n8n/agent_fix_plan.js', 'utf8');
const restarts = fs.readFileSync('archive/n8n/restart_plan.js', 'utf8');
const [start, restart] = new Function(starts + restarts + '\\nreturn [templatePlan, restartPlan];')();
const rows = JSON.parse(fs.readFileSync(0, 'utf8'));
console.log(JSON.stringify(rows.map(row => row.template.includes('_restart:') ? restart(row, row) : start(row.template, row))));
"""

WEB_APPROVAL = r"""
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const source = fs.readFileSync('hub/static/common.js', 'utf8');
const actions = [], toasts = [];
const helpers = {
  badge: () => '', sshPrompt: () => '', ago: () => 'now', esc: s => String(s),
  act: async action => actions.push(action), toast: msg => toasts.push(msg)
};
vm.createContext(helpers);
vm.runInContext(source.slice(source.indexOf('function snoozeBtns('), source.indexOf('function openContext(')), helpers);
const row = {id: 5, class: 'repair_shadow', reason: 'Repair plan\nFixture', host: '192.0.2.23',
             command: 'echo PLAN_STALE', requested_at: '2026-01-01T00:00:00Z'};
const html = helpers.approvalsHTML([row], 15);
assert.match(html, /Repair dry run/);
assert.match(html, /Confirm dry run/);
assert.match(html, /data-count=/);
assert.doesNotMatch(html, /Approve &amp; run|data-a="run_late"/);
const button = {dataset: {a: 'approve'}};
const card = {dataset: {id: '5', shadow: 'true'}, querySelectorAll: () => [button], remove: () => {}};
helpers.wireApprovals({querySelectorAll: () => [card]});
button.onclick().then(() => {
  assert.equal(actions[0].action, 'kuma_approve');
  assert.equal(toasts[0], 'Dry run confirmed');
});
"""


def compose_preview():
    template = 'compose_recover:example:engine:proxy'
    return build_repair_preview(dict(host=HOST, template=template), tuple(map(str, NETWORKS)), {PROTECTED})


def check_compose_recovery():
    preview = compose_preview()
    assert preview
    subprocess.run(['sh', '-n'], input=preview['command'], text=True, check=True)
    with tempfile.TemporaryDirectory() as directory:
        mock = Path(directory)
        docker = mock / 'sudo'
        docker.write_text(f"""#!{sys.executable}
import json
import sys
from pathlib import Path
assert sys.argv[1:3] == ['-n', 'docker']
args = sys.argv[3:]
db = Path('containers.json')
state = json.loads(db.read_text())
if args[0] == 'ps':
    assert 'label=com.docker.compose.project=example' in args
    assert 'label=com.docker.compose.oneoff=False' in args
    service = next(a.rsplit('=', 1)[1] for a in args if a.startswith('label=com.docker.compose.service='))
    print(*[name for name, row in state.items() if row[0] == service], sep='\\n')
elif args[0] == 'inspect':
    print(state[args[-1]][1])
elif args[0] == 'start':
    state[args[-1]][1] = 'running/0/false'
    db.write_text(json.dumps(state))
    with Path('started').open('a') as log:
        print(args[-1], file=log)
else:
    raise AssertionError(args)
""")
        docker.chmod(0o700)
        (mock / 'sleep').write_text('#!/bin/sh\nexit 0\n')
        (mock / 'sleep').chmod(0o700)
        env = os.environ | {'PATH': f'{mock}:{os.environ["PATH"]}'}
        cases = [
            ({'model-a': ['engine', 'exited/1/false'], 'logger': ['proxy', 'exited/2/false']}, ['model-a', 'logger']),
            ({'model-b': ['engine', 'running/0/false'], 'logger': ['proxy', 'exited/137/true']}, ['logger']),
            ({'model-c': ['engine', 'exited/2/false'], 'logger': ['proxy', 'running/0/false']}, ['model-c']),
            ({'model-a': ['engine', 'exited/0/false'], 'logger': ['proxy', 'exited/2/false']}, []),
            ({'model-a': ['engine', 'exited/137/false'], 'logger': ['proxy', 'running/0/false']}, []),
            ({'model-a': ['engine', 'exited/1/false'], 'model-b': ['engine', 'running/0/false'],
              'logger': ['proxy', 'running/0/false']}, []),
            ({'logger': ['proxy', 'exited/1/false']}, []),
            ({'model-b': ['engine', 'running/0/false'], 'logger': ['proxy', 'running/0/false']}, []),
        ]
        for containers, expected in cases:
            log = mock / 'started'
            log.unlink(missing_ok=True)
            (mock / 'containers.json').write_text(json.dumps(containers))
            result = subprocess.run(['sh'], input=preview['command'], capture_output=True, text=True, cwd=mock, env=env)
            assert (log.read_text().splitlines() if log.exists() else []) == expected, (containers, result)
            assert (result.returncode, result.stdout.strip()) == ((0, 'PLAN_OK') if expected else (1, 'PLAN_STALE')), result
    for template in ('compose_recover:example:proxy:proxy', 'compose_recover:example:ssh:proxy',
                     'compose_recover:example:engine:proxy;id'):
        assert template_plan(template, host=HOST, networks=NETWORKS, protected_hosts={PROTECTED}) is None


def check():
    check_compose_recovery()
    subprocess.run(['node', '-e', WEB_APPROVAL], cwd=ROOT, check=True)
    rows = [dict(template=template, host=host, restart_id=target_id, service='Example workload',
                 issue=' Example\tworkload\nfailed. ' if i < len(CASES) - 1 else 'a' * 699 + '🪴')
            for i, (template, host, target_id, _) in enumerate(CASES)]
    js = subprocess.run(['node', '-e', JS], input=json.dumps(rows), cwd=ROOT, text=True, capture_output=True, check=True)
    results = json.loads(js.stdout)
    policy_rows = []
    for row, expected, (_, _, _, policy) in zip(rows, results, CASES, strict=True):
        actual = template_plan(**row, networks=NETWORKS, protected_hosts={PROTECTED})
        assert actual == expected, row['template']
        if actual:
            subprocess.run(['sh', '-n'], input=actual['command'], text=True, check=True)
            preview = build_repair_preview(row, tuple(map(str, NETWORKS)), {PROTECTED})
            policy_rows.append({key: preview[key] for key in ('host', 'template', 'command', 'preview_sha256')}
                               | {'policy': policy, 'reason': 'Repair plan\nFixture plan', 'restart_id': row['restart_id']})
    for template in ('container_start:hookshot', 'unit_start_inactive:dbus.service', 'unit_start:' + 'a' * 121 + '.service'):
        assert template_plan(template, host=HOST, networks=NETWORKS, protected_hosts={PROTECTED}) is None
    assert template_plan('container_start:sample-web', host=HOST, networks=(ip_network('192.0.2.23/32'),),
                         protected_hosts={PROTECTED})
    return policy_rows


def sql(rows):
    """Use the production SQL parsers on the native plans in a rollback-only database fixture."""
    return f"""BEGIN;
INSERT INTO lab_settings (key, value) VALUES
  ('site.site.networks', '["192.0.2.0/24", "198.51.100.0/24"]'),
  ('site.ssh.protected_hosts', '["192.0.2.60"]')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
UPDATE kuma_agent_settings SET value = 'true'
 WHERE key IN ('auto_container_start', 'auto_unit_start', 'auto_restart');
UPDATE kuma_agent_settings SET value = 'all' WHERE key = 'auto_judge';
DO $test$
DECLARE row jsonb; actual text; pending jsonb; approved jsonb; claim jsonb; assistant_request jsonb; dispatch_request jsonb;
  alternate jsonb; retry_request jsonb; cid int;
  tok text := (SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token');
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  proof text := repeat('a',64);
BEGIN
  FOR row IN SELECT value FROM jsonb_array_elements($rows${json.dumps(rows)}$rows$::jsonb) LOOP
    actual := coalesce(kuma_start_template(row->>'host', row->>'command'),
                       kuma_restart_template(row->>'host', row->>'command'));
    IF actual IS DISTINCT FROM row->>'policy' THEN RAISE EXCEPTION 'Template policy mismatch: %', row->>'policy'; END IF;
    IF coalesce(kuma_start_template(row->>'host', (row->>'command') || E'\\necho extra'),
                kuma_restart_template(row->>'host', (row->>'command') || E'\\necho extra')) IS NOT NULL THEN
      RAISE EXCEPTION 'Template policy accepted extra content';
    END IF;
    pending := kuma_gate(row || '{{"agent":"wazuh","class":"repair_plan","manual_only":true}}'::jsonb);
    cid := (pending->>'id')::int;
    IF pending->>'status' IS DISTINCT FROM 'pending' OR pending->>'judge' IS DISTINCT FROM 'false'
       OR kuma_poll(cid)->>'status' IS DISTINCT FROM 'pending' THEN
      RAISE EXCEPTION 'Manual approval policy failed for %', row->>'policy';
    END IF;
    approved := kuma_action(tok, jsonb_build_object('action', 'approve', 'command_id', cid, 'note', 'Fixture approval'));
    claim := kuma_poll(cid);
    IF approved->>'ok' IS DISTINCT FROM 'true' OR claim->>'status' IS DISTINCT FROM 'approved'
       OR claim->>'command' IS DISTINCT FROM row->>'command' OR claim->>'host' IS DISTINCT FROM row->>'host'
       OR kuma_poll(cid)->>'status' IS DISTINCT FROM 'already_claimed_or_expired' THEN
      RAISE EXCEPTION 'Approval did not release this exact plan for one claim: %', row->>'policy';
    END IF;
    pending := kuma_gate(row || '{{"agent":"wazuh","class":"repair_plan","manual_only":true}}'::jsonb);
    cid := (pending->>'id')::int;
    UPDATE kuma_command SET requested_at = now() - interval '1 day' WHERE id = cid;
    IF kuma_poll(cid)->>'status' IS DISTINCT FROM 'expired' THEN
      RAISE EXCEPTION 'Stale approval request could still be claimed';
    END IF;
    pending := kuma_gate(row || '{{"agent":"wazuh","class":"repair_plan","manual_only":true}}'::jsonb);
    cid := (pending->>'id')::int;
    PERFORM kuma_action(tok, jsonb_build_object('action', 'deny', 'command_id', cid));
    IF kuma_poll(cid)->>'status' IS DISTINCT FROM 'denied' THEN
      RAISE EXCEPTION 'Denied approval request could still be claimed';
    END IF;
    row := row || '{{"action":"native_repair_shadow_request"}}';
    IF lab_action(lab_tok, row || '{{"host":"192.0.2.24"}}')->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Jumphost proof could be reused on a different host';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    IF pending->>'status' IS DISTINCT FROM 'pending' OR pending->>'judge' IS DISTINCT FROM 'false'
       OR NOT EXISTS (SELECT FROM jsonb_array_elements(kuma_pending_plans()) x WHERE (x->>'id')::int = cid
                      AND x->>'class' = 'repair_shadow' AND x->>'saved' = 'false') THEN
      RAISE EXCEPTION 'Dry run missing from approval feed';
    END IF;
    approved := lab_action(lab_tok, jsonb_build_object('action', 'kuma_approve', 'command_id', cid));
    IF approved->>'status' IS DISTINCT FROM 'approved' OR approved->>'shadow' IS DISTINCT FROM 'true'
       OR (SELECT claimed_at FROM kuma_command WHERE id = cid) IS NULL
       OR kuma_poll(cid)->>'command' IS NOT NULL
       OR lab_action(lab_tok, jsonb_build_object('action', 'kuma_approve', 'command_id', cid))->>'ok'
          IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Dry run was executable or could be approved twice';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    IF lab_action(lab_tok, jsonb_build_object('action', 'native_repair_shadow_cancel', 'id', cid))->>'status'
         IS DISTINCT FROM 'canceled'
       OR lab_action(lab_tok, jsonb_build_object('action', 'kuma_approve', 'command_id', cid))->>'ok'
         IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Canceled dry run could be approved';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    UPDATE kuma_command SET requested_at = now() - interval '1 day' WHERE id = cid;
    IF lab_action(lab_tok, jsonb_build_object('action', 'kuma_approve', 'command_id', cid))->>'status'
         IS DISTINCT FROM 'expired' OR kuma_saved_plan_current((SELECT c FROM kuma_command c WHERE id = cid)) THEN
      RAISE EXCEPTION 'Expired dry run entered the saved-plan runner';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    UPDATE kuma_command SET command = command || E'\necho extra' WHERE id = cid;
    IF lab_action(lab_tok, jsonb_build_object('action', 'kuma_approve', 'command_id', cid))->>'status'
         IS DISTINCT FROM 'blocked' THEN
      RAISE EXCEPTION 'Modified dry-run command was approved';
    END IF;
    row := row || '{{"action":"native_repair_submit"}}';
    DELETE FROM lab_settings WHERE key = 'site.ssh.native_repair_targets';
    IF lab_action(lab_tok, row)->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Unenrolled workload was accepted';
    END IF;
    INSERT INTO lab_settings(key, value) VALUES ('site.ssh.native_repair_targets',
       jsonb_build_object(row->>'host', jsonb_build_array(row->>'template'))::text);
    INSERT INTO lab_settings(key, value) VALUES ('assistant.runtime', 'native')
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
    assistant_request := row || jsonb_build_object('action','native_assistant_repair','run_id',
      lab_action(lab_tok,'{{"action":"native_assistant_start","mode":"say","ready":true}}')->>'id');
    pending := lab_action(lab_tok, assistant_request);
    cid := (pending->>'id')::int;
    IF pending->>'status' IS DISTINCT FROM 'pending'
       OR (SELECT exec_id::text FROM kuma_command WHERE id = cid) IS DISTINCT FROM assistant_request->>'run_id'
       OR lab_action(lab_tok, assistant_request)->>'ok' IS DISTINCT FROM 'false'
       OR kuma_poll(cid)->>'command' IS NOT NULL THEN
      RAISE EXCEPTION 'Assistant did not queue exactly one manually approved native repair';
    END IF;
    IF lab_action(lab_tok, jsonb_build_object('action','native_cancel','slug','assistant',
         'id',assistant_request->>'run_id'))->>'repair_request' IS DISTINCT FROM cid::text
       OR lab_action(lab_tok, assistant_request)->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Canceled Assistant could submit another repair';
    END IF;
    PERFORM lab_action(lab_tok, jsonb_build_object('action','native_repair_cancel','id',cid));
    INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native')
      ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
    INSERT INTO lab_dispatch (source_slug, ref) VALUES ('fixture', 'proposal');
    dispatch_request := jsonb_build_object('slug','dispatcher','id',
      lab_action(lab_tok,'{{"action":"native_dispatch_claim"}}')->>'exec_id');
    PERFORM lab_action(lab_tok, dispatch_request || '{{"action":"native_dispatch_context"}}');
    dispatch_request := row || dispatch_request ||
      '{{"action":"native_dispatch_propose","report":{{"summary":"Proposal fixture","fix_status":"needs_fix"}}}}';
    pending := lab_action(lab_tok, dispatch_request);
    cid := (pending->>'id')::int;
    IF pending->>'status' IS DISTINCT FROM 'pending'
       OR lab_action(lab_tok, dispatch_request)->>'id' IS DISTINCT FROM cid::text
       OR lab_action(lab_tok, dispatch_request || '{{"preview_sha256":"different"}}')->>'ok' IS DISTINCT FROM 'false'
       OR lab_action(lab_tok, dispatch_request || '{{"action":"native_dispatch_finish","error":"late"}}')->>'ok'
           IS DISTINCT FROM 'false'
       OR (SELECT report->>'repair_request' FROM lab_dispatch WHERE exec_id = (dispatch_request->>'id')::bigint)
           IS DISTINCT FROM cid::text THEN
      RAISE EXCEPTION 'Dispatcher did not publish exactly one repair request';
    END IF;
    PERFORM lab_action(lab_tok, dispatch_request || '{{"action":"native_cancel"}}');
    IF (SELECT status FROM kuma_command WHERE id = cid) IS DISTINCT FROM 'canceled' THEN
      RAISE EXCEPTION 'Dispatcher cancellation left the pending repair approvable';
    END IF;
    SELECT value INTO alternate FROM jsonb_array_elements($rows${json.dumps(rows)}$rows$::jsonb)
      WHERE value->>'host' = row->>'host' AND value->>'template' <> row->>'template' LIMIT 1;
    IF alternate IS NOT NULL THEN
      INSERT INTO lab_dispatch (source_slug, ref) VALUES ('fixture', 'retry');
      dispatch_request := dispatch_request || jsonb_build_object('id',
        lab_action(lab_tok,'{{"action":"native_dispatch_claim"}}')->>'exec_id');
      PERFORM lab_action(lab_tok, dispatch_request || '{{"action":"native_dispatch_context"}}');
      pending := lab_action(lab_tok, dispatch_request);
      cid := (pending->>'id')::int;
      UPDATE kuma_command SET status = 'failed', claimed_at = now() WHERE id = cid;
      IF lab_action(lab_tok, dispatch_request || '{{"action":"native_dispatch_reconcile"}}')->'retry' IS NULL
         OR lab_action(lab_tok, dispatch_request)->>'ok' IS DISTINCT FROM 'false' THEN
        RAISE EXCEPTION 'Dispatcher retry did not reject the original plan';
      END IF;
      UPDATE lab_settings SET value = jsonb_build_object(
        row->>'host', jsonb_build_array(alternate->>'template'))::text WHERE key = 'site.ssh.native_repair_targets';
      retry_request := dispatch_request || alternate;
      pending := lab_action(lab_tok, retry_request);
      cid := (pending->>'id')::int;
      IF pending->>'status' IS DISTINCT FROM 'pending'
         OR lab_action(lab_tok, retry_request)->>'id' IS DISTINCT FROM cid::text THEN
        RAISE EXCEPTION 'Dispatcher did not queue the distinct retry exactly once';
      END IF;
      UPDATE kuma_command SET status = 'failed', claimed_at = now() WHERE id = cid;
      pending := lab_action(lab_tok, dispatch_request || '{{"action":"native_dispatch_reconcile"}}');
      IF pending->>'status' IS DISTINCT FROM 'success' OR (SELECT report->>'fix_status' FROM lab_dispatch
          WHERE exec_id = (dispatch_request->>'id')::bigint) IS DISTINCT FROM 'needs_human' THEN
        RAISE EXCEPTION 'Dispatcher did not stop after the second failure';
      END IF;
      UPDATE lab_settings SET value = jsonb_build_object(
        row->>'host', jsonb_build_array(row->>'template'))::text WHERE key = 'site.ssh.native_repair_targets';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    IF pending->>'status' IS DISTINCT FROM 'pending'
       OR lab_action(lab_tok, jsonb_build_object('action','kuma_approve','command_id',cid))->>'ok'
          IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Legacy approval could authorize a native repair';
    END IF;
    approved := lab_action(lab_tok, jsonb_build_object('action','native_repair_authorize','id',cid,
       'claim_hash',proof,'by','fixture operator'));
    IF approved->>'status' IS DISTINCT FROM 'approved' OR approved->>'command' IS NOT NULL
       OR kuma_poll(cid)->>'command' IS NOT NULL THEN
      RAISE EXCEPTION 'Native authorization did not isolate the approved operation';
    END IF;
    claim := jsonb_build_object('action','native_repair_claim','id',cid,'claim_hash',proof,
      'host',row->>'host','preview_sha256',row->>'preview_sha256');
    IF lab_action(lab_tok, claim || '{{"host":"192.0.2.24"}}')->>'ok' IS DISTINCT FROM 'false'
       OR lab_action(lab_tok, claim || jsonb_build_object('claim_hash', repeat('0',64)))->>'ok' IS DISTINCT FROM 'false'
       OR lab_action(lab_tok, claim || jsonb_build_object('preview_sha256', repeat('0',64)))->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Native claim was transferable';
    END IF;
    IF lab_action(lab_tok, claim)->>'status' IS DISTINCT FROM 'running'
       OR lab_action(lab_tok, claim)->>'ok' IS DISTINCT FROM 'false'
       OR lab_action(lab_tok, jsonb_build_object('action','native_repair_cancel','id',cid))->>'ok'
           IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Native claim could be reused or canceled after execution started';
    END IF;
    IF lab_action(lab_tok, claim || '{{"action":"native_repair_finish","status":"verified"}}')->>'status'
         IS DISTINCT FROM 'verified' THEN
      RAISE EXCEPTION 'Native repair outcome was not recorded';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    PERFORM lab_action(lab_tok, jsonb_build_object('action','native_repair_authorize','id',cid,
      'claim_hash',proof,'by','fixture operator'));
    UPDATE kuma_command SET decided_at = now() - interval '100 seconds' WHERE id = cid;
    IF lab_action(lab_tok, claim || jsonb_build_object('id',cid))->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Expired native authorization was accepted';
    END IF;
    pending := lab_action(lab_tok, row);
    cid := (pending->>'id')::int;
    PERFORM lab_action(lab_tok, jsonb_build_object('action','native_repair_authorize','id',cid,
      'claim_hash',proof,'by','fixture operator'));
    IF lab_action(lab_tok, jsonb_build_object('action','native_repair_cancel','id',cid))->>'status'
         IS DISTINCT FROM 'canceled'
       OR lab_action(lab_tok, claim || jsonb_build_object('id',cid))->>'ok' IS DISTINCT FROM 'false' THEN
      RAISE EXCEPTION 'Canceled native authorization was accepted';
    END IF;
  END LOOP;
  IF NOT kuma_hard_deny('cat /tmp/example-config/.service-api-key') THEN
    RAISE EXCEPTION 'Credential file was not blocked by SQL policy';
  END IF;
END $test$;
ROLLBACK;
"""


if __name__ == '__main__':
    checked = check()
    if sys.argv[1:] == ['--sql']:
        print(sql(checked), end='')
        print("SET fixture.recurring_start = $plan$" + json.dumps(checked[0]) + "$plan$;")
        print("SET fixture.recurring_compose = $plan$" + json.dumps(compose_preview()) + "$plan$;")
        print((ROOT / "tools/recurring_repair_selftest.sql").read_text(), end='')
    else:
        print(f'{len(CASES)} JavaScript parity cases passed; {len(checked)} standard plans passed sh -n. '
              'Compose recovery cases and the web approval card passed.')
