// Checks that kuma_auto_policy() (sql/kuma_agent.sql) accepts exactly the template scripts built by
// templatePlan (agent_fix_plan.js) and the overseer's cmdbPlan (lab_build.py), and nothing else.
// Prints SQL that runs in a rolled-back transaction:
//   node n8n/agent_fix_plan_test.js | ssh root@192.0.2.150 "su - postgres -c 'psql -d syndex -X -q -f -'"
// Every row must say pass = t.
const fs = require('fs'), path = require('path');
const here = __dirname;
const build = fs.readFileSync(path.join(here, 'lab_build.py'), 'utf8');
const i = build.indexOf('O_CMDB_PLAN_JS = r"""') + 'O_CMDB_PLAN_JS = r"""'.length;
eval(fs.readFileSync(path.join(here, 'agent_fix_plan.js'), 'utf8') + build.slice(i, build.indexOf('"""', i))
  + ';globalThis.templatePlan = templatePlan; globalThis.cmdbPlan = cmdbPlan;');
const restartPlan = new Function(fs.readFileSync(path.join(here, 'restart_plan.js'), 'utf8') + '\nreturn restartPlan;')();
const tp = (t, h) => templatePlan(t, { host: h }).command;
const cmdb = cmdbPlan([{ action: 'cmdb_gap_resolve', gap_id: 65, notes: "it's ok; $(x)" }], { summary: 's' }, { issue: 'i', attempt: 1 }).command;
const fc = tp('container_start:firecrawl-api', '192.0.2.23');
const cases = [
  ['dispatcher', '192.0.2.23', fc, 'container_start'],
  ['dispatcher', '192.0.2.122', tp('unit_start:booklore.service', '192.0.2.122'), 'unit_start'],
  ['overseer', '192.0.2.150', cmdb, 'cmdb_change_set'],
  ['dispatcher', '192.0.2.150', cmdb, null],                                   // CMDB set only from the overseer
  ['dispatcher', '192.0.2.23', fc + '\nsudo -n touch /etc/extra', null],        // extra line
  ['dispatcher', '192.0.2.60', fc, null],                                       // protected host
  ['dispatcher', '192.0.2.23', fc.replace(/firecrawl-api\) \|\|/, 'qdrant) ||'), null],  // mixed names
  ['dispatcher', '192.0.2.23', fc.split('firecrawl-api').join('qdrant'), null], // protected name
  ['dispatcher', '192.0.2.23', 'sudo -n docker start firecrawl-api', null],     // free-form script
];
if (templatePlan('container_start:qdrant', { host: '192.0.2.23' }) || templatePlan('container_start:a;b', { host: '192.0.2.23' })
    || templatePlan('unit_start:x.service', { host: '192.0.2.60' })) throw new Error('templatePlan accepted a protected or bad target');
const json = JSON.stringify(cases.map(([agent, host, command, exp]) => ({ agent, host, command, exp })));
const host = '192.0.2.23';
const container = restartPlan({ host, template: 'container_restart:sample-web', restart_id: 'a'.repeat(64) }, {});
const unit = restartPlan({ host, template: 'unit_restart:sample-worker.service', restart_id: 'b'.repeat(32) }, {});
const stoppedContainer = tp('container_start:sample-web', host);
const inactiveUnit = tp('unit_start_inactive:sample-worker.service', host);
const restarts = JSON.stringify([
  [host, container.command, 'container_restart'],
  [host, unit.command, 'unit_restart'],
  ['192.0.2.60', container.command, null],
  ['203.0.113.23', unit.command, null],
  [host, container.command.replaceAll('sample-web', 'traefik'), null],
  [host, unit.command.replaceAll('sample-worker', 'hookshot'), null],
  [host, unit.command.replace('systemctl restart', 'systemctl stop'), null],
  [host, container.command.replace('docker restart ', 'docker restart --time 0 '), null],
  [host, container.command + '\necho PLAN_OK', null],
  [host, 'sudo -n systemctl restart sample-worker.service', null],
].map(([host, command, exp]) => ({ host, command, exp })));
const sql = fs.readFileSync(path.join(here, '..', 'sql', 'kuma_agent.sql'), 'utf8');
const a = sql.indexOf('-- Automatic repair: deterministic');
const b = sql.indexOf('END $$;', sql.indexOf('CREATE OR REPLACE FUNCTION kuma_auto_policy', a)) + 7;
process.stdout.write(`BEGIN;\nSET client_min_messages = warning;\n${sql.slice(a, b)}\n`
  + `INSERT INTO kuma_agent_settings VALUES ('auto_repair', 'on') ON CONFLICT (key) DO UPDATE SET value = 'on';\n`
  + `UPDATE kuma_agent_settings SET value = 'true' WHERE key IN ('auto_container_start', 'auto_unit_start');\n`
  + `SELECT i, c->>'exp' AS expected, kuma_auto_policy(c->>'agent', c->>'host', c->>'command') AS got,\n`
  + `  kuma_auto_policy(c->>'agent', c->>'host', c->>'command') IS NOT DISTINCT FROM c->>'exp' AS pass\n`
  + `FROM jsonb_array_elements($j$${json}$j$::jsonb) WITH ORDINALITY AS x(c, i);\n`
  + `UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_restart';\n`
  + `SELECT kuma_restart_policy('${host}', $c$${container.command}$c$) IS NULL AS pass;\n`
  + `UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_restart';\n`
  + `SELECT i, c->>'exp' AS expected, kuma_restart_policy(c->>'host', c->>'command') AS got,\n`
  + `  kuma_restart_policy(c->>'host', c->>'command') IS NOT DISTINCT FROM c->>'exp' AS pass\n`
  + `FROM jsonb_array_elements($j$${restarts}$j$::jsonb) WITH ORDINALITY AS x(c, i);\n`
  + `
DO $test$
DECLARE denied_id int; unit_denied_id int; unsupported_id int;
  plan text := $c$${container.command}$c$;
  stopped text := $c$${stoppedContainer}$c$;
  inactive text := $c$${inactiveUnit}$c$;
BEGIN
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_restart';
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_container_start';
  IF kuma_start_template('${host}', inactive) IS DISTINCT FROM 'unit_start'
    OR kuma_auto_policy('wazuh','${host}',inactive) IS NOT NULL THEN
    RAISE EXCEPTION 'Inactive unit start should require an explicit permission'; END IF;
  INSERT INTO kuma_command (agent, host, command, status, class) VALUES
    ('wazuh', '${host}', plan, 'denied', 'repair_plan') RETURNING id INTO denied_id;
  INSERT INTO kuma_command (agent, host, command, status, class) VALUES
    ('wazuh', '${host}', $c$${unit.command}$c$, 'denied', 'repair_plan') RETURNING id INTO unit_denied_id;
  INSERT INTO kuma_command (agent, host, command, status, class) VALUES
    ('wazuh', '${host}', 'sudo -n docker restart sample-web', 'blocked', 'investigation_rejected') RETURNING id INTO unsupported_id;
  IF NOT (kuma_command_review(jsonb_build_object('action','command_allow','id',denied_id))->>'ok')::boolean
    OR NOT (kuma_command_review(jsonb_build_object('action','command_allow','id',unit_denied_id))->>'ok')::boolean
    OR (kuma_command_review(jsonb_build_object('action','command_allow','id',unsupported_id))->>'ok')::boolean THEN
    RAISE EXCEPTION 'Unexpected allowlist admission'; END IF;
  IF NOT kuma_policy_allowed('wazuh','${host}',plan,'container_restart')
    OR kuma_policy_allowed('dispatcher','${host}',plan,'container_restart')
    OR kuma_policy_allowed('wazuh','192.0.2.24',plan,'container_restart') THEN
    RAISE EXCEPTION 'Unexpected allowlist scope'; END IF;
  IF kuma_auto_policy('wazuh','${host}',stopped) IS DISTINCT FROM 'container_start'
    OR kuma_auto_policy('wazuh','${host}',inactive) IS DISTINCT FROM 'unit_start'
    OR kuma_auto_policy('dispatcher','${host}',inactive) IS NOT NULL
    OR kuma_auto_policy('wazuh','192.0.2.24',stopped) IS NOT NULL
    OR kuma_auto_policy('wazuh','${host}',replace(stopped,'sample-web','other-web')) IS NOT NULL
    OR kuma_auto_policy('wazuh','${host}',inactive || E'\\necho extra') IS NOT NULL THEN
    RAISE EXCEPTION 'Unexpected stopped-workload permission'; END IF;
  IF jsonb_array_length(kuma_command_review('{"action":"command_review","agent":"wazuh"}')->'rows') < 2 THEN
    RAISE EXCEPTION 'Rejected commands missing from history'; END IF;
  PERFORM kuma_command_review(jsonb_build_object('action','command_unallow','id',denied_id));
  PERFORM kuma_command_review(jsonb_build_object('action','command_unallow','id',unit_denied_id));
  IF kuma_policy_allowed('wazuh','${host}',plan,'container_restart')
    OR kuma_auto_policy('wazuh','${host}',stopped) IS NOT NULL
    OR kuma_auto_policy('wazuh','${host}',inactive) IS NOT NULL THEN
    RAISE EXCEPTION 'Permission still active'; END IF;
END $test$;
ROLLBACK;
`);
