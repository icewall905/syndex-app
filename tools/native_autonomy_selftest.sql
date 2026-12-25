-- Automatic native repairs, kind enrollment, repair settlement, the re-check hold and monitoring proposals.
-- Loaded by tools/repair_templates_test.py --sql after the canonical plans (fixture.recurring_start).

-- Automatic repair policy: what switches a repair on, what makes it wait, the claim re-check and the limits.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  plan jsonb := current_setting('fixture.recurring_start')::jsonb;
  host text := plan->>'host';                                   -- enrolled for container_start:*
  template text := plan->>'template';                           -- container_start:sample-web
  claim text := repeat('ab', 32);
  submit jsonb := jsonb_build_object('action', 'native_repair_submit', 'host', host, 'template', template,
    'command', plan->>'command', 'preview_sha256', plan->>'preview_sha256', 'auto_claim_hash', claim, 'exec', 9001);
  gate jsonb := jsonb_build_object('action', 'native_repair_claim', 'host', host,
    'preview_sha256', plan->>'preview_sha256', 'claim_hash', claim);
  r jsonb; cid int; first int; n int;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.protected_hosts', '["192.0.2.99"]'),
    ('site.ssh.native_repair_targets', jsonb_build_object(
       host, jsonb_build_array('container_start:*', 'container_restart:sample-web'),
       '192.0.2.24', jsonb_build_array('container_start:other'),
       '192.0.2.99', jsonb_build_array('container_start:app'))::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_container_start';
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_restart';

  IF kuma_native_auto_policy(host, template) IS NOT NULL THEN RAISE EXCEPTION 'Switch off: the repair was automatic'; END IF;
  UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_container_start';
  IF kuma_native_auto_policy(host, template) IS DISTINCT FROM 'container_start' THEN
    RAISE EXCEPTION 'Kind enrollment (container_start:*) did not switch the repair on';
  END IF;
  IF kuma_native_auto_policy('192.0.2.99', 'container_start:app') IS NOT NULL              -- protected host
     OR kuma_native_auto_policy('192.0.2.25', template) IS NOT NULL                       -- not enrolled
     OR kuma_native_auto_policy('192.0.2.24', template) IS NOT NULL                       -- exact enrollment of another name
     OR kuma_native_auto_policy(host, 'container_restart:sample-web') IS NOT NULL         -- its switch is off
     OR kuma_native_auto_policy(host, 'unit_start_inactive:sample.service') IS NOT NULL   -- an inactive unit always waits
     OR kuma_native_auto_policy(host, 'cve_sysctl:kernel.io_uring_disabled=2') IS NOT NULL THEN
    RAISE EXCEPTION 'A protected, unenrolled or waiting repair was switched on';
  END IF;
  -- a protected host accepts an enrolled plan, which then waits for the operator even with a claim hash
  UPDATE lab_settings SET value = jsonb_build_array(host)::text WHERE key = 'site.ssh.protected_hosts';
  r := lab_action(tok, submit);
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto' OR (SELECT status FROM kuma_command WHERE id = (r->>'id')::int) <> 'pending' THEN
    RAISE EXCEPTION 'A protected host did not get a plan that waits: %', r;
  END IF;
  DELETE FROM kuma_repair_native WHERE command_id = (r->>'id')::int;
  DELETE FROM kuma_command WHERE id = (r->>'id')::int;
  UPDATE lab_settings SET value = '["192.0.2.99"]' WHERE key = 'site.ssh.protected_hosts';
  -- ssh.native_repair_default enrolls kinds on listed hosts, without the excluded names
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.native_repair_default',
    '{"hosts":["192.0.2.25","192.0.2.99"],"kinds":["container_start","unit_restart"],"exclude":["model-*","hub_app","job"]}');
  IF NOT lab_repair_enrolled('192.0.2.25', 'container_start:web') OR NOT lab_repair_enrolled('192.0.2.25', 'unit_restart:web.service')
     OR NOT lab_repair_enrolled('192.0.2.25', 'container_start:hubxapp')
     OR lab_repair_enrolled('192.0.2.26', 'container_start:web') OR lab_repair_enrolled('192.0.2.25', 'container_restart:web')
     OR lab_repair_enrolled('192.0.2.25', 'container_start:model-a') OR lab_repair_enrolled('192.0.2.25', 'container_start:hub_app')
     OR lab_repair_enrolled('192.0.2.25', 'unit_restart:job.service') OR lab_repair_enrolled('192.0.2.25', 'container_start:')
     OR lab_repair_enrolled('192.0.2.25', 'cve_sysctl:kernel.io_uring_disabled=2')
     OR kuma_native_auto_policy('192.0.2.25', 'container_start:web') IS DISTINCT FROM 'container_start'
     OR kuma_native_auto_policy('192.0.2.99', 'container_start:web') IS NOT NULL THEN
    RAISE EXCEPTION 'ssh.native_repair_default enrolls the wrong repairs';
  END IF;
  -- Settings > Protected hosts: the choice wins over the file, enrolls the host and only takes known hosts
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.agent_hosts', '["192.0.2.25","192.0.2.26","192.0.2.99"]'),
    ('site.ssh.root_hosts', '{"192.0.2.1":"router"}');
  r := lab_action(tok, '{"action":"host_protection"}');
  IF (SELECT string_agg(h->>'host' || ' ' || (h->>'repairs') || ' ' || (h->>'protected'), ', ') FROM jsonb_array_elements(r->'hosts') h)
     IS DISTINCT FROM '192.0.2.1 steps false, 192.0.2.25 automatic false, 192.0.2.26 none false, 192.0.2.99 approval true' THEN
    RAISE EXCEPTION 'The protected hosts list is wrong: %', r;
  END IF;
  PERFORM lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.25","protected":true,"by":"operator"}');
  PERFORM lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.26","protected":false,"by":"operator"}');
  PERFORM lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.99","protected":false,"by":"operator"}');
  IF lab_protected_hosts() IS DISTINCT FROM ARRAY['192.0.2.25'] OR kuma_native_auto_policy('192.0.2.25', 'container_start:web') IS NOT NULL
     OR kuma_native_auto_policy('192.0.2.26', 'container_start:web') IS DISTINCT FROM 'container_start'
     OR kuma_native_auto_policy('192.0.2.26', 'container_start:model-a') IS NOT NULL
     OR kuma_native_auto_policy('192.0.2.99', 'container_start:web') IS DISTINCT FROM 'container_start'
     OR lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.77","protected":false,"by":"operator"}')->>'ok' <> 'false'
     OR lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.26","protected":"no","by":"operator"}')->>'ok' <> 'false'
     OR lab_action(tok, '{"action":"host_protection_set","host":"192.0.2.26","protected":true}')->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'Protecting a host in Settings was applied wrongly';
  END IF;
  DELETE FROM lab_host_protection;
  DELETE FROM lab_settings WHERE key IN ('site.ssh.native_repair_default', 'site.ssh.agent_hosts', 'site.ssh.root_hosts');
  -- ssh.unprotected_names takes application names off the block, never system names or CVE mitigations
  IF NOT lab_repair_name_protected('Example-Redis') OR NOT lab_repair_name_protected('ssh.service') OR lab_repair_name_protected('web') THEN
    RAISE EXCEPTION 'The default protected names changed';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.unprotected_names', '["redis","ssh"]');
  IF lab_repair_name_protected('example-redis') OR NOT lab_repair_name_protected('postgres') OR NOT lab_repair_name_protected('ssh.service')
     OR kuma_cve_name_ok('cve_unit_mask:redis-server.service') THEN
    RAISE EXCEPTION 'ssh.unprotected_names was applied wrongly';
  END IF;
  DELETE FROM lab_settings WHERE key = 'site.ssh.unprotected_names';
  UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_restart';
  IF kuma_native_auto_policy(host, 'container_restart:sample-web') IS DISTINCT FROM 'container_restart' THEN
    RAISE EXCEPTION 'Automatic service restarts did not cover a container restart';
  END IF;
  UPDATE kuma_agent_settings SET value = 'block' WHERE key = 'approval_mode';
  IF kuma_native_auto_policy(host, template) IS NOT NULL THEN RAISE EXCEPTION 'Approval mode block still repairs automatically'; END IF;
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  INSERT INTO lab_cmdb_parked (entity, by, reason) VALUES ('server:' || host, 'test', 'test');
  IF kuma_native_auto_policy(host, template) IS NOT NULL THEN RAISE EXCEPTION 'A parked host repairs automatically'; END IF;
  DELETE FROM lab_cmdb_parked WHERE entity = 'server:' || host;

  -- a proposal without a claim hash (Assistant, Matrix) always waits
  r := lab_action(tok, submit - 'auto_claim_hash');
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto'
     OR (SELECT c.status || '|' || coalesce(n.claim_hash, '') || '|' || coalesce(n.approved_by, '')
         FROM kuma_command c JOIN kuma_repair_native n ON n.command_id = c.id WHERE c.id = (r->>'id')::int)
        IS DISTINCT FROM 'pending||' THEN
    RAISE EXCEPTION 'A proposal without a claim hash did not wait for the operator: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));

  -- the Dispatcher proposes the same repair: approved on the spot under the policy
  r := lab_action(tok, submit);
  cid := (r->>'id')::int;
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'auto' IS DISTINCT FROM 'container_start'
     OR r->>'status' IS DISTINCT FROM 'approved'
     OR (SELECT c.note || '|' || c.status || '|' || coalesce(n.claim_hash, '') || '|' || coalesce(n.approved_by, '')
                  || '|' || coalesce(c.exec_id::text, '')
         FROM kuma_command c JOIN kuma_repair_native n ON n.command_id = c.id WHERE c.id = cid)
        IS DISTINCT FROM 'auto: container_start (standard template)|approved|' || claim || '|Automatic repair policy|9001' THEN
    RAISE EXCEPTION 'The automatic repair was not approved under the policy: %', r;
  END IF;

  -- one open plan per host and template
  r := lab_action(tok, submit || jsonb_build_object('exec', 9002));
  IF r->>'ok' IS DISTINCT FROM 'false' OR r->>'duplicate' IS DISTINCT FROM 'true' OR (r->>'id')::int IS DISTINCT FROM cid THEN
    RAISE EXCEPTION 'A second plan for the same host and template was queued: %', r;
  END IF;

  -- the operator switches the policy off before the gate claims: the repair goes back to the operator and keeps
  -- counting as the automatic attempt of this host and template
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_container_start';
  r := lab_action(tok, gate || jsonb_build_object('id', cid));
  IF r->>'ok' IS DISTINCT FROM 'false'
     OR r->>'error' IS DISTINCT FROM 'Automatic repair permission removed before execution'
     OR (SELECT c.status || '|' || c.note || '|' || coalesce(n.claim_hash, '') || '|' || coalesce(n.approved_by, '')
         FROM kuma_command c JOIN kuma_repair_native n ON n.command_id = c.id WHERE c.id = cid)
        IS DISTINCT FROM 'pending|auto: container_start (permission removed before execution)||' THEN
    RAISE EXCEPTION 'A withdrawn policy did not return the repair to the operator: %', r;
  END IF;

  -- switched on again: the operator approves it by hand, the gate claims it, the run ends verified
  UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_container_start';
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_authorize', 'id', cid, 'by', 'operator', 'claim_hash', claim));
  r := lab_action(tok, gate || jsonb_build_object('id', cid));
  IF r->>'status' IS DISTINCT FROM 'running' THEN RAISE EXCEPTION 'The manually approved repair could not be claimed: %', r; END IF;
  r := lab_action(tok, gate || jsonb_build_object('id', cid, 'action', 'native_repair_finish', 'status', 'verified'));
  IF r->>'status' IS DISTINCT FROM 'verified'
     OR (SELECT note FROM kuma_command WHERE id = cid) IS DISTINCT FROM 'auto: container_start approved by operator verified' THEN
    RAISE EXCEPTION 'A repair that fell back to the operator lost its automatic marker: %', r;
  END IF;

  -- limits: one automatic attempt per host and template every 6 hours, for a container start every 24
  r := lab_action(tok, submit || jsonb_build_object('exec', 9002));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto'
     OR (SELECT c.status || '|' || coalesce(c.note, '') FROM kuma_command c WHERE c.id = (r->>'id')::int) IS DISTINCT FROM 'pending|'
     OR (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%') <> 1 THEN
    RAISE EXCEPTION 'The 6-hour limit did not stop a second automatic repair: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));

  UPDATE kuma_command SET requested_at = now() - interval '7 hours' WHERE id = cid;
  r := lab_action(tok, submit || jsonb_build_object('exec', 9002));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto' THEN
    RAISE EXCEPTION 'A container that stopped again within a day of its automatic start did not wait: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));
  UPDATE kuma_command SET requested_at = now() - interval '25 hours' WHERE id = cid;
  r := lab_action(tok, submit || jsonb_build_object('exec', 9003));
  cid := (r->>'id')::int;
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'auto' IS DISTINCT FROM 'container_start' THEN
    RAISE EXCEPTION 'A host and template without an automatic attempt for a day still waited: %', r;
  END IF;
  r := lab_action(tok, gate || jsonb_build_object('id', cid));
  IF r->>'status' IS DISTINCT FROM 'running' THEN RAISE EXCEPTION 'The automatic repair could not be claimed: %', r; END IF;
  r := lab_action(tok, gate || jsonb_build_object('id', cid, 'action', 'native_repair_finish', 'status', 'failed'));
  IF r->>'status' IS DISTINCT FROM 'failed'
     OR (SELECT note FROM kuma_command WHERE id = cid) IS DISTINCT FROM 'auto: container_start failed (standard template)' THEN
    RAISE EXCEPTION 'An automatic repair did not record its outcome: %', r;
  END IF;

  -- one automatic attempt per agent run
  UPDATE kuma_command SET requested_at = now() - interval '25 hours' WHERE id = cid;
  r := lab_action(tok, submit || jsonb_build_object('exec', 9003));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto' THEN
    RAISE EXCEPTION 'One agent run queued two automatic repairs: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));

  -- an exact enrollment of another name on another host still repairs under the switch
  r := lab_action(tok, submit || jsonb_build_object('host', '192.0.2.24', 'template', 'container_start:other',
    'command', replace(plan->>'command', 'sample-web', 'other'), 'exec', 9005,
    'preview_sha256', encode(sha256(convert_to('192.0.2.24' || E'\n' || 'container_start:other' || E'\n'
      || replace(plan->>'command', 'sample-web', 'other'), 'UTF8')), 'hex')));
  IF r->>'auto' IS DISTINCT FROM 'container_start' THEN RAISE EXCEPTION 'An exactly enrolled repair did not run under its switch: %', r; END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));

  -- six automatic repairs per hour
  FOR n IN 1..6 LOOP
    INSERT INTO kuma_command (host, command, class, status, note) VALUES ('192.0.2.2' || n, 'fixture', 'dangerous', 'auto', 'auto: fixture');
  END LOOP;
  r := lab_action(tok, submit || jsonb_build_object('exec', 9004));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r ? 'auto'
     OR (SELECT status FROM kuma_command WHERE id = (r->>'id')::int) IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'The hourly limit did not stop a seventh automatic repair: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'native_repair_cancel', 'id', r->>'id'));
END $test$;
ROLLBACK;

-- Kind enrollment: "<kind>:*" covers every template of the four workload kinds, nothing else.
BEGIN;
DO $test$
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.protected_hosts', '[]'),
    ('site.ssh.native_repair_targets', '{"192.0.2.23": ["container_start:*", "unit_restart:app.service", "container_restart:web"],
                                        "192.0.2.24": ["container_start:other"]}')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF NOT lab_repair_enrolled('192.0.2.23', 'container_start:anything') OR NOT lab_repair_enrolled('192.0.2.23', 'container_restart:web')
     OR NOT lab_repair_enrolled('192.0.2.23', 'unit_restart:app.service') OR NOT lab_repair_enrolled('192.0.2.24', 'container_start:other')
     OR lab_repair_enrolled('192.0.2.23', 'unit_start:x.service') OR lab_repair_enrolled('192.0.2.23', 'container_restart:other')
     OR lab_repair_enrolled('192.0.2.24', 'container_start:web') OR lab_repair_enrolled('192.0.2.25', 'container_start:other')
     OR lab_repair_enrolled('192.0.2.23', 'cve_module_block:sctp') THEN
    RAISE EXCEPTION 'Kind enrollment is not limited to "<kind>:*" for the four workload kinds';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.cve_mitigation_hosts', '{"192.0.2.23": ["cve_module_block", "cve_sysctl"]}');
  IF NOT lab_repair_enrolled('192.0.2.23', 'cve_module_block:sctp')
     OR NOT lab_repair_enrolled('192.0.2.23', 'cve_sysctl:kernel.io_uring_disabled=2')
     OR lab_repair_enrolled('192.0.2.23', 'cve_pkg_remove:cifs-utils') OR lab_repair_enrolled('192.0.2.24', 'cve_module_block:sctp')
     OR lab_repair_enrolled('192.0.2.23', 'cve_sysctl:*') THEN
    RAISE EXCEPTION 'CVE kind enrollment changed';
  END IF;
  -- a malformed table (a string where a list is expected) enrolls nothing instead of failing
  UPDATE lab_settings SET value = '{"192.0.2.23": "container_start:*"}' WHERE key = 'site.ssh.native_repair_targets';
  IF lab_repair_enrolled('192.0.2.23', 'container_start:web') THEN RAISE EXCEPTION 'A malformed enrollment was accepted'; END IF;
END $test$;
ROLLBACK;

-- Repairs that ended without an answer. A run the hub no longer reports on is closed by the settle sweep and no
-- longer blocks the host; a CVE mitigation then gets read-only checks, and the change being in place makes it verified.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  plan jsonb := current_setting('fixture.recurring_start')::jsonb;
  host text := plan->>'host';
  other text := replace(plan->>'command', 'sample-web', 'other');   -- a second container of the same host
  submit jsonb := jsonb_build_object('action', 'native_repair_submit', 'host', host, 'template', 'container_start:other',
    'command', other, 'preview_sha256',
    encode(sha256(convert_to(host || E'\n' || 'container_start:other' || E'\n' || other, 'UTF8')), 'hex'));
  approve jsonb := jsonb_build_object('action', 'native_repair_authorize', 'by', 'operator', 'claim_hash', repeat('ab', 32));
  claim jsonb := '{"action":"native_repair_verify_claim"}';
  sysctl text := 'cve_sysctl:kernel.io_uring_disabled=2';
  orphan int; unenrolled int; third int; fresh int; workload int; unstarted int; waiting int; unreachable int; r jsonb; n int;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.native_repair_targets', jsonb_build_object(host, jsonb_build_array(plan->>'template', 'container_start:other'))::text),
    ('site.ssh.cve_mitigation_hosts', jsonb_build_object(host, jsonb_build_array('cve_sysctl'))::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';

  -- three repairs the hub stopped reporting on, and an approval it never started executing
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, claimed_at, note)
    VALUES ('repair-native', sysctl, host, 'fixture', 'repair_native', 'fixture', 'running',
            now() - interval '6 minutes', now() - interval '6 minutes', 'Native repair') RETURNING id INTO orphan;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash, approved_by)
    VALUES (orphan, sysctl, '', repeat('a', 64), repeat('cd', 32), 'test');
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, claimed_at, note)
    VALUES ('repair-native', 'cve_module_block:cifs', host, 'fixture', 'repair_native', 'fixture', 'running',
            now() - interval '6 minutes', now() - interval '6 minutes', 'Native repair') RETURNING id INTO unenrolled;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash)   -- kind not enrolled here
    VALUES (unenrolled, 'cve_module_block:cifs', '', repeat('a', 64), repeat('cd', 32));
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, claimed_at, note)
    VALUES ('repair-native', 'cve_sysctl:kernel.unprivileged_bpf_disabled=1', host, 'fixture', 'repair_native', 'fixture',
            'running', now() - interval '6 minutes', now() - interval '6 minutes', 'Native repair') RETURNING id INTO third;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash)
    VALUES (third, 'cve_sysctl:kernel.unprivileged_bpf_disabled=1', '', repeat('a', 64), repeat('cd', 32));
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, note)
    VALUES ('repair-native', plan->>'template', host, 'fixture', 'repair_native', 'fixture', 'approved',
            now() - interval '6 minutes', 'auto: container_start (standard template)') RETURNING id INTO unstarted;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash)
    VALUES (unstarted, plan->>'template', '', repeat('a', 64), repeat('ef', 32));

  -- while the orphan is "running" no other repair of the host can be approved
  r := lab_action(tok, submit);
  IF r->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'A second repair of the host was not queued: %', r; END IF;
  waiting := (r->>'id')::int;
  r := lab_action(tok, approve || jsonb_build_object('id', waiting));
  IF r->>'ok' IS DISTINCT FROM 'false' OR r->>'error' IS DISTINCT FROM 'A native repair is already in progress on this host' THEN
    RAISE EXCEPTION 'A repair ran next to a run the hub no longer reports on: %', r;
  END IF;

  IF lab_action(tok, '{"action":"native_repair_settle"}')->>'settled' IS DISTINCT FROM '4' THEN
    RAISE EXCEPTION 'The settle sweep did not close the abandoned repairs';
  END IF;
  IF (SELECT c.status || '|' || c.note FROM kuma_command c WHERE c.id = orphan)
       NOT LIKE 'indeterminate|Native repair indeterminate: no result was recorded%'
     OR (SELECT c.status || '|' || c.note FROM kuma_command c WHERE c.id = unstarted)
       NOT LIKE 'failed|auto: container_start (standard template) never completed%'
     OR NOT EXISTS (SELECT FROM kuma_repair_native WHERE command_id = orphan AND claim_hash IS NULL AND finished_at IS NOT NULL)
     OR (SELECT status FROM kuma_command WHERE id = waiting) IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'The settle sweep did not record the abandoned repairs: %', r;
  END IF;
  IF lab_action(tok, '{"action":"native_repair_settle"}')->>'settled' IS DISTINCT FROM '0' THEN
    RAISE EXCEPTION 'The settle sweep repeated its work';
  END IF;
  r := lab_action(tok, approve || jsonb_build_object('id', waiting));
  IF r->>'status' IS DISTINCT FROM 'approved' THEN RAISE EXCEPTION 'The host stayed blocked after the sweep: %', r; END IF;

  -- a run still inside its window is left alone
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, claimed_at, note)
    VALUES ('repair-native', sysctl, host, 'fixture', 'repair_native', 'fixture', 'running',
            now() - interval '3 minutes', now() - interval '2 minutes', 'Native repair') RETURNING id INTO fresh;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash)
    VALUES (fresh, sysctl, '', repeat('a', 64), repeat('cd', 32));
  PERFORM lab_action(tok, '{"action":"native_repair_settle"}');
  IF (SELECT status FROM kuma_command WHERE id = fresh) IS DISTINCT FROM 'running' THEN
    RAISE EXCEPTION 'A repair inside its run window was settled';
  END IF;

  -- the first read-only check is due two minutes after the run ended
  IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'A read-only check was claimed too early'; END IF;
  UPDATE kuma_repair_native SET finished_at = now() - interval '3 minutes' WHERE command_id IN (orphan, unenrolled);
  r := lab_action(tok, claim);
  IF r->>'id' IS DISTINCT FROM orphan::text OR r->>'host' IS DISTINCT FROM host OR r->>'template' IS DISTINCT FROM sysctl
     OR (SELECT settle_checks FROM kuma_repair_native WHERE command_id = orphan) <> 1 THEN
    RAISE EXCEPTION 'The read-only check was not claimed for the enrolled mitigation: %', r;
  END IF;
  IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'A mitigation without enrollment was claimed, or a second check ran early'; END IF;
  IF lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', orphan, 'result', 'later'))->>'ok' IS DISTINCT FROM 'false'
     OR lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', waiting, 'result', 'mitigated'))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'An unknown result or a repair that ran was accepted';
  END IF;
  r := lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', orphan, 'result', 'unknown'));
  IF r->>'status' IS DISTINCT FROM 'indeterminate'
     OR (SELECT note FROM kuma_command WHERE id = orphan) IS DISTINCT FROM
        'Native repair indeterminate: check 1 of 3 could not reach the host; checking again' THEN
    RAISE EXCEPTION 'An unreachable host did not leave the repair with the operator: %', r;
  END IF;

  -- the next check is due ten minutes after the previous one, however long ago the run ended
  IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'The second check ran before its time'; END IF;
  UPDATE kuma_repair_native SET finished_at = now() - interval '2 days' WHERE command_id = orphan;
  IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'An old run used its checks one after the other'; END IF;
  UPDATE kuma_repair_native SET settle_at = now() - interval '11 minutes' WHERE command_id = orphan;
  IF lab_action(tok, claim)->>'id' IS DISTINCT FROM orphan::text THEN RAISE EXCEPTION 'The second check was not claimed'; END IF;
  r := lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', orphan, 'result', 'mitigated'));
  IF r->>'status' IS DISTINCT FROM 'verified' OR r->>'checks' IS DISTINCT FROM '2'
     OR (SELECT note FROM kuma_command WHERE id = orphan)
        IS DISTINCT FROM 'Native repair verified by a read-only check after the run ended without an answer' THEN
    RAISE EXCEPTION 'A mitigation found in place was not verified: %', r;
  END IF;
  IF lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', orphan, 'result', 'absent'))->>'ok' IS DISTINCT FROM 'false'
     OR (SELECT status FROM kuma_command WHERE id = orphan) IS DISTINCT FROM 'verified' THEN
    RAISE EXCEPTION 'A settled repair was written again';
  END IF;

  -- three checks without the change in place end the matter: it stays with the operator
  FOR n IN 1..3 LOOP
    IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'Read-only check % ran before its time', n; END IF;
    UPDATE kuma_repair_native SET finished_at = now() - interval '2 days',
      settle_at = CASE WHEN n > 1 THEN now() - interval '11 minutes' ELSE NULL END WHERE command_id = third;
    IF lab_action(tok, claim)->>'id' IS DISTINCT FROM third::text THEN RAISE EXCEPTION 'Read-only check % was not claimed', n; END IF;
    r := lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', third, 'result', 'absent'));
    IF r->>'status' IS DISTINCT FROM 'indeterminate' OR r->>'checks' IS DISTINCT FROM n::text
       OR (SELECT note FROM kuma_command WHERE id = third) IS DISTINCT FROM ('Native repair indeterminate: '
            || CASE WHEN n < 3 THEN 'check ' || n || ' of 3 did not find the change in place; checking again'
                    ELSE '3 read-only checks did not find the change in place' END) THEN
      RAISE EXCEPTION 'Check % was not recorded: %', n, r;
    END IF;
  END LOOP;
  IF lab_action(tok, claim) ? 'id'
     OR (SELECT c.status || '|' || c.note FROM kuma_command c WHERE c.id = third)
        IS DISTINCT FROM 'indeterminate|Native repair indeterminate: 3 read-only checks did not find the change in place' THEN
    RAISE EXCEPTION 'A mitigation that is not in place was not left with the operator after three checks';
  END IF;

  -- checks that could not reach the host say so
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, note)
    VALUES ('repair-native', sysctl, host, 'fixture', 'repair_native', 'fixture', 'indeterminate', 'Native repair indeterminate')
    RETURNING id INTO unreachable;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, finished_at, settle_checks, settle_at)
    VALUES (unreachable, sysctl, '', repeat('a', 64), now() - interval '2 days', 2, now() - interval '11 minutes');
  IF lab_action(tok, claim)->>'id' IS DISTINCT FROM unreachable::text THEN RAISE EXCEPTION 'The third check was not claimed'; END IF;
  r := lab_action(tok, jsonb_build_object('action', 'native_repair_verify', 'id', unreachable, 'result', 'unknown'));
  IF r->>'status' IS DISTINCT FROM 'indeterminate'
     OR (SELECT c.status || '|' || c.note FROM kuma_command c WHERE c.id = unreachable)
        IS DISTINCT FROM 'indeterminate|Native repair indeterminate: 3 read-only checks could not reach the host'
     OR lab_action(tok, claim) ? 'id' THEN
    RAISE EXCEPTION 'Checks that could not reach the host were reported as a change that is not in place: %', r;
  END IF;

  -- a workload repair that ended without an answer never gets a read-only check
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, note)
    VALUES ('repair-native', plan->>'template', host, 'fixture', 'repair_native', 'fixture', 'indeterminate',
            'Native repair indeterminate') RETURNING id INTO workload;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, finished_at)
    VALUES (workload, plan->>'template', '', repeat('a', 64), now() - interval '3 minutes');
  IF lab_action(tok, claim) ? 'id' THEN RAISE EXCEPTION 'A workload repair was claimed for a read-only check'; END IF;
END $test$;
ROLLBACK;

-- A report the Dispatcher expects to clear on its own is held: the operator hears about it only when the check is
-- still down at the re-check (which escalates), or not at all when it recovered.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  ci text := 'service:192.0.2.23:sample-web';
  check_key text := ci || '#web';
  critical_key text := ci || '#critical-web';
  verdict jsonb := '{"summary":"The reverse proxy reloaded; the check should answer again.", "fix_status":"needs_human",
    "expect_recovery":true, "root_cause":"The reverse proxy dropped its workers.",
    "checks":["The proxy error log shows a reload"], "recommendations":["Look at the proxy if the check is still down"],
    "needs_action":[{"text":"Look at the reverse proxy if the check is still down at the re-check."}]}';
  incident bigint; did int; eid bigint; run jsonb; r jsonb; d lab_dispatch; variant text; rep jsonb; state jsonb;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native'), ('dispatcher_recheck_minutes', '25')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES
    (check_key, ci, 'web', 'http', '{"url":"http://192.0.2.23:8080/status"}', 'first'),
    (critical_key, ci, 'critical-web', 'http', '{"url":"http://192.0.2.23:8080/critical","critical":true}', 'first');

  -- the held report
  INSERT INTO lab_health_state (check_id, status, checked_at, observed_at) VALUES (check_key, 'down', now(), now());
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_key, 'web', 'http', 'down', 'down') RETURNING id INTO incident;
  INSERT INTO lab_dispatch (source_slug, ref, instructions) VALUES ('health', incident::text, 'Auto: fixture') RETURNING id INTO did;
  eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
  run := jsonb_build_object('slug', 'dispatcher', 'id', eid);
  PERFORM lab_action(tok, run || '{"action":"native_dispatch_context"}');
  r := lab_action(tok, run || jsonb_build_object('action', 'native_dispatch_finish', 'report', verdict));
  SELECT * INTO d FROM lab_dispatch WHERE id = did;
  state := lab_dispatch_state('health', incident::text);
  IF r->>'watching' IS DISTINCT FROM 'true' OR r->>'status' IS DISTINCT FROM 'success' OR d.status <> 'done'
     OR d.report->>'fix_status' <> 'watching' OR d.report ? 'needs_action' OR d.report ? 'expect_recovery'
     OR d.report#>>'{held,fix_status}' <> 'needs_human' OR jsonb_array_length(d.report#>'{held,needs_action}') <> 1
     OR (d.report#>>'{held,at}')::timestamptz NOT BETWEEN d.finished_at + interval '25 minutes'
                                                  AND d.finished_at + interval '25 minutes' + interval '5 seconds'
     OR state->>'fix_status' <> 'watching'
     OR (state->'needs_action' IS NOT NULL AND state->'needs_action' NOT IN ('null'::jsonb, '[]'::jsonb))
     OR state->>'recheck_at' IS DISTINCT FROM d.report#>>'{held,at}'
     OR NOT EXISTS (SELECT FROM lab_activity WHERE slug = 'dispatcher' AND exec_id = eid AND status = 'success'
                    AND output LIKE 'The Dispatcher expects this check to recover on its own%') THEN
    RAISE EXCEPTION 'A report with expected recovery was not held: % / %', r, d.report;
  END IF;

  -- before the re-check time nothing is published
  IF lab_dispatch_recheck() < 1 OR (SELECT report->>'fix_status' FROM lab_dispatch WHERE id = did) <> 'watching'
     OR (SELECT escalated_at IS NOT NULL FROM lab_health_incident WHERE id = incident) THEN
    RAISE EXCEPTION 'The held report was settled before its re-check time';
  END IF;
  -- still failing at the re-check time (the scheduled sweep): published, and the incident escalates
  UPDATE lab_dispatch SET report = jsonb_set(report, '{held,at}', to_jsonb((now() - interval '1 minute')::text)) WHERE id = did;
  PERFORM lab_fix_sweep();
  SELECT * INTO d FROM lab_dispatch WHERE id = did;
  IF d.report->>'fix_status' <> 'needs_human' OR d.report ? 'held' OR jsonb_array_length(d.report->'needs_action') <> 1
     OR d.report->>'recheck' IS NULL OR d.status <> 'done'
     OR (SELECT escalated_at IS NULL FROM lab_health_incident WHERE id = incident) THEN
    RAISE EXCEPTION 'A failure that did not recover was not handed back and escalated: %', d.report;
  END IF;
  IF lab_dispatch_state('health', incident::text)->>'recheck_at' IS NOT NULL THEN RAISE EXCEPTION 'The Inbox still shows a re-check'; END IF;

  -- recovered on its own before the re-check: the run ends as not_needed and nothing reaches the operator
  UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered' WHERE id = incident;
  UPDATE lab_health_state SET status = 'down', observed_at = now(), checked_at = now() WHERE check_id = check_key;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_key, 'web', 'http', 'down', 'down') RETURNING id INTO incident;
  INSERT INTO lab_dispatch (source_slug, ref, instructions) VALUES ('health', incident::text, 'Auto: fixture') RETURNING id INTO did;
  eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
  PERFORM lab_action(tok, jsonb_build_object('slug', 'dispatcher', 'id', eid, 'action', 'native_dispatch_context'));
  PERFORM lab_action(tok, jsonb_build_object('slug', 'dispatcher', 'id', eid, 'action', 'native_dispatch_finish', 'report', verdict));
  UPDATE lab_health_state SET status = 'up', observed_at = clock_timestamp(), checked_at = clock_timestamp(), fails = 0
    WHERE check_id = check_key;
  PERFORM lab_dispatch_recheck();
  SELECT * INTO d FROM lab_dispatch WHERE id = did;
  IF d.report->>'fix_status' <> 'not_needed' OR d.report->>'recovery' <> 'recovered' OR d.report ? 'held'
     OR d.report->'needs_action' IS DISTINCT FROM '[]'::jsonb
     OR (SELECT ack_note FROM lab_health_incident WHERE id = incident) IS DISTINCT FROM 'verified by dispatcher #' || did THEN
    RAISE EXCEPTION 'A recovered check was still handed to the operator: %', d.report;
  END IF;
  UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered' WHERE id = incident;

  -- ninety minutes without a fresh sample also end the wait
  UPDATE lab_health_state SET status = 'down', observed_at = now(), checked_at = now() WHERE check_id = check_key;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_key, 'web', 'http', 'down', 'down') RETURNING id INTO incident;
  INSERT INTO lab_dispatch (source_slug, ref, instructions) VALUES ('health', incident::text, 'Auto: fixture') RETURNING id INTO did;
  eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
  PERFORM lab_action(tok, jsonb_build_object('slug', 'dispatcher', 'id', eid, 'action', 'native_dispatch_context'));
  PERFORM lab_action(tok, jsonb_build_object('slug', 'dispatcher', 'id', eid, 'action', 'native_dispatch_finish', 'report', verdict));
  UPDATE lab_dispatch SET finished_at = now() - interval '91 minutes' WHERE id = did;
  PERFORM lab_dispatch_recheck();
  IF (SELECT report->>'fix_status' FROM lab_dispatch WHERE id = did) <> 'needs_human' THEN
    RAISE EXCEPTION 'Ninety minutes without a verdict did not publish the held report';
  END IF;
  UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered' WHERE id = incident;

  -- everything that must reach the operator at once
  FOREACH variant IN ARRAY ARRAY['no_expect', 'critical', 'manual', 'draft', 'up', 'off', 'escalated'] LOOP
    rep := verdict;
    IF variant = 'no_expect' THEN rep := rep - 'expect_recovery'; END IF;
    IF variant = 'draft' THEN
      rep := rep || jsonb_build_object('repair_draft', jsonb_build_object('host', '192.0.2.23', 'template', 'unit_restart:x.service'));
    END IF;
    UPDATE lab_health_state SET status = 'down', observed_at = clock_timestamp(), checked_at = clock_timestamp() WHERE check_id = check_key;
    INSERT INTO lab_health_state (check_id, status, checked_at, observed_at) VALUES (critical_key, 'down', now(), now())
      ON CONFLICT (check_id) DO UPDATE SET status = 'down', observed_at = EXCLUDED.observed_at, checked_at = EXCLUDED.checked_at;
    IF variant = 'up' THEN UPDATE lab_health_state SET status = 'up' WHERE check_id = check_key; END IF;
    INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail, escalated_at)
      VALUES (ci, CASE WHEN variant = 'critical' THEN critical_key ELSE check_key END, 'web', 'http', 'down', 'down',
              CASE WHEN variant = 'escalated' THEN now() END) RETURNING id INTO incident;
    INSERT INTO lab_dispatch (source_slug, ref, instructions)
      VALUES ('health', incident::text, CASE WHEN variant = 'manual' THEN 'Operator asked for this' ELSE 'Auto: fixture' END)
      RETURNING id INTO did;
    UPDATE lab_settings SET value = CASE WHEN variant = 'off' THEN '0' ELSE '25' END WHERE key = 'dispatcher_recheck_minutes';
    eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
    run := jsonb_build_object('slug', 'dispatcher', 'id', eid);
    IF eid IS NULL OR (SELECT exec_id FROM lab_dispatch WHERE id = did) IS DISTINCT FROM eid THEN
      RAISE EXCEPTION 'Variant % was not claimed', variant;
    END IF;
    PERFORM lab_action(tok, run || '{"action":"native_dispatch_context"}');
    r := lab_action(tok, run || jsonb_build_object('action', 'native_dispatch_finish', 'report', rep));
    SELECT * INTO d FROM lab_dispatch WHERE id = did;
    IF r ? 'watching' OR r->>'ok' IS DISTINCT FROM 'true' OR d.status <> 'done' OR d.report ? 'held' THEN
      RAISE EXCEPTION 'Variant % was held instead of reaching the operator: %', variant, r;
    END IF;
    IF variant <> 'up' AND (d.report->>'fix_status' <> 'needs_human' OR jsonb_array_length(d.report->'needs_action') <> 1) THEN
      RAISE EXCEPTION 'Variant % lost its handback: %', variant, d.report;
    END IF;
    UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered' WHERE id = incident;
  END LOOP;
END $test$;
ROLLBACK;

-- Monitoring proposals of an ordinary health investigation: each waits for the operator, is derived again when it
-- is applied, and a changed check or a newer investigation makes it stale.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  ci text := 'service:192.0.2.23:sample-web';
  check_key text := ci || '#web';
  inv_key text := 'server:192.0.2.23#inventory';
  url text := 'http://192.0.2.23:8080/status';
  incident bigint; inv_incident bigint; storm bigint; did int; inv_did int; eid bigint; run jsonb; r jsonb; options jsonb;
  fixes jsonb := jsonb_build_array(
    jsonb_build_object('check_id', check_key, 'action', 'path', 'value', '/healthz', 'reason', 'The service answers its health probe on /healthz since the upgrade.'),
    jsonb_build_object('check_id', check_key, 'action', 'drop_keyword', 'reason', 'The page no longer contains the word; a 200 is the passing condition.'),
    jsonb_build_object('check_id', check_key, 'action', 'replace_keyword', 'value', 'Ready now', 'reason', 'The page says Ready now since the upgrade.'),
    jsonb_build_object('check_id', check_key, 'action', 'park', 'reason', 'The workload was switched off on purpose.'),
    jsonb_build_object('check_id', check_key, 'action', 'container', 'value', 'other', 'reason', 'Not a container check.'),
    jsonb_build_object('check_id', check_key, 'action', 'path', 'value', '/health z', 'reason', 'Not a path.'),
    jsonb_build_object('check_id', check_key, 'action', 'path', 'value', '/healthz', 'reason', ''),
    jsonb_build_object('check_id', inv_key, 'action', 'except', 'host', '192.0.2.24', 'value', 'demo.service',
                       'reason', 'The unit is the demonstration of a failing service.'));
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO lab_cmdb_entity (entity, details) VALUES (ci, '{"name":"sample-web"}');
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES
    (check_key, ci, 'web', 'http', jsonb_build_object('url', url, 'keyword', 'ready', 'note', 'the service answers'), 'first'),
    (inv_key, 'server:192.0.2.23', 'inventory', 'inventory', '{"note":"failed units and errored containers"}', 'first');
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_key, 'web', 'http', 'down', 'down') RETURNING id INTO incident;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES ('server:192.0.2.23', inv_key, 'inventory', 'inventory', 'down', 'down') RETURNING id INTO inv_incident;
  INSERT INTO lab_dispatch (source_slug, ref, instructions) VALUES ('health', incident::text, 'Auto: fixture') RETURNING id INTO did;
  INSERT INTO lab_dispatch (source_slug, ref, instructions) VALUES ('health', inv_incident::text, 'Auto: fixture') RETURNING id INTO inv_did;

  FOREACH did IN ARRAY ARRAY[did, inv_did] LOOP
    eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
    run := jsonb_build_object('slug', 'dispatcher', 'id', eid);
    IF (SELECT exec_id FROM lab_dispatch WHERE id = did) IS DISTINCT FROM eid THEN RAISE EXCEPTION 'Investigation % was not claimed', did; END IF;
    PERFORM lab_action(tok, run || '{"action":"native_dispatch_context"}');
    r := lab_action(tok, run || jsonb_build_object('action', 'native_dispatch_finish', 'report', jsonb_build_object(
      'summary', 'The health endpoint moved.', 'fix_status', 'needs_human',
      'needs_action', jsonb_build_array(jsonb_build_object('text', 'Correct the check.')), 'monitoring_fixes', fixes)));
    IF r->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Report with monitoring proposals was refused: %', r; END IF;
    IF did = inv_did THEN did := inv_did - 1; END IF;   -- the loop leaves the web investigation in did
  END LOOP;

  options := lab_dispatch_state('health', incident::text)->'monitoring';
  IF jsonb_typeof(options) <> 'array' OR jsonb_array_length(options) <> 4
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(options) o WHERE o->>'action' = 'replace_keyword' AND o->>'from' = 'text ready' AND o->>'to' = 'text Ready now')
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(options) o WHERE o->>'action' = 'path' AND o->>'to' = 'http://192.0.2.23:8080/healthz'
                    AND o->>'from' = url AND o->>'evidence' = 'The service answers its health probe on /healthz since the upgrade.')
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(options) o WHERE o->>'action' = 'drop_keyword' AND o->>'to' = url AND o->'drop_keyword' = 'true'::jsonb)
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(options) o WHERE o->>'action' = 'park' AND o->>'to' = 'park:' || ci AND o->>'entity' = ci)
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(lab_dispatch_state('health', inv_incident::text)->'monitoring') o
                    WHERE o->>'action' = 'except' AND o->>'to' = 'except:192.0.2.24:demo.service') THEN
    RAISE EXCEPTION 'Monitoring proposals were not offered to the operator: %', options;
  END IF;

  -- only the exact proposal that was shown can be applied
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'check_id', check_key,
    'expected_change', 'http://192.0.2.23:8080/elsewhere', 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'false' OR r->>'error' IS DISTINCT FROM 'This monitoring proposal is stale. Refresh and investigate again.' THEN
    RAISE EXCEPTION 'A different change than the one shown was applied: %', r;
  END IF;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'check_id', check_key,
    'expected_change', 'text Ready now', 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT spec->>'keyword' IS DISTINCT FROM 'Ready now' OR spec->>'url' IS DISTINCT FROM url FROM lab_health_check WHERE id = check_key) THEN
    RAISE EXCEPTION 'Replacing the keyword did not edit the check: %', r;
  END IF;
  -- the investigation of a group can name the check of an incident the group carries
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES ('server:192.0.2.23', 'server:192.0.2.23#storm', 'storm', 'storm', 'down', 'down') RETURNING id INTO storm;
  UPDATE lab_health_incident SET suppressed_by = storm WHERE id = incident;
  IF (SELECT array_agg(o->>'check_id' || ' ' || (o->>'action') ORDER BY o->>'action') FROM jsonb_array_elements(
        lab_dispatch_monitoring_options(jsonb_populate_record(NULL::lab_dispatch, jsonb_build_object('id', 0, 'source_slug', 'health',
          'ref', storm::text, 'status', 'done', 'context', '{}'::jsonb, 'report', jsonb_build_object('monitoring_fixes', fixes))))) o)
     IS DISTINCT FROM ARRAY[check_key || ' drop_keyword', check_key || ' park', check_key || ' path'] THEN
    RAISE EXCEPTION 'A grouped incident did not offer the fixes for the check it carries';
  END IF;
  UPDATE lab_health_incident SET suppressed_by = NULL WHERE id = incident;
  DELETE FROM lab_health_incident WHERE id = storm;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'check_id', check_key,
    'expected_change', url, 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT spec->>'keyword' IS NOT NULL OR spec->'expect_status' IS DISTINCT FROM '[200]'::jsonb
         FROM lab_health_check WHERE id = check_key)
     OR NOT EXISTS (SELECT FROM lab_health_edited WHERE id = check_key AND actor = 'operator') THEN
    RAISE EXCEPTION 'Dropping the keyword did not edit the check: %', r;
  END IF;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'check_id', check_key,
    'expected_change', 'http://192.0.2.23:8080/healthz', 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT spec->>'url' FROM lab_health_check WHERE id = check_key) IS DISTINCT FROM 'http://192.0.2.23:8080/healthz'
     OR (SELECT hash FROM lab_health_check WHERE id = check_key) = 'first'
     OR lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'check_id', check_key,
        'expected_change', 'http://192.0.2.23:8080/healthz'))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Moving the check did not edit it once: %', r;
  END IF;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'expected_change', 'park:' || ci, 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'true' OR NOT lab_cmdb_is_parked(ci)
     OR lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', did, 'expected_change', 'park:' || ci))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Parking the item did not park it once: %', r;
  END IF;

  -- a newer investigation of the same incident makes the proposal stale
  INSERT INTO lab_dispatch (source_slug, ref, status, report) VALUES ('health', inv_incident::text, 'done', '{"summary":"newer","fix_status":"needs_human"}');
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', inv_did, 'check_id', inv_key,
    'expected_change', 'except:192.0.2.24:demo.service', 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'false' OR lab_inventory_excepted('192.0.2.24', 'demo.service') THEN
    RAISE EXCEPTION 'A proposal older than a newer investigation was applied: %', r;
  END IF;
  DELETE FROM lab_dispatch WHERE source_slug = 'health' AND ref = inv_incident::text AND status = 'done' AND id > inv_did;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_monitoring_apply', 'id', inv_did, 'check_id', inv_key,
    'expected_change', 'except:192.0.2.24:demo.service', 'by', 'operator'));
  IF r->>'ok' IS DISTINCT FROM 'true' OR NOT lab_inventory_excepted('192.0.2.24', 'demo.service')
     OR NOT lab_inventory_excepted('192.0.2.24', 'demo')
     OR lab_inventory_excepted('192.0.2.25', 'demo.service')
     OR (SELECT spec->'except' FROM lab_health_check WHERE id = inv_key) IS DISTINCT FROM
        '[{"host":"192.0.2.24","name":"demo","reason":"The unit is the demonstration of a failing service."}]'::jsonb
     OR jsonb_array_length(lab_dispatch_state('health', inv_incident::text)->'monitoring') <> 0 THEN
    RAISE EXCEPTION 'Adding the expected failure did not edit the check: %', r;
  END IF;
END $test$;
ROLLBACK;

-- Inbox "Handled automatically": an automatic native repair shows as running until the Dispatcher run that proposed
-- it has judged the recovery, then as ok, warn (ran, check not restored; or stopped at its precondition) or bad.
BEGIN;
DO $test$
DECLARE
  plan jsonb := current_setting('fixture.recurring_start')::jsonb;
  host text := plan->>'host';
  policy text := 'auto: container_start (standard template)';
  verified text := 'auto: container_start verified (standard template)';
  r int[]; d int[]; states jsonb; rows jsonb; row jsonb;
BEGIN
  WITH added AS (
    INSERT INTO lab_dispatch (source_slug, ref, exec_id, status, report) VALUES
      ('health', '4', 9101, 'running', '{}'),
      ('health', '5', 9102, 'done', '{"summary":"The repair completed, but independent recovery could not be verified.", "fix_status":"needs_human", "repair_status":"verified"}'),
      ('health', '6', 9103, 'done', '{"summary":"The repair completed and the independent health check passed.", "fix_status":"fixed", "repair_status":"verified"}')
    RETURNING id) SELECT array_agg(id ORDER BY id) FROM added INTO d;
  WITH added AS (
    INSERT INTO kuma_command (exec_id, host, command, class, status, note) VALUES
      (9101, host, 'fixture', 'repair_native', 'running', policy),                        -- still executing
      (9102, host, 'fixture', 'repair_native', 'verified', verified),                     -- ran, check not restored
      (9103, host, 'fixture', 'repair_native', 'verified', verified),                     -- ran, check recovered
      (NULL, host, 'fixture', 'repair_native', 'verified', 'auto: recurring repair verified'),   -- no linked run: its own result
      (NULL, host, 'fixture', 'repair_native', 'stale', 'auto: recurring repair stale'),
      (NULL, host, 'fixture', 'repair_native', 'indeterminate', 'auto: recurring repair indeterminate'),
      (NULL, host, 'fixture', 'repair_native', 'pending', 'auto: container_start (permission removed before execution)'),
      (NULL, host, 'fixture', 'repair_native', 'verified', 'auto: recurring repair verified')
    RETURNING id) SELECT array_agg(id ORDER BY id) FROM added INTO r;
  INSERT INTO lab_recurring_attempt (incident_id, dispatch_id, check_hash, host, template, claim_hash, command_id, status)
    VALUES (1, d[3], 'fixture', host, plan->>'template', repeat('ab', 32), r[8], 'verified');   -- the recurring attempt behind run 6

  rows := kuma_auto_actions()->'rows';
  SELECT jsonb_object_agg(x->>'id', x->>'result_state') FROM jsonb_array_elements(rows) x INTO states;
  IF jsonb_array_length(rows) <> 8
     OR states->>r[1]::text IS DISTINCT FROM 'running' OR states->>r[2]::text IS DISTINCT FROM 'warn'
     OR states->>r[3]::text IS DISTINCT FROM 'ok' OR states->>r[4]::text IS DISTINCT FROM 'ok'
     OR states->>r[5]::text IS DISTINCT FROM 'warn' OR states->>r[6]::text IS DISTINCT FROM 'bad'
     OR states->>r[7]::text IS DISTINCT FROM 'unknown' OR states->>r[8]::text IS DISTINCT FROM 'ok' THEN
    RAISE EXCEPTION 'Automatic native repairs show the wrong outcome: %', states;
  END IF;
  SELECT x INTO row FROM jsonb_array_elements(rows) x WHERE x->>'id' = r[2]::text;
  IF row->>'result' IS DISTINCT FROM 'The repair completed, but independent recovery could not be verified.'
     OR row->>'ticket' IS DISTINCT FROM 'INC-H-5' OR row->>'seen' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'The run of an automatic native repair is not linked: %', row;
  END IF;
  SELECT x INTO row FROM jsonb_array_elements(rows) x WHERE x->>'id' = r[8]::text;
  IF row->>'result' IS DISTINCT FROM 'The repair completed and the independent health check passed.'
     OR row->>'ticket' IS DISTINCT FROM 'INC-H-6' THEN
    RAISE EXCEPTION 'The recurring attempt of an automatic native repair is not linked: %', row;
  END IF;
  SELECT x INTO row FROM jsonb_array_elements(rows) x WHERE x->>'id' = r[6]::text;
  IF row->>'result' IS DISTINCT FROM 'auto: recurring repair indeterminate' OR row->>'ticket' IS NOT NULL THEN
    RAISE EXCEPTION 'A native repair without a run does not show its own note: %', row;
  END IF;
  SELECT x INTO row FROM jsonb_array_elements(rows) x WHERE x->>'id' = r[1]::text;
  IF row->>'result' IS DISTINCT FROM policy OR row->>'ticket' IS DISTINCT FROM 'INC-H-4' THEN
    RAISE EXCEPTION 'A running repair lost its policy note: %', row;
  END IF;
END $test$;
ROLLBACK;
