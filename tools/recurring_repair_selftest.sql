-- Loaded after the canonical plans by repair_templates_test.py --sql.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  plan jsonb := current_setting('fixture.recurring_start')::jsonb;
  compose jsonb := current_setting('fixture.recurring_compose')::jsonb;
  host text := plan->>'host';
  server_ci text := 'server:' || host;
  ci text := 'service:' || host || ':sample-web';
  check_key text := ci || '#web';
  proof text := repeat('a', 64);
  claim_action jsonb := jsonb_build_object('action', 'native_dispatch_claim', 'recurring_claim_hash', proof);
  source_run bigint := nextval('lab_native_run_seq');
  old_inc bigint; repeat_inc bigint; storm bigint; did int; source_command int; cid int;
  start_repair jsonb; claimed jsonb; request jsonb; option jsonb; evidence jsonb;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('dispatcher.runtime', 'native'),
    ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.native_repair_targets', jsonb_build_object(host, jsonb_build_array(plan->>'template', compose->>'template'))::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  INSERT INTO lab_cmdb_relation(child, parent, kind, source) VALUES (ci, server_ci, 'runs_on', 'test');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (check_key, ci, 'web', 'http', '{}', 'first');
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, resolved_at, resolution)
    VALUES (ci, check_key, 'web', 'http', 'down', 'up', now(), 'recovered') RETURNING id INTO old_inc;
  INSERT INTO kuma_command(exec_id, agent, service, host, command, class, status)
    VALUES (source_run, 'repair-native', plan->>'template', host, plan->>'command', 'repair_native', 'verified')
    RETURNING id INTO source_command;
  INSERT INTO kuma_repair_native(command_id, template, restart_id, fingerprint, finished_at)
    VALUES (source_command, plan->>'template', '', plan->>'preview_sha256', now());
  INSERT INTO lab_dispatch(source_slug, ref, exec_id, status, report)
    VALUES ('health', old_inc::text, source_run, 'done', jsonb_build_object('fix_status','fixed',
      'repair_request', source_command, 'verification', '{"status":"up","check_hash":"first"}'::jsonb));

  option := lab_recurring_option(source_run);
  IF option->>'enabled' IS DISTINCT FROM 'false' OR option->>'command_id' IS DISTINCT FROM source_command::text THEN
    RAISE EXCEPTION 'Verified fix was not offered: %', option;
  END IF;
  IF lab_recurring_set(source_run, option || '{"enabled":true,"check_hash":"changed","by":"operator"}')->>'ok' <> 'false'
    OR lab_recurring_set(source_run, option || '{"enabled":true,"by":"operator"}')->>'ok' <> 'true' THEN
    RAISE EXCEPTION 'Opt-in accepted a changed check or rejected the verified repair';
  END IF;
  INSERT INTO lab_health_state(check_id, status, fails, observed_at) VALUES (check_key, 'down', 3, now());
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_key, 'web', 'http', 'down', 'down') RETURNING id INTO repeat_inc;
  INSERT INTO lab_dispatch(source_slug, ref, instructions) VALUES ('health', repeat_inc::text, 'Auto: fixture')
    RETURNING id INTO did;
  UPDATE lab_health_check SET hash = 'changed' WHERE id = check_key;
  IF lab_recurring_candidate(did) IS NOT NULL THEN RAISE EXCEPTION 'Changed check still matched'; END IF;
  UPDATE lab_health_check SET hash = 'first' WHERE id = check_key;
  claimed := lab_action(tok, claim_action);
  IF claimed->>'kind' IS DISTINCT FROM 'recurring_repair' OR claimed->>'dispatch_id' IS DISTINCT FROM did::text
    OR EXISTS (SELECT FROM lab_dispatch WHERE id = did AND exec_id IS NOT NULL)
    OR lab_action(tok, claim_action)->>'kind' IS DISTINCT FROM 'none' THEN
    RAISE EXCEPTION 'Repair did not reserve the incident before the model or allowed another claimant: %', claimed;
  END IF;
  request := jsonb_build_object('action', 'native_recurring_authorize', 'dispatch_id', did, 'claim_hash', proof) || plan;
  start_repair := lab_action(tok, request);
  cid := (start_repair->>'id')::int;
  IF cid IS NULL OR start_repair->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Repair was not authorized: %', start_repair;
  END IF;
  request := jsonb_build_object('action', 'native_repair_claim', 'id', cid, 'host', host,
    'preview_sha256', plan->>'preview_sha256', 'claim_hash', proof);
  INSERT INTO lab_health_mute(check_id, reason) VALUES (check_key, 'fixture mute');
  IF lab_action(tok, request)->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Muted check could claim the repair'; END IF;
  DELETE FROM lab_health_mute WHERE check_id = check_key;
  IF lab_action(tok, request)->>'status' IS DISTINCT FROM 'running'
    OR lab_action(tok, request)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native write capability was not single use';
  END IF;
  PERFORM lab_action(tok, request || '{"action":"native_repair_finish","status":"verified"}');
  IF lab_action(tok, claim_action)->>'kind' IS DISTINCT FROM 'none' THEN
    RAISE EXCEPTION 'Dispatcher claimed before fresh post-repair health evidence';
  END IF;
  UPDATE lab_health_state SET status = 'up', observed_at = clock_timestamp(), fails = 0 WHERE check_id = check_key;
  UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered' WHERE id = repeat_inc;
  claimed := lab_action(tok, claim_action);
  IF claimed->>'kind' IS DISTINCT FROM 'dispatch' OR claimed->>'id' IS DISTINCT FROM did::text THEN
    RAISE EXCEPTION 'Dispatcher skipped validation after recovery: %', claimed;
  END IF;
  evidence := lab_dispatch_start(did, claimed->>'exec_id');
  IF evidence #>> '{previous_repair,command_id}' IS DISTINCT FROM cid::text
    OR evidence #>> '{previous_repair,health,current,status}' IS DISTINCT FROM 'up' THEN
    RAISE EXCEPTION 'Dispatcher did not see the attempt and fresh health evidence: %', evidence;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action','native_cancel','slug','dispatcher','id',claimed->>'exec_id'));
  IF lab_recurring_set(NULL, option || '{"enabled":false,"by":"operator"}')->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Rules could not be revoked without the run';
  END IF;

  check_key := ci || '#models';
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.recurring_repairs', jsonb_build_object(check_key,
    jsonb_build_object('check_hash','site-check','host',host,'template',compose->>'template'))::text);
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (check_key, ci, 'models', 'http', '{}', 'site-check');
  INSERT INTO lab_health_state(check_id, status, fails, observed_at) VALUES (check_key, 'down', 3, now());
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (server_ci, server_ci || '#storm', 'correlated', 'storm', 'down', 'down') RETURNING id INTO storm;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (ci, check_key, 'models', 'http', 'down', 'down', storm) RETURNING id INTO repeat_inc;
  INSERT INTO lab_dispatch(source_slug, ref, instructions) VALUES ('health', storm::text, 'Auto: grouping fixture') RETURNING id INTO did;
  claimed := lab_action(tok, claim_action);
  IF claimed->>'incident_id' IS DISTINCT FROM repeat_inc::text OR claimed->>'template' IS DISTINCT FROM compose->>'template' THEN
    RAISE EXCEPTION 'The grouped vLLM check did not trigger its site rule: %', claimed;
  END IF;
  request := jsonb_build_object('action', 'native_recurring_authorize', 'dispatch_id', did, 'claim_hash', proof) || compose;
  IF lab_action(tok, request)->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Site Compose repair could not pass native approval';
  END IF;
END $test$;
ROLLBACK;
