BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  action jsonb := '{"action":"native_dispatch_claim"}';
  first_id int; next_id int; last_id int; group_id bigint; fix_id bigint;
  claim jsonb; eid bigint; run jsonb;
BEGIN
  DELETE FROM lab_settings WHERE key = 'dispatcher.runtime';
  INSERT INTO lab_dispatch (source_slug, ref, created_at) VALUES
    ('fixture', 'first', now() - interval '3 minutes') RETURNING id INTO first_id;
  INSERT INTO lab_dispatch (source_slug, ref, created_at) VALUES
    ('fixture', 'next', now() - interval '2 minutes') RETURNING id INTO next_id;
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level)
    VALUES ('dispatch-runtime-fixture', 'fixture', '100', 1, 1) RETURNING id INTO group_id;
  INSERT INTO wazuh_remediation (group_id, status, requested_at)
    VALUES (group_id, 'queued', now() - interval '1 minute') RETURNING id INTO fix_id;
  INSERT INTO lab_dispatch (source_slug, ref) VALUES ('fixture', 'last') RETURNING id INTO last_id;

  IF lab_action(tok, action)->>'kind' IS DISTINCT FROM 'none'
     OR lab_fix_next()->>'id' IS DISTINCT FROM first_id::text THEN
    RAISE EXCEPTION 'Default Dispatcher ownership did not stay with n8n';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native');
  IF lab_action(tok, action)->>'why' IS DISTINCT FROM 'busy'
     OR lab_dispatch_start(first_id, '21')->>'id' IS DISTINCT FROM first_id::text THEN
    RAISE EXCEPTION 'Takeover did not preserve the already-claimed legacy job';
  END IF;
  PERFORM lab_dispatch_done(first_id, '{"summary":"fixture"}', false);
  IF lab_fix_next()->>'kind' IS DISTINCT FROM 'none' THEN
    RAISE EXCEPTION 'Collector took or bypassed the native Dispatcher queue head';
  END IF;
  claim := lab_action(tok, action);
  eid := (claim->>'exec_id')::bigint;
  run := jsonb_build_object('slug', 'dispatcher', 'id', eid);
  IF claim->>'id' IS DISTINCT FROM next_id::text OR eid IS NULL OR eid < 8000000000000000
     OR lab_dispatch_start(next_id, '22') IS NOT NULL
     OR (lab_action(tok, run || '{"action":"native_dispatch_context"}') #>> '{evidence,id}') IS DISTINCT FROM next_id::text THEN
    RAISE EXCEPTION 'Native Dispatcher claim was not bound to its execution: %', claim;
  END IF;
  IF lab_dispatch_done(next_id, '{"summary":"late legacy fixture"}', false)->>'ok' IS DISTINCT FROM 'false'
     OR lab_action(tok, run || '{"action":"native_dispatch_context"}')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native Dispatcher accepted a legacy report or repeated evidence collection';
  END IF;
  IF lab_action(tok, run || '{"action":"native_dispatch_finish","report":{"summary":"fixture"}}')->>'status'
     IS DISTINCT FROM 'success' OR
     (lab_action(tok, run || '{"action":"run"}') #>> '{run,path,1,s}') IS DISTINCT FROM 'success' THEN
    RAISE EXCEPTION 'Native Dispatcher did not close its Replay entry';
  END IF;
  IF lab_action(tok, action)->>'kind' IS DISTINCT FROM 'none'
     OR lab_fix_next()->>'id' IS DISTINCT FROM fix_id::text THEN
    RAISE EXCEPTION 'Native Dispatcher took or bypassed the legacy Wazuh queue head';
  END IF;
  UPDATE wazuh_remediation SET status = 'fixed' WHERE id = fix_id;
  claim := lab_action(tok, action);
  run := jsonb_build_object('slug', 'dispatcher', 'id', claim->>'exec_id');
  IF claim->>'id' IS DISTINCT FROM last_id::text
     OR lab_action(tok, run || '{"action":"native_cancel"}')->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(tok, run || '{"action":"native_dispatch_finish","report":{"summary":"late"}}')->>'ok'
        IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native cancellation did not fence the late report';
  END IF;
  INSERT INTO lab_dispatch (source_slug, ref) VALUES ('fixture', 'timeout') RETURNING id INTO last_id;
  claim := lab_action(tok, action);
  run := jsonb_build_object('slug', 'dispatcher', 'id', claim->>'exec_id');
  UPDATE lab_dispatch SET started_at = now() - interval '91 minutes' WHERE id = last_id;
  IF lab_action(tok, run || '{"action":"native_dispatch_finish","error":"late"}')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Expired native Dispatcher run accepted a report';
  END IF;
  PERFORM lab_fix_sweep();
  IF (lab_action(tok, run || '{"action":"run"}') #>> '{run,status}') IS DISTINCT FROM 'crashed' THEN
    RAISE EXCEPTION 'Native Dispatcher lease expiry did not close its Replay entry';
  END IF;
  INSERT INTO lab_activity (slug, exec_id, started_at, status, output)
    VALUES ('assistant', 150, now(), 'error', 'fixture');
  claim := lab_dispatch_create('assistant', '150', 'fixture instructions');
  IF claim->>'run' IS DISTINCT FROM 'queued'
     OR (SELECT status FROM lab_dispatch WHERE id = (claim->>'dispatch_id')::int) IS DISTINCT FROM 'queued' THEN
    RAISE EXCEPTION 'Direct Inbox dispatch bypassed native ownership';
  END IF;
  PERFORM lab_action(tok, action);
  SELECT exec_id INTO eid FROM lab_dispatch WHERE id = (claim->>'dispatch_id')::int;
  PERFORM lab_action(tok, jsonb_build_object('action','native_cancel','slug','dispatcher','id',eid));
  INSERT INTO lab_dispatch (source_slug, ref) VALUES ('fixture', 'rollback') RETURNING id INTO last_id;
  DELETE FROM lab_settings WHERE key = 'dispatcher.runtime';
  IF lab_fix_next()->>'id' IS DISTINCT FROM last_id::text THEN
    RAISE EXCEPTION 'Rollback did not restore Dispatcher claims to the legacy collector';
  END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  ci text := 'service:192.0.2.21:dispatch-recovery';
  check_id text := ci || '#web';
  incident bigint; did int; eid bigint; repair_id int; run jsonb; result jsonb;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native');
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash)
    VALUES (check_id, ci, 'web', 'http', '{}', 'fixture');
  INSERT INTO lab_health_state (check_id, status, checked_at, observed_at)
    VALUES (check_id, 'up', now() - interval '2 minutes', now() - interval '2 minutes');
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (ci, check_id, 'web', 'http', 'fixture', 'fixture') RETURNING id INTO incident;
  INSERT INTO lab_dispatch (source_slug, ref) VALUES ('health', incident::text) RETURNING id INTO did;
  eid := (lab_action(tok, '{"action":"native_dispatch_claim"}')->>'exec_id')::bigint;
  run := jsonb_build_object('slug', 'dispatcher', 'id', eid, 'action', 'native_dispatch_reconcile');
  PERFORM lab_action(tok, run || '{"action":"native_dispatch_context"}');
  INSERT INTO kuma_command (exec_id, host, command, class, status)
    VALUES (eid, '192.0.2.21', 'fixture', 'repair_native', 'pending') RETURNING id INTO repair_id;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint)
    VALUES (repair_id, 'unit_start:fixture.service', '', repeat('a',64));
  UPDATE lab_dispatch SET report = jsonb_build_object('summary','Fixture', 'repair_request',repair_id) WHERE id = did;
  IF lab_action(tok, '{"action":"native_dispatch_pending"}')->>'id' IS DISTINCT FROM eid::text
     OR lab_action(tok, run)->>'repair_status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'Dispatcher did not retain the pending approval';
  END IF;
  UPDATE kuma_command SET status = 'verified' WHERE id = repair_id;
  UPDATE kuma_repair_native SET finished_at = now() - interval '1 minute' WHERE command_id = repair_id;
  IF lab_action(tok, run)->>'repair_status' IS DISTINCT FROM 'awaiting_health' THEN
    RAISE EXCEPTION 'Dispatcher accepted a stale healthy sample';
  END IF;
  UPDATE lab_health_state SET checked_at = now(), observed_at = now()
    WHERE lab_health_state.check_id = ci || '#web';
  result := lab_action(tok, run);
  IF result->>'status' IS DISTINCT FROM 'success' OR result->>'fixed' IS DISTINCT FROM 'true'
     OR (SELECT report->>'fix_status' FROM lab_dispatch WHERE id = did) IS DISTINCT FROM 'fixed'
     OR (SELECT ack_at FROM lab_health_incident WHERE id = incident) IS NULL
     OR lab_action(tok, run)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Dispatcher did not close the verified repair exactly once: %', result;
  END IF;
END $$;
ROLLBACK;
