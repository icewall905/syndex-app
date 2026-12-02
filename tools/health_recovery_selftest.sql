-- Run against the disposable database after tools/sql_selftest.sh loads the schema.
BEGIN;
DO $$
DECLARE
  gateway text := 'server:192.0.2.1#gateway';
  good text := 'server:192.0.2.2#web';
  bad text := 'server:192.0.2.3#web';
  probe text;
  base timestamptz := clock_timestamp() - interval '1 minute';
  result jsonb;
  failed_run lab_activity;
  container_check text := 'server:192.0.2.2#container';
BEGIN
  INSERT INTO lab_settings VALUES ('site.network.recovery_check', to_jsonb(gateway)::text), ('health_auto_dispatch', 'false')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  FOREACH probe IN ARRAY ARRAY[gateway, good, bad] LOOP
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
      VALUES (probe, split_part(probe, '#', 1), split_part(probe, '#', 2), 'tcp', '{}', 'test');
    INSERT INTO lab_health_state(check_id, status, since, observed_at, fails) VALUES (probe, 'down', base, base, 3);
    INSERT INTO lab_health_incident(entity, check_id, check_name, kind, fails, first_detail, last_detail)
      VALUES (split_part(probe, '#', 1), probe, 'test', 'tcp', 3, 'down', 'down');
  END LOOP;
  INSERT INTO lab_dispatch(source_slug, ref, title, instructions)
    SELECT 'health', id::text, check_id, 'Auto: test' FROM lab_health_incident WHERE check_id IN (good, bad);
  result := lab_health_action(jsonb_build_object('action', 'health_results', 'internal', true, 'results',
    jsonb_build_array(jsonb_build_object('id', gateway, 'hash', 'test', 'status', 'up', 'observed_at', base + interval '1 second'))));
  IF jsonb_array_length(lab_health_view('health_due', 'recovery')->'checks') <> 2 THEN
    RAISE EXCEPTION 'Expected both affected checks to be selected';
  END IF;
  IF lab_fix_next()->>'kind' <> 'none' THEN RAISE EXCEPTION 'Automatic work claimed during recovery'; END IF;
  FOREACH probe IN ARRAY ARRAY[good, bad] LOOP
    result := jsonb_build_object('action', 'health_results', 'internal', true, 'recovering', true, 'results',
      jsonb_build_array(jsonb_build_object('id', probe, 'hash', 'test', 'status', CASE WHEN probe = good THEN 'up' ELSE 'down' END,
        'observed_at', base + interval '2 seconds')));
    PERFORM lab_health_action(result);
    IF probe = good THEN
      IF lab_health_action(result)->>'stale' <> '1' THEN RAISE EXCEPTION 'Duplicate observation accepted'; END IF;
      IF EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = good AND resolved_at IS NOT NULL) THEN
        RAISE EXCEPTION 'First observation or duplicate closed incident';
      END IF;
      PERFORM lab_health_action(jsonb_set(result, '{results,0,observed_at}', to_jsonb(base + interval '3 seconds')));
    END IF;
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = good AND resolution = 'recovered')
    OR NOT EXISTS (SELECT 1 FROM lab_dispatch WHERE title = good AND status = 'skipped')
    OR NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = bad AND resolved_at IS NULL AND recovery_until IS NULL)
  THEN RAISE EXCEPTION 'Partial recovery did not leave the right incidents and queue states'; END IF;
  IF lab_fix_next()->>'kind' <> 'dispatch' THEN RAISE EXCEPTION 'Still-down investigation could not start'; END IF;

  -- The gateway drops between the first and second observations of a dependent service.
  UPDATE lab_health_incident SET recovery_until = clock_timestamp() + interval '2 minutes' WHERE check_id = bad;
  result := jsonb_build_object('action', 'health_results', 'internal', true, 'recovering', true, 'results',
    jsonb_build_array(jsonb_build_object('id', bad, 'hash', 'test', 'status', 'up', 'observed_at', base + interval '4 seconds')));
  PERFORM lab_health_action(result);
  PERFORM lab_health_action(jsonb_build_object('action', 'health_results', 'internal', true, 'results',
    jsonb_build_array(jsonb_build_object('id', gateway, 'hash', 'test', 'status', 'down', 'observed_at', base + interval '5 seconds'))));
  IF lab_health_action(jsonb_set(result, '{results,0,observed_at}', to_jsonb(base + interval '6 seconds')))->>'stale' <> '1'
    OR (SELECT oks FROM lab_health_state WHERE check_id = bad) <> 0
  THEN RAISE EXCEPTION 'Gateway flap did not invalidate the recovery confirmation'; END IF;
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash, interval_s)
    VALUES (container_check, split_part(good, '#', 1), 'container', 'container', '{}', 'test', 1800);
  INSERT INTO lab_health_state(check_id, status, checked_at)
    VALUES (container_check, 'down', base - interval '1 minute');
  UPDATE lab_health_check SET kind = 'http' WHERE id = good;
  result := lab_health_action(jsonb_build_object('action', 'health_results', 'internal', true, 'container_followups', true,
    'results', jsonb_build_array(jsonb_build_object('id', good, 'hash', 'test', 'status', 'up',
      'observed_at', base + interval '7 seconds'))));
  IF result->'container_followups'->0->>'id' IS DISTINCT FROM container_check THEN
    RAISE EXCEPTION 'Fresh HTTP success did not request a stale container recheck';
  END IF;
  IF (SELECT status FROM lab_health_state WHERE check_id = container_check) <> 'down' THEN
    RAISE EXCEPTION 'HTTP success overwrote container state without a probe';
  END IF;
  UPDATE lab_health_state SET status = 'degraded', detail = 'container running, healthcheck starting'
    WHERE check_id = container_check;
  result := lab_health_action(jsonb_build_object('action', 'health_results', 'internal', true, 'container_followups', true,
    'results', jsonb_build_array(jsonb_build_object('id', good, 'hash', 'test', 'status', 'up',
      'observed_at', base + interval '8 seconds'))));
  IF result->'container_followups'->0->>'id' IS DISTINCT FROM container_check THEN
    RAISE EXCEPTION 'Fresh HTTP success did not recheck a container last seen starting';
  END IF;
  INSERT INTO lab_agent(slug, workflow_id, name) VALUES ('recovery-test', 'recovery-test', 'Recovery test');
  INSERT INTO lab_activity(slug, exec_id, started_at, status, error_node, error)
    VALUES ('recovery-test', 1, base - interval '1 minute', 'error', 'Read dependency', 'Connection timed out')
    RETURNING * INTO failed_run;
  INSERT INTO lab_activity(slug, exec_id, started_at, status, path)
    VALUES ('recovery-test', 2, base, 'success', '[{"n":"Unrelated node","s":"success"}]');
  IF lab_run_recovered(failed_run) THEN RAISE EXCEPTION 'Unrelated node hid a failure'; END IF;
  INSERT INTO lab_settings VALUES ('site.network.recovery_agent_checks',
    jsonb_build_object('recovery-test', jsonb_build_object('Read dependency', good))::text)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF NOT lab_run_recovered(failed_run) THEN RAISE EXCEPTION 'Confirmed dependency did not clear the failure'; END IF;
  result := lab_health_action(jsonb_build_object('action', 'health_sync_batch', 'sync_id', '01234567',
    'checks', jsonb_build_array(jsonb_build_object('id', container_check, 'entity', split_part(good, '#', 1),
      'name', 'container', 'kind', 'container', 'hash', '0123456789abcdef', 'interval', 60,
      'spec', jsonb_build_object('interval', 60)))));
  IF result->>'changed' <> '1' OR
    (SELECT interval_s FROM lab_health_check WHERE id = container_check) <> 60 OR
    (SELECT status FROM lab_health_state WHERE check_id = container_check) IS DISTINCT FROM 'degraded'
  THEN RAISE EXCEPTION 'Applying a 60-second interval lost the previous observation'; END IF;
END $$;
ROLLBACK;
