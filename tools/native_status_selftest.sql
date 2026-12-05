BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.54';
  probe text := host || '#web';
  token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  id text;
  next_run text;
  wording jsonb;
  result jsonb;
  args jsonb;
BEGIN
  UPDATE lab_agent SET workflow_id = 'example-status' WHERE slug = 'status';
  IF (lab_action(token, '{"action":"native_claim","slug":"status"}')->>'claimed')::boolean THEN
    RAISE EXCEPTION 'Native execution must start disabled';
  END IF;
  INSERT INTO lab_native_schedule(slug) VALUES ('status');
  IF EXISTS (SELECT FROM lab_agents_due() WHERE slug = 'status')
     OR lab_status_tick()->>'inactive' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'The n8n collector and its scheduled tick must leave native Status alone';
  END IF;

  INSERT INTO lab_status_infra(entity, name) VALUES (host, 'Native status fixture');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (probe, host, 'web', 'http', '{}', 'test');
  INSERT INTO lab_health_state(check_id, status) VALUES (probe, 'down');
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (host, probe, 'web', 'http', 'timeout', 'timeout');

  id := lab_action(token, '{"action":"native_claim","slug":"status"}')->>'id';
  args := jsonb_build_object('slug', 'status', 'id', id);
  IF id IS NULL OR (lab_action(token, '{"action":"native_claim","slug":"status"}')->>'claimed')::boolean THEN
    RAISE EXCEPTION 'The scheduler must allow only one active run';
  END IF;
  wording := lab_action(token, args || '{"action":"native_tick"}')->'tick'->'pending'->0;
  result := lab_action(token, args || '{"action":"run"}');
  IF wording->>'phase' IS DISTINCT FROM 'new' OR result->>'live' IS DISTINCT FROM 'true'
     OR result->'run'->>'runtime' IS DISTINCT FROM 'native' OR result->'graph'->'nodes'->0->>'name' <> 'Status tick'
     OR result->'run'->'trace'->'tick'->'changes'->0->>'event' IS DISTINCT FROM 'opened' THEN
    RAISE EXCEPTION 'Native tick or live replay was not recorded';
  END IF;
  PERFORM lab_action(token, args || '{"action":"native_model_start","model":{"role":"Status page","started":1,"messages":[{"role":"system","content":"Fixture prompt"}]}}');
  IF lab_action(token, args || '{"action":"run"}')->'run'->'trace'->'model'->'messages'->0->>'content'
      IS DISTINCT FROM 'Fixture prompt' THEN RAISE EXCEPTION 'Live replay needs the model request'; END IF;
  result := lab_action(token, args || '{"action":"native_finish","model_started":1,"model_ms":32,"tokens_in":20}' ||
    jsonb_build_object('model', '{"id":"fixture","response":"Fixture reply"}'::jsonb,
      'items', jsonb_build_array(wording || '{"text":"We are investigating this service outage."}')));
  IF result->>'written' IS DISTINCT FROM '1'
     OR lab_status_view()::text NOT LIKE '%We are investigating this service outage.%'
     OR lab_action(token, args || '{"action":"run"}')->'run'->'trace'->'publication'->'items'->0->>'result'
       IS DISTINCT FROM 'published'
     OR lab_action(token, args || '{"action":"run"}')->'run'->'models'->0->>'text'
       IS DISTINCT FROM 'Fixture reply' THEN
    RAISE EXCEPTION 'The native run must publish and record model metadata';
  END IF;

  UPDATE lab_native_schedule SET next_at = clock_timestamp() WHERE slug = 'status';
  UPDATE lab_health_incident SET resolved_at = now() WHERE check_id = probe;
  UPDATE lab_health_state SET status = 'up' WHERE check_id = probe;
  id := lab_action(token, '{"action":"native_claim","slug":"status"}')->>'id';
  args := jsonb_build_object('slug', 'status', 'id', id);
  wording := lab_action(token, args || '{"action":"native_tick"}')->'tick'->'pending'->0;
  IF wording->>'phase' IS DISTINCT FROM 'resolved'
     OR lab_action(token, args || '{"action":"native_cancel"}')->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(token, args || '{"action":"native_finish"}' ||
         jsonb_build_object('items', jsonb_build_array(wording || '{"text":"Late writer should be rejected."}')))->>'ok'
         IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Cancellation must prevent publishing late model output';
  END IF;

  UPDATE lab_native_schedule SET next_at = clock_timestamp() WHERE slug = 'status';
  id := lab_action(token, '{"action":"native_claim","slug":"status"}')->>'id';
  args := jsonb_build_object('slug', 'status', 'id', id);
  PERFORM lab_action(token, args || '{"action":"native_tick"}');
  PERFORM lab_action(token, args || '{"action":"native_model_start","model":{"state":"running","started":1}}');
  PERFORM lab_action(token, args || '{"action":"native_finish","error":"Fixture failure","stage":"Public wording"}');
  result := lab_action(token, args || '{"action":"run"}')->'run';
  IF result->>'status' IS DISTINCT FROM 'error' OR result->'path'->-1->>'s' IS DISTINCT FROM 'error'
     OR result->'trace'->'model'->>'state' IS DISTINCT FROM 'error' THEN
    RAISE EXCEPTION 'A failed run must not leave its model step running: %', result;
  END IF;

  UPDATE lab_native_schedule SET next_at = clock_timestamp() WHERE slug = 'status';
  id := lab_action(token, '{"action":"native_claim","slug":"status"}')->>'id';
  UPDATE lab_native_schedule SET lease_until = clock_timestamp() - interval '1 second' WHERE slug = 'status';
  next_run := lab_action(token, '{"action":"native_claim","slug":"status"}')->>'id';
  IF next_run IS NULL OR next_run = id
     OR (SELECT status FROM lab_activity WHERE slug = 'status' AND exec_id = id::bigint) IS DISTINCT FROM 'crashed' THEN
    RAISE EXCEPTION 'A restarted worker must reclaim an expired run';
  END IF;
  DELETE FROM lab_native_schedule WHERE slug = 'status';
  IF NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug = 'status' AND cardinality(have) = 0) THEN
    RAISE EXCEPTION 'Rollback must restore collection without leaking native IDs into the n8n watermark';
  END IF;
END $$;
ROLLBACK;
