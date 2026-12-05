BEGIN;
DO $$
DECLARE
  target text := 'service:192.0.2.44:testing';
  existing text := 'service:192.0.2.45:existing';
  check_id text := target || '#web';
  result jsonb;
  minutes int;
  down_result jsonb;
  queue_id int;
  existing_incident bigint;
BEGIN
  FOREACH minutes IN ARRAY ARRAY[5, 15, 30, 60] LOOP
    result := lab_health_action(jsonb_build_object('action', 'health_monitoring_pause', 'minutes', minutes, 'by', 'test'));
    IF result->>'ok' IS DISTINCT FROM 'true' OR NOT lab_health_monitoring_paused()
      OR (result#>>'{monitoring_pause,until}')::timestamptz IS DISTINCT FROM
           (result#>>'{monitoring_pause,changed_at}')::timestamptz + make_interval(mins => minutes)
    THEN RAISE EXCEPTION 'Pause did not start for % min: %', minutes, result; END IF;
  END LOOP;
  result := lab_health_action('{"action":"health_monitoring_pause","minutes":6}');
  IF result->>'ok' IS DISTINCT FROM 'false' OR NOT lab_health_monitoring_paused()
  THEN RAISE EXCEPTION 'Unexpected duration changed the pause'; END IF;

  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash, fails_to_alert) VALUES
    (check_id, target, 'web', 'http', '{}', 'test', 1),
    (existing || '#web', existing, 'web', 'http', '{"critical":true}', 'test', 1);
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, opened_at)
    VALUES (existing, existing || '#web', 'web', 'http', 'down', 'down', now() - interval '1 day') RETURNING id INTO existing_incident;
  INSERT INTO lab_health_state(check_id, status, since, fails)
    VALUES (existing || '#web', 'down', now() - interval '1 day', 3);
  INSERT INTO lab_dispatch(source_slug, ref, title, instructions, status)
    VALUES ('health', existing_incident::text, 'Example', 'Auto: test', 'queued') RETURNING id INTO queue_id;

  down_result := jsonb_build_object('action', 'health_results', 'internal', true, 'results', jsonb_build_array(
    jsonb_build_object('id', check_id, 'hash', 'test', 'status', 'down'),
    jsonb_build_object('id', existing || '#web', 'hash', 'test', 'status', 'down')));
  PERFORM lab_health_action(down_result);
  IF NOT EXISTS (SELECT 1 FROM lab_health_state s WHERE s.check_id = target || '#web' AND s.status = 'down')
    OR EXISTS (SELECT 1 FROM lab_health_incident i WHERE i.entity = target OR (i.id = existing_incident AND i.escalated_at IS NOT NULL))
  THEN RAISE EXCEPTION 'A paused down check did not update its reading or produced an alert'; END IF;
  PERFORM lab_fix_next();
  IF (SELECT status FROM lab_dispatch WHERE id = queue_id) IS DISTINCT FROM 'queued'
  THEN RAISE EXCEPTION 'Automatic health dispatch was claimed during the pause'; END IF;

  result := jsonb_build_object('action', 'health_results', 'internal', true, 'results', jsonb_build_array(
    jsonb_build_object('id', existing || '#web', 'hash', 'test', 'status', 'up')));
  PERFORM lab_health_action(result);
  PERFORM lab_health_action(result);
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = existing_incident AND resolution = 'recovered')
  THEN RAISE EXCEPTION 'Existing incident did not recover during the pause'; END IF;

  UPDATE lab_health_monitoring_pause SET paused_until = statement_timestamp() - interval '1 second';
  PERFORM lab_health_action(down_result);
  IF lab_health_monitoring_paused() OR NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE entity = target AND resolved_at IS NULL)
  THEN RAISE EXCEPTION 'A persistent failure did not alert after expiry'; END IF;

  PERFORM lab_health_action('{"action":"health_monitoring_pause","minutes":15}');
  result := lab_health_action('{"action":"health_monitoring_pause","minutes":0}');
  IF result->>'ok' IS DISTINCT FROM 'true' OR (result#>>'{monitoring_pause,until}') IS DISTINCT FROM (result#>>'{monitoring_pause,changed_at}')
  THEN RAISE EXCEPTION 'Resume did not end the pause'; END IF;
END $$;
ROLLBACK;
