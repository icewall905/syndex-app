BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  result jsonb;
  first_case int;
  second_case int;
BEGIN
  result := lab_action(token, '{"action":"native_overseer_enqueue","event":{"source":"server","title":"Fixture 42"}}');
  first_case := (result->>'id')::int;
  IF result->>'queued' IS DISTINCT FROM 'true' OR result->>'start' IS DISTINCT FROM 'false'
     OR (SELECT status FROM lab_incidents WHERE ticket = 'INC-O-' || first_case) IS DISTINCT FROM 'analyzing' THEN
    RAISE EXCEPTION 'Server errors must become visible cases before an execution exists';
  END IF;
  result := lab_action(token, '{"action":"native_overseer_enqueue","event":{"source":"server","title":"Fixture 63"}}');
  IF (result->>'id')::int IS DISTINCT FROM first_case
     OR (SELECT hits FROM lab_overseer WHERE id = first_case) IS DISTINCT FROM 2 THEN
    RAISE EXCEPTION 'Matching reports must count against the same case';
  END IF;
  second_case := (lab_overseer_report(token, '{"source":"n8n","title":"Fixture workflow failed"}', NULL)->>'id')::int;

  UPDATE lab_overseer SET first_at = now() - interval '4 hours' WHERE id = first_case;
  result := lab_overseer_error_next(12345);
  IF (result->>'id')::int IS DISTINCT FROM first_case
     OR result #>> '{event,exec_id}' IS DISTINCT FROM '12345'
     OR lab_overseer_error_next(12346)->>'start' IS DISTINCT FROM 'false'
     OR lab_overseer_cmdb_next('12347')->>'why' IS DISTINCT FROM 'another investigation is running' THEN
    RAISE EXCEPTION 'The oldest case must claim one execution and block other investigations';
  END IF;
  PERFORM lab_overseer_done(first_case, '{"summary":"Fixture complete","fix_status":"not_needed"}', false);
  IF (lab_overseer_error_next(12346)->>'id')::int IS DISTINCT FROM second_case THEN
    RAISE EXCEPTION 'The n8n case must use the same queue and claim after the first investigation';
  END IF;
  PERFORM lab_overseer_done(second_case, '{"summary":"Fixture complete"}', false);

  result := lab_overseer_report(token, '{"source":"browser","title":"ResizeObserver loop"}', NULL);
  IF result->>'why' IS DISTINCT FROM 'browser noise (ignored)' THEN
    RAISE EXCEPTION 'Ignored browser noise must never enter the queue';
  END IF;
  result := lab_overseer_report(token, '{"source":"server","title":"Fixture legacy"}', '12348');
  IF result->>'start' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Hub installs without direct SQL must retain their webhook behavior';
  END IF;
  PERFORM lab_overseer_done((result->>'id')::int, '{"summary":"Fixture complete"}', false);

  result := lab_overseer_report(token, '{"source":"server","title":"Fixture expires"}', NULL);
  first_case := (result->>'id')::int;
  UPDATE lab_overseer SET last_at = now() - interval '7 hours' WHERE id = first_case;
  result := lab_overseer_error_next(12349);
  IF result->>'start' IS DISTINCT FROM 'false'
     OR (SELECT why FROM lab_overseer WHERE id = first_case) IS DISTINCT FROM 'investigation queue expired' THEN
    RAISE EXCEPTION 'Stale queue entries must expire before they can be claimed';
  END IF;
  result := lab_overseer_report(token, '{"source":"server","title":"Fixture expires"}', NULL);
  IF result->>'queued' IS DISTINCT FROM 'true' OR (result->>'id')::int = first_case THEN
    RAISE EXCEPTION 'A fresh report after expiry must create a new case';
  END IF;
END $$;
ROLLBACK;
