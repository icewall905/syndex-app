BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  result jsonb;
BEGIN
  IF lab_view(token, 'watchdog', '')->'ready' IS DISTINCT FROM 'false'::jsonb THEN
    RAISE EXCEPTION 'An installation without registered workflows must remain unready';
  END IF;

  UPDATE lab_agent SET workflow_id = 'example-workflow', last_sync = now(), meta = '{"active":true}'
    WHERE slug = 'overseer';
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
    VALUES ('server:192.0.2.21#smoke', 'server:192.0.2.21', 'smoke', 'http', '{}', 'test');
  INSERT INTO lab_health_state(check_id, status)
    VALUES ('server:192.0.2.21#smoke', 'up');

  result := lab_view(token, 'watchdog', '');
  IF result->'ready' IS DISTINCT FROM 'true'::jsonb OR jsonb_array_length(result->'agents') <> 1 THEN
    RAISE EXCEPTION 'Uninstalled optional workflows must not hold readiness open';
  END IF;

  UPDATE lab_agent SET last_sync = now() - interval '11 minutes' WHERE slug = 'overseer';
  IF lab_view(token, 'watchdog', '')->'ready' IS DISTINCT FROM 'false'::jsonb THEN
    RAISE EXCEPTION 'A stale installed workflow must still fail readiness';
  END IF;
END $$;
ROLLBACK;
