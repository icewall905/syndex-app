BEGIN;
DO $$
DECLARE
  backend text := 'server:192.0.2.21';
  service text := 'service:192.0.2.21:example';
  plain text := 'group:route:192.0.2.22:example';
  tls text := 'group:route:192.0.2.22:example-secure';
  other text := 'group:route:192.0.2.22:unrelated';
  check_id text;
  candidate lab_health_check;
  failing lab_health_state;
  parent bigint;
  diagnostic bigint;
BEGIN
  INSERT INTO lab_settings VALUES ('health_auto_dispatch', 'false')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO lab_cmdb_relation(child, parent, kind, source, evidence) VALUES
    (plain, backend, 'exposed_by', 'test', '{"backend":"http://192.0.2.21:8080"}'),
    (tls, backend, 'exposed_by', 'test', '{"backend":"http://192.0.2.21:8080/"}'),
    (other, backend, 'exposed_by', 'test', '{"backend":"http://192.0.2.21:8081"}'),
    (service, backend, 'runs_on', 'test', '{}');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
    VALUES (service || '#web', service, 'web', 'http', '{"url":"https://app.example.net/"}', 'test');
  FOREACH check_id IN ARRAY ARRAY[plain, tls, other] LOOP
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
      VALUES (check_id || '#route', check_id, 'route', 'http',
              jsonb_build_object('host_header', CASE WHEN check_id = other THEN 'other.example.net' ELSE 'app.example.net' END), 'test');
  END LOOP;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (backend, backend || '#resource-metrics', 'resource-metrics', 'http', 'test', 'test')
    RETURNING id INTO diagnostic;
  failing.status := 'down';
  failing.fails := 3;
  FOREACH check_id IN ARRAY ARRAY[plain, tls, other] LOOP
    SELECT * INTO candidate FROM lab_health_check WHERE id = check_id || '#route';
    failing.detail := 'down';
    PERFORM lab_health_incident_step(candidate, failing);
  END LOOP;
  SELECT id INTO parent FROM lab_health_incident WHERE entity = plain AND suppressed_by IS NULL;
  IF parent IS NULL
     OR (SELECT suppressed_by FROM lab_health_incident WHERE entity = tls) IS DISTINCT FROM parent
     OR EXISTS (SELECT 1 FROM lab_health_incident WHERE entity = other AND suppressed_by IS NOT NULL)
     OR EXISTS (SELECT 1 FROM lab_health_incident WHERE suppressed_by = diagnostic)
  THEN RAISE EXCEPTION 'Routes must group by backend target without hiding unrelated routes'; END IF;

  -- Emulate older installations where both route incidents were already open.
  UPDATE lab_health_incident SET suppressed_by = NULL WHERE entity = tls;
  SELECT * INTO candidate FROM lab_health_check WHERE entity = tls;
  PERFORM lab_health_incident_step(candidate, failing);
  IF (SELECT suppressed_by FROM lab_health_incident WHERE entity = tls) IS DISTINCT FROM parent
  THEN RAISE EXCEPTION 'Existing route incidents did not regroup'; END IF;

  -- The service can open later. Move the whole group under it without nesting.
  SELECT * INTO candidate FROM lab_health_check WHERE entity = service;
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT * INTO candidate FROM lab_health_check WHERE entity = plain;
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT id INTO parent FROM lab_health_incident WHERE entity = service AND suppressed_by IS NULL;
  IF parent IS NULL OR (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = parent) <> 2
  THEN RAISE EXCEPTION 'Service did not carry both routes'; END IF;
  PERFORM lab_health_action(jsonb_build_object('action', 'health_ack', 'id', parent));
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = parent AND ack_at IS NOT NULL)
  THEN RAISE EXCEPTION 'Group leader was not acknowledged'; END IF;

  -- An acknowledged service can recover while its routes still fail.
  SELECT * INTO candidate FROM lab_health_check WHERE entity = service;
  failing.status := 'up';
  failing.oks := 2;
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT * INTO candidate FROM lab_health_check WHERE entity = tls;
  failing.status := 'down';
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT id INTO parent FROM lab_health_incident WHERE entity = plain AND suppressed_by IS NULL;
  IF parent IS NULL OR (SELECT suppressed_by FROM lab_health_incident WHERE entity = tls) IS DISTINCT FROM parent
  THEN RAISE EXCEPTION 'Still-down routes did not regroup after backend recovery'; END IF;
END $$;
ROLLBACK;
