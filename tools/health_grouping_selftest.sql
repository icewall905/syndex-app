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
-- An expiring certificate alerts independently of an outage on the proxy.
DO $$
DECLARE
  proxy text := 'service:192.0.2.22:proxy';
  cert_id text := proxy || '#certs';
  web_id text := proxy || '#web';
  result jsonb;
  cert_incident bigint;
  observed timestamptz := clock_timestamp() - interval '1 minute';
BEGIN
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash, fails_to_alert) VALUES
    (cert_id, proxy, 'certs', 'certs', '{}', 'test', 2),
    (web_id, proxy, 'web', 'http', '{}', 'test', 1);
  result := jsonb_build_object('action', 'health_results', 'internal', true, 'results',
    jsonb_build_array(jsonb_build_object('id', cert_id, 'hash', 'test', 'status', 'degraded',
      'detail', '1 certificate expires within 14 days', 'observed_at', observed)));
  PERFORM lab_health_action(result);
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = cert_id) THEN
    RAISE EXCEPTION 'Certificate warned before its configured threshold';
  END IF;
  PERFORM lab_health_action(jsonb_set(result, '{results,0,observed_at}', to_jsonb(observed + interval '1 second')));
  SELECT id INTO cert_incident FROM lab_health_incident
    WHERE check_id = cert_id AND resolved_at IS NULL AND suppressed_by IS NULL;
  IF cert_incident IS NULL OR EXISTS (SELECT 1 FROM lab_dispatch WHERE source_slug = 'health' AND ref = cert_incident::text) THEN
    RAISE EXCEPTION 'Certificate warning should open an incident without dispatch';
  END IF;
  PERFORM lab_health_action(jsonb_set(result, '{results}', jsonb_build_array(jsonb_build_object(
    'id', web_id, 'hash', 'test', 'status', 'down', 'detail', 'HTTP 503', 'observed_at', observed))));
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = web_id AND suppressed_by IS NULL) THEN
    RAISE EXCEPTION 'Certificate warning suppressed a proxy outage';
  END IF;
  result := jsonb_set(result, '{results,0,status}', '"up"');
  PERFORM lab_health_action(jsonb_set(result, '{results,0,observed_at}', to_jsonb(observed + interval '2 seconds')));
  PERFORM lab_health_action(jsonb_set(result, '{results,0,observed_at}', to_jsonb(observed + interval '3 seconds')));
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = cert_incident AND resolution = 'recovered') THEN
    RAISE EXCEPTION 'Certificate incident did not resolve after renewal';
  END IF;
END $$;
ROLLBACK;
