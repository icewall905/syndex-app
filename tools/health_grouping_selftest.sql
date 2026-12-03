BEGIN;
DO $$
DECLARE
  backend text := 'server:192.0.2.21';
  service text := 'service:192.0.2.21:example';
  plain text := 'group:route:192.0.2.22:example';
  tls text := 'group:route:192.0.2.22:example-secure';
  other text := 'group:route:192.0.2.22:unrelated';
  service_tcp text := service || '#tcp';
  route_entity text;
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
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES
    (service || '#web', service, 'web', 'http', '{"url":"http://192.0.2.21:8080/health"}', 'test'),
    (service_tcp, service, 'tcp', 'tcp', '{"host":"192.0.2.21","port":8080}', 'test');
  FOREACH route_entity IN ARRAY ARRAY[plain, tls, other] LOOP
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
      VALUES (route_entity || '#route', route_entity, 'route', 'http',
              jsonb_build_object('host_header', CASE WHEN route_entity = other THEN 'other.example.net' ELSE 'app.example.net' END), 'test');
  END LOOP;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (backend, backend || '#resource-metrics', 'resource-metrics', 'http', 'test', 'test')
    RETURNING id INTO diagnostic;
  failing.status := 'down';
  failing.fails := 3;
  FOREACH route_entity IN ARRAY ARRAY[plain, tls, other] LOOP
    SELECT * INTO candidate FROM lab_health_check WHERE id = route_entity || '#route';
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

  -- The route reports first. Late backend HTTP and TCP failures keep the same alert.
  SELECT * INTO candidate FROM lab_health_check WHERE id = service || '#web';
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT * INTO candidate FROM lab_health_check WHERE id = service_tcp;
  PERFORM lab_health_incident_step(candidate, failing);
  IF (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = parent) <> 3
  THEN RAISE EXCEPTION 'Four failures did not share the original route alert'; END IF;
  PERFORM lab_health_action(jsonb_build_object('action', 'health_ack', 'id', parent));
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = parent AND ack_at IS NOT NULL)
  THEN RAISE EXCEPTION 'Group leader was not acknowledged'; END IF;

  -- Recovery can arrive in separate batches. Retain the grouping until each child rechecks.
  SELECT * INTO candidate FROM lab_health_check WHERE entity = plain;
  failing.status := 'up';
  failing.oks := 2;
  PERFORM lab_health_incident_step(candidate, failing);
  IF (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = parent AND resolved_at IS NULL) <> 3
  THEN RAISE EXCEPTION 'Leader recovery released unrechecked children'; END IF;
  SELECT * INTO candidate FROM lab_health_check WHERE id = service_tcp;
  PERFORM lab_health_incident_step(candidate, failing);
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = service_tcp
                 AND suppressed_by = parent AND resolved_at IS NOT NULL)
  THEN RAISE EXCEPTION 'A recovered child lost its incident history'; END IF;
  SELECT * INTO candidate FROM lab_health_check WHERE entity = tls;
  failing.status := 'down';
  PERFORM lab_health_incident_step(candidate, failing);
  SELECT id INTO parent FROM lab_health_incident WHERE entity = tls AND suppressed_by IS NULL;
  IF parent IS NULL THEN RAISE EXCEPTION 'A route that still fails must resurface'; END IF;
  SELECT * INTO candidate FROM lab_health_check WHERE id = service || '#web';
  PERFORM lab_health_incident_step(candidate, failing);
  IF (SELECT suppressed_by FROM lab_health_incident WHERE check_id = service || '#web') IS DISTINCT FROM parent
  THEN RAISE EXCEPTION 'Still-failing checks did not regroup after recovery'; END IF;

  INSERT INTO lab_cmdb_relation(child, parent, kind, source)
    VALUES ('service:192.0.2.21:ambiguous', backend, 'runs_on', 'test');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash)
    VALUES ('service:192.0.2.21:ambiguous#web', 'service:192.0.2.21:ambiguous', 'web', 'http',
            '{"url":"http://192.0.2.21:8080/other"}', 'test');
  IF lab_health_route_service(plain, 'app.example.net') IS NOT NULL
  THEN RAISE EXCEPTION 'Ambiguous endpoints must not join an arbitrary service'; END IF;
END $$;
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
