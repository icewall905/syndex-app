-- Correlated host incidents (lab_health_correlate): sibling failures on one host in a short window become one incident.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.30';
  other_host text := 'server:192.0.2.31';
  svc text[] := ARRAY['service:192.0.2.30:alpha', 'service:192.0.2.30:beta', 'service:192.0.2.30:gamma', 'service:192.0.2.30:delta'];
  route text := 'group:route:192.0.2.60:alpha';
  lone text := 'service:192.0.2.31:solo';
  e text;
  c lab_health_check;
  st lab_health_state;
  storm bigint;
BEGIN
  INSERT INTO lab_settings VALUES ('health_auto_dispatch', 'false') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  DELETE FROM lab_settings WHERE key IN ('health_storm_min', 'health_storm_window_min');
  FOREACH e IN ARRAY svc LOOP
    INSERT INTO lab_cmdb_relation(child, parent, kind, source) VALUES (e, host, 'runs_on', 'test');
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (e || '#container', e, 'container', 'container', '{}', 'test');
  END LOOP;
  INSERT INTO lab_cmdb_relation(child, parent, kind, source, requirement, evidence)
    VALUES (route, svc[1], 'exposed_by', 'test', 'required', '{"backend":"http://192.0.2.30:8080"}'),
           (route, 'service:192.0.2.60:traefik', 'runs_on', 'test', 'required', '{}'),
           ('service:192.0.2.60:traefik', 'server:192.0.2.60', 'runs_on', 'test', 'required', '{}'),
           (lone, other_host, 'runs_on', 'test', 'required', '{}');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES
    (route || '#route', route, 'route', 'http', '{"host_header":"alpha.example.net"}', 'test'),
    (lone || '#container', lone, 'container', 'container', '{}', 'test');

  IF lab_health_host(route) IS DISTINCT FROM host THEN RAISE EXCEPTION 'Route did not resolve to its backend host'; END IF;

  st.status := 'down'; st.fails := 3; st.oks := 0;
  st.detail := 'the container stopped on 0001-01-01 00:00:00 UTC (it crashed, exit code 128)';
  -- Two failures and the route behind the first: no storm yet.
  SELECT * INTO c FROM lab_health_check WHERE id = svc[1] || '#container'; PERFORM lab_health_incident_step(c, st);
  st.detail := 'HTTP 502';
  SELECT * INTO c FROM lab_health_check WHERE id = route || '#route'; PERFORM lab_health_incident_step(c, st);
  st.detail := 'the container stopped on 0001-01-01 00:00:00 UTC (it crashed, exit code 127)';
  SELECT * INTO c FROM lab_health_check WHERE id = svc[2] || '#container'; PERFORM lab_health_incident_step(c, st);
  SELECT * INTO c FROM lab_health_check WHERE id = lone || '#container'; PERFORM lab_health_incident_step(c, st);
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE kind = 'storm') THEN RAISE EXCEPTION 'Storm opened below the threshold'; END IF;

  -- Third visible failure on the host: one storm carries all of them, routes included, and not the other host.
  SELECT * INTO c FROM lab_health_check WHERE id = svc[3] || '#container'; PERFORM lab_health_incident_step(c, st);
  SELECT id INTO storm FROM lab_health_incident WHERE kind = 'storm' AND resolved_at IS NULL;
  IF storm IS NULL OR (SELECT entity FROM lab_health_incident WHERE id = storm) <> host THEN RAISE EXCEPTION 'No storm on the host'; END IF;
  IF (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = storm AND resolved_at IS NULL) <> 4
  THEN RAISE EXCEPTION 'Storm should carry 3 containers and the route, got %',
    (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = storm); END IF;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE entity = lone AND suppressed_by IS NOT NULL)
  THEN RAISE EXCEPTION 'Another host joined the storm'; END IF;
  IF (lab_health_storm_signature(storm)->'classes'->0->>'class') <> 'containers never started (Created)'
  THEN RAISE EXCEPTION 'Signature missed the shared class: %', lab_health_storm_signature(storm); END IF;
  IF (SELECT last_detail FROM lab_health_incident WHERE id = storm) !~ '^[^|]+ 4 checks on 4 items'
  THEN RAISE EXCEPTION 'Storm summary: %', (SELECT last_detail FROM lab_health_incident WHERE id = storm); END IF;

  -- A late failure joins the open storm.
  SELECT * INTO c FROM lab_health_check WHERE id = svc[4] || '#container'; PERFORM lab_health_incident_step(c, st);
  IF (SELECT suppressed_by FROM lab_health_incident WHERE entity = svc[4]) IS DISTINCT FROM storm
  THEN RAISE EXCEPTION 'Late failure did not join the storm'; END IF;

  -- Recovery: the storm stays while anything is open, then closes itself.
  st.status := 'up'; st.oks := 2; st.fails := 0;
  FOREACH e IN ARRAY svc[1:3] LOOP
    SELECT * INTO c FROM lab_health_check WHERE id = e || '#container'; PERFORM lab_health_incident_step(c, st);
  END LOOP;
  SELECT * INTO c FROM lab_health_check WHERE id = route || '#route'; PERFORM lab_health_incident_step(c, st);
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE id = storm AND resolved_at IS NOT NULL) THEN RAISE EXCEPTION 'Storm closed early'; END IF;
  SELECT * INTO c FROM lab_health_check WHERE id = svc[4] || '#container'; PERFORM lab_health_incident_step(c, st);
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = storm AND resolution = 'all checks recovered')
  THEN RAISE EXCEPTION 'Storm did not close after its last child recovered'; END IF;

  -- Resolving a storm by hand resolves what it carries.
  st.status := 'down'; st.fails := 3; st.oks := 0;
  FOREACH e IN ARRAY svc[1:3] LOOP
    SELECT * INTO c FROM lab_health_check WHERE id = e || '#container'; PERFORM lab_health_incident_step(c, st);
  END LOOP;
  SELECT id INTO storm FROM lab_health_incident WHERE kind = 'storm' AND resolved_at IS NULL;
  IF storm IS NULL THEN RAISE EXCEPTION 'Second storm did not open'; END IF;
  PERFORM lab_health_action(jsonb_build_object('action', 'health_resolve', 'id', storm, 'note', 'fixed the mount'));
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE entity = ANY(svc) AND resolved_at IS NULL)
  THEN RAISE EXCEPTION 'Manual storm resolve left children open'; END IF;
END $$;
ROLLBACK;
