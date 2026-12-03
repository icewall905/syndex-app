-- Run against the disposable schema loaded by tools/sql_selftest.sh.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.7';
  web text := host || '#web';
  metrics text := host || '#resource-thresholds';
  diagnostic bigint;
  outage bigint;
  wording jsonb;
  recovered jsonb;
BEGIN
  INSERT INTO lab_status_infra(entity, name) VALUES (host, 'Test hypervisor');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES
    (web, host, 'web', 'http', '{}', 'test'),
    (metrics, host, 'resource-thresholds', 'http', '{}', 'test');
  INSERT INTO lab_health_state(check_id, status) VALUES (web, 'up'), (metrics, 'down');
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (host, metrics, 'resource-thresholds', 'http', 'SMART warning', 'SMART warning')
    RETURNING id INTO diagnostic;
  INSERT INTO lab_status_incident(health_incident, health_incidents, title, components)
    VALUES (diagnostic, ARRAY[diagnostic], 'False outage from an earlier release', ARRAY['Test hypervisor']);

  IF NOT EXISTS (SELECT 1 FROM lab_status_components() WHERE name = 'Test hypervisor' AND status = 'up' AND checks = ARRAY[web])
     OR cardinality(lab_status_affected(diagnostic)) <> 0
     OR jsonb_array_length(lab_status_view()->'incidents') <> 0
  THEN RAISE EXCEPTION 'A diagnostic failure leaked into public status'; END IF;
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = diagnostic AND resolved_at IS NULL)
     OR EXISTS (SELECT 1 FROM lab_status_incident WHERE health_incident = diagnostic AND state <> 'resolved')
  THEN RAISE EXCEPTION 'Public cleanup affected the private incident'; END IF;

  UPDATE lab_health_state SET status = 'down' WHERE check_id = web;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (host, web, 'web', 'http', 'timeout', 'timeout', diagnostic) RETURNING id INTO outage;
  wording := lab_status_tick()->'pending'->0;
  IF lab_status_view()->>'overall' IS DISTINCT FROM 'major'
     OR lab_status_view()->'incidents'->0->>'title' IS DISTINCT FROM 'Test hypervisor is unavailable'
     OR NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE health_incident = outage AND state = 'investigating')
  THEN RAISE EXCEPTION 'Actual availability failure did not reach status'; END IF;
  IF wording->>'claim' IS NULL OR jsonb_array_length(lab_status_tick()->'pending') <> 0 THEN
    RAISE EXCEPTION 'Wording was not claimed exclusively';
  END IF;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = outage;
  UPDATE lab_health_state SET status = 'up' WHERE check_id = web;
  recovered := lab_status_tick()->'pending'->0;
  IF recovered->>'phase' IS DISTINCT FROM 'resolved' OR recovered->>'claim' IS NULL
     OR recovered->>'claim' = wording->>'claim' THEN RAISE EXCEPTION 'Recovery needs a new wording claim'; END IF;
  IF (lab_status_write(jsonb_build_array(wording || '{"text":"Still investigating."}'))->>'written')::int <> 0
     OR (lab_status_write(jsonb_build_array(recovered || '{"text":"Working normally again."}'))->>'written')::int <> 1
  THEN RAISE EXCEPTION 'Wording write did not enforce the active claim'; END IF;
END $$;
ROLLBACK;
