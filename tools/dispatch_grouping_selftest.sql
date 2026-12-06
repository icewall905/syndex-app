-- One automatic investigation per root cause (lab_fix_skip_recovered in sql/lab_agent.sql):
-- a queued Auto health dispatch is skipped when its incident is carried by a parent, or when an earlier automatic
-- investigation (last 30 min) already covers the same host. A lone incident keeps its dispatch.
BEGIN;

DO $$
DECLARE
  h1 text := 'server:192.0.2.31'; h2 text := 'server:192.0.2.32'; h3 text := 'server:192.0.2.33';
  ia bigint; ib bigint; ic bigint; ip bigint; ie bigint; iff bigint;
  da int; db int; dc int; de int; df int;
  ci text;
BEGIN
  FOREACH ci IN ARRAY ARRAY['service:192.0.2.31:a', 'service:192.0.2.31:b', 'service:192.0.2.32:c', 'service:192.0.2.33:e', 'service:192.0.2.34:f'] LOOP
    INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES (ci || '#web', ci, 'web', 'http', '{}', 'test');
    INSERT INTO lab_cmdb_relation (child, parent, kind, source) VALUES (ci, 'server:' || split_part(ci, ':', 2), 'runs_on', 'test');
  END LOOP;
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES (h2 || '#ping', h2, 'ping', 'tcp', '{}', 'test');

  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES ('service:192.0.2.31:a', 'service:192.0.2.31:a#web', 'web', 'http', 'down', 'down') RETURNING id INTO ia;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES ('service:192.0.2.31:b', 'service:192.0.2.31:b#web', 'web', 'http', 'down', 'down') RETURNING id INTO ib;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES (h2, h2 || '#ping', 'ping', 'tcp', 'down', 'down') RETURNING id INTO ip;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
  VALUES ('service:192.0.2.32:c', 'service:192.0.2.32:c#web', 'web', 'http', 'down', 'down', ip) RETURNING id INTO ic;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES ('service:192.0.2.33:e', 'service:192.0.2.33:e#web', 'web', 'http', 'down', 'down') RETURNING id INTO ie;

  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES ('service:192.0.2.34:f', 'service:192.0.2.34:f#web', 'web', 'http', 'down', 'down') RETURNING id INTO iff;
  INSERT INTO lab_dispatch (source_slug, ref, instructions, status) VALUES ('health', iff::text, 'Auto: test', 'queued') RETURNING id INTO df;
  -- the host is parked (switched off on purpose): its services are not investigated, and parking snoozes the incident
  PERFORM lab_cmdb_operation('{"action":"cmdb_park","entity":"server:192.0.2.34","reason":"spare","by":"test"}');
  IF (SELECT snoozed_until FROM lab_health_incident WHERE id = iff) IS DISTINCT FROM 'infinity'::timestamptz THEN
    RAISE EXCEPTION 'parking did not snooze the incident on the parked host';
  END IF;
  INSERT INTO lab_dispatch (source_slug, ref, instructions, status, created_at, started_at)
  VALUES ('health', ia::text, 'Auto: test', 'running', now() - interval '5 minutes', now() - interval '4 minutes') RETURNING id INTO da;
  INSERT INTO lab_dispatch (source_slug, ref, instructions, status) VALUES ('health', ib::text, 'Auto: test', 'queued') RETURNING id INTO db;
  INSERT INTO lab_dispatch (source_slug, ref, instructions, status) VALUES ('health', ic::text, 'Auto: test', 'queued') RETURNING id INTO dc;
  INSERT INTO lab_dispatch (source_slug, ref, instructions, status) VALUES ('health', ie::text, 'Auto: test', 'queued') RETURNING id INTO de;

  IF lab_health_host('service:192.0.2.31:a') IS DISTINCT FROM h1 OR lab_health_host(h1) IS DISTINCT FROM h1
     OR lab_health_host('service:192.0.2.99:none') IS NOT NULL THEN
    RAISE EXCEPTION 'lab_health_host resolved the wrong server';
  END IF;

  PERFORM lab_fix_skip_recovered();

  IF (SELECT status FROM lab_dispatch WHERE id = db) <> 'skipped'
     OR (SELECT (report->>'covered_by')::int FROM lab_dispatch WHERE id = db) IS DISTINCT FROM da THEN
    RAISE EXCEPTION 'same-host dispatch was not folded into the running one: %', (SELECT report FROM lab_dispatch WHERE id = db);
  END IF;
  IF (SELECT status FROM lab_dispatch WHERE id = dc) <> 'skipped'
     OR (SELECT (report->>'carried_by')::bigint FROM lab_dispatch WHERE id = dc) IS DISTINCT FROM ip THEN
    RAISE EXCEPTION 'carried incident kept its own dispatch: %', (SELECT report FROM lab_dispatch WHERE id = dc);
  END IF;
  IF (SELECT status FROM lab_dispatch WHERE id = df) <> 'skipped' OR NOT (SELECT (report->>'parked')::boolean FROM lab_dispatch WHERE id = df) THEN
    RAISE EXCEPTION 'a dispatch on a parked host was not skipped: %', (SELECT report FROM lab_dispatch WHERE id = df);
  END IF;
  PERFORM lab_cmdb_operation('{"action":"cmdb_unpark","entity":"server:192.0.2.34","by":"test"}');
  IF (SELECT snoozed_until FROM lab_health_incident WHERE id = iff) IS NOT NULL OR lab_cmdb_is_parked('service:192.0.2.34:f') THEN
    RAISE EXCEPTION 'unpark did not restore the incident';
  END IF;
  IF (SELECT status FROM lab_dispatch WHERE id = de) <> 'queued' OR (SELECT status FROM lab_dispatch WHERE id = da) <> 'running' THEN
    RAISE EXCEPTION 'an unrelated dispatch was touched';
  END IF;
END $$;

DO $$
DECLARE
  host text := 'server:192.0.2.35';
  app text := 'service:192.0.2.35:photos';
  route text := 'group:route:192.0.2.60:photos';
  api text := 'service:192.0.2.35:scraper';
  storm bigint; app_inc bigint; api_inc bigint; did int; r jsonb;
BEGIN
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (host, host || '#storm', 'correlated', 'storm', 'down', 'down') RETURNING id INTO storm;
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES
    (app || '#container', app, 'container', 'container', '{}', 'test'),
    (route || '#route', route, 'route', 'http', '{"url":"https://sample.example.net/healthz"}', 'test'),
    (api || '#web', api, 'web', 'http', '{}', 'test');
  INSERT INTO lab_cmdb_relation (child, parent, kind, source) VALUES (route, app, 'exposed_by', 'test');
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (app, app || '#container', 'container', 'container', 'down', 'down', storm) RETURNING id INTO app_inc;
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (route, route || '#route', 'route', 'http', '502', '502', storm);
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (api, api || '#web', 'web', 'http', 'down', 'down', storm) RETURNING id INTO api_inc;

  INSERT INTO lab_dispatch (source_slug, ref, status) VALUES ('health', storm::text, 'running') RETURNING id INTO did;
  PERFORM lab_dispatch_done(did, '{"summary":"Host up","fix_status":"fixed"}', false);
  IF (SELECT ack_at FROM lab_health_incident WHERE id = storm) IS NOT NULL THEN
    RAISE EXCEPTION 'A partial host repair hid the open storm';
  END IF;
  r := lab_dispatch_create('health', storm::text, '');
  did := (r->>'dispatch_id')::int;
  IF NOT EXISTS (SELECT 1 FROM lab_dispatch WHERE id = did AND ref = storm::text
      AND status IN ('queued', 'running') AND jsonb_array_length(context->'carried_incidents') = 3)
    OR EXISTS (SELECT 1 FROM lab_dispatch WHERE context->>'repair_storm' = storm::text) THEN
    RAISE EXCEPTION 'Expected one parent job with every carried alert: %', r;
  END IF;
  IF (lab_dispatch_create('health', storm::text, 'Repair remaining checks.')->>'ok')::boolean THEN
    RAISE EXCEPTION 'Repeated dispatch duplicated the repair queue';
  END IF;
  PERFORM lab_dispatch_done(did, '{"summary":"Still failing","fix_status":"needs_human"}', false);
  r := lab_dispatch_create('health', storm::text, 'Repair remaining checks.');
  did := (r->>'dispatch_id')::int;
  IF NOT EXISTS (SELECT 1 FROM lab_dispatch WHERE id = did AND ref = storm::text
      AND status IN ('queued', 'running'))
    OR EXISTS (SELECT 1 FROM lab_dispatch WHERE context->>'repair_storm' = storm::text) THEN
    RAISE EXCEPTION 'An older client must also create only one parent job: %', r;
  END IF;
  PERFORM lab_dispatch_done(did, '{"summary":"Still failing","fix_status":"needs_human"}', false);

  -- Existing per-workload rows still skip recovered checks and verify repairs.
  INSERT INTO lab_dispatch (source_slug, ref, status, context)
    VALUES ('health', app_inc::text, 'queued', jsonb_build_object('repair_storm', storm, 'repair_target', app)),
           ('health', api_inc::text, 'queued', jsonb_build_object('repair_storm', storm, 'repair_target', api));

  UPDATE lab_health_incident SET resolved_at = now() WHERE id IN (app_inc, api_inc);
  PERFORM lab_fix_skip_recovered();
  IF NOT EXISTS (SELECT 1 FROM lab_dispatch WHERE ref = api_inc::text AND status = 'skipped') THEN
    RAISE EXCEPTION 'Recovered workload retained its queued repair';
  END IF;
  UPDATE lab_dispatch SET status = 'running' WHERE ref = app_inc::text RETURNING id INTO did;
  r := lab_dispatch_start(did, '105');
  IF r->'context'->>'repair_target' IS DISTINCT FROM app
    OR r->'context'->'remaining_checks'->0->>'entity' IS DISTINCT FROM route THEN
    RAISE EXCEPTION 'Claim did not refresh the failing checks after primary recovery: %', r;
  END IF;
  IF lab_dispatch_probe(did, 105, now())->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'Repair counted as recovered without an independent sample';
  END IF;
  INSERT INTO lab_health_state (check_id, status, checked_at, detail)
    VALUES (route || '#route', 'up', now(), 'HTTP 200');
  IF lab_dispatch_probe(did, 105, now())->>'status' IS DISTINCT FROM 'up' THEN
    RAISE EXCEPTION 'Fresh route sample did not verify recovery';
  END IF;

  UPDATE lab_health_check SET spec = '{"host":"192.0.2.35","container":"photos-old","note":"Container is running"}'
    WHERE id = app || '#container';
  UPDATE lab_health_incident SET resolved_at = NULL WHERE id = app_inc;
  INSERT INTO lab_dispatch (source_slug, ref, status, context, report)
    VALUES ('health', app_inc::text, 'done', jsonb_build_object('repair_storm', storm, 'repair_target', app,
      'remaining_checks', jsonb_build_array(jsonb_build_object('check_id', app || '#container', 'hash', 'test'))),
      jsonb_build_object('monitoring_fixes', jsonb_build_array(
        jsonb_build_object('check_id', app || '#container', 'container', 'photos-new', 'evidence', 'Observed running replacement'),
        jsonb_build_object('check_id', api || '#web', 'path', '/unrelated', 'evidence', 'Outside target'))))
  RETURNING id INTO did;
  IF lab_dispatch_apply_monitoring(did, app || '#container', 'other')->>'ok' IS DISTINCT FROM 'false'
    OR lab_dispatch_apply_monitoring(did, api || '#web', '/unrelated')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Accepted a changed or out-of-scope proposal';
  END IF;
  r := lab_dispatch_apply_monitoring(did, app || '#container', 'photos-new');
  IF r->>'changed' IS DISTINCT FROM '1'
    OR (SELECT spec->>'container' FROM lab_health_check WHERE id = app || '#container') IS DISTINCT FROM 'photos-new'
    OR lab_dispatch_apply_monitoring(did, app || '#container', 'photos-new')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Monitoring proposal was not applied exactly once: %', r;
  END IF;
END $$;

ROLLBACK;
