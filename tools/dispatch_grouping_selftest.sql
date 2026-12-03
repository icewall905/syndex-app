-- One automatic investigation per root cause (lab_fix_skip_recovered in sql/lab_agent.sql):
-- a queued Auto health dispatch is skipped when its incident is carried by a parent, or when an earlier automatic
-- investigation (last 30 min) already covers the same host. A lone incident keeps its dispatch.
BEGIN;

DO $$
DECLARE
  h1 text := 'server:192.0.2.31'; h2 text := 'server:192.0.2.32'; h3 text := 'server:192.0.2.33';
  ia bigint; ib bigint; ic bigint; ip bigint; ie bigint;
  da int; db int; dc int; de int;
  ci text;
BEGIN
  FOREACH ci IN ARRAY ARRAY['service:192.0.2.31:a', 'service:192.0.2.31:b', 'service:192.0.2.32:c', 'service:192.0.2.33:e'] LOOP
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
  IF (SELECT status FROM lab_dispatch WHERE id = de) <> 'queued' OR (SELECT status FROM lab_dispatch WHERE id = da) <> 'running' THEN
    RAISE EXCEPTION 'an unrelated dispatch was touched';
  END IF;
END $$;

ROLLBACK;
