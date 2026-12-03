-- Run against the disposable schema loaded by tools/sql_selftest.sh.
-- Every ticket kind must open: lab_incident_detail is plpgsql, so a variable that shadows a table alias
-- (2026-12-03: INC-W/INC-H broke) only fails when that branch runs.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.7';
  chk text := host || '#web';
  h bigint; w bigint; o int; o2 int; d int; t text; r jsonb;
BEGIN
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (chk, host, 'web', 'http', '{}', 'test');
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (host, chk, 'web', 'http', 'connection refused', 'connection refused') RETURNING id INTO h;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, resolved_at)
    VALUES (host, chk, 'web', 'http', 'timeout', 'timeout', now()) ;
  INSERT INTO wazuh_alert_group(fingerprint, agent, rule_id, rule_level, max_level, description)
    VALUES ('test|1', '192.0.2.7', '5710', 10, 10, 'Test finding') RETURNING id INTO w;
  INSERT INTO lab_overseer(fingerprint, source, title, status, exec_id, report, finished_at)
    VALUES ('fp', 'n8n', 'test error', 'done', 42, '{"summary": "Fixed: test", "fix_status": "fixed"}', now()) RETURNING id INTO o;
  INSERT INTO lab_overseer(fingerprint, source, title, status, why, finished_at)
    VALUES ('fp', 'n8n', 'test error', 'skipped', 'another investigation is running', now()) RETURNING id INTO o2;
  INSERT INTO lab_dispatch(source_slug, ref, title, status) VALUES ('ci', 'service:192.0.2.7:web', 'web is down', 'queued') RETURNING id INTO d;

  FOREACH t IN ARRAY ARRAY['INC-H-' || h, 'INC-W-' || w, 'INC-O-' || o, 'INC-D-' || d] LOOP
    r := lab_incident_detail(t);
    IF NOT coalesce((r->>'ok')::boolean, false) OR jsonb_array_length(r->'timeline') = 0 THEN
      RAISE EXCEPTION 'incident % did not open: %', t, r;
    END IF;
  END LOOP;
  IF (SELECT status FROM lab_incidents WHERE ticket = 'INC-O-' || o) <> 'resolved'
     OR (SELECT status FROM lab_incidents WHERE ticket = 'INC-D-' || d) <> 'analyzing'
     OR (SELECT status FROM lab_incidents WHERE ticket = 'INC-O-' || o2) <> 'not_investigated'
  THEN RAISE EXCEPTION 'Overseer / dispatch incidents have the wrong status'; END IF;
  IF (lab_incident_search(jsonb_build_object('q', 'INC-O-' || o))->>'total')::int <> 1
  THEN RAISE EXCEPTION 'searching an INC-O ticket did not find it'; END IF;
END $$;
ROLLBACK;
