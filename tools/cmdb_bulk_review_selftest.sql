BEGIN;
DO $$
DECLARE
  action jsonb := '{"action":"cmdb_rel_approve_all","actor":"ui"}';
  result jsonb;
BEGIN
  INSERT INTO lab_cmdb_relation (child, parent, kind, state, confidence, source)
  SELECT 'service:test:bulk-' || i, 'server:192.0.2.1', 'depends_on', 'proposed', 'probable', 'selftest'
    FROM generate_series(1, 301) i;
  INSERT INTO lab_cmdb_relation (child, parent, kind, state, confidence, source)
  VALUES
    ('service:test:probable', 'server:192.0.2.1', 'runs_on', 'current', 'probable', 'selftest'),
    ('service:test:conflict', 'server:192.0.2.1', 'runs_on', 'proposed', 'probable', 'selftest'),
    ('service:test:conflict', 'server:192.0.2.2', 'runs_on', 'proposed', 'probable', 'selftest'),
    ('service:test:verified', 'server:192.0.2.1', 'runs_on', 'current', 'verified', 'selftest'),
    ('service:test:retired', 'server:192.0.2.1', 'runs_on', 'retired', 'probable', 'selftest');

  result := lab_cmdb_operation(action);
  IF result <> '{"ok":true,"approved":302,"conflicts":2}'::jsonb THEN
    RAISE EXCEPTION 'Unexpected bulk approval result: %', result;
  END IF;
  IF (SELECT count(*) FROM lab_cmdb_relation
      WHERE source = 'selftest' AND state = 'current' AND confidence = 'verified'
        AND evidence->>'reviewed_by' = 'ui') <> 302
     OR (SELECT count(*) FROM lab_cmdb_relation_history WHERE child LIKE 'service:test:%'
         AND change = 'approved' AND actor = 'ui') <> 302 THEN
    RAISE EXCEPTION 'Bulk review did not apply and audit individual approvals';
  END IF;
  IF (SELECT count(*) FROM lab_cmdb_relation WHERE child = 'service:test:conflict' AND state = 'proposed') <> 2
     OR NOT EXISTS (SELECT FROM lab_cmdb_relation WHERE child = 'service:test:retired' AND state = 'retired') THEN
    RAISE EXCEPTION 'Bulk review changed an ineligible relationship';
  END IF;
  IF lab_cmdb_operation(action) <> '{"ok":true,"approved":0,"conflicts":2}'::jsonb THEN
    RAISE EXCEPTION 'Retry changed relationships';
  END IF;
END $$;
ROLLBACK;
