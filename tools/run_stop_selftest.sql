BEGIN;
DO $$
DECLARE
  stopped text := '12345';
  group_id bigint;
  dispatch_id int;
BEGIN
  UPDATE lab_agent SET meta = '{"running":[{"id":12345},{"id":12346}],"active":true}' WHERE slug IN ('wazuh', 'dispatcher');
  INSERT INTO lab_dispatch(source_slug, ref, exec_id, status) VALUES ('health', '1', stopped::bigint, 'running') RETURNING id INTO dispatch_id;

  PERFORM lab_run_stop_sync('dispatcher', stopped, 'finished');
  IF (SELECT status FROM lab_dispatch WHERE id = dispatch_id) <> 'running'
    OR (SELECT meta->'running' FROM lab_agent WHERE slug = 'dispatcher') <> '[{"id":12346}]'
  THEN RAISE EXCEPTION 'An organically finished execution was marked canceled or left in running metadata'; END IF;

  PERFORM lab_run_stop_sync('dispatcher', stopped, 'canceled');
  IF (SELECT status FROM lab_dispatch WHERE id = dispatch_id) <> 'skipped' OR lab_fix_busy()
  THEN RAISE EXCEPTION 'A canceled Dispatcher execution still owns the queue'; END IF;

  INSERT INTO wazuh_alert_group(fingerprint, agent, rule_id, rule_level, max_level, status, exec_id)
    VALUES ('run-stop-test', 'Example', '1', 10, 10, 'analyzing', stopped) RETURNING id INTO group_id;
  INSERT INTO wazuh_group_activity(group_id, kind, actor, status, exec_id)
    VALUES (group_id, 'investigation', 'agent', 'running', stopped);
  PERFORM lab_run_stop_sync('wazuh', stopped, 'canceled');
  IF (SELECT status FROM wazuh_alert_group WHERE id = group_id) <> 'needs_action'
    OR EXISTS (SELECT 1 FROM wazuh_group_activity WHERE exec_id = stopped AND status = 'running')
    OR (SELECT meta->'running' FROM lab_agent WHERE slug = 'wazuh') <> '[{"id":12346}]'
  THEN RAISE EXCEPTION 'A canceled Wazuh execution was left in progress'; END IF;
END $$;
ROLLBACK;
