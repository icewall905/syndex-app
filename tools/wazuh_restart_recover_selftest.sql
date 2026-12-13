-- Hub restart recovery (wazuh_native_restart_recover): a run the previous hub process held is requeued at once
-- under a new run id, without spending its lease retry, and the crashed row counts as recovered once its retry
-- succeeds. Rolled back.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"id":"045","name":"fixture-restart","ip":"192.0.2.45"},
    "rule":{"id":"5108","level":12,"description":"Fixture restart alert","groups":["syslog"]}}';
  r jsonb; claim jsonb; e bigint; previous bigint; g bigint; dead lab_activity;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  DELETE FROM wazuh_native_analysis;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  IF e IS NULL THEN RAISE EXCEPTION 'Fixture alert was not claimed'; END IF;
  g := (SELECT group_id FROM wazuh_native_analysis WHERE exec_id = e);

  r := lab_action(lab_tok, '{"action":"native_wazuh_restart_recover"}');
  IF (r->>'analysis')::int <> 1 THEN RAISE EXCEPTION 'Restart recovery did not requeue the run: %', r; END IF;
  SELECT * INTO dead FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF dead.status <> 'crashed' OR dead.error <> 'Interrupted by hub restart; requeued' THEN
    RAISE EXCEPTION 'The interrupted run was not closed: %', to_jsonb(dead);
  END IF;
  IF NOT EXISTS (SELECT FROM wazuh_native_analysis WHERE claimed_at IS NULL AND recovery_attempt = 0 AND group_id = g)
     OR (SELECT status FROM wazuh_alert_group WHERE id = g) <> 'analyzing' THEN
    RAISE EXCEPTION 'The requeued run is missing or spent its lease retry';
  END IF;
  IF lab_run_recovered(dead) THEN RAISE EXCEPTION 'A crash counted as recovered before its retry ran'; END IF;

  previous := e;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  e := (claim->>'id')::bigint;
  IF e IS NULL OR e = previous OR claim#>>'{payload,previous_run_id}' <> previous::text THEN
    RAISE EXCEPTION 'The requeued run was not claimable under a new id: %', claim;
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
      'result', '{"verdict":"benign","summary":"Fixture finished after restart"}'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'The retry could not finish: %', r; END IF;
  IF NOT lab_run_recovered(dead) THEN RAISE EXCEPTION 'The crash did not count as recovered after its retry succeeded'; END IF;

  -- nothing left running: a second call is a no-op
  r := lab_action(lab_tok, '{"action":"native_wazuh_restart_recover"}');
  IF (r->>'analysis')::int + (r->>'checks')::int + (r->>'research')::int + (r->>'other')::int <> 0 THEN
    RAISE EXCEPTION 'Restart recovery touched idle work: %', r;
  END IF;
END $$;
ROLLBACK;
