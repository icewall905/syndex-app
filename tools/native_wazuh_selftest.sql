BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"name":"fixture-host"},"rule":{"id":"90001","level":10,"description":"Fixture alert","groups":[]},"full_log":"original fixture"}';
  request jsonb := jsonb_build_object('action', 'native_wazuh_ingest', 'token', tok, 'alert', alert);
  legacy jsonb; result jsonb; queued wazuh_native_analysis;
BEGIN
  DELETE FROM lab_settings WHERE key = 'wazuh.runtime';
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  IF lab_action(lab_tok, request)->>'runtime' IS DISTINCT FROM 'n8n'
     OR EXISTS (SELECT FROM wazuh_alert_group WHERE agent = 'fixture-host') THEN
    RAISE EXCEPTION 'Native intake wrote before takeover';
  END IF;
  legacy := wazuh_ingest(alert, '22', tok);
  IF legacy->>'analyze' IS DISTINCT FROM 'yes'
     OR EXISTS (SELECT FROM wazuh_native_analysis) THEN
    RAISE EXCEPTION 'Legacy intake contract changed';
  END IF;
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute'
    WHERE fingerprint = 'fixture-host|90001|';
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native');
  IF lab_action(lab_tok, request || '{"token":"invalid"}')->>'rejected' IS DISTINCT FROM 'true'
     OR (SELECT count FROM wazuh_alert_group WHERE fingerprint = 'fixture-host|90001|') <> 1 THEN
    RAISE EXCEPTION 'Native intake accepted an invalid webhook token';
  END IF;
  result := wazuh_ingest(alert, '23', tok);
  SELECT * INTO queued FROM wazuh_native_analysis;
  IF result->>'analyze' IS DISTINCT FROM 'no' OR result->>'queued' IS DISTINCT FROM 'true'
     OR queued.exec_id IS NULL OR queued.exec_id < 8000000000000000
     OR (SELECT exec_id FROM wazuh_alert_group WHERE id = queued.group_id) IS DISTINCT FROM queued.exec_id::text
     OR queued.payload::text NOT LIKE '%original fixture%' THEN
    RAISE EXCEPTION 'Forwarded alert was not durably handed to native intake: %', result;
  END IF;
  result := lab_action(lab_tok, request || jsonb_build_object('alert', alert || '{"full_log":"duplicate fixture"}'));
  IF result->>'queued' IS DISTINCT FROM 'false' OR result->>'disposition' IS DISTINCT FROM 'deduped'
     OR (SELECT count(*) FROM wazuh_native_analysis) <> 1
     OR (SELECT payload FROM wazuh_native_analysis) IS DISTINCT FROM queued.payload THEN
    RAISE EXCEPTION 'Repeat intake replaced or duplicated native analysis evidence';
  END IF;
  IF EXISTS (SELECT FROM wazuh_claim_snoozed('24')) THEN
    RAISE EXCEPTION 'Legacy snooze scheduler ran after takeover';
  END IF;
END $$;
ROLLBACK;
