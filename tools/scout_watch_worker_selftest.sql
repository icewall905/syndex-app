BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  owner_id text := 'native-watch:00000000000000000000000000000001';
  obs jsonb := '{"hosts":[{"addr":"198.51.100.26","src":"wg","wg":"fixture-peer-001"}]}';
  ingest jsonb;
  claims jsonb;
  finish jsonb;
  sid int;
BEGIN
  DELETE FROM lab_settings WHERE key = 'scout.watch_runtime';
  INSERT INTO lab_settings (key, value) VALUES
    ('site.network.router', '"198.51.100.1"'), ('site.site.networks', '["198.51.100.0/24"]')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.watch';
  UPDATE lab_syndex_setting SET value = 'false' WHERE key IN ('scout.enabled', 'scout.scan_new_now');
  UPDATE lab_syndex_setting SET value = '["198.51.100.0/24"]' WHERE key = 'scout.networks';
  ingest := jsonb_build_object('action', 'ingest', 'run_id', owner_id, 'router', '198.51.100.1', 'obs', obs);
  IF lab_scout_watch_worker(tok, '{"action":"start"}')->>'go' IS DISTINCT FROM 'false'
     OR lab_scout_watch_worker(tok, ingest)->>'skipped' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Native worker ran before takeover';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('scout.watch_runtime', 'native');
  IF lab_scout_watch_start(tok)->>'go' IS DISTINCT FROM 'false'
     OR lab_scout_watch(tok, obs)->>'skipped' IS DISTINCT FROM 'true'
     OR lab_scout_watch_worker(tok, '{"action":"start"}')->>'go' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Takeover did not fence the legacy workflow';
  END IF;
  IF lab_scout_watch_worker(tok, ingest || '{"router":"198.51.100.2"}')->>'error' IS NULL THEN
    RAISE EXCEPTION 'Worker accepted a different router';
  END IF;
  claims := lab_scout_watch_worker(tok, ingest);
  IF claims->>'seen' IS DISTINCT FROM '1' THEN RAISE EXCEPTION 'Native ingest failed: %', claims; END IF;
  DELETE FROM lab_scout_scan WHERE addr = '198.51.100.26';
  PERFORM lab_scout_queue_scan(d.id, d.last_addr, 'manual') FROM lab_scout_device d WHERE d.last_addr = '198.51.100.26';
  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.scan_new_now';
  claims := lab_scout_watch_worker(tok, ingest);
  sid := (claims->'scans'->0->>'id')::int;
  IF sid IS NULL OR (SELECT exec_id FROM lab_scout_scan WHERE id = sid) IS DISTINCT FROM owner_id THEN
    RAISE EXCEPTION 'Native scan was not claimed by this tick';
  END IF;
  finish := jsonb_build_object('action', 'finish', 'scan_id', sid, 'run_id', owner_id,
    'obs', '{"up":true,"parts":["tcp"],"ports":[{"proto":"tcp","port":443,"state":"open"}]}'::jsonb);
  IF lab_scout_watch_worker(tok, finish || '{"run_id":"native-watch:00000000000000000000000000000002"}')->>'skipped'
     IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Another tick finished this scan'; END IF;
  DELETE FROM lab_settings WHERE key = 'scout.watch_runtime';
  IF lab_scout_watch_worker(tok, finish)->>'state' IS DISTINCT FROM 'done' THEN
    RAISE EXCEPTION 'In-flight scan failed to finish after rollback';
  END IF;
  IF lab_scout_watch_worker(tok, finish)->>'skipped' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Worker repeated a completed scan';
  END IF;
  IF lab_scout_watch_start(tok)->>'go' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Legacy watch did not resume'; END IF;
END $$;
ROLLBACK;
