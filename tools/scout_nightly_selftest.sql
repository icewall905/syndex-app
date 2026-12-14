BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  claimed jsonb;
  rid int;
  eid bigint;
  replay jsonb;
  batch jsonb;
  wiki_slug text;
  scan_id int;
BEGIN
  DELETE FROM lab_settings WHERE key = 'scout.runtime';
  UPDATE lab_agent SET workflow_id = 'scout-fixture', meta = '{"running":[],"webhooks":[{"name":"legacy"}]}' WHERE slug = 'scout';
  IF NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug = 'scout') THEN
    RAISE EXCEPTION 'Legacy Scout disappeared from the collector before takeover';
  END IF;
  IF lab_action(tok, '{"action":"native_scout_shadow_plan"}')->>'error' IS NOT NULL
     OR EXISTS (SELECT FROM lab_scout_run WHERE status = 'running') THEN
    RAISE EXCEPTION 'Scout shadow could not read its plan without claiming';
  END IF;
  IF lab_action(tok, '{"action":"native_scout_claim","manual":true,"ready":true}')->>'runtime' IS DISTINCT FROM 'n8n' THEN
    RAISE EXCEPTION 'Hub cannot identify legacy ownership';
  END IF;
  IF lab_scout_native_start(tok, true)->>'start' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native Scout claimed without ownership';
  END IF;
  claimed := lab_scout_start(tok, '182', true);
  rid := (claimed->>'run_id')::int;
  IF claimed->>'exec_id' IS DISTINCT FROM '182' OR
     (SELECT runtime FROM lab_scout_run WHERE id = rid) IS DISTINCT FROM 'n8n' THEN
    RAISE EXCEPTION 'Default legacy claim failed: %', claimed;
  END IF;

  PERFORM pg_advisory_xact_lock(hashtext('lab-scout'));
  INSERT INTO lab_settings (key, value) VALUES ('scout.runtime', 'native');
  IF EXISTS (SELECT FROM lab_agents_due() WHERE slug = 'scout') THEN
    RAISE EXCEPTION 'Collector still polls native-owned Scout';
  END IF;
  IF lab_action(tok, '{"action":"native_scout_shadow_plan"}')->>'error' IS NULL THEN
    RAISE EXCEPTION 'Scout shadow accepted a plan after native takeover';
  END IF;
  IF lab_action(tok, '{"action":"native_scout_claim","manual":true,"ready":false}')->>'error'
     IS DISTINCT FROM 'Native Scout worker is unavailable' THEN
    RAISE EXCEPTION 'Unconfigured hub accepted a native claim';
  END IF;
  IF lab_scout_start(tok, '183', true)->>'start' IS DISTINCT FROM 'false' OR
     lab_scout_start(tok, '184', false)->>'start' IS DISTINCT FROM 'false' OR
     lab_scout_native_start(tok, true)->>'why' IS DISTINCT FROM 'a scout run is already going' THEN
    RAISE EXCEPTION 'Takeover did not preserve the active legacy lease';
  END IF;
  IF lab_scout_finish(tok, rid, '{}', false)->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Legacy lease could not finish during takeover';
  END IF;

  UPDATE lab_syndex_setting SET value = 'false' WHERE key IN ('scout.enabled', 'maintenance.enabled', 'scout.polish');
  IF lab_scout_native_start(tok, false)->>'why' IS DISTINCT FROM 'nightly run is off' THEN
    RAISE EXCEPTION 'Native scheduled claim disregarded the nightly setting';
  END IF;
  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.enabled';
  UPDATE lab_syndex_setting SET value = to_jsonb((now() AT TIME ZONE 'UTC')::time::text)
   WHERE key = 'scout.run_at';
  claimed := lab_action(tok, '{"action":"native_scout_claim","ready":true}');
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  PERFORM lab_ingest(jsonb_build_object('slug', 'scout', 'meta', '{"running":[{"id":"555"}]}',
    'runs', jsonb_build_array(jsonb_build_object('id', eid, 'started', now(), 'stopped', now(), 'status', 'success'))));
  replay := lab_agent_view(tok, 'scout');
  IF replay #>> '{agent,meta,runtime}' IS DISTINCT FROM 'native'
     OR replay #>> '{agent,meta,running,0,id}' IS DISTINCT FROM eid::text
     OR (SELECT status FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'running'
     OR NOT EXISTS (SELECT FROM jsonb_array_elements(lab_header()->'agents') g
                    WHERE g->>'slug' = 'scout' AND g #>> '{meta,running,0,id}' = eid::text) THEN
    RAISE EXCEPTION 'Native running state disappeared or was overwritten by legacy telemetry';
  END IF;
  IF claimed->>'start' IS DISTINCT FROM 'true'
     OR (claimed->>'exec_id')::bigint < 8000000000000000
     OR (SELECT runtime FROM lab_scout_run WHERE id = rid) IS DISTINCT FROM 'native' THEN
    RAISE EXCEPTION 'Native scheduled claim failed: %', claimed;
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('site.site.networks', '["192.0.2.0/24"]')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = '["192.0.2.0/24"]' WHERE key = 'scout.networks';
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'scout.auto_add';
  -- A known but undocumented host predates the discovery trigger.
  INSERT INTO lab_cmdb_entity(entity, details)
    VALUES ('server:192.0.2.11', '{"name":"Scout Wiki fixture"}');
  PERFORM lab_wiki_save(NULL, 'Scout Wiki fixture', 'Existing operator page.', '{}', NULL, 'fixture', '');
  SELECT jsonb_build_object('hosts', jsonb_agg(jsonb_build_object('addr', '192.0.2.' || n, 'src', 'sweep')))
    INTO batch FROM generate_series(11, 15) n;
  IF lab_action(tok, jsonb_build_object('action', 'native_scout_record', 'id', eid, 'obs', batch))->>'ok'
     IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Native evidence batch failed';
  END IF;
  IF lab_scout_native_record(tok, eid, batch)->>'ok' IS DISTINCT FROM 'false'
     OR (SELECT count(*) FROM lab_scout_sighting WHERE last_run = rid) <> 5 THEN
    RAISE EXCEPTION 'Native record did not persist sightings exactly once';
  END IF;
  SELECT l.from_slug INTO wiki_slug FROM lab_wiki_link l WHERE l.target = 'ci:server:192.0.2.11';
  IF wiki_slug IS DISTINCT FROM 'server-192-0-2-11'
     OR (SELECT due_at FROM lab_wiki_page WHERE slug = wiki_slug) IS NULL
     OR EXISTS (SELECT FROM lab_wiki_link WHERE target = 'ci:server:192.0.2.12')
     OR (SELECT body FROM lab_wiki_page WHERE slug = 'scout-wiki-fixture') IS DISTINCT FROM 'Existing operator page.' THEN
    RAISE EXCEPTION 'Scout did not queue the known host without changing existing documentation or auto-add policy';
  END IF;
  IF lab_view(tok, 'wiki_ci', 'server:192.0.2.11') #>> '{0,scout_exec_id}' IS DISTINCT FROM eid::text THEN
    RAISE EXCEPTION 'Wiki host inspector lost the Scout run ID';
  END IF;
  replay := lab_view(tok, 'wiki_scout_inventory', 'server:192.0.2.11');
  IF replay #>> '{inventory,addr}' IS DISTINCT FROM '192.0.2.11'
     OR replay->>'suggest_reporting_setup' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Wiki did not get Scout evidence with Reporting Client suggestions off: %', replay;
  END IF;
  UPDATE lab_scout_scan SET state = 'running', started_at = now()
   WHERE addr = '192.0.2.11' AND state = 'queued' AND mode = 'full' RETURNING id INTO scan_id;
  IF scan_id IS NULL THEN RAISE EXCEPTION 'First scan of a known host should collect full evidence'; END IF;
  PERFORM lab_scout_scan_done(tok, scan_id,
    '{"up":true,"os":"Linux","os_accuracy":95,"ports":[{"proto":"tcp","port":443,"state":"open","service":"https"}]}');
  replay := lab_view(tok, 'wiki_scout_inventory', 'server:192.0.2.11');
  IF replay #>> '{inventory,os}' IS DISTINCT FROM 'Linux'
     OR replay #>> '{inventory,services,0,port}' IS DISTINCT FROM '443' THEN
    RAISE EXCEPTION 'Wiki did not get completed Scout scan evidence: %', replay;
  END IF;
  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.reporting_setup';
  IF lab_view(tok, 'wiki_scout_inventory', 'server:192.0.2.11')->>'suggest_reporting_setup' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Reporting Client suggestion toggle did not reach Wiki';
  END IF;
  replay := lab_view(tok, 'scout_reporting', '');
  IF replay->>'install' IS DISTINCT FROM 'false' OR replay->>'update' IS DISTINCT FROM 'false'
      OR NOT (replay->'addresses' ? '192.0.2.11') THEN
    RAISE EXCEPTION 'Scout Reporting Client controls must default off and return observed addresses: %', replay;
  END IF;
  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.reporting_update';
  replay := lab_view(tok, 'scout_reporting', '');
  IF replay->>'install' IS DISTINCT FROM 'false' OR replay->>'update' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Scout Reporting Client install and update controls must be independent: %', replay;
  END IF;
  replay := lab_action(tok, jsonb_build_object('action', 'run', 'slug', 'scout', 'id', eid));
  IF replay #>> '{run,runtime}' IS DISTINCT FROM 'native'
     OR replay #>> '{run,path,0,s}' IS DISTINCT FROM 'success'
     OR replay #>> '{graph,nodes,0,name}' IS DISTINCT FROM 'Collect inventory evidence' THEN
    RAISE EXCEPTION 'Native Scout execution was not replayable: %', replay;
  END IF;
  IF lab_scout_native_start(tok, false)->>'why' IS DISTINCT FROM 'already ran tonight' THEN
    RAISE EXCEPTION 'Native Scout accepted a repeat nightly claim';
  END IF;

  UPDATE lab_syndex_setting SET value = 'true' WHERE key = 'scout.polish';
  claimed := lab_action(tok, '{"action":"native_scout_claim","manual":true,"ready":true}');
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail)
    VALUES (rid, 'new', '192.0.2.27', 'Fixture', '{"addr":"192.0.2.27"}');
  replay := lab_scout_native_record(tok, eid, batch);
  IF replay->'worklist' IS NULL OR
     lab_scout_native_record(tok, eid, batch)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native polish did not stage its worklist exactly once: %', replay;
  END IF;
  replay := lab_scout_native_polish(tok, eid, '[{"action":"note","addr":"192.0.2.27","note":"Fixture name"}]', 'Identified fixture.', NULL);
  IF replay #>> '{applied,applied}' IS DISTINCT FROM '1'
     OR (SELECT path->-1->>'s' FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'success' THEN
    RAISE EXCEPTION 'Native polish did not apply once and close Replay: %', replay;
  END IF;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'scout.polish';

  claimed := lab_scout_native_start(tok, true);
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  PERFORM lab_scout_native_record(tok, eid, batch, 'Incomplete acquisition');
  IF EXISTS (SELECT FROM lab_scout_sighting WHERE last_run = rid)
     OR (SELECT error FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'Incomplete acquisition' THEN
    RAISE EXCEPTION 'Failed acquisition wrote inventory or lacked a terminal report';
  END IF;

  claimed := lab_scout_native_start(tok, true);
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  PERFORM lab_scout_native_record(tok, eid, '{"hosts":[{"addr":"192.0.2.16","src":"sweep"}]}');
  IF EXISTS (SELECT FROM lab_scout_sighting WHERE last_run = rid)
     OR (SELECT status FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'error' THEN
    RAISE EXCEPTION 'Below-minimum native batch wrote inventory or stayed active';
  END IF;

  claimed := lab_scout_native_start(tok, true);
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  UPDATE lab_scout_run SET started_at = now() - interval '3 hours' WHERE id = rid;
  claimed := lab_scout_native_start(tok, true);
  IF (SELECT status FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'crashed' THEN
    RAISE EXCEPTION 'Expired native Scout run remained live in History';
  END IF;
  rid := (claimed->>'run_id')::int;
  eid := (claimed->>'exec_id')::bigint;
  DELETE FROM lab_settings WHERE key = 'scout.runtime';
  replay := lab_agent_view(tok, 'scout');
  IF replay #>> '{agent,meta,running,0,id}' IS DISTINCT FROM eid::text
     OR NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug = 'scout') THEN
    RAISE EXCEPTION 'Rollback did not restore collector ownership and retain the active run';
  END IF;
  IF lab_scout_start(tok, '185', true)->>'why' IS DISTINCT FROM 'a scout run is already going' THEN
    RAISE EXCEPTION 'Rollback did not preserve the active native lease';
  END IF;
  replay := lab_action(tok, jsonb_build_object('action', 'native_cancel', 'slug', 'scout', 'id', eid));
  IF replay->>'status' IS DISTINCT FROM 'canceled'
     OR lab_scout_ingest(tok, rid, '{"hosts":[]}')->>'error' IS DISTINCT FROM 'run is not running'
     OR lab_scout_apply(tok, rid, '[]')->>'error' IS DISTINCT FROM 'run is not running'
     OR lab_scout_finish(tok, rid, '{}', false)->>'ok' IS DISTINCT FROM 'false'
     OR (SELECT status FROM lab_activity WHERE slug = 'scout' AND exec_id = eid) IS DISTINCT FROM 'canceled' THEN
    RAISE EXCEPTION 'Native Scout cancellation did not fence late results';
  END IF;
  IF lab_scout_start(tok, '186', false)->>'why' IS DISTINCT FROM 'already ran tonight'
     OR lab_scout_start(tok, '187', true)->>'start' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Rollback did not resume legacy scheduling with shared history';
  END IF;
END $$;
-- A maintenance window that covers the nightly start time delays the run until the window ends.
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  claimed jsonb;
  at_time text;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('scout.runtime', 'native')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_scout_run SET status = 'done', finished_at = now() WHERE status = 'running';
  DELETE FROM lab_scout_run WHERE NOT manual AND started_at > now() - interval '1 day';
  UPDATE lab_syndex_setting SET value = 'true' WHERE key IN ('scout.enabled', 'maintenance.enabled');
  UPDATE lab_syndex_setting SET value = '"UTC"' WHERE key = 'maintenance.timezone';
  at_time := ((now() - interval '4 hours') AT TIME ZONE 'UTC')::time(0)::text;   -- past the 3-hour window
  UPDATE lab_syndex_setting SET value = to_jsonb(at_time) WHERE key = 'scout.run_at';
  UPDATE lab_syndex_setting SET value = to_jsonb(((now() - interval '5 hours') AT TIME ZONE 'UTC')::time(0)::text)
   WHERE key = 'maintenance.start';
  UPDATE lab_syndex_setting SET value = to_jsonb(((now() + interval '1 hour') AT TIME ZONE 'UTC')::time(0)::text)
   WHERE key = 'maintenance.end';
  IF lab_scout_native_start(tok, false)->>'why' IS DISTINCT FROM 'maintenance window' THEN
    RAISE EXCEPTION 'Scout started inside the maintenance window';
  END IF;
  UPDATE lab_syndex_setting SET value = to_jsonb(((now() - interval '10 minutes') AT TIME ZONE 'UTC')::time(0)::text)
   WHERE key = 'maintenance.end';
  claimed := lab_scout_native_start(tok, false);
  IF claimed->>'start' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Scout did not catch up after a maintenance window covering its start time: %', claimed;
  END IF;
  UPDATE lab_scout_run SET status = 'done', finished_at = now() WHERE status = 'running';
  IF lab_scout_native_start(tok, false)->>'why' IS DISTINCT FROM 'already ran tonight' THEN
    RAISE EXCEPTION 'Scout caught up twice in one night';
  END IF;
END $$;
ROLLBACK;
