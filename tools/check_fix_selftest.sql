-- Check corrections Syndex applies itself (lab_check_fix, sql/health.sql): two agreeing trials while the workload is up
-- apply a container, path or keyword correction; everything else stays with the operator. Undo restores the old check.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  ci text := 'service:192.0.2.23:fix-web';
  web text := ci || '#web'; box text := ci || '#container';
  url text := 'http://192.0.2.23:8080/status';
  gone text := 'HTTP 404, expected 200-399';
  inc bigint; box_inc bigint; did int; fid bigint; r jsonb; row jsonb; f lab_check_fix; old_spec jsonb; t jsonb; c record; state text;
BEGIN
  INSERT INTO lab_cmdb_entity (entity, details) VALUES (ci, '{"name":"fix-web"}');
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash) VALUES
    (web, ci, 'web', 'http', jsonb_build_object('entity', ci, 'name', 'web', 'kind', 'http', 'url', url, 'keyword', 'ready', 'note', 'n'), 'first'),
    (box, ci, 'container', 'container', jsonb_build_object('entity', ci, 'name', 'container', 'kind', 'container', 'host', '192.0.2.23', 'container', 'fix-web', 'note', 'n'), 'boxhash');
  INSERT INTO lab_health_state (check_id, status, detail, checked_at) VALUES (web, 'down', gone, now()), (box, 'up', 'container running', now());
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail) VALUES (ci, web, 'web', 'http', gone, gone) RETURNING id INTO inc;
  SELECT spec INTO old_spec FROM lab_health_check WHERE id = web;

  -- off by default: nothing is queued
  INSERT INTO lab_dispatch (source_slug, ref, exec_id, status, finished_at, report) VALUES ('health', inc::text, 9201, 'done', now(), jsonb_build_object(
    'fix_status', 'needs_human', 'monitoring_fixes', jsonb_build_array(jsonb_build_object('check_id', web, 'action', 'path', 'value', '/healthz', 'reason', 'The endpoint moved.'))))
    RETURNING id INTO did;
  PERFORM lab_check_fix_step();
  IF EXISTS (SELECT FROM lab_check_fix) THEN RAISE EXCEPTION 'A correction was queued while the switch is off'; END IF;

  UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_check_fix';
  PERFORM lab_check_fix_step(); PERFORM lab_check_fix_step();
  SELECT * INTO STRICT f FROM lab_check_fix; fid := f.id;
  t := lab_health_view('health_due', '')->'trials'->0;
  IF f.status <> 'testing' OR t->>'id' <> fid::text OR t->'old' <> old_spec OR t->'new'->>'url' <> 'http://192.0.2.23:8080/healthz'
     OR t->'new'->'follow_redirects' <> 'false' OR jsonb_array_length(lab_health_view('health_due', 'all')->'trials') <> 0 THEN
    RAISE EXCEPTION 'The trial was not queued for the worker: % %', f, t;
  END IF;
  IF lab_dispatch_state('health', inc::text)->'monitoring'->0->>'auto' NOT LIKE 'Syndex is testing%' THEN RAISE EXCEPTION 'The Inbox does not say it is tested'; END IF;

  -- a monitoring error is no sample; one passing trial does not apply; a repeat within 45 seconds does not count
  r := jsonb_build_object('id', fid, 'hash', 'first', 'old', jsonb_build_object('status', 'down', 'detail', gone), 'new', '{"status":"up","detail":"HTTP 200 in 9 ms"}'::jsonb);
  state := concat_ws(' ', lab_check_fix_result(r || '{"new":{"status":"error","detail":"x"}}'), lab_check_fix_result(r || '{"hash":"other"}'));
  state := state || ' ' || (lab_action(tok, jsonb_build_object('action', 'health_trials', 'results', jsonb_build_array(r)))->'trials'->>fid::text);
  state := state || ' ' || lab_check_fix_result(r);
  IF state IS DISTINCT FROM 'stale stale testing stale' OR (SELECT spec FROM lab_health_check WHERE id = web) <> old_spec THEN
    RAISE EXCEPTION 'One trial was enough, or a bad sample counted';
  END IF;
  IF jsonb_array_length(lab_health_view('health_due', '')->'trials') <> 0 THEN RAISE EXCEPTION 'The second trial came at once'; END IF;
  UPDATE lab_check_fix SET last_sample_at = now() - interval '1 minute' WHERE id = fid;
  state := lab_check_fix_result(r);   -- on its own: a statement does not see what a function in it changed
  IF state <> 'applied' OR (SELECT spec->>'url' FROM lab_health_check WHERE id = web) <> 'http://192.0.2.23:8080/healthz'
     OR (SELECT spec->>'keyword' FROM lab_health_check WHERE id = web) <> 'ready' OR (SELECT spec ? 'follow_redirects' FROM lab_health_check WHERE id = web)
     OR NOT EXISTS (SELECT FROM lab_health_edited WHERE id = web AND actor = 'dispatcher' AND file_spec = old_spec)
     OR NOT EXISTS (SELECT FROM lab_cmdb_history WHERE entity = ci AND evidence->>'change' = 'corrected automatically' AND evidence->>'from' = url) THEN
    RAISE EXCEPTION 'Two agreeing trials did not apply the correction: %', state;
  END IF;

  -- Handled automatically: running until the corrected check has a result, then the phone text
  SELECT x INTO row FROM jsonb_array_elements(kuma_auto_actions()->'rows') x WHERE x->>'class' = 'check_fix';
  IF row->>'result_state' <> 'running' OR row->'notice' <> 'null' OR row->>'id' <> (-fid)::text OR row->>'ticket' <> 'INC-H-' || inc THEN RAISE EXCEPTION 'Row: %', row; END IF;
  INSERT INTO lab_health_state (check_id, status, detail, checked_at) VALUES (web, 'up', 'HTTP 200', clock_timestamp() + interval '1 second');
  PERFORM lab_check_fix_step();
  UPDATE lab_health_state SET status = 'down', checked_at = clock_timestamp() + interval '1 hour' WHERE check_id = web;   -- a later outage is not this correction's result
  PERFORM lab_check_fix_step();
  SELECT x INTO row FROM jsonb_array_elements(kuma_auto_actions()->'rows') x WHERE x->>'class' = 'check_fix';
  IF row->>'result_state' <> 'ok' OR row->'notice'->>'title' <> 'Corrected the web check of fix-web' OR (kuma_auto_actions()->>'unseen')::int < 1 THEN RAISE EXCEPTION 'Notice: %', row; END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'command_seen', 'id', -fid));
  IF (SELECT seen_at IS NULL FROM lab_check_fix WHERE id = fid) THEN RAISE EXCEPTION 'Seen did not stick'; END IF;

  -- undo refuses over a later edit, then restores the old check once
  UPDATE lab_health_check SET spec = spec || '{"timeout":5}' WHERE id = web;
  IF lab_action(tok, jsonb_build_object('action', 'health_fix_undo', 'id', -fid, 'by', 'operator'))->>'ok' <> 'false' THEN RAISE EXCEPTION 'Undo overwrote a later edit'; END IF;
  UPDATE lab_health_check SET spec = spec - 'timeout' WHERE id = web;
  r := lab_action(tok, jsonb_build_object('action', 'health_fix_undo', 'id', -fid, 'by', 'operator'));
  IF r->>'ok' <> 'true' OR (SELECT spec FROM lab_health_check WHERE id = web) <> old_spec
     OR lab_action(tok, jsonb_build_object('action', 'health_fix_undo', 'id', -fid))->>'ok' <> 'false' THEN RAISE EXCEPTION 'Undo: %', r; END IF;
  SELECT x INTO row FROM jsonb_array_elements(kuma_auto_actions()->'rows') x WHERE x->>'class' = 'check_fix';
  IF row->>'status' <> 'undone' OR row->'notice' <> 'null' THEN RAISE EXCEPTION 'Undone row: %', row; END IF;

  -- an undone check is never corrected automatically again
  SELECT * INTO f FROM lab_check_fix WHERE id = fid;
  f.id := NULL; f.check_hash := (SELECT hash FROM lab_health_check WHERE id = web);
  IF lab_check_fix_blocked(f) <> 'This check was corrected automatically before.' THEN RAISE EXCEPTION 'An undone correction could repeat: %', lab_check_fix_blocked(f); END IF;
  DELETE FROM lab_check_fix;

  -- what stays with the operator
  IF lab_check_fix_blocked(f) IS NOT NULL THEN RAISE EXCEPTION 'A good correction was refused: %', lab_check_fix_blocked(f); END IF;
  FOR c IN SELECT * FROM (VALUES
      ('drop_keyword', '{}'::jsonb, 'This change can hide%'), ('park', '{}', 'This change can hide%'), ('except', '{}', 'This change can hide%'),
      ('path', '{"url":"http://192.0.2.23:8080/"}', 'The start page%'),
      ('replace_keyword', '{"keyword":"<html"}', 'The new text%'), ('replace_keyword', '{"keyword":"Login"}', 'The new text%'),
      ('replace_keyword', '{"keyword":"502 Bad Gateway"}', 'The new text%'), ('replace_keyword', '{"keyword":"Fix Web 2"}', NULL)) v(action, spec, want) LOOP
    f.action := c.action; f.new_spec := old_spec || c.spec;
    IF coalesce(lab_check_fix_blocked(f), '-') NOT LIKE coalesce(c.want, '-') THEN RAISE EXCEPTION '% %: %', c.action, c.spec, lab_check_fix_blocked(f); END IF;
  END LOOP;
  f.action := 'path'; f.new_spec := old_spec || '{"url":"http://192.0.2.23:8080/healthz"}';
  UPDATE lab_health_state SET status = 'down' WHERE check_id = box;
  IF lab_check_fix_blocked(f) NOT LIKE 'Another check of this workload is down%' THEN RAISE EXCEPTION 'A down workload was corrected'; END IF;
  UPDATE lab_health_state SET status = 'up', checked_at = now() - interval '1 day' WHERE check_id = box;
  IF lab_check_fix_blocked(f) NOT LIKE 'No other check confirms%' THEN RAISE EXCEPTION 'A stale result confirmed the workload'; END IF;
  UPDATE lab_health_state SET checked_at = now() WHERE check_id = box;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = inc;
  IF lab_check_fix_blocked(f) <> 'The incident is already closed.' THEN RAISE EXCEPTION 'A closed incident was corrected'; END IF;
  UPDATE lab_health_incident SET resolved_at = NULL WHERE id = inc;

  -- trials that must refuse: the failure is of another kind, the corrected check fails, or the old one recovered
  UPDATE lab_dispatch SET finished_at = now() WHERE id = did;
  FOR c IN SELECT * FROM (VALUES
      ('{"old":{"status":"down","detail":"HTTP 502, expected 200-399"}}'::jsonb, 'The failure is not an outdated check%'),
      ('{"old":{"status":"down","detail":"no HTTP answer: timed out"}}', 'The failure is not an outdated check%'),
      ('{"old":{"status":"up","detail":"HTTP 200"}}', 'The current check passes again.'),
      ('{"new":{"status":"down","detail":"HTTP 302, expected 200-299"}}', 'The corrected check failed its trial%'),
      ('{"new":{"status":"degraded","detail":"slow"}}', 'The corrected check failed its trial%')) v(res, want) LOOP
    DELETE FROM lab_check_fix;
    PERFORM lab_check_fix_step();
    SELECT * INTO STRICT f FROM lab_check_fix;
    r := jsonb_build_object('id', f.id, 'hash', f.check_hash, 'old', jsonb_build_object('status', 'down', 'detail', gone), 'new', '{"status":"up","detail":"HTTP 200"}'::jsonb) || c.res;
    state := lab_check_fix_result(r);
    IF state <> 'refused' OR (SELECT detail FROM lab_check_fix WHERE id = f.id) NOT LIKE c.want
       OR lab_dispatch_state('health', inc::text)->'monitoring'->0->>'auto' NOT LIKE 'Not applied automatically: %' THEN
      RAISE EXCEPTION 'Trial % was not refused: %', c.res, (SELECT detail FROM lab_check_fix WHERE id = f.id);
    END IF;
  END LOOP;

  -- two alternatives for one check are the operator's choice; switching off stops a running test
  DELETE FROM lab_check_fix;
  UPDATE lab_dispatch SET report = jsonb_set(report, '{monitoring_fixes}', report->'monitoring_fixes' || jsonb_build_array(
    jsonb_build_object('check_id', web, 'action', 'replace_keyword', 'value', 'Fix Web 2', 'reason', 'New wording.'))) WHERE id = did;
  PERFORM lab_check_fix_step();
  IF (SELECT string_agg(status || detail, ',') FROM lab_check_fix) <> 'refusedThe investigation proposed more than one correction.' THEN RAISE EXCEPTION 'Alternatives were tested'; END IF;

  -- a renamed container, unless the new name already belongs to something else
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail) VALUES (ci, box, 'container', 'container', 'x', 'x') RETURNING id INTO box_inc;
  DELETE FROM lab_health_state; DELETE FROM lab_check_fix; DELETE FROM lab_dispatch;
  INSERT INTO lab_dispatch (source_slug, ref, status, finished_at, report) VALUES ('health', box_inc::text, 'done', now(), jsonb_build_object(
    'monitoring_fixes', jsonb_build_array(jsonb_build_object('check_id', box, 'action', 'container', 'value', 'fix-web-1', 'reason', 'Compose renamed it.'))));
  INSERT INTO lab_cmdb_entity (entity, details) VALUES ('service:192.0.2.23:fix-web-1', '{}');
  PERFORM lab_check_fix_step();
  IF (SELECT detail FROM lab_check_fix) IS DISTINCT FROM 'The new container is already known as another service.' THEN RAISE EXCEPTION 'Another service was adopted'; END IF;
  DELETE FROM lab_cmdb_entity WHERE entity = 'service:192.0.2.23:fix-web-1'; DELETE FROM lab_check_fix;
  PERFORM lab_check_fix_step();
  SELECT * INTO STRICT f FROM lab_check_fix;
  r := jsonb_build_object('id', f.id, 'hash', 'boxhash', 'old', '{"status":"down","detail":"no container named fix-web on 192.0.2.23"}'::jsonb, 'new', '{"status":"up","detail":"container running"}'::jsonb);
  PERFORM lab_check_fix_result(r);
  UPDATE lab_check_fix SET last_sample_at = now() - interval '1 minute';
  state := lab_check_fix_result(r);   -- on its own: a statement does not see what a function in it changed
  IF state <> 'applied' OR (SELECT spec->>'container' FROM lab_health_check WHERE id = box) <> 'fix-web-1' THEN RAISE EXCEPTION 'The renamed container was not corrected'; END IF;
  UPDATE lab_check_fix SET status = 'testing';
  UPDATE kuma_agent_settings SET value = 'false' WHERE key = 'auto_check_fix';
  PERFORM lab_check_fix_step();
  IF (SELECT status FROM lab_check_fix) <> 'refused' THEN RAISE EXCEPTION 'Switching off left a test running'; END IF;
END $test$;
ROLLBACK;
