-- Phone notices (lab_attention_notice, lab_dispatch_notice, health_closed): short, named, and about the fault.
BEGIN;
DO $$
DECLARE
  r record; n jsonb; t jsonb; id0 bigint; storm bigint; did int; tok text := 'notice-selftest'; ov jsonb;
  i lab_health_incident; d lab_dispatch;
BEGIN
  INSERT INTO lab_cmdb_health(entity, status, detail) VALUES ('server:192.0.2.23', 'up', 'test') ON CONFLICT DO NOTHING;
  -- one incident per message; expected title and body
  FOR r IN SELECT * FROM (VALUES
    ('service:192.0.2.23:vault', 'resource-thresholds', 'HTTP 200, alerts: FilesystemCapacity /; readings: FilesystemCapacity /=92; FilesystemCapacity /: trigger 92 for 300s, clear at 87, peak 92.0',
      ': disk 92% full', 'Alert limit is 92%.'),
    ('service:192.0.2.23:gpu', 'resource-thresholds', 'HTTP 200, alerts: GpuTemperature 00000000:01:00.0; readings: GpuTemperature 00000000:01:00.0=92.1; GpuTemperature 00000000:01:00.0: trigger 90 for 300s, clear at 90, peak 93.5',
      ': GPU running hot (92.1 °C)', 'Alert limit is 90 °C.'),
    ('group:route:192.0.2.60:photos-router-secure', 'route', 'HTTP 502, expected 200-499',
      'photos: app not answering (502)', 'The proxy works, but the app behind it is not running or not answering.'),
    ('service:192.0.2.23:music', 'web', 'HTTP 200 but keyword ''<title>Music</title>'' not in the page',
      ': page content changed', 'The page loads, but without the text “Music”.'),
    ('service:192.0.2.23:api', 'frontpage', 'HTTP 200, ok = false, expected true', ': reports a problem', '“ok” is false, expected true.')
  ) v(entity, name, detail, title, body) LOOP
    INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails)
    VALUES (r.entity, r.entity || '#' || r.name, r.name, 'http', r.detail, r.detail, 3) RETURNING * INTO i;
    n := lab_attention_notice(jsonb_build_object('slug', 'health', 'ref', i.id::text));
    IF right(n->>'title', length(r.title)) <> r.title OR n->>'body' <> r.body OR length(n->>'title') > 61
      OR n->>'title' ~ '([0-9]+\.){3}|HTTP|#|group:' THEN RAISE EXCEPTION 'Notice for %: %', r.detail, n; END IF;
    -- after recovery the notice and the Inbox title still name the fault, not "HTTP 200 in 13 ms"
    UPDATE lab_health_incident SET resolved_at = now(), resolution = 'recovered', last_detail = 'HTTP 200 in 13 ms' WHERE id = i.id RETURNING * INTO i;
    IF lab_health_notice(i)->>'title' IS DISTINCT FROM n->>'title' OR lab_health_alert_title(i) ~ '13 ms'
    THEN RAISE EXCEPTION 'A closed incident lost its fault: % / %', lab_health_notice(i), lab_health_alert_title(i); END IF;
    id0 := i.id;
  END LOOP;

  -- a correlated incident says how many services and which, also when only some are still down
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails)
  VALUES ('server:192.0.2.23', 'server:192.0.2.23#storm', 'correlated', 'storm', 'x: 3 checks on 3 items failed within 0 min | y', 'x: 1 checks on 1 items failed within 0 min | y', 1) RETURNING id INTO storm;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails, suppressed_by)
  SELECT 'group:route:192.0.2.60:' || x, 'group:route:192.0.2.60:' || x || '#route', 'route', 'http', 'HTTP 502, expected 200-499', 'HTTP 502, expected 200-499', 3, storm
  FROM unnest(ARRAY['chat-router', 'chat-router-secure', 'tube-router']) x;
  SELECT * INTO i FROM lab_health_incident WHERE id = storm;
  n := lab_health_notice(i);
  IF n->>'title' !~ ': 2 services down$' OR n->>'body' <> 'chat, tube: the app behind the proxy is not answering.' THEN RAISE EXCEPTION 'Storm notice: %', n; END IF;
  IF (n->>'critical')::boolean THEN RAISE EXCEPTION 'An ordinary storm is not critical'; END IF;

  -- one service left: name its fault instead of "1 service down"
  UPDATE lab_health_incident SET resolved_at = now() WHERE suppressed_by = storm AND entity !~ 'tube';
  IF lab_health_notice(i)->>'title' <> 'tube: app not answering (502)' THEN RAISE EXCEPTION 'Last service of a storm: %', lab_health_notice(i); END IF;
  UPDATE lab_health_incident SET resolved_at = NULL WHERE suppressed_by = storm;

  -- a finished investigation adds the cause and next step; the generic "repeat the check" line is not a next step
  INSERT INTO lab_dispatch(source_slug, ref, status, title, report) VALUES ('health', storm::text, 'done', 't',
    '{"summary":"The model server is reloading. More text.","fix_status":"needs_human","needs_action":["For server:192.0.2.23#storm, repeat the exact check from the monitor before choosing a repair."]}') RETURNING * INTO d;
  n := lab_health_notice(i);
  IF n->>'cause' <> 'The model server is reloading.' OR n ? 'next' THEN RAISE EXCEPTION 'Old report: %', n; END IF;
  IF lab_report_notice('{"summary":"x","needs_action":["No repair needed on 192.0.2.23.","Operator: reach web1 (192.0.2.23) by console. Then look."]}')->>'next' <> 'Reach web1 by console.'
  THEN RAISE EXCEPTION 'Prose: %', lab_report_notice('{"summary":"x","needs_action":["Operator: reach web1 (192.0.2.23) by console."]}'); END IF;
  UPDATE lab_dispatch SET report = report || '{"headline":"chat: model server reloading","next_step":"Wait for the model to load"}' WHERE id = d.id RETURNING * INTO d;
  n := lab_dispatch_notice(d, i);
  IF n->>'cause' <> 'chat: model server reloading' OR n->>'body' <> 'Wait for the model to load' OR n->>'title' !~ 'services down$'
  THEN RAISE EXCEPTION 'Dispatch notice: %', n; END IF;
  UPDATE lab_health_incident SET escalated_at = now() WHERE id = storm RETURNING * INTO i;
  IF NOT (lab_health_notice(i)->>'critical')::boolean THEN RAISE EXCEPTION 'An escalated incident is critical'; END IF;

  -- a new outage is announced after ten minutes, with the Dispatcher's result when there is one
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails)
    VALUES ('service:192.0.2.24:llm', 'service:192.0.2.24:llm#web', 'web', 'http', 'HTTP 502, expected 200', 'HTTP 502, expected 200', 3) RETURNING * INTO i;
  IF lab_health_notice(i)->'hold' <> 'true' THEN RAISE EXCEPTION 'A new outage was announced at once'; END IF;
  INSERT INTO lab_dispatch (source_slug, ref, title, status, instructions) VALUES ('health', i.id::text, 'llm', 'running', 'Auto: x') RETURNING id INTO did;
  UPDATE lab_health_incident SET opened_at = now() - interval '11 minutes' WHERE id = i.id RETURNING * INTO i;
  n := lab_health_notice(i);
  IF n->'hold' <> 'false' OR n->>'body' !~ ' An agent is looking into it\.$' THEN RAISE EXCEPTION 'Announced without the running investigation: %', n; END IF;
  UPDATE lab_dispatch SET status = 'done', finished_at = now(), report = jsonb_build_object('headline', 'llm: model loading', 'fix_status', 'watching',
    'held', jsonb_build_object('at', now() + interval '15 minutes')) WHERE id = did;
  n := lab_health_notice(i);
  IF n->'hold' <> 'true' OR n->>'cause' <> 'llm: model loading' OR n->>'body' ~ 'An agent is' THEN RAISE EXCEPTION 'An expected recovery was announced: %', n; END IF;
  UPDATE lab_health_incident SET opened_at = now() - interval '31 minutes' WHERE id = i.id RETURNING * INTO i;
  IF lab_health_notice(i)->'hold' <> 'false' THEN RAISE EXCEPTION 'An outage of half an hour was still held'; END IF;
  UPDATE lab_health_incident SET opened_at = now() - interval '1 minute' WHERE id = i.id RETURNING * INTO i;
  UPDATE lab_dispatch SET report = '{"fix_status":"needs_human","question":{"text":"Q?","answers":["a","b"]}}' WHERE id = did;
  IF lab_health_notice(i)->'hold' <> 'false' THEN RAISE EXCEPTION 'A question to the operator was held'; END IF;
  UPDATE lab_dispatch SET report = '{"fix_status":"needs_human","needs_action":["Look."]}' WHERE id = did;
  IF lab_health_notice(i)->'hold' <> 'true' THEN RAISE EXCEPTION 'A plain handback ended the hold'; END IF;
  INSERT INTO lab_settings VALUES ('health_notify_minutes', '0') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF lab_health_notice(i)->'hold' <> 'false' THEN RAISE EXCEPTION 'The hold cannot be switched off'; END IF;
  UPDATE lab_settings SET value = 'soon' WHERE key = 'health_notify_minutes';
  IF lab_health_notice(i)->'hold' <> 'true' THEN RAISE EXCEPTION 'A bad setting ended the hold'; END IF;
  DELETE FROM lab_settings WHERE key = 'health_notify_minutes';
  UPDATE lab_health_incident SET escalated_at = now() WHERE id = i.id RETURNING * INTO i;
  IF lab_health_notice(i)->'hold' <> 'false' THEN RAISE EXCEPTION 'An escalated outage was held'; END IF;
  UPDATE lab_health_incident SET escalated_at = NULL, resolved_at = now(), resolution = 'recovered' WHERE id = i.id;

  -- network and security items
  n := lab_attention_notice('{"slug":"scout","kind":"scout_missing","host":"192.0.2.9","title":"tv (192.0.2.9) has gone quiet","scout":{"name":"tv","missed":3,"last_seen":"2026-01-16T04:00:00Z"}}');
  IF n->>'title' <> 'tv went quiet' OR n->>'body' <> 'No answer for 3 nights, last seen 16 Jan.' OR n->>'level' <> 'routine' THEN RAISE EXCEPTION 'Scout: %', n; END IF;
  n := lab_attention_notice('{"slug":"scout","kind":"scout_changed","scout":{"what":"mac","addr":"192.0.2.9","vendor":"B Inc.","old_vendor":"A Inc"}}');
  IF n->>'title' <> 'Different device at 192.0.2.9' OR n->>'body' !~ '^Was A Inc, now B Inc' THEN RAISE EXCEPTION 'Scout change: %', n; END IF;
  t := '{"slug":"wazuh","ref":"1","kind":"needs_action","host":"web1","severity":"high","title":"CVE-2026-1000 affects libdemo","patch_available":false}';
  n := lab_attention_notice(t);
  IF n->>'title' <> 'libdemo vulnerable on web1' OR n->>'body' <> 'CVE-2026-1000 · high · no patch yet' OR n->>'level' <> 'routine' THEN RAISE EXCEPTION 'CVE: %', n; END IF;
  IF lab_attention_notice(t || '{"patch_available":true}')->>'level' <> 'alert' THEN RAISE EXCEPTION 'A fixable CVE is an alert'; END IF;
  n := lab_attention_notice('{"slug":"wazuh","ref":"pkg:k","kind":"wazuh_bundle","title":"2 CVEs in k on 192.0.2.9","host":"web1","hosts":["web1"],"count":2,"no_patch":2,"severity":"high"}');
  IF n->>'title' <> '2 CVEs in k on web1' OR n->>'level' <> 'routine' THEN RAISE EXCEPTION 'Bundle: %', n; END IF;
  IF lab_notice_text('one two three four', 9) <> 'one two…' OR lab_notice_text('short', 9) <> 'short' THEN RAISE EXCEPTION 'Cut: %', lab_notice_text('one two three four', 9); END IF;
  IF lab_attention_notice('{"slug":"matrix","kind":"error"}') IS NOT NULL THEN RAISE EXCEPTION 'A failed run has no notice'; END IF;

  -- an automatic repair says what was done and whether it worked; running, unchanged and read-only rows say nothing
  t := '{"class":"repair_native","status":"verified","note":"auto: x (standard template)","host":"192.0.2.99","service":"container_start:web","result_state":"ok","wrong":"see the command"}';
  n := kuma_auto_notice(t);
  IF n->>'title' <> 'Started web on 192.0.2.99' OR n->>'body' <> 'It worked.' OR n->>'level' <> 'routine' OR n ? 'cause' THEN RAISE EXCEPTION 'Auto repair: %', n; END IF;
  n := kuma_auto_notice(t || '{"status":"failed","result_state":"bad","service":"unit_restart:web.service","wrong":"The service crashed. More."}');
  IF n->>'title' <> 'Could not restart web on 192.0.2.99' OR n->>'cause' <> 'The service crashed.' OR n->>'level' <> 'alert' OR n->>'next' IS NULL THEN RAISE EXCEPTION 'Failed auto repair: %', n; END IF;
  n := kuma_auto_notice(t || '{"class":"repair_plan","service":"INC","did":"Clear the cache. More."}');
  IF n->>'title' <> 'Repair ran on 192.0.2.99' OR n->>'body' <> 'It worked. Clear the cache.' THEN RAISE EXCEPTION 'Auto plan: %', n; END IF;
  IF kuma_auto_notice(t || '{"class":"dangerous","command":"systemctl restart x"}')->>'title' <> 'Ran a command on 192.0.2.99' THEN RAISE EXCEPTION 'Auto command'; END IF;
  IF kuma_auto_notice(t || '{"result_state":"running"}') IS NOT NULL OR kuma_auto_notice(t || '{"status":"stale","result_state":"warn"}') IS NOT NULL
    OR kuma_auto_notice(t || '{"class":"investigation_judged","note":"judge: ok"}') IS NOT NULL THEN RAISE EXCEPTION 'Nothing to announce'; END IF;

  -- the overview carries the notices and the closed incidents
  INSERT INTO lab_settings VALUES ('webhook_token', tok) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF lab_token_ok(tok) THEN
    ov := lab_overview(tok);
    IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(ov->'attention') x WHERE x->>'ref' = storm::text AND x#>>'{notice,title}' ~ 'services down')
      OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(ov->'health_closed') x WHERE x->>'ref' = id0::text AND x->>'resolution' = 'recovered' AND (x->>'minutes')::int >= 1)
      OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(ov->'dispatches') x WHERE x#>>'{notice,cause}' = 'chat: model server reloading')
    THEN RAISE EXCEPTION 'Overview lacks notices'; END IF;
    IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(ov->'dispatches') x WHERE x->>'id' = did::text AND x->'plan_decided' = 'true')
    THEN RAISE EXCEPTION 'An investigation of an outage that is over is still announced'; END IF;
  ELSE RAISE EXCEPTION 'Test token was not accepted'; END IF;
END $$;
ROLLBACK;
