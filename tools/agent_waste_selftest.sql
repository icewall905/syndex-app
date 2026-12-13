-- Runs that should not start (sql/overseer.sql, sql/wazuh_agent.sql):
-- browser noise is counted, not investigated; the CMDB patrol skips stopped guests, retired and ignored CIs;
-- an agent's Wazuh re-analysis within 30 min of the last one is refused unless forced.
BEGIN;

DO $$
DECLARE r jsonb; tok text := 'selftest-token'; gid bigint;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('webhook_token', tok)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  DELETE FROM lab_overseer;

  -- browser noise
  r := lab_overseer_report(tok, '{"source":"browser","title":"ResizeObserver loop completed with undelivered notifications."}', '1');
  IF (r->>'start')::boolean OR r->>'why' <> 'browser noise (ignored)' THEN RAISE EXCEPTION 'ResizeObserver was investigated: %', r; END IF;
  r := lab_overseer_report(tok, '{"source":"browser","title":"TypeError: Failed to fetch"}', '2');
  IF (r->>'start')::boolean THEN RAISE EXCEPTION 'Failed to fetch was investigated: %', r; END IF;
  PERFORM lab_overseer_report(tok, '{"source":"browser","title":"TypeError: Failed to fetch"}', '3');
  IF (SELECT hits FROM lab_overseer WHERE title = 'TypeError: Failed to fetch') <> 2
     OR (SELECT count(*) FROM lab_overseer WHERE title = 'TypeError: Failed to fetch') <> 1 THEN
    RAISE EXCEPTION 'repeated noise was not folded into one counted row';
  END IF;
  r := lab_overseer_report(tok, '{"source":"browser","title":"TypeError: x.map is not a function"}', '4');
  IF NOT (r->>'start')::boolean THEN RAISE EXCEPTION 'a real browser error was not investigated: %', r; END IF;
  UPDATE lab_overseer SET status = 'done', finished_at = now() WHERE status = 'running';

  -- CMDB patrol
  DELETE FROM lab_cmdb_relation_gap; DELETE FROM lab_cmdb_relation WHERE source = 'test';
  INSERT INTO lab_cmdb_relation_gap (subject, kind, reason, needed, evidence, weight) VALUES
    ('guest:192.0.2.7:239', 'resolves_to', 'test', 'test', '{"status":"stopped"}', 50),
    ('guest:192.0.2.7:240', 'resolves_to', 'test', 'test', '{"status":"running"}', 40),
    ('guest:192.0.2.7:241', 'resolves_to', 'test', 'test', '{"status":"running"}', 30),
    ('guest:192.0.2.7:242', 'resolves_to', 'test', 'test', '{"status":"running"}', 20),
    ('guest:192.0.2.7:243', 'resolves_to', 'test', 'test', '{"status":"running"}', 25);
  INSERT INTO lab_cmdb_parked (entity, by, reason) VALUES ('guest:192.0.2.7:243', 'test', 'test');
  INSERT INTO lab_cmdb_retired (entity, by, reason) VALUES ('guest:192.0.2.7:240', 'test', 'test') ON CONFLICT DO NOTHING;
  INSERT INTO lab_cmdb_health_ignore (entity, reason, by) VALUES ('guest:192.0.2.7:241', 'test', 'test') ON CONFLICT DO NOTHING;
  r := lab_overseer_cmdb_next('5');
  IF r->'event'->>'fingerprint' IS DISTINCT FROM 'cmdb:guest:192.0.2.7:242'
     AND (SELECT fingerprint FROM lab_overseer WHERE source = 'cmdb' ORDER BY id DESC LIMIT 1) IS DISTINCT FROM 'cmdb:guest:192.0.2.7:242' THEN
    RAISE EXCEPTION 'patrol picked a stopped, retired, ignored or parked guest: %', r;
  END IF;

  -- Wazuh re-analysis cooldown for agents
  INSERT INTO wazuh_agent_settings (key, value) VALUES ('webhook_token', tok) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level) VALUES ('selftest', 'a', '1', 10, 10) RETURNING id INTO gid;
  IF gid IS NOT NULL THEN
    UPDATE wazuh_alert_group SET status = 'analyzed', analyzed_at = now() - interval '5 minutes' WHERE id = gid;
    r := wazuh_action(tok,
                      jsonb_build_object('action', 'reanalyze', 'group_id', gid, 'note', 't', 'cooldown', true), '6');
    IF (r->>'ok')::boolean OR r->>'error' NOT LIKE 'analysed % min ago%' THEN RAISE EXCEPTION 'cooldown not applied: %', r; END IF;
    r := wazuh_action(tok, jsonb_build_object('action', 'reanalyze', 'group_id', gid, 'note', 't'), '7');
    IF r->>'error' LIKE 'analysed % min ago%' THEN RAISE EXCEPTION 'cooldown applied to a person: %', r; END IF;
  END IF;

  -- History cursor paging: the page after a run starts strictly below it
  DELETE FROM lab_activity WHERE slug = (SELECT slug FROM lab_agent ORDER BY slug LIMIT 1);
  INSERT INTO lab_activity (slug, exec_id, started_at, status, agent_ran)
    SELECT (SELECT slug FROM lab_agent ORDER BY slug LIMIT 1), 900000 + g, now() - make_interval(mins => g), 'success', true FROM generate_series(1, 5) g;
  r := lab_history(jsonb_build_object('slug', (SELECT slug FROM lab_agent ORDER BY slug LIMIT 1), 'limit', 2));
  IF jsonb_array_length(r->'runs') <> 2 OR (r->>'total')::int <> 5 THEN RAISE EXCEPTION 'history first page: %', r; END IF;
  r := lab_history(jsonb_build_object('slug', (SELECT slug FROM lab_agent ORDER BY slug LIMIT 1), 'limit', 10,
                                      'before_at', r->'runs'->1->>'at', 'before_id', r->'runs'->1->>'id'));
  IF jsonb_array_length(r->'runs') <> 3 OR (r->'runs'->0->>'id')::bigint <> 900003 THEN RAISE EXCEPTION 'history next page: %', r->'runs'; END IF;
END $$;

-- An agent card's failure count matches History's "open" filter: acknowledged failures do not count.
DO $$
DECLARE tok text := 'selftest-token'; before int; after int; hist jsonb;
BEGIN
  SELECT (g->'headline'->>'Open failures')::int INTO before
    FROM jsonb_array_elements(lab_overview(tok)->'agents') g WHERE g->>'slug' = 'status';
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, ack_at) VALUES
    ('status', 910001, now(), 'error', 'native', NULL),
    ('status', 910002, now(), 'crashed', 'native', now());
  SELECT (g->'headline'->>'Open failures')::int INTO after
    FROM jsonb_array_elements(lab_overview(tok)->'agents') g WHERE g->>'slug' = 'status';
  hist := lab_action(tok, '{"action":"history","slug":"status","period":"all","f":"open","q":"","limit":5}');
  IF after IS NULL OR after - before IS DISTINCT FROM 1 OR (hist->>'total')::int IS DISTINCT FROM after THEN
    RAISE EXCEPTION 'Agent card open failures % and History open filter % disagree', after, hist->>'total';
  END IF;
END $$;

ROLLBACK;
