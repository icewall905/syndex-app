-- Native Wazuh analysis lifecycle (wazuh_native_claim / wazuh_native_action): claim, replay steps, verdict,
-- failure, cancellation, a dead worker's claim and work whose group moved on. Rolled back.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"id":"043","name":"fixture-batch","ip":"192.0.2.43"},
    "rule":{"id":"23505","level":13,"description":"Fixture package CVE","groups":["vulnerability-detector"]},
    "data":{"vulnerability":{"cve":"CVE-2026-9100","package":{"name":"fixture-kernel","version":"1.0","type":"deb"}}}}';
  claim_request jsonb := '{"action":"native_wazuh_claim","batch":true}';
  claim jsonb; r jsonb; results jsonb; finish jsonb; e text; other text; changed bigint; missing bigint; watch bigint;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  UPDATE wazuh_agent_settings SET value = '2' WHERE key = 'max_concurrent';
  PERFORM wazuh_native_ingest(alert, tok);
  claim := lab_action(lab_tok, claim_request);
  IF claim->>'claimed' IS DISTINCT FROM 'false' OR (claim->>'retry_in')::numeric NOT BETWEEN 0 AND 15 THEN
    RAISE EXCEPTION 'Batch intake did not wait for siblings: %', claim;
  END IF;
  FOR n IN 9101..9134 LOOP
    PERFORM wazuh_native_ingest(jsonb_set(alert, '{data,vulnerability,cve}', to_jsonb('CVE-2026-' || n)), tok);
  END LOOP;
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(alert, '{agent,id}', '"044"'),
    '{data,vulnerability,cve}', '"CVE-2026-9135"'), tok);
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(alert, '{data,vulnerability,package,version}', '"2.0"'),
    '{data,vulnerability,cve}', '"CVE-2026-9136"'), tok);
  UPDATE wazuh_native_analysis SET queued_at = clock_timestamp() - interval '20 seconds';
  UPDATE wazuh_alert_group SET batch_pending_at = clock_timestamp() - interval '20 seconds' WHERE batch_pending_at IS NOT NULL;
  claim := lab_action(lab_tok, claim_request);
  e := claim->>'id';
  IF jsonb_array_length(claim#>'{payload,batch}') IS DISTINCT FROM 35
     OR (SELECT count(*) FROM wazuh_alert_group WHERE exec_id = e AND status = 'analyzing') <> 35
     OR (SELECT count(*) FROM lab_activity WHERE slug = 'wazuh') <> 1 THEN
    RAISE EXCEPTION 'Expected one run for the 35 matching findings, got %', claim;
  END IF;
  SELECT min(id), max(id) INTO changed, missing FROM wazuh_alert_group WHERE exec_id = e;
  watch := missing - 1;
  UPDATE wazuh_alert_group SET status = 'resolved' WHERE id = changed;
  SELECT jsonb_object_agg(id::text, '{"verdict":"needs_action","severity":"high","summary":"Fixture CVE outcome"}'::jsonb)
    INTO results FROM wazuh_alert_group WHERE exec_id = e AND id <> missing;
  results := jsonb_set(results, ARRAY[watch::text],
    results->watch::text || '{"advisory":{"no_published_fix":true},"local_exposure":"limited"}');
  finish := jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e, 'results', results);
  r := lab_action(lab_tok, finish);
  IF r->>'status' IS DISTINCT FROM 'partial' OR (SELECT status FROM wazuh_alert_group WHERE id = changed) <> 'resolved'
     OR (SELECT analysis->>'triage' FROM wazuh_alert_group WHERE id = missing) IS DISTINCT FROM 'partial'
     OR (SELECT analysis->>'batch_followup' FROM wazuh_alert_group WHERE id = missing) IS DISTINCT FROM 'evidence'
     OR (SELECT analysis->>'batch_followup' FROM wazuh_alert_group WHERE id = watch) IS DISTINCT FROM 'vendor'
     OR EXISTS (SELECT FROM wazuh_inbox_open() WHERE id IN (missing, watch))
     OR NOT EXISTS (SELECT FROM wazuh_inbox_open() WHERE exec_id = e)
     OR (SELECT count(*) FROM wazuh_alert_group WHERE exec_id = e AND summary = 'Fixture CVE outcome') <> 33
     OR lab_action(lab_tok, finish)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Batch verdicts lost individual ownership or incomplete outcomes: %', r;
  END IF;
  FOR n IN 1..2 LOOP
    claim := lab_action(lab_tok, claim_request);
    IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>'{payload,batch}' IS NOT NULL THEN
      RAISE EXCEPTION 'A different enrolled host or version joined the batch: %', claim;
    END IF;
    PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_cancel', 'slug', 'wazuh', 'id', claim->>'id'));
  END LOOP;

  UPDATE wazuh_alert_group SET snoozed_until = now() - interval '1 minute' WHERE id IN (missing, watch);
  claim := lab_action(lab_tok, claim_request);
  IF jsonb_array_length(claim#>'{payload,batch}') IS DISTINCT FROM 2 OR EXISTS (
    SELECT FROM wazuh_alert_group WHERE id IN (missing, watch) AND snoozed_until IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'Due evidence and vendor rechecks should share one run: %', claim;
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', claim->>'id',
    'results', jsonb_build_object(missing::text, '{"verdict":"needs_action","triage":"partial","severity":"high","summary":"Still no evidence"}'::jsonb,
                                  watch::text, '{"verdict":"needs_action","severity":"high","patch_available":true,"summary":"Fix verified available"}'::jsonb)));
  IF (SELECT snoozed_until FROM wazuh_alert_group WHERE id = missing) < now() + interval '23 hours'
     OR NOT EXISTS (SELECT FROM wazuh_inbox_open() WHERE id = watch) THEN
    RAISE EXCEPTION 'A repeated evidence gap should back off and an actionable patch should return to the Inbox';
  END IF;

  UPDATE lab_syndex_setting SET value = CASE key
    WHEN 'maintenance.enabled' THEN 'true'::jsonb WHEN 'maintenance.start' THEN '"00:00"'::jsonb
    WHEN 'maintenance.end' THEN '"24:00"'::jsonb ELSE '"UTC"'::jsonb END
  WHERE key IN ('maintenance.enabled', 'maintenance.start', 'maintenance.end', 'maintenance.timezone');
  FOR n IN 9140..9142 LOOP
    PERFORM wazuh_native_ingest(jsonb_set(alert, '{data,vulnerability,cve}', to_jsonb('CVE-2026-' || n)), tok);
  END LOOP;
  IF lab_action(lab_tok, claim_request)->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A maintenance-deferred batch started early';
  END IF;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  claim := lab_action(lab_tok, claim_request);
  e := claim->>'id';
  IF jsonb_array_length(claim#>'{payload,batch}') IS DISTINCT FROM 3 THEN
    RAISE EXCEPTION 'The maintenance backlog was not batched: %', claim;
  END IF;
  UPDATE wazuh_native_analysis SET lease_until = clock_timestamp() - interval '1 second' WHERE exec_id = e::bigint;
  claim := lab_action(lab_tok, claim_request);
  other := claim->>'id';
  IF other IS NULL OR other = e OR jsonb_array_length(claim#>'{payload,batch}') IS DISTINCT FROM 3
     OR (SELECT count(*) FROM wazuh_alert_group WHERE exec_id = other AND status = 'analyzing') <> 3
     OR lab_action(lab_tok, finish || jsonb_build_object('id', e))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'The expired batch did not recover under one fenced lease: %', claim;
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_cancel', 'slug', 'wazuh', 'id', other));
  IF r->>'status' IS DISTINCT FROM 'canceled'
     OR (SELECT count(*) FROM wazuh_alert_group WHERE exec_id = other AND status = 'needs_action') <> 3
     OR EXISTS (SELECT FROM wazuh_native_analysis) THEN
    RAISE EXCEPTION 'Cancel did not release all members: %', r;
  END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"id":"042","name":"fixture-a"},"rule":{"id":"90011","level":10,"description":"Fixture A","groups":[]},"full_log":"a"}';
  claim jsonb; r jsonb; e bigint; previous bigint; g wazuh_alert_group; run lab_activity; cid int;
BEGIN
  DELETE FROM lab_settings WHERE key = 'wazuh.runtime';
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  IF lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Native claim ran while n8n owns Wazuh';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native');
  DELETE FROM wazuh_native_analysis;

  -- claim -> History row with the queued payload
  r := wazuh_native_ingest(alert, tok);
  IF r->>'queued' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Fixture alert was not queued: %', r; END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  e := (claim->>'id')::bigint;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim->'payload'->>'description' IS DISTINCT FROM 'Fixture A'
     OR run.status IS DISTINCT FROM 'running' OR run.runtime <> 'native' OR run.native_graph IS NULL THEN
    RAISE EXCEPTION 'Claim did not open a native run: %', claim;
  END IF;
  IF lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'The same work was claimed twice';
  END IF;

  -- steps: model and tool accounting; unknown steps refused
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
    '{"n":"Analyze alert","type":"lmChatOpenAi","t":1,"ms":20,"s":"success","tokens_in":10,"tokens_out":5}'::jsonb));
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
    '{"n":"Check host","type":"ssh","t":2,"ms":5,"s":"error","tool":"ssh_check","input":{"host":"x"},"output":"BLOCKED: no"}'::jsonb));
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text,
       'step', '{"n":"Drop table","s":"success"}'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'An unknown step was recorded';
  END IF;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF run.llm_calls <> 1 OR run.tool_count <> 1 OR run.tool_errors <> 1 OR run.tokens_in <> 10
     OR jsonb_array_length(run.path) <> 2 OR run.tools->0->>'output' <> 'BLOCKED: no' THEN
    RAISE EXCEPTION 'Steps were not accounted: %', to_jsonb(run);
  END IF;

  -- finish with a verdict -> stored, queue empty, run success; a second finish is refused
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text, 'result',
    '{"verdict":"benign","severity":"low","confidence":0.9,"summary":"Fixture is fine","recommendations":[],"actions_taken":[],"fix_status":"not_attempted"}'::jsonb));
  SELECT * INTO g FROM wazuh_alert_group WHERE fingerprint = 'fixture-a|90011|';
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF r->>'status' IS DISTINCT FROM 'success' OR g.status <> 'benign' OR g.summary <> 'Fixture is fine'
     OR run.status <> 'success' OR run.path->-1->>'n' <> 'Store verdict' OR EXISTS (SELECT FROM wazuh_native_analysis) THEN
    RAISE EXCEPTION 'Verdict was not stored: % / % / %', r, to_jsonb(g), to_jsonb(run);
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
       'result', '{"verdict":"needs_action"}'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A finished run accepted a second verdict';
  END IF;

  -- failure -> group error with the reason
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
    'stage', 'Analyze alert', 'error', 'Native Wazuh analyze alert failed (TimeoutError)'));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = g.id;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF g.status <> 'error' OR g.summary NOT LIKE 'Investigation failed:%' OR run.status <> 'error'
     OR run.error_node <> 'Analyze alert' THEN
    RAISE EXCEPTION 'Failure was not recorded: % / %', to_jsonb(g), to_jsonb(run);
  END IF;

  -- cancellation by the operator
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_cancel', 'slug', 'wazuh', 'id', e::text));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = g.id;
  IF r->>'status' IS DISTINCT FROM 'canceled' OR g.status <> 'needs_action'
     OR (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'canceled' THEN
    RAISE EXCEPTION 'Cancellation was not recorded: %', r;
  END IF;

  -- Heartbeat extends the lease, a dead worker gets one newly fenced attempt, and repeat expiry is terminal.
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  UPDATE wazuh_native_analysis SET lease_until = clock_timestamp() + interval '10 seconds' WHERE exec_id = e;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_heartbeat', 'slug', 'wazuh', 'id', e::text));
  IF r->>'ok' IS DISTINCT FROM 'true' OR NOT EXISTS (
    SELECT FROM wazuh_native_analysis WHERE exec_id = e AND lease_until > clock_timestamp() + interval '2 minutes'
  ) THEN RAISE EXCEPTION 'A live worker could not extend its lease: %', r; END IF;
  UPDATE wazuh_native_analysis SET lease_until = now() - interval '1 second' WHERE exec_id = e;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
      'result', '{"verdict":"benign","summary":"Late result"}'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'An expired worker stored its late verdict'; END IF;
  previous := e;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  e := (claim->>'id')::bigint;
  IF e IS NULL OR e = previous OR claim#>>'{payload,previous_run_id}' <> previous::text
     OR (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = previous) <> 'crashed' THEN
    RAISE EXCEPTION 'Dead worker did not leave a fenced retry: %', claim;
  END IF;
  UPDATE wazuh_native_analysis SET lease_until = now() - interval '1 second' WHERE exec_id = e;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'false'
     OR (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'crashed'
     OR (SELECT status FROM wazuh_alert_group WHERE id = g.id) <> 'error' OR EXISTS (SELECT FROM wazuh_native_analysis) THEN
    RAISE EXCEPTION 'An expired claim was not closed';
  END IF;

  -- Offline partial results remain open, are counted as partial, and wake on a fresh enrolled-agent event.
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text, 'result',
    '{"verdict":"needs_action","triage":"awaiting_host","summary":"Awaiting host evidence","host_reachable":false}'::jsonb));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = g.id;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF r->>'status' IS DISTINCT FROM 'partial' OR g.status <> 'needs_action' OR g.snoozed_until IS NULL
     OR lab_run_outcome(run) <> 'partial' OR lab_wazuh_timing(run)->>'queue_s' IS NULL
     OR lab_wazuh_timing(run)->>'finalize_s' IS NULL OR lab_history('{"slug":"wazuh","f":"partial"}')#>>'{counts,partial}' <> '1' THEN
    RAISE EXCEPTION 'Partial result or timing missing: %', r;
  END IF;
  UPDATE wazuh_alert_group SET analyzed_at = now() - interval '5 minutes' WHERE id = g.id;
  r := wazuh_native_ingest(jsonb_set(alert, '{agent,id}', '"043"') || jsonb_build_object('timestamp', now()), tok);
  IF r->>'host_recheck' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A different agent woke the check: %', r; END IF;
  -- The recorded event with the different ID must not replace the identity in this fixture.
  DELETE FROM wazuh_alert_event WHERE group_id = g.id AND raw#>>'{agent,id}' = '043';
  r := wazuh_native_ingest(alert || jsonb_build_object('timestamp', now()), tok);
  IF r->>'host_recheck' IS DISTINCT FROM 'true' OR (SELECT snoozed_until FROM wazuh_alert_group WHERE id = g.id) > now() THEN
    RAISE EXCEPTION 'Fresh host telemetry did not wake the deferred check: %', r;
  END IF;

  -- queued work whose group moved on before the claim is dropped
  UPDATE wazuh_alert_group SET status = 'resolved', snoozed_until = NULL, resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  UPDATE wazuh_alert_group SET status = 'needs_action' WHERE id = g.id;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'false'
     OR EXISTS (SELECT FROM wazuh_native_analysis) THEN
    RAISE EXCEPTION 'Stale queued work was claimed';
  END IF;

  -- a due snooze is re-checked natively; n8n's snooze claim and hourly digest stand by
  UPDATE wazuh_alert_group SET status = 'needs_action', snoozed_until = now() - interval '1 minute',
    analyzed_at = now() - interval '2 hours' WHERE id = g.id;
  IF EXISTS (SELECT FROM wazuh_claim_snoozed('legacy')) OR wazuh_hourly()->>'runtime' IS DISTINCT FROM 'native' THEN
    RAISE EXCEPTION 'Legacy schedulers ran after takeover';
  END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  e := (claim->>'id')::bigint;
  SELECT * INTO g FROM wazuh_alert_group WHERE id = g.id;
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR (claim->'payload'->>'group_id')::bigint <> g.id
     OR g.status <> 'analyzing' OR g.exec_id <> e::text OR g.snoozed_until IS NOT NULL
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = g.id AND kind = 'snooze_recheck' AND exec_id = e::text) THEN
    RAISE EXCEPTION 'Due snooze was not re-checked natively: %', claim;
  END IF;
  -- a plan without this run's own pending repair request is not a plan
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text, 'result',
    '{"verdict":"needs_action","severity":"medium","summary":"x","guarded_plan_ready":true,"native_repair_request":999}'::jsonb));
  IF (SELECT status FROM wazuh_alert_group WHERE id = g.id) <> 'needs_action' THEN
    RAISE EXCEPTION 'A plan without a repair request was accepted';
  END IF;

  -- a queued native repair: the group waits in remediating, the outcome closes it
  UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now() - interval '1 minute' WHERE id = g.id;
  PERFORM wazuh_native_ingest(alert, tok);
  e := (lab_action(lab_tok, '{"action":"native_wazuh_claim"}')->>'id')::bigint;
  INSERT INTO kuma_command (exec_id, agent, host, command, class, status, service)
    VALUES (e, 'repair-native', '192.0.2.20', 'docker start x', 'repair_native', 'pending', 'container_start:x') RETURNING id INTO cid;
  INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint) VALUES (cid, 'container_start:x', '', repeat('a', 64));
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text))->>'ok'
     IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A second repair was proposed for one analysis';
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text, 'result',
    jsonb_build_object('verdict', 'needs_action', 'severity', 'high', 'summary', 'OOM', 'guarded_plan_ready', true,
                       'native_repair_request', cid, 'actions_taken', '[]'::jsonb)));
  IF (SELECT status FROM wazuh_alert_group WHERE id = g.id) <> 'remediating' THEN
    RAISE EXCEPTION 'The queued repair did not hold the group: %', r;
  END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  IF (SELECT status FROM wazuh_alert_group WHERE id = g.id) <> 'remediating' THEN
    RAISE EXCEPTION 'A pending repair closed the group';
  END IF;
  UPDATE kuma_command SET status = 'verified' WHERE id = cid;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  SELECT * INTO g FROM wazuh_alert_group WHERE id = g.id;
  IF g.status <> 'resolved' OR g.summary NOT LIKE 'Repair verified%' THEN
    RAISE EXCEPTION 'The verified repair did not close the group: %', to_jsonb(g) - 'analysis';
  END IF;

  IF extract(minute FROM clock_timestamp()) >= 5
     AND NOT EXISTS (SELECT FROM lab_settings WHERE key = 'wazuh.native_hourly_at') THEN
    RAISE EXCEPTION 'Native hourly housekeeping did not run';
  END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"id":"051","name":"fixture-fim"},"rule":{"id":"23505","level":13,
    "description":"CVE-2026-1234 affects fixture-pkg","groups":[]},"data":{"vulnerability":{
    "cve":"CVE-2026-1234","severity":"High","package":{"name":"fixture-pkg","version":"1.0"}}}}';
  fim jsonb := '{"agent":{"id":"051","name":"fixture-fim"},"rule":{"id":"550","level":10,
    "description":"Fixture configuration changed","groups":["syscheck"]},
    "syscheck":{"event":"modified","path":"/etc/other-pkg/config"}}';
  gid bigint; r jsonb;
BEGIN
  INSERT INTO lab_settings(key,value) VALUES ('wazuh.runtime','native') ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  PERFORM wazuh_native_ingest(alert, tok);
  SELECT id INTO STRICT gid FROM wazuh_alert_group WHERE fingerprint = 'fixture-fim|23505||CVE-2026-1234';
  DELETE FROM wazuh_native_analysis WHERE group_id = gid;
  UPDATE wazuh_alert_group SET status = 'needs_action', analyzed_at = now() - interval '1 day',
    analysis = '{"package_evidence":{"package":"fixture-pkg"},"patch_available":false,
                 "local_exposure":"limited","evidence_freshness":"live"}'
    WHERE id = gid;
  r := wazuh_native_ingest(fim || jsonb_build_object('timestamp', now()), tok);
  IF r->>'host_recheck' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Unrelated config triggered a CVE recheck: %', r; END IF;
  r := wazuh_native_ingest(jsonb_set(fim, '{syscheck,path}', '"/etc/fixture-pkg/config"')
    || jsonb_build_object('timestamp', now()), tok);
  IF r->>'host_recheck' IS DISTINCT FROM 'true' OR NOT EXISTS (
    SELECT FROM wazuh_alert_group WHERE id = gid AND snoozed_until <= now()
      AND analysis->>'local_exposure' = 'unknown' AND analysis->>'evidence_freshness' = 'unverified'
  ) THEN RAISE EXCEPTION 'Relevant configuration change did not invalidate exposure: %', r; END IF;
  r := wazuh_native_ingest(jsonb_set(alert, '{data,vulnerability,package,version}', '"1.1"')
    || jsonb_build_object('timestamp', now()), tok);
  IF r->>'queued' IS DISTINCT FROM 'true' OR (SELECT snoozed_until FROM wazuh_alert_group WHERE id = gid) IS NOT NULL THEN
    RAISE EXCEPTION 'Changed package version did not queue fresh analysis: %', r;
  END IF;
  DELETE FROM wazuh_native_analysis;
  UPDATE wazuh_alert_group SET status = 'needs_action', analyzed_at = now() - interval '8 days',
    severity = 'high', snoozed_until = NULL WHERE id = gid;
  r := wazuh_native_claim();
  IF r->>'claimed' IS DISTINCT FROM 'true' OR r#>>'{payload,group_id}' <> gid::text THEN
    RAISE EXCEPTION 'Open high-severity patch check was not requeued: %', r;
  END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  t timestamptz := date_trunc('hour',clock_timestamp()) + interval '5 minutes';
  a jsonb := jsonb_build_object('lease',repeat('a',32),'ready',true);
  b jsonb := jsonb_build_object('lease',repeat('b',32),'ready',true);
  result jsonb;
BEGIN
  INSERT INTO lab_settings(key,value) VALUES ('wazuh.runtime','native')
    ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  DELETE FROM lab_settings WHERE key='wazuh.native_hourly_at';
  INSERT INTO wazuh_alert_group(fingerprint,agent,rule_id,rule_level,max_level,status)
    SELECT 'digest-test-' || i,'fixture','1',9,9,'needs_action' FROM generate_series(1,9) AS i;
  result := wazuh_native_digest_action('native_wazuh_digest_claim',a || '{"ready":false}',t);
  IF (result->>'claimed')::boolean OR (SELECT count(*) FROM wazuh_native_digest WHERE hour=t-interval '5 minutes') <> 1 THEN
    RAISE EXCEPTION 'Digest must schedule once without claiming when disabled: %', result;
  END IF;
  result := wazuh_native_digest_action('native_wazuh_digest_claim',a,t);
  IF result->>'claimed' IS DISTINCT FROM 'true' OR (result->'counts'->>'needs_action')::int < 9 THEN
    RAISE EXCEPTION 'Claim must include every pending group: %', result;
  END IF;
  IF wazuh_native_digest_action('native_wazuh_digest_finish',b,t)->>'ok' IS DISTINCT FROM 'false'
     OR wazuh_native_digest_action('native_wazuh_digest_retry',a,t)->>'ok' IS DISTINCT FROM 'true'
     OR wazuh_native_digest_action('native_wazuh_digest_claim',b,t+interval '10 seconds')->>'claimed' IS DISTINCT FROM 'false'
     OR wazuh_native_digest_action('native_wazuh_digest_claim',b,t+interval '61 seconds')->>'claimed' IS DISTINCT FROM 'true'
     OR wazuh_native_digest_action('native_wazuh_digest_finish',a,t+interval '61 seconds')->>'ok' IS DISTINCT FROM 'false'
     OR wazuh_native_digest_action('native_wazuh_digest_finish',b,t+interval '61 seconds')->>'ok' IS DISTINCT FROM 'true'
     OR wazuh_native_digest_action('native_wazuh_digest_claim',a,t+interval '62 seconds')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Digest retry or lease ownership failed';
  END IF;
END $$;
ROLLBACK;

-- WP5: mitigation state. Existing control recorded + drift alert, grouped covers on a verified
-- template plan, the propose path that writes the plan onto every covered group, the 72 h requeue
-- of unmitigated high/crit CVEs, the intel-refresh flag on patch-variant claims (guarded when
-- sql/cve_intel.sql is absent) and the brief why-text variants. Rolled back.
BEGIN;
DO $$
DECLARE
  tok text := wazuh_setting('webhook_token');
  base jsonb := '{"agent":{"id":"061","name":"fixture-wp5"},"rule":{"id":"23505","level":13,"groups":[]},
    "data":{"vulnerability":{"severity":"High","package":{"name":"fixture-wp5-a","version":"1.0"}}}}';
  alert jsonb; r jsonb; claim jsonb;
  gid bigint; gid2 bigint; gid3 bigint; gid4 bigint; gid5 bigint; gid6 bigint; gid7 bigint;
BEGIN
  INSERT INTO lab_settings(key,value) VALUES ('wazuh.runtime','native') ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  UPDATE lab_syndex_setting SET value='false' WHERE key='maintenance.enabled';
  UPDATE wazuh_agent_settings SET value='50' WHERE key='max_analyses_per_hour';
  DELETE FROM wazuh_native_analysis;

  -- 1. an existing control whose verify passed is recorded as the mitigation, with a weekly snooze
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5501 affects fixture-wp5-a"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5501"');
  PERFORM wazuh_native_ingest(alert, tok);
  SELECT id INTO STRICT gid FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5501';
  DELETE FROM wazuh_native_analysis WHERE group_id = gid;
  UPDATE wazuh_alert_group SET status='needs_action', analyzed_at = now() - interval '1 day', severity='high',
    analysis = '{"patch_available":"false","summary":"unpatched"}' WHERE id = gid;
  IF wazuh_record_existing_control(gid, 'wp5exec', '[]'::jsonb)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A non-object control was accepted';
  END IF;
  r := wazuh_record_existing_control(gid, 'wp5exec',
    '{"description":"sshd AcceptEnv restricted","verify":"sudo sshd -T | grep -i ^accepitenv"}');
  IF r->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT mitigation_applied_at IS NULL FROM wazuh_alert_group WHERE id = gid)
     OR (SELECT mitigation->>'kind' FROM wazuh_alert_group WHERE id = gid) <> 'existing_control'
     OR (SELECT mitigation->>'verify' FROM wazuh_alert_group WHERE id = gid)
        IS DISTINCT FROM 'sudo sshd -T | grep -i ^accepitenv'
     OR (SELECT snoozed_until FROM wazuh_alert_group WHERE id = gid) NOT BETWEEN now() + interval '6 days' AND now() + interval '8 days'
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = gid AND data->>'kind' = 'existing_control') THEN
    RAISE EXCEPTION 'Existing control was not recorded with a weekly snooze: %', r;
  END IF;

  -- drift: the weekly patch check re-ran verify and it failed -> mitigation cleared, severity raised
  r := wazuh_control_drift(gid, 'wp5exec', 'sshd -T shows AcceptEnv LANG LC_* again');
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'severity' IS DISTINCT FROM 'critical'
     OR (SELECT mitigation_applied_at IS NOT NULL OR mitigation IS NOT NULL FROM wazuh_alert_group WHERE id = gid)
     OR (SELECT severity FROM wazuh_alert_group WHERE id = gid) <> 'critical'
     OR (SELECT analysis->'control_drift'->>'detail' FROM wazuh_alert_group WHERE id = gid) IS NULL
     OR (SELECT snoozed_until IS NOT NULL FROM wazuh_alert_group WHERE id = gid)
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = gid AND data->>'control_drift' = 'true') THEN
    RAISE EXCEPTION 'Drift did not clear the mitigation and raise the severity: %', r;
  END IF;
  IF wazuh_control_drift(gid, 'wp5exec', 'again')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Drift was accepted without a mitigation in place';
  END IF;

  -- 2. propose path: one template plan written onto every covered group
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5502 affects fixture-wp5-b"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5502"');
  PERFORM wazuh_native_ingest(alert, tok);
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5503 affects fixture-wp5-c"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5503"');
  PERFORM wazuh_native_ingest(alert, tok);
  alert := jsonb_set(jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5504 affects fixture-wp5-d"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5504"'), '{data,vulnerability,severity}', '"Critical"');
  PERFORM wazuh_native_ingest(alert, tok);
  SELECT id INTO STRICT gid2 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5502';
  SELECT id INTO STRICT gid3 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5503';
  SELECT id INTO STRICT gid4 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5504';
  DELETE FROM wazuh_native_analysis;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=NULL, exec_id=NULL WHERE id IN (gid2, gid3);
  UPDATE wazuh_alert_group SET status='analyzing', exec_id='wp5exec' WHERE id = gid;
  IF wazuh_propose_cve_mitigation(gid, 'wrong-exec', 'cve_module_block:sctp', ARRAY[gid2, gid3])->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A proposal from another run was accepted for an analyzing group';
  END IF;
  IF wazuh_propose_cve_mitigation(gid, 'wp5exec', 'rm -rf /', ARRAY[gid])->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A non-template plan was accepted';
  END IF;
  r := wazuh_propose_cve_mitigation(gid, 'wp5exec', 'cve_module_block:sctp', ARRAY[gid2, gid3],
    '{"change":"block the sctp module","verify":"modprobe -n -v sctp | grep -q /bin/false","undo":"rm -f /etc/modprobe.d/syndex-cve-sctp.conf"}');
  IF r->>'ok' IS DISTINCT FROM 'true' OR (r->>'changed')::int <> 3
     OR EXISTS (SELECT FROM wazuh_alert_group WHERE id IN (gid, gid2, gid3) AND (
            status <> 'remediating' OR exec_id <> 'wp5exec'
            OR analysis->>'cve_change' <> 'mitigate' OR analysis->>'guarded_plan_ready' <> 'true'
            OR analysis->'mitigation'->>'template' <> 'cve_module_block:sctp'
            OR analysis->'mitigation'->>'verify' IS DISTINCT FROM 'modprobe -n -v sctp | grep -q /bin/false'
            OR NOT (analysis->'mitigation'->'covers') @> to_jsonb(ARRAY[gid, gid2, gid3])))
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = gid3 AND data->>'template' = 'cve_module_block:sctp') THEN
    RAISE EXCEPTION 'The plan was not written onto every covered group: %', r;
  END IF;

  -- 3. a verified template plan marks every covered group as mitigated
  IF NOT wazuh_finish_guarded_plan(gid, 'wp5exec', true, 'sctp blocked and verified', true) THEN
    RAISE EXCEPTION 'Finish refused the proposed plan';
  END IF;
  IF EXISTS (SELECT FROM wazuh_alert_group WHERE id IN (gid, gid2, gid3) AND (
        mitigation_applied_at IS NULL OR mitigation->>'template' <> 'cve_module_block:sctp'
        OR status <> 'needs_action' OR snoozed_until < now() + interval '6 days'))
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = gid2 AND data->>'covered_by' = gid::text) THEN
    RAISE EXCEPTION 'Grouped covers were not marked mitigated on a verified finish';
  END IF;

  -- 4. scheduled recheck: an unmitigated high/crit CVE with patch_available null and older than
  --    72 h is requeued; fresh, low-severity and mitigated ones are not
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=NULL, exec_id=NULL, severity='critical',
    analyzed_at = now() - interval '73 hours', analysis = '{"summary":"unknown patch state"}' WHERE id = gid4;
  claim := wazuh_native_claim();
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR (claim#>>'{payload,group_id}')::bigint <> gid4 THEN
    RAISE EXCEPTION 'The 72 h recheck of an unmitigated high/crit CVE was not queued: %', claim;
  END IF;
  UPDATE wazuh_alert_group SET status='needs_action', exec_id=NULL, snoozed_until=NULL,
    analyzed_at = now(), analysis = '{"patch_available":"false"}' WHERE id = gid4;
  DELETE FROM wazuh_native_analysis;
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5505 affects fixture-wp5-e"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5505"');
  PERFORM wazuh_native_ingest(alert, tok);
  alert := jsonb_set(jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5506 affects fixture-wp5-f"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5506"'), '{data,vulnerability,severity}', '"Medium"');
  PERFORM wazuh_native_ingest(alert, tok);
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-5507 affects fixture-wp5-g"'),
                     '{data,vulnerability,cve}', '"CVE-2026-5507"');
  PERFORM wazuh_native_ingest(alert, tok);
  SELECT id INTO STRICT gid5 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5505';
  SELECT id INTO STRICT gid6 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5506';
  SELECT id INTO STRICT gid7 FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp5|23505||CVE-2026-5507';
  DELETE FROM wazuh_native_analysis;
  -- mitigated, low severity and fresh: none of these may be requeued by the 72 h rule
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=NULL, severity='critical',
    analyzed_at = now() - interval '73 hours', mitigation_applied_at = now(),
    mitigation = '{"kind":"existing_control"}', analysis = '{}' WHERE id = gid5;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=NULL, severity='medium',
    analyzed_at = now() - interval '73 hours', analysis = '{}' WHERE id = gid6;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=NULL, severity='critical',
    analyzed_at = now() - interval '1 hour', analysis = '{}' WHERE id = gid7;
  IF wazuh_native_claim()->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A mitigated, low-severity or fresh CVE was requeued by the 72 h rule';
  END IF;

  -- 5. a patch-variant claim asks for an intel refresh when the CVE's intel row is due
  INSERT INTO cve_intel (cve, intel, refresh_after) VALUES ('CVE-2026-5504', '{"workarounds":[]}', now() - interval '1 hour');
  UPDATE wazuh_alert_group SET status='needs_action', exec_id=NULL, snoozed_until = now() - interval '1 minute',
    analyzed_at = now() - interval '8 days', analysis = '{"patch_available":"false"}' WHERE id = gid4;
  DELETE FROM wazuh_native_analysis;
  claim := wazuh_native_claim();
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR (claim#>>'{payload,group_id}')::bigint <> gid4
     OR claim#>>'{payload,needs_intel_refresh}' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'A stale intel row did not flag the patch recheck: %', claim;
  END IF;
  UPDATE cve_intel SET refresh_after = now() + interval '48 hours' WHERE cve = 'CVE-2026-5504';
  UPDATE wazuh_alert_group SET status='needs_action', exec_id=NULL, snoozed_until = now() - interval '1 minute' WHERE id = gid4;
  DELETE FROM wazuh_native_analysis;
  claim := wazuh_native_claim();
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>>'{payload,needs_intel_refresh}' IS NOT NULL THEN
    RAISE EXCEPTION 'A fresh intel row must not flag the patch recheck: %', claim;
  END IF;

  -- 6. brief why-text: mitigated (existing control) / (applied <date>) / no mitigation: <blocker>,
  --    and a pending mitigation proposal lands in needs_robin as "mitigation ready for approval"
  UPDATE wazuh_alert_group SET status='remediating', analysis_started_at=now(), severity='high' WHERE id = gid;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=now()+interval '7 days', severity='high',
    mitigation_applied_at=now(), mitigation='{"kind":"existing_control","verify":"sudo sshd -T"}',
    analysis='{"patch_available":"false"}' WHERE id = gid2;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=now()+interval '7 days', severity='high',
    mitigation_applied_at=now()-interval '2 days', mitigation='{"kind":"applied","template":"cve_sysctl:user.max_user_namespaces=0"}',
    analysis='{"patch_available":"false"}' WHERE id = gid3;
  UPDATE wazuh_alert_group SET status='needs_action', snoozed_until=now()+interval '7 days', severity='high',
    mitigation=NULL, mitigation_applied_at=NULL,
    analysis='{"patch_available":"false","mitigation_research":{"status":"no_verified_option","blocker":"no source-backed option found"}}'
    WHERE id = gid4;
  IF (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid2))
       NOT LIKE 'mitigated (existing control)%'
     OR (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid3))
       NOT LIKE 'mitigated (applied %'
     OR (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid4))
       NOT LIKE 'no mitigation: no source-backed option found%'
     OR (SELECT cls FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid)) IS DISTINCT FROM 'needs_robin'
     OR (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid))
       NOT LIKE 'mitigation ready for approval (cve_module_block:sctp)%' THEN
    RAISE EXCEPTION 'Brief why-text variants are wrong: % / % / % / %', 
      (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid2)),
      (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid3)),
      (SELECT j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid4)),
      (SELECT cls || ": " || j->>'why' FROM lab_mcp_items() WHERE j->'tickets' @> jsonb_build_array('INC-W-' || gid));
  END IF;

  -- 7. without sql/cve_intel.sql the claim still works and never asks for an intel refresh
  EXECUTE 'DROP TABLE cve_intel';
  IF wazuh_intel_refresh_due('CVE-2026-5504') THEN
    RAISE EXCEPTION 'The intel helper must be inert when cve_intel.sql is not applied';
  END IF;
  UPDATE wazuh_alert_group SET status='needs_action', exec_id=NULL, snoozed_until = now() - interval '1 minute' WHERE id = gid4;
  DELETE FROM wazuh_native_analysis;
  claim := wazuh_native_claim();
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>>'{payload,needs_intel_refresh}' IS NOT NULL THEN
    RAISE EXCEPTION 'The claim broke or flagged intel refresh without cve_intel.sql: %', claim;
  END IF;
END $$;
ROLLBACK;

-- WP4 + WP8: the mitigation research queue (wazuh_mitigation_research) - once per (CVE, package, version)
-- across hosts, idempotent queueing with mitigated exclusion, claim payload/attempts, 'Read page' accepted on
-- research AND analysis runs (nonsense rejected), propose guardrails, requeue on research_incomplete with
-- fleet memory on every same-CVE+version group, done on no_verified_option, no requeue without an intel_sha
-- change, requeue + attempts reset on a cve_intel_save sha change, 48 h backoff after 3 tries, intel
-- get/save routing, wazuh_cve_context mitigation fields, the store_verdict hook (high queued, low not), and
-- the kuma_repair_native_valid kind enrollment from ssh.cve_mitigation_hosts (sql/repair_native.sql).
-- Rolled back.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  base jsonb := '{"agent":{"id":"071","name":"fixture-wp4a","ip":"192.0.2.20"},"rule":{"id":"23505","level":13,"groups":[]},"data":{"vulnerability":{"severity":"High","package":{"name":"fixture-wp4-pkg","version":"1.0","type":"deb"}}}}';
  alert jsonb; r jsonb; claim jsonb; q wazuh_mitigation_research;
  gid_a bigint; gid_b bigint; gid_c bigint; gid_d bigint; gid_high bigint; gid_low bigint; e bigint; e2 bigint;
  cve_cmd text := $cve$grep -q "/sctp[.]ko$" /lib/modules/$(uname -r)/modules.builtin 2>/dev/null && { echo PLAN_STALE; exit 1; }
line=$(grep -E "^sctp " /proc/modules | head -n 1)
if [ -n "$line" ]; then set -- $line; [ "$3" = "0" ] || { echo PLAN_STALE; exit 1; }; [ -z "$4" ] || [ "$4" = "-" ] || { echo PLAN_STALE; exit 1; }; sudo -n rmmod sctp || { echo PLAN_STALE; exit 1; }; fi
printf "install sctp /bin/false\n" | sudo -n tee /etc/modprobe.d/syndex-cve-sctp.conf >/dev/null || { echo PLAN_STALE; exit 1; }
modprobe -n -v sctp 2>/dev/null | grep -q /bin/false || { echo PLAN_STALE; exit 1; }
grep -qw sctp /proc/modules && { echo PLAN_STALE; exit 1; }
echo PLAN_CVE_MITIGATED$cve$;
  c kuma_command; rr kuma_repair_native;
  fp text;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('wazuh.runtime', 'native'),
    ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.protected_hosts', '["192.0.2.60"]'),
    ('site.ssh.native_repair_targets', '{}'),
    ('site.ssh.cve_mitigation_hosts', '{"192.0.2.20": ["cve_module_block"]}')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  DELETE FROM wazuh_native_analysis;
  DELETE FROM wazuh_mitigation_research;
  DELETE FROM cve_intel;

  -- four open groups for CVE-2026-6601: two hosts on fixture-wp4-pkg 1.0, one on version 2.0, one mitigated
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-6601 affects fixture-wp4-pkg"'),
                     '{data,vulnerability,cve}', '"CVE-2026-6601"');
  PERFORM wazuh_native_ingest(alert, tok);
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{agent,id}', '"072"'),
    '{agent,name}', '"fixture-wp4b"'), '{agent,ip}', '"192.0.2.21"'), tok);
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{agent,id}', '"073"'),
    '{data,vulnerability,package,version}', '"2.0"'), '{agent,name}', '"fixture-wp4c"'), tok);
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{agent,id}', '"074"'),
    '{agent,name}', '"fixture-wp4d"'), '{agent,ip}', '"192.0.2.22"'), tok);
  SELECT id INTO STRICT gid_a FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4a|23505||CVE-2026-6601';
  SELECT id INTO STRICT gid_b FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4b|23505||CVE-2026-6601';
  SELECT id INTO STRICT gid_c FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4c|23505||CVE-2026-6601';
  SELECT id INTO STRICT gid_d FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4d|23505||CVE-2026-6601';
  UPDATE wazuh_alert_group SET status = 'needs_action', severity = 'high', analyzed_at = now(), summary = 'unpatched'
   WHERE id IN (gid_a, gid_b, gid_c);
  UPDATE wazuh_alert_group SET status = 'needs_action', severity = 'high', analyzed_at = now(), summary = 'mitigated',
    mitigation_applied_at = now(), mitigation = '{"kind":"applied","template":"cve_sysctl:user.max_user_namespaces=0"}'
   WHERE id = gid_d;

  -- 1. queue: once per (CVE, package, version) across hosts; the mitigated group contributes nothing; idempotent
  r := wazuh_queue_mitigation_research('CVE-2026-6601');
  IF (SELECT count(*) FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601') <> 2
     OR (SELECT count(*) FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND state = 'queued') <> 2 THEN
    RAISE EXCEPTION 'Queue did not create exactly one row per (CVE, package, version): %', r;
  END IF;
  r := wazuh_queue_mitigation_research('CVE-2026-6601');
  IF (SELECT count(*) FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601') <> 2 THEN
    RAISE EXCEPTION 'Queueing again was not idempotent: %', r;
  END IF;
  -- a low-severity open group with the CVE does not queue research
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{rule,description}', '"CVE-2026-6602 affects fixture-wp4-pkg"'),
    '{data,vulnerability,cve}', '"CVE-2026-6602"'), '{data,vulnerability,severity}', '"Medium"'), tok);
  UPDATE wazuh_alert_group SET status = 'needs_action', severity = 'medium' WHERE fingerprint = 'fixture-wp4a|23505||CVE-2026-6602';
  IF (wazuh_queue_mitigation_research('CVE-2026-6602')->>'queued')::int <> 0
     OR EXISTS (SELECT FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6602') THEN
    RAISE EXCEPTION 'A low-severity CVE queued research';
  END IF;

  -- 2. claim: payload (cve/package/version + every open group of that version) and attempts
  claim := lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>>'{payload,cve}' <> 'CVE-2026-6601'
     OR claim#>>'{payload,package}' <> 'fixture-wp4-pkg' OR claim#>>'{payload,version}' <> '1.0'
     OR jsonb_array_length(claim#>'{payload,groups}') <> 3 THEN   -- the two unmitigated hosts + the mitigated open group
    RAISE EXCEPTION 'Research claim payload is wrong: %', claim;
  END IF;
  e := (claim->>'id')::bigint;
  SELECT * INTO q FROM wazuh_mitigation_research WHERE exec_id = e::text;
  IF q.state <> 'running' OR q.attempts <> 1 THEN
    RAISE EXCEPTION 'Claim did not set running/attempts=1: %', to_jsonb(q);
  END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>>'{payload,version}' <> '2.0' THEN
    RAISE EXCEPTION 'The second claim did not take the other (CVE, package, version) row: %', claim;
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', claim->>'id',
    'research', '{"status":"no_verified_option","sources":[],"blocker":""}'::jsonb, 'checklist',
    '{"a":"none","b":"none","c":"none","d":"none","e":"none","f":"none"}', 'options', '[]'::jsonb, 'proposals', '[]'::jsonb));
  IF lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A third claim appeared while the first run is still active';
  END IF;

  -- 3. 'Read page' is an accepted step on research runs; nonsense is rejected
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
       '{"n":"Read page","type":"httpRequest","t":1,"s":"success","tool":"read_page","input":{"url":"https://ubuntu.com/security/CVE-2026-6601.json"}}'::jsonb))->>'ok'
     IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Read page refused on a research run';
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
       '{"n":"Drop table","s":"success"}'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A nonsense step was accepted on a research run';
  END IF;
  -- ... and on analysis runs
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{rule,description}', '"CVE-2026-6603 affects fixture-wp4-other"'),
    '{data,vulnerability,cve}', '"CVE-2026-6603"'), '{data,vulnerability,package,name}', '"fixture-wp4-other"'), tok);
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim->'payload' ? 'batch' THEN
    RAISE EXCEPTION 'The analysis claim did not take a single group: %', claim;
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', claim->>'id', 'step',
       '{"n":"Read page","type":"httpRequest","t":1,"s":"running","tool":"read_page"}'::jsonb))->>'ok'
     IS DISTINCT FROM 'true'
     OR lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', claim->>'id', 'step',
       '{"n":"rm -rf","s":"success"}'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Read page / nonsense handling on an analysis run is wrong';
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_cancel', 'slug', 'wazuh', 'id', claim->>'id'));

  -- 4. propose guardrails on the research run: only enrolled cve_* templates, one per host, host must have an
  --    open finding of this CVE + package version; the canonical plan passes kuma_repair_native_valid
  fp := encode(sha256(convert_to('192.0.2.20' || E'\n' || 'cve_module_block:sctp' || E'\n' || cve_cmd, 'UTF8')), 'hex');
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
    'host', '192.0.2.20', 'template', 'rm -rf /', 'command', 'rm -rf /', 'preview_sha256', repeat('a', 64)));
  IF r->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A non-template plan was proposed: %', r; END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
    'host', '192.0.2.99', 'template', 'cve_module_block:sctp', 'command', cve_cmd, 'preview_sha256', fp));
  IF r->>'ok' IS DISTINCT FROM 'false' OR coalesce(r->>'error', '') NOT LIKE '%No open finding%' THEN
    RAISE EXCEPTION 'A proposal for a host without an open finding was accepted: %', r;
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
    'host', '192.0.2.20', 'template', 'cve_module_block:sctp', 'command', cve_cmd, 'preview_sha256', fp,
    'plan', '{"change":"block the sctp module","verify":"modprobe -n -v sctp | grep -q /bin/false","undo":"rm -f /etc/modprobe.d/syndex-cve-sctp.conf"}'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r#>>'{propose,ok}' IS DISTINCT FROM 'true'
     OR NOT EXISTS (SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native' AND host = '192.0.2.20'
                    AND status = 'pending')
     OR (SELECT analysis->>'cve_change' FROM wazuh_alert_group WHERE id = gid_a) IS DISTINCT FROM 'mitigate'
     OR (SELECT analysis->>'guarded_plan_ready' FROM wazuh_alert_group WHERE id = gid_a) IS DISTINCT FROM 'true'
     OR (SELECT analysis->'mitigation'->>'template' FROM wazuh_alert_group WHERE id = gid_a) IS DISTINCT FROM 'cve_module_block:sctp' THEN
    RAISE EXCEPTION 'The enrolled kind proposal was not accepted end to end: %', r;
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
    'host', '192.0.2.20', 'template', 'cve_sysctl:user.max_user_namespaces=0', 'command', cve_cmd, 'preview_sha256', fp));
  IF r->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A second proposal for the same host was accepted'; END IF;

  -- 5. finish with research_incomplete: requeued (attempts kept) and the result fanned out to every open
  --    group with the same CVE + package version (fleet memory), not to the 2.0 group
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
    'research', '{"status":"research_incomplete","sources":[],"blocker":"vendor pages unreachable"}'::jsonb,
    'checklist', '{"a":"unavailable","b":"found","c":"none","d":"none","e":"none","f":"none"}'::jsonb,
    'options', '[{"template":"cve_module_block:sctp","manual_steps":null,"source_url":"https://github.com/torvalds/linux/commit/e4b8b1c9a0d2f3e4a5b6c7d8e9f0a1b2c3d4e5f6","applicability":"kernel host","impact":"low","verify":"modprobe -n -v sctp","undo":"rm conf"}]'::jsonb,
    'proposals', '[{"host":"192.0.2.20","template":"cve_module_block:sctp"}]'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'research_status' IS DISTINCT FROM 'research_incomplete' THEN
    RAISE EXCEPTION 'The research_incomplete finish was not accepted: %', r;
  END IF;
  SELECT * INTO q FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  IF q.state <> 'queued' OR q.attempts <> 1 OR q.exec_id IS NOT NULL THEN
    RAISE EXCEPTION 'research_incomplete did not requeue the row: %', to_jsonb(q);
  END IF;
  IF EXISTS (SELECT FROM wazuh_alert_group g
             WHERE g.id IN (gid_a, gid_b, gid_d)
               AND (g.analysis->'mitigation_research'->>'status' IS DISTINCT FROM 'research_incomplete'
                    OR g.analysis->'mitigation_checklist'->>'b' IS DISTINCT FROM 'found'
                    OR jsonb_array_length(g.analysis->'mitigation_options') <> 1))
     OR (SELECT g.analysis->'mitigation_research'->>'status' FROM wazuh_alert_group g WHERE g.id = gid_c)
          IS DISTINCT FROM 'no_verified_option' THEN   -- gid_c keeps the earlier 2.0-run result, not this fan-out
    RAISE EXCEPTION 'Fleet memory was not written onto every same-CVE+version group (and only those)';
  END IF;
  IF NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id = gid_b AND data->>'mitigation_research' = 'true') THEN
    RAISE EXCEPTION 'The research run was not journalled on the covered groups';
  END IF;

  -- 6. claim again and finish with no_verified_option + an all-"none" checklist: done, and not requeued
  claim := lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}');
  e2 := (claim->>'id')::bigint;
  SELECT * INTO q FROM wazuh_mitigation_research WHERE exec_id = e2::text;
  IF claim#>>'{payload,version}' <> '1.0' OR q.attempts <> 2 THEN
    RAISE EXCEPTION 'The requeued row was not reclaimed with attempts=2: % / %', claim, to_jsonb(q);
  END IF;
  -- the per-tool claim check (native_wazuh_check) must reach the research run, not the group-run path
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_check', 'slug', 'wazuh', 'id', e2::text));
  IF r->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'native_wazuh_check on a running research run is not ok: %', r;
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e2::text,
    'research', '{"status":"no_verified_option","sources":[{"url":"https://ubuntu.com/security/CVE-2026-6601.json","finding":"checked, no workaround"}],"blocker":""}'::jsonb,
    'checklist', '{"a":"none","b":"none","c":"none","d":"none","e":"none","f":"none"}'::jsonb, 'options', '[]'::jsonb, 'proposals', '[]'::jsonb));
  SELECT * INTO q FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  IF r->>'research_status' IS DISTINCT FROM 'no_verified_option' OR q.state <> 'done' OR q.finished_at IS NULL THEN
    RAISE EXCEPTION 'no_verified_option did not settle the row as done: % / %', r, to_jsonb(q);
  END IF;
  r := wazuh_queue_mitigation_research('CVE-2026-6601');
  IF (SELECT state FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0') <> 'done' THEN
    RAISE EXCEPTION 'A done row was requeued without an intel_sha change';
  END IF;

  -- 7. intel get/save routing: get on an unknown CVE, save sets intel_sha and requeues on a sha change
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_get', 'cve', 'CVE-2026-6601'));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'intel' IS NOT NULL OR r->>'intel_sha' IS NOT NULL THEN
    RAISE EXCEPTION 'intel get on an unknown CVE is not ok/empty: %', r;
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_get', 'cve', 'nonsense'))->>'ok'
     IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'intel get accepted a bad cve id';
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_save', 'cve', 'CVE-2026-6601',
    'intel', '{"workarounds":[{"text":"Block the sctp module.","source_url":"https://ubuntu.com/security/CVE-2026-6601.json","publisher":"Ubuntu"}]}'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'true' OR r->>'changed' IS DISTINCT FROM 'true'
     OR coalesce(r->>'intel_sha', '') !~ '^[0-9a-f]{64}$'
     OR NOT EXISTS (SELECT FROM cve_intel WHERE cve = 'CVE-2026-6601' AND intel_sha = r->>'intel_sha'
                    AND intel->'workarounds'->0->>'text' = 'Block the sctp module.') THEN
    RAISE EXCEPTION 'intel save did not store the row with its sha: %', r;
  END IF;
  SELECT * INTO q FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  IF q.state <> 'queued' OR q.attempts <> 0 OR q.intel_sha IS DISTINCT FROM r->>'intel_sha' THEN
    RAISE EXCEPTION 'A cve_intel_save sha change did not requeue the done row with attempts reset: %', to_jsonb(q);
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_save', 'cve', 'CVE-2026-6601',
    'intel', '{"workarounds":[{"text":"Block the sctp module.","source_url":"https://ubuntu.com/security/CVE-2026-6601.json","publisher":"Ubuntu"}]}'::jsonb));
  IF r->>'changed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Saving identical intel reported a change: %', r;
  END IF;
  -- a refresh that only changes collection bookkeeping (source fetch times/statuses, EPSS, array order) is not new
  -- intelligence: the done row stays done
  UPDATE wazuh_mitigation_research SET state = 'done' WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_save', 'cve', 'CVE-2026-6601',
    'intel', '{"epss":0.5,"sources":[{"name":"osv","status":"HTTP 404","fetched_at":"2026-12-14T00:00:00Z"}],"aliases":[],"workarounds":[{"text":"Block the sctp module.","source_url":"https://ubuntu.com/security/CVE-2026-6601.json","publisher":"Ubuntu"}]}'::jsonb));
  IF (SELECT state FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0') <> 'done' THEN
    RAISE EXCEPTION 'A refresh with only new fetch times / EPSS requeued research: %', r;
  END IF;
  IF cve_intel_digest('{"refs":[{"url":"a"},{"url":"b"}],"kev":false}') <> cve_intel_digest('{"kev":false,"refs":[{"url":"b"},{"url":"a"}]}') THEN
    RAISE EXCEPTION 'Reordered references changed the intel digest';
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_save', 'cve', 'CVE-2026-6601',
    'intel', '{"workarounds":[{"text":"Block the sctp module.","source_url":"https://ubuntu.com/security/CVE-2026-6601.json","publisher":"Ubuntu"},{"text":"Upgrade to 1.1.","source_url":"https://ubuntu.com/x","publisher":"Ubuntu"}]}'::jsonb));
  IF (SELECT state FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0') <> 'queued' THEN
    RAISE EXCEPTION 'A new workaround did not requeue research: %', r;
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_cve_intel_save', 'cve', 'CVE-2026-6601',
       'intel', '[1,2]'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A non-object intel was saved';
  END IF;

  -- 8. 48 h backoff after 3 tries: a third research_incomplete finish backs off instead of requeueing
  UPDATE wazuh_mitigation_research SET state = 'done' WHERE cve = 'CVE-2026-6601' AND version = '2.0';
  UPDATE wazuh_mitigation_research SET state = 'running', exec_id = '900000001', claimed_at = now(), attempts = 3
   WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, path, native_graph)
    VALUES ('wazuh', 900000001, now(), 'running', 'native', '[]', lab_native_graph('wazuh'));
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', '900000001',
    'research', '{"status":"research_incomplete","sources":[],"blocker":"still nothing"}'::jsonb, 'checklist', '{}'::jsonb,
    'options', '[]'::jsonb, 'proposals', '[]'::jsonb));
  SELECT * INTO q FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6601' AND version = '1.0';
  IF r->>'ok' IS DISTINCT FROM 'true' OR q.state <> 'backoff' OR q.backoff_until IS NULL
     OR q.backoff_until < now() + interval '47 hours' THEN
    RAISE EXCEPTION 'No 48 h backoff after the third try: % / %', r, to_jsonb(q);
  END IF;
  IF lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A backed-off row was claimed';
  END IF;

  -- 9. wazuh_cve_context carries the mitigation fields of earlier analyses of the same CVE
  r := wazuh_cve_context('CVE-2026-6601', gid_a);
  IF NOT EXISTS (SELECT FROM jsonb_array_elements(coalesce(r->'same_cve', '[]'::jsonb)) x
                 WHERE x ? 'mitigation' AND x ? 'mitigation_applied_at' AND x ? 'cve_change'
                   AND x->>'mitigation_applied_at' IS NOT NULL
                   AND x->'mitigation'->>'kind' = 'applied') THEN
    RAISE EXCEPTION 'cve_context lost the mitigation fields: %', r->'same_cve';
  END IF;

  -- 10. the store_verdict hook queues mitigation research for a high unpatched CVE, not for a low one
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(alert, '{rule,description}', '"CVE-2026-6610 affects fixture-wp4-pkg"'),
    '{data,vulnerability,cve}', '"CVE-2026-6610"'), tok);
  PERFORM wazuh_native_ingest(jsonb_set(jsonb_set(jsonb_set(alert, '{rule,description}', '"CVE-2026-6611 affects fixture-wp4-pkg"'),
    '{data,vulnerability,cve}', '"CVE-2026-6611"'), '{data,vulnerability,severity}', '"Low"'), tok);
  SELECT id INTO STRICT gid_high FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4a|23505||CVE-2026-6610';
  SELECT id INTO STRICT gid_low FROM wazuh_alert_group WHERE fingerprint = 'fixture-wp4a|23505||CVE-2026-6611';
  UPDATE wazuh_alert_group SET status = 'analyzing', exec_id = 'hookexec', severity = 'high' WHERE id = gid_high;
  UPDATE wazuh_alert_group SET status = 'analyzing', exec_id = 'hookexec', severity = 'low' WHERE id = gid_low;
  PERFORM wazuh_store_verdict(gid_high, 'hookexec', '{"verdict":"needs_action","severity":"high","summary":"unpatched",
    "patch_available":false,"recommendations":[],"actions_taken":[],"fix_status":"not_attempted"}'::jsonb);
  PERFORM wazuh_store_verdict(gid_low, 'hookexec', '{"verdict":"needs_action","severity":"low","summary":"unpatched low",
    "patch_available":false,"recommendations":[],"actions_taken":[],"fix_status":"not_attempted"}'::jsonb);
  IF NOT EXISTS (SELECT FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6610' AND package = 'fixture-wp4-pkg'
                 AND version = '1.0' AND state = 'queued')
     OR EXISTS (SELECT FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-6611') THEN
    RAISE EXCEPTION 'The store_verdict hook did not queue high but not low severity CVEs';
  END IF;

  -- 11. kuma_repair_native_valid: kind enrollment from ssh.cve_mitigation_hosts (mirrors repair_target_allowed)
  c.host := '192.0.2.20'; c.service := 'cve_module_block:sctp'; c.command := cve_cmd;
  rr.template := 'cve_module_block:sctp';
  rr.fingerprint := encode(sha256(convert_to(c.host || E'\n' || rr.template || E'\n' || c.command, 'UTF8')), 'hex');
  IF NOT kuma_repair_native_valid(c, rr) THEN
    RAISE EXCEPTION 'A kind-enrolled cve_module_block:sctp plan was rejected';
  END IF;
  IF NOT kuma_cve_name_ok('cve_module_block:sctp') OR NOT kuma_cve_name_ok('cve_sysctl:user.max_user_namespaces=0')
     OR NOT kuma_cve_name_ok('cve_sshd_option:LoginGraceTime=0') OR NOT kuma_cve_name_ok('cve_sshd_option:AcceptEnv=-')
     OR NOT kuma_cve_name_ok('cve_pkg_remove:libjson-xs-perl') OR NOT kuma_cve_name_ok('cve_unit_mask:foo.service')
     OR NOT kuma_cve_name_ok('cve_setuid_strip:/usr/bin/pkexec') THEN
    RAISE EXCEPTION 'kuma_cve_name_ok rejected an allowlisted name';
  END IF;
  IF kuma_cve_name_ok('cve_sysctl:kernel.dmesg_restrict=1') OR kuma_cve_name_ok('cve_setuid_strip:/bin/sh')
     OR kuma_cve_name_ok('cve_module_block:../x') OR kuma_cve_name_ok('cve_module_block:n8n')
     OR kuma_cve_name_ok('cve_sshd_option:PermitRootLogin=yes') OR kuma_cve_name_ok('container_start:web') THEN
    RAISE EXCEPTION 'kuma_cve_name_ok accepted a non-allowlisted name';
  END IF;
  -- exact ssh.native_repair_targets enrollment keeps working, without the cve_mitigation_hosts key at all
  UPDATE lab_settings SET value = '{"192.0.2.20": ["cve_module_block:sctp"]}' WHERE key = 'site.ssh.native_repair_targets';
  DELETE FROM lab_settings WHERE key = 'site.ssh.cve_mitigation_hosts';
  IF NOT kuma_repair_native_valid(c, rr) THEN
    RAISE EXCEPTION 'Exact native_repair_targets enrollment broke (key absent must default to {})';
  END IF;
  DELETE FROM lab_settings WHERE key = 'site.ssh.native_repair_targets';
  IF kuma_repair_native_valid(c, rr) THEN
    RAISE EXCEPTION 'An unenrolled cve template was accepted';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('site.ssh.cve_mitigation_hosts', '{"192.0.2.20": ["cve_sysctl"]}')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF kuma_repair_native_valid(c, rr) THEN
    RAISE EXCEPTION 'A kind that is not enrolled was accepted';
  END IF;
  UPDATE lab_settings SET value = '{"192.0.2.20": ["cve_module_block"]}' WHERE key = 'site.ssh.cve_mitigation_hosts';
  rr.template := 'cve_module_block:../etc'; c.service := rr.template;
  rr.fingerprint := encode(sha256(convert_to(c.host || E'\n' || rr.template || E'\n' || c.command, 'UTF8')), 'hex');
  IF kuma_repair_native_valid(c, rr) THEN RAISE EXCEPTION 'A path-traversal module name was accepted'; END IF;
  rr.template := 'cve_module_block:sctp'; c.service := rr.template; c.command := replace(cve_cmd, 'echo PLAN_CVE_MITIGATED', 'echo PLAN_OK');
  rr.fingerprint := encode(sha256(convert_to(c.host || E'\n' || rr.template || E'\n' || c.command, 'UTF8')), 'hex');
  IF kuma_repair_native_valid(c, rr) THEN RAISE EXCEPTION 'A tampered plan script was accepted'; END IF;
  c.command := cve_cmd; rr.fingerprint := fp;
  c.host := '192.0.2.60';
  IF kuma_repair_native_valid(c, rr) THEN RAISE EXCEPTION 'A protected host was accepted'; END IF;
  c.host := '203.0.113.9';
  IF kuma_repair_native_valid(c, rr) THEN RAISE EXCEPTION 'A host outside site.networks was accepted'; END IF;
  -- a non-cve template still needs exact enrollment
  c.host := '192.0.2.20'; rr.template := 'container_start:web'; c.service := rr.template;
  rr.fingerprint := encode(sha256(convert_to(c.host || E'\n' || rr.template || E'\n' || c.command, 'UTF8')), 'hex');
  IF kuma_repair_native_valid(c, rr) THEN RAISE EXCEPTION 'A non-cve template was accepted without enrollment'; END IF;
END $$;
ROLLBACK;

-- Kernel packages skip the LLM queue, sibling CVEs of one package version ride along, the backfill is
-- throttled, and the kernel sweep claims only enrolled hosts with open kernel findings.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  base jsonb := '{"agent":{"id":"081","name":"fixture-k1","ip":"192.0.2.30"},"rule":{"id":"23505","level":13,"groups":[]},"data":{"vulnerability":{"severity":"High","package":{"name":"linux-image-7.0.0-48-generic","version":"7.0.0-48.48","type":"deb"}}}}';
  alert jsonb; r jsonb; claim jsonb; e bigint;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('wazuh.runtime', 'native'), ('site.site.networks', '["192.0.2.0/24"]'),
    ('site.ssh.protected_hosts', '[]'), ('site.ssh.native_repair_targets', '{}'),
    ('site.ssh.cve_mitigation_hosts', '{"192.0.2.30": ["cve_module_block"]}')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  DELETE FROM wazuh_mitigation_research;
  DELETE FROM wazuh_agent_settings WHERE key IN ('kernel_sweep_at', 'mitigation_backfill_at');
  -- a kernel CVE group
  alert := jsonb_set(jsonb_set(base, '{rule,description}', '"CVE-2026-7701 affects linux-image-7.0.0-48-generic"'),
                     '{data,vulnerability,cve}', '"CVE-2026-7701"');
  PERFORM wazuh_native_ingest(alert, tok);
  UPDATE wazuh_alert_group SET status = 'needs_action', severity = 'high' WHERE fingerprint LIKE 'fixture-k1|%|CVE-2026-7701';
  r := wazuh_queue_mitigation_research('CVE-2026-7701');
  IF (r->>'queued')::int <> 0 OR EXISTS (SELECT FROM wazuh_mitigation_research WHERE cve = 'CVE-2026-7701') THEN
    RAISE EXCEPTION 'A kernel package was queued for LLM research: %', r;
  END IF;
  -- three userland CVEs of one package version: one claim takes the oldest, the others ride along
  FOR i IN 1..3 LOOP
    alert := jsonb_set(jsonb_set(jsonb_set(base, '{rule,description}', to_jsonb('CVE-2026-771' || i || ' affects fixture-lib')),
                       '{data,vulnerability,cve}', to_jsonb('CVE-2026-771' || i)),
                       '{data,vulnerability,package}', '{"name":"fixture-lib","version":"1.2","type":"deb"}');
    PERFORM wazuh_native_ingest(alert, tok);
  END LOOP;
  UPDATE wazuh_alert_group SET status = 'needs_action', severity = 'high' WHERE fingerprint ~ '^fixture-k1\|.*\|CVE-2026-771[123]$';
  -- the backfill queues them (no research row yet) and is throttled for an hour afterwards
  r := wazuh_mitigation_backfill(50);
  IF (r->>'queued')::int <> 3 THEN RAISE EXCEPTION 'Backfill did not queue the three userland CVEs: %', r; END IF;
  IF wazuh_mitigation_backfill(50)->>'skipped' IS DISTINCT FROM 'throttled' THEN
    RAISE EXCEPTION 'A second backfill within the hour was not throttled';
  END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_mitigation_claim"}');
  e := (claim->>'id')::bigint;
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR jsonb_array_length(claim#>'{payload,sibling_cves}') <> 2
     OR (SELECT count(*) FROM wazuh_mitigation_research WHERE state = 'running') <> 3 THEN
    RAISE EXCEPTION 'The claim did not take the siblings of the same package version: %', claim;
  END IF;
  -- a package-level option settles the siblings too
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text,
    'research', '{"status":"documented_workaround","sources":[],"blocker":""}'::jsonb,
    'checklist', '{"a":"found","b":"none","c":"none","d":"none","e":"found","f":"none"}'::jsonb,
    'options', '[{"template":"cve_pkg_remove:fixture-lib","source_url":"https://example.net/a"}]'::jsonb, 'proposals', '[]'::jsonb));
  IF (SELECT count(*) FROM wazuh_mitigation_research WHERE state = 'done') <> 3
     OR (SELECT count(*) FROM wazuh_mitigation_research WHERE result ? 'shared_from') <> 2 THEN
    RAISE EXCEPTION 'A package-level result did not settle the siblings: %', r;
  END IF;
  -- kernel sweep: claims the enrolled host with its open kernel group, then throttles for 6 h
  claim := lab_action(lab_tok, '{"action":"native_wazuh_kernel_sweep_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim#>>'{hosts,0,host}' <> '192.0.2.30'
     OR claim#>>'{hosts,0,groups,0,cve}' <> 'CVE-2026-7701' OR jsonb_array_length(claim#>'{hosts,0,groups}') <> 1 THEN
    RAISE EXCEPTION 'The kernel sweep claim is wrong: %', claim;
  END IF;
  e := (claim->>'id')::bigint;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_check', 'slug', 'wazuh', 'id', e::text))->>'ok' IS DISTINCT FROM 'true'
     OR lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
          'host', '192.0.2.30', 'template', 'cve_sysctl:kernel.unprivileged_bpf_disabled=1'))->>'ok' IS DISTINCT FROM 'false'
     OR lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text,
          'host', '192.0.2.30', 'template', 'cve_module_block:sctp', 'covers', '["CVE-2026-9999"]'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'The kernel sweep accepted a non-module template or uncovered CVEs';
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', e::text, 'summary', 'ok'));
  IF (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'success' THEN
    RAISE EXCEPTION 'The kernel sweep did not finish';
  END IF;
  IF lab_action(lab_tok, '{"action":"native_wazuh_kernel_sweep_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A second kernel sweep within 6 h was claimed';
  END IF;
END $$;
ROLLBACK;

-- An LXC can share a kernel without the Proxmox suffix. Match the alert IP's
-- inventory even when a separate CMDB record exists for its agent name.
BEGIN;
DO $$
DECLARE
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"id":"082","name":"fixture-lxc","ip":"192.0.2.31"},"rule":{"id":"23505","level":13,"groups":[]},"data":{"vulnerability":{"cve":"CVE-2026-7721","severity":"High","package":{"name":"linux-image-rt-amd64","version":"6.1.1","type":"deb"}}}}';
  r jsonb;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO lab_cmdb_entity (entity, details) VALUES
    ('server:fixture-lxc', '{"description":"Alias without virtualization evidence"}'),
    ('server:192.0.2.31', '{"description":"Debian (kernel Linux 6.1.0-custom, virt lxc)."}');
  r := wazuh_native_ingest(alert, tok);
  IF r->>'disposition' IS DISTINCT FROM 'false_positive' OR NOT EXISTS (
    SELECT FROM wazuh_alert_group
    WHERE fingerprint LIKE 'fixture-lxc|%|CVE-2026-7721'
      AND status = 'false_positive' AND analysis->>'policy' = 'kernel_in_container'
  ) THEN
    RAISE EXCEPTION 'LXC kernel package not closed by the container policy: %', r;
  END IF;
  r := wazuh_native_ingest(jsonb_set(jsonb_set(alert, '{data,vulnerability,cve}', '"CVE-2026-7722"'),
                                    '{data,vulnerability,package,name}', '"fixture-lib"'), tok);
  IF r->>'disposition' = 'false_positive' THEN
    RAISE EXCEPTION 'LXC userland package was closed by the kernel policy: %', r;
  END IF;
END $$;
ROLLBACK;

-- Reject from the app's Approvals card, the compatibility dismissal route,
-- or the Wazuh finding. The repair and every live link change together.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  base jsonb := '{"agent":{"id":"083","name":"fixture-reject","ip":"192.0.2.32"},"rule":{"id":"23505","level":13,"groups":[]},"data":{"vulnerability":{"severity":"High","package":{"name":"linux-image-generic","version":"6.1.1","type":"deb"}}}}';
  cid int; gids bigint[]; gid bigint; r jsonb; route text;
BEGIN
  INSERT INTO lab_settings (key,value) VALUES ('wazuh.runtime','native')
  ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  FOREACH route IN ARRAY ARRAY['kuma_deny','kuma_dismiss_late','reject_plan'] LOOP
    INSERT INTO kuma_command (host,agent,service,command,class,status)
    VALUES ('192.0.2.32','repair-native','cve_module_block:sctp','fixture','repair_native','pending')
    RETURNING id INTO cid;
    INSERT INTO kuma_repair_native (command_id,template,restart_id,fingerprint)
    VALUES (cid,'cve_module_block:sctp','fixture',repeat('0',64));
    gids := '{}';
    FOR i IN 1..2 LOOP
      PERFORM wazuh_native_ingest(jsonb_set(base, '{data,vulnerability,cve}', to_jsonb('CVE-2026-' || (cid * 10 + i))), tok);
      SELECT id INTO STRICT gid FROM wazuh_alert_group
      WHERE fingerprint = 'fixture-reject|23505||CVE-2026-' || (cid * 10 + i);
      gids := array_append(gids,gid);
      UPDATE wazuh_alert_group SET status = CASE i WHEN 1 THEN 'needs_action' ELSE 'remediating' END,
        analysis = jsonb_build_object('native_repair_request',cid::text,'guarded_plan_ready','true',
          'plan_decided',false,'cve_change','mitigate','mitigation',jsonb_build_object('template','cve_module_block:sctp'),
          'patch_available',false,'summary','Keep this evidence')
      WHERE id=gid;
    END LOOP;
    UPDATE kuma_command SET requested_at = now() - interval '1 day' WHERE id = cid;
    IF NOT EXISTS (SELECT FROM jsonb_array_elements(kuma_pending_plans()) p
      WHERE p->>'id'=cid::text AND p->>'review_expired'='true' AND (p->>'wazuh_finding_id')::bigint=ANY(gids)) THEN
      RAISE EXCEPTION 'Expired native proposal disappeared from review';
    END IF;
    r := lab_action(lab_tok,jsonb_build_object('action','native_repair_authorize','id',cid));
    IF r->>'error' IS DISTINCT FROM 'Standard repair is no longer pending' THEN RAISE EXCEPTION 'Expired repair remained executable: %',r; END IF;
    IF route = 'reject_plan' THEN
      r := wazuh_action(tok,jsonb_build_object('action',route,'group_id',gid,'note','Wrong module'),'fixture');
    ELSE
      r := lab_action(lab_tok,jsonb_build_object('action',route,'command_id',cid,'note','Wrong module'));
    END IF;
    IF r->>'status' IS DISTINCT FROM 'canceled' OR (r->>'changed')::int IS DISTINCT FROM 2
       OR (SELECT status FROM kuma_command WHERE id=cid) IS DISTINCT FROM 'canceled'
       OR NOT EXISTS (SELECT FROM kuma_repair_native WHERE command_id=cid AND finished_at IS NOT NULL AND claim_hash IS NULL)
       OR (SELECT count(*) FROM wazuh_kernel_groups('192.0.2.32') WHERE id=ANY(gids)) <> 2
       OR EXISTS (SELECT FROM wazuh_alert_group WHERE id=ANY(gids) AND
         (analysis->>'summary' IS DISTINCT FROM 'Keep this evidence' OR analysis ?| ARRAY['native_repair_request','guarded_plan_ready','mitigation']))
       OR (SELECT count(*) FROM wazuh_group_activity WHERE group_id=ANY(gids) AND data->>'repair_id'=cid::text
           AND text LIKE '%Wrong module') <> 2 THEN
      RAISE EXCEPTION 'Native rejection via % did not reconcile the repair and findings: %',route,r;
    END IF;
    r := lab_action(lab_tok,jsonb_build_object('action','kuma_deny','command_id',cid));
    IF r->>'status' IS DISTINCT FROM 'canceled' OR (r->>'changed')::int IS DISTINCT FROM 0 THEN
      RAISE EXCEPTION 'Native rejection retry was not idempotent: %',r;
    END IF;
  END LOOP;
  r := lab_action(lab_tok,'{"action":"kuma_dismiss_late","command_id":2147483647}');
  IF r->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Dismissal of missing plan reported success: %',r; END IF;
END $$;
ROLLBACK;

-- A CVE mitigation whose run ended without an answer. The finding goes back to the operator; when the hub's
-- read-only check (native_repair_verify) then reports the change in place, the same finding closes as mitigated.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  base jsonb := '{"agent":{"id":"084","name":"fixture-unanswered","ip":"192.0.2.33"},"rule":{"id":"23505","level":13,"groups":[]},"data":{"vulnerability":{"severity":"High","package":{"name":"linux-image-generic","version":"6.1.1","type":"deb"}}}}';
  cid int; gid bigint; r jsonb;
BEGIN
  INSERT INTO lab_settings (key,value) VALUES
    ('wazuh.runtime','native'),
    ('site.site.networks','["192.0.2.0/24"]'),
    ('site.ssh.native_repair_targets','{}'),
    ('site.ssh.cve_mitigation_hosts','{"192.0.2.33": ["cve_module_block"]}')
  ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  INSERT INTO kuma_command (host,agent,service,command,class,status,decided_at,claimed_at,note)
  VALUES ('192.0.2.33','repair-native','cve_module_block:sctp','fixture','repair_native','running',
          now()-interval '6 minutes',now()-interval '6 minutes','Native repair')
  RETURNING id INTO cid;
  INSERT INTO kuma_repair_native (command_id,template,restart_id,fingerprint,claim_hash,approved_by)
  VALUES (cid,'cve_module_block:sctp','fixture',repeat('0',64),repeat('ab',32),'test');
  PERFORM wazuh_native_ingest(jsonb_set(base, '{data,vulnerability,cve}', '"CVE-2026-8801"'), tok);
  SELECT id INTO STRICT gid FROM wazuh_alert_group WHERE fingerprint = 'fixture-unanswered|23505||CVE-2026-8801';
  UPDATE wazuh_alert_group SET status = 'remediating', exec_id = 'fixture-run',
    analysis = jsonb_build_object('native_repair_request',cid::text,'guarded_plan_ready','true','plan_decided',false,
      'cve_change','mitigate','mitigation',jsonb_build_object('template','cve_module_block:sctp','covers',jsonb_build_array(gid)),
      'patch_available',false,'summary','Keep this evidence')
  WHERE id=gid;

  -- the hub restarted during the repair: the settle sweep closes the orphan and the Wazuh claim loop hands the finding back
  PERFORM lab_action(lab_tok,'{"action":"native_repair_settle"}');
  PERFORM wazuh_native_claim(false);
  IF (SELECT status FROM kuma_command WHERE id=cid) IS DISTINCT FROM 'indeterminate'
     OR NOT EXISTS (SELECT FROM wazuh_alert_group WHERE id=gid AND status = 'needs_action' AND mitigation_applied_at IS NULL
        AND analysis->>'plan_decided' = 'true' AND summary LIKE 'Repair ended as indeterminate%')
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id=gid AND actor='agent'
                    AND text LIKE 'Repair ended as indeterminate%') THEN
    RAISE EXCEPTION 'A repair that ended without an answer did not go back to the operator';
  END IF;

  -- the hub's read-only check finds the module blocked: the repair counts as verified and the finding as mitigated
  UPDATE kuma_repair_native SET finished_at = now() - interval '3 minutes' WHERE command_id=cid;
  r := lab_action(lab_tok,'{"action":"native_repair_verify_claim"}');
  IF r->>'id' IS DISTINCT FROM cid::text THEN RAISE EXCEPTION 'The mitigation was not claimed for its read-only check: %',r; END IF;
  r := lab_action(lab_tok,jsonb_build_object('action','native_repair_verify','id',cid,'result','mitigated'));
  IF r->>'status' IS DISTINCT FROM 'verified' THEN RAISE EXCEPTION 'The mitigation found in place was not verified: %',r; END IF;
  PERFORM wazuh_native_claim(false);
  IF NOT EXISTS (SELECT FROM wazuh_alert_group WHERE id=gid AND mitigation_applied_at IS NOT NULL
        AND analysis->>'plan_decided' = 'true' AND summary LIKE 'Mitigation verified on the affected host.%'
        AND snoozed_until > now() + interval '6 days' AND mitigation->>'template' = 'cve_module_block:sctp')
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE group_id=gid AND actor='agent'
                    AND text = 'Mitigation verified on the affected host.') THEN
    RAISE EXCEPTION 'A mitigation found in place by the read-only check did not close the finding as mitigated';
  END IF;
END $$;
ROLLBACK;
