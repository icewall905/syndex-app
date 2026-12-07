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
