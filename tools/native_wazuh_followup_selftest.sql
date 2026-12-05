-- Native Wazuh follow-up actions (wazuh_native_request, wazuh_native_check_claim / _action): a re-analysis
-- goes to the analysis queue, a question to the check queue; saved agent plans stay manual-only. Rolled back.
BEGIN;
DO $$
DECLARE
  lab_tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  tok text := wazuh_setting('webhook_token');
  alert jsonb := '{"agent":{"name":"fixture-q"},"rule":{"id":"90021","level":10,"description":"Fixture Q","groups":[]},"full_log":"q"}';
  claim jsonb; r jsonb; e bigint; gid bigint; aid bigint; run lab_activity; act wazuh_group_activity;
BEGIN
  DELETE FROM lab_settings WHERE key = 'wazuh.runtime';
  UPDATE lab_syndex_setting SET value = 'false' WHERE key = 'maintenance.enabled';
  IF wazuh_native_request(tok, '{"action":"reanalyze","group_id":1}')->>'runtime' IS DISTINCT FROM 'n8n' THEN
    RAISE EXCEPTION 'Native request ran while n8n owns Wazuh';
  END IF;
  IF wazuh_native_request('wrong', '{"action":"reanalyze"}')->>'error' IS DISTINCT FROM 'unauthorized' THEN
    RAISE EXCEPTION 'A bad token was accepted';
  END IF;
  INSERT INTO lab_settings (key, value) VALUES ('wazuh.runtime', 'native');
  DELETE FROM wazuh_native_analysis; DELETE FROM wazuh_native_check;
  UPDATE wazuh_group_activity SET status = 'done' WHERE kind = 'investigation' AND status = 'running';
  PERFORM wazuh_native_ingest(alert, tok);
  SELECT id INTO gid FROM wazuh_alert_group WHERE fingerprint = 'fixture-q|90021|';
  DELETE FROM wazuh_native_analysis;
  UPDATE wazuh_alert_group SET status = 'needs_action', analyzed_at = now() - interval '2 hours' WHERE id = gid;

  -- re-analyse: queued for the analysis worker under the group's new exec id
  r := wazuh_native_request(tok, jsonb_build_object('action', 'reanalyze', 'group_id', gid, 'note', 'again'));
  IF r->>'run' IS DISTINCT FROM 'analyze' OR r->>'runtime' IS DISTINCT FROM 'native' OR r ? 'r' THEN
    RAISE EXCEPTION 'Re-analysis was not queued natively: %', r;
  END IF;
  IF NOT EXISTS (SELECT FROM wazuh_native_analysis w JOIN wazuh_alert_group g ON g.id = w.group_id
                  WHERE g.id = gid AND g.status = 'analyzing' AND g.exec_id = w.exec_id::text AND w.payload->>'group_id' = gid::text) THEN
    RAISE EXCEPTION 'Re-analysis queue row does not match the group';
  END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim->'payload'->>'description' IS DISTINCT FROM 'Fixture Q' THEN
    RAISE EXCEPTION 'The analysis worker did not claim the re-analysis: %', claim;
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_finish', 'slug', 'wazuh', 'id', claim->>'id', 'result',
    '{"verdict":"needs_action","severity":"medium","summary":"Still open","recommendations":[],"actions_taken":[],"fix_status":"not_attempted"}'::jsonb));

  -- saved agent plans are manual-only
  IF wazuh_native_request(tok, jsonb_build_object('action', 'approve_saved_plan', 'group_id', gid))->>'error' NOT LIKE '%manual-only%' THEN
    RAISE EXCEPTION 'A saved agent plan was approved natively';
  END IF;

  -- a question: queued, claimed, steps, answer
  r := wazuh_native_request(tok, jsonb_build_object('action', 'investigate', 'group_id', gid, 'note', 'Is it still failing?'));
  IF r->>'run' IS DISTINCT FROM 'investigate' OR r ? 'group' THEN RAISE EXCEPTION 'Question was not queued: %', r; END IF;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}');
  e := (claim->>'id')::bigint;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  IF claim->>'claimed' IS DISTINCT FROM 'true' OR claim->'payload'->>'question' <> 'Is it still failing?'
     OR claim->'payload'->'group'->>'id' <> gid::text OR run.status IS DISTINCT FROM 'running'
     OR run.native_graph->'nodes'->1->>'name' <> 'Investigate' THEN
    RAISE EXCEPTION 'Check claim did not open a native run: %', claim;
  END IF;
  IF lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}')->>'claimed' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A question was claimed twice';
  END IF;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
    '{"n":"Investigate","type":"lmChatOpenAi","t":1,"ms":20,"s":"success","tokens_in":7}'::jsonb));
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_step', 'slug', 'wazuh', 'id', e::text, 'step',
       '{"n":"Queue repair proposal","s":"success"}'::jsonb))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A check recorded an analysis-only step';
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_propose', 'slug', 'wazuh', 'id', e::text))->>'ok'
     IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A check proposed a repair';
  END IF;
  r := lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_answer', 'slug', 'wazuh', 'id', e::text,
    'answer', 'Answer: yes.', 'failed', false));
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e;
  SELECT * INTO act FROM wazuh_group_activity WHERE exec_id = e::text AND kind = 'investigation';
  IF r->>'status' IS DISTINCT FROM 'success' OR act.status <> 'done' OR act.data->>'answer' <> 'Answer: yes.'
     OR run.status <> 'success' OR run.llm_calls <> 1 OR run.path->-1->>'n' <> 'Store check'
     OR EXISTS (SELECT FROM wazuh_native_check) THEN
    RAISE EXCEPTION 'Answer was not stored: % / % / %', r, to_jsonb(act), to_jsonb(run);
  END IF;
  IF lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_answer', 'slug', 'wazuh', 'id', e::text,
       'answer', 'again'))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A finished check accepted a second answer';
  END IF;

  -- a failed check, an operator stop, a dead worker, a question that ended before its claim
  PERFORM wazuh_native_request(tok, jsonb_build_object('action', 'investigate', 'group_id', gid, 'note', 'q2'));
  e := (lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}')->>'id')::bigint;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_wazuh_answer', 'slug', 'wazuh', 'id', e::text,
    'answer', 'Check failed: timeout', 'failed', true));
  IF (SELECT status FROM wazuh_group_activity WHERE exec_id = e::text) <> 'failed'
     OR (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'error' THEN
    RAISE EXCEPTION 'A failed check was not recorded as failed';
  END IF;
  PERFORM wazuh_native_request(tok, jsonb_build_object('action', 'investigate', 'group_id', gid, 'note', 'q3'));
  e := (lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}')->>'id')::bigint;
  PERFORM lab_action(lab_tok, jsonb_build_object('action', 'native_cancel', 'slug', 'wazuh', 'id', e::text));
  IF (SELECT status FROM wazuh_group_activity WHERE exec_id = e::text) <> 'failed'
     OR (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'canceled'
     OR (SELECT status FROM wazuh_alert_group WHERE id = gid) <> 'needs_action' THEN
    RAISE EXCEPTION 'An operator stop did not end the check alone';
  END IF;
  PERFORM wazuh_native_request(tok, jsonb_build_object('action', 'investigate', 'group_id', gid, 'note', 'q4'));
  e := (lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}')->>'id')::bigint;
  UPDATE wazuh_native_check SET claimed_at = now() - interval '31 minutes' WHERE exec_id = e;
  claim := lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}');
  IF (SELECT status FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e) <> 'crashed'
     OR (SELECT status FROM wazuh_group_activity WHERE exec_id = e::text) <> 'failed' THEN
    RAISE EXCEPTION 'An expired check claim was not swept';
  END IF;
  r := wazuh_native_request(tok, jsonb_build_object('action', 'investigate', 'group_id', gid, 'note', 'q5'));
  UPDATE wazuh_group_activity SET status = 'failed' WHERE kind = 'investigation' AND status = 'running';
  claim := lab_action(lab_tok, '{"action":"native_wazuh_check_claim"}');
  IF claim->>'claimed' IS DISTINCT FROM 'false' OR EXISTS (SELECT FROM wazuh_native_check) THEN
    RAISE EXCEPTION 'A question that already ended was claimed: %', claim;
  END IF;
END $$;
ROLLBACK;
