-- Handbacks that carry a solution: repair drafts, housekeeping templates, questions, and the Inbox under an acknowledged
-- parent. Printed after the fixture plans by tools/repair_templates_test.py --sql.
BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  draft jsonb := current_setting('fixture.draft')::jsonb;
  plans jsonb := current_setting('fixture.housekeeping')::jsonb;
  host text := draft->>'host';
  submit jsonb; approve jsonb; claim jsonb; plan jsonb; r jsonb; cid int; other text;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES
    ('site.site.networks', '["192.0.2.0/24"]'), ('site.ssh.protected_hosts', '[]'), ('site.ssh.native_repair_targets', '{}'),
    ('site.ssh.repair_draft_hosts', jsonb_build_array(host)::text), ('site.ssh.root_hosts', '{}'),
    ('site.ssh.native_repair_default', jsonb_build_object('hosts', jsonb_build_array(host), 'exclude', '["init-*"]'::jsonb,
      'kinds', '["apt_cache_clean", "journal_vacuum", "compose_up_service"]'::jsonb)::text)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  UPDATE kuma_agent_settings SET value = 'all' WHERE key = 'auto_judge';
  UPDATE kuma_agent_settings SET value = 'true' WHERE key LIKE 'auto\_%' AND key NOT IN ('auto_judge', 'auto_repair');

  -- a draft waits for approval even with every automatic switch on and a claim hash from the hub
  submit := draft || jsonb_build_object('action', 'native_repair_submit', 'reason', E'Repair plan\nFixture', 'auto_claim_hash', repeat('ab', 32));
  r := lab_action(tok, submit);
  cid := (r->>'id')::int;
  IF r->>'status' IS DISTINCT FROM 'pending' OR r ? 'auto' OR kuma_native_auto_policy(host, draft->>'template') IS NOT NULL THEN
    RAISE EXCEPTION 'A repair draft did not wait for approval: %', r;
  END IF;
  IF (SELECT x->>'draft_sha256' FROM jsonb_array_elements(kuma_pending_plans()) x WHERE x->>'id' = cid::text) IS DISTINCT FROM draft->>'preview_sha256' THEN
    RAISE EXCEPTION 'The approval does not show the hash of the script';
  END IF;
  -- approval names the hash that was on screen; "approve all" on an older client does not
  approve := jsonb_build_object('action', 'native_repair_authorize', 'id', cid, 'by', 'operator', 'claim_hash', repeat('cd', 32));
  IF lab_action(tok, approve)->>'ok' <> 'false' OR lab_action(tok, approve || jsonb_build_object('reviewed', repeat('0', 64)))->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'A draft was approved without its hash';
  END IF;
  IF kuma_action((SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token'),
       jsonb_build_object('action', 'approve', 'command_id', cid))->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A draft was approved outside the hub';
  END IF;
  r := lab_action(tok, approve || jsonb_build_object('reviewed', draft->>'preview_sha256'));
  IF r->>'ok' <> 'true' OR r->>'command' IS DISTINCT FROM draft->>'command' THEN RAISE EXCEPTION 'A reviewed draft was not approved: %', r; END IF;
  -- one run, for this hash, on this host
  claim := jsonb_build_object('action', 'native_repair_claim', 'id', cid, 'claim_hash', repeat('cd', 32), 'host', host,
    'preview_sha256', draft->>'preview_sha256');
  IF lab_action(tok, claim || jsonb_build_object('preview_sha256', repeat('0', 64)))->>'ok' <> 'false'
     OR lab_action(tok, claim || '{"host":"192.0.2.99"}')->>'ok' <> 'false' OR lab_action(tok, claim)->>'ok' <> 'true'
     OR lab_action(tok, claim)->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'A draft claim is not limited to one run of the approved script';
  END IF;
  -- a changed text, a host left out, a root login: outside policy
  other := replace(draft->>'command', 'sample', 'other');
  IF lab_action(tok, submit || jsonb_build_object('command', other))->>'ok' <> 'false'
     OR lab_action(tok, submit || jsonb_build_object('command', other, 'preview_sha256',
          encode(sha256(convert_to(concat_ws(E'\n', host, draft->>'template', other), 'UTF8')), 'hex')))->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'A draft ran under the name of another script';
  END IF;
  UPDATE lab_settings SET value = jsonb_build_object(host, 'router')::text WHERE key = 'site.ssh.root_hosts';
  IF lab_repair_enrolled(host, draft->>'template') THEN RAISE EXCEPTION 'A root-login host takes drafts'; END IF;
  UPDATE lab_settings SET value = '{}' WHERE key = 'site.ssh.root_hosts';
  UPDATE lab_settings SET value = '[]' WHERE key = 'site.ssh.repair_draft_hosts';
  IF lab_repair_enrolled(host, draft->>'template') THEN RAISE EXCEPTION 'A host that is not enrolled takes drafts'; END IF;
  -- a failed draft records how its own rollback went; a failed rollback is listed and announced, also after a manual approval
  FOREACH other IN ARRAY ARRAY['undone', 'unknown', 'failed'] LOOP
    UPDATE kuma_command SET status = 'running', note = NULL WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = repeat('cd', 32) WHERE command_id = cid;
    r := lab_action(tok, claim || jsonb_build_object('action', 'native_repair_finish', 'status', 'failed', 'undo', other));
    plan := lab_action(tok, jsonb_build_object('action', 'native_repair_status', 'id', cid));
    IF r->>'ok' <> 'true' OR plan->>'undo' IS DISTINCT FROM other
       OR (SELECT note FROM kuma_command WHERE id = cid) IS DISTINCT FROM 'Native repair failed' || kuma_undo_words(other) THEN
      RAISE EXCEPTION 'The rollback result % was not recorded: % %', other, r, plan;
    END IF;
    SELECT x INTO r FROM jsonb_array_elements(kuma_auto_actions()->'rows') x WHERE x->>'id' = cid::text;
    IF (r IS NOT NULL) IS DISTINCT FROM (other = 'failed') THEN RAISE EXCEPTION 'Wrong listing for undo %: %', other, r; END IF;
  END LOOP;
  IF r->>'result_state' <> 'bad' OR r#>>'{notice,level}' <> 'alert' OR r#>>'{notice,title}' NOT LIKE 'Undo failed on %' THEN
    RAISE EXCEPTION 'A failed rollback is not announced: %', r;
  END IF;
  PERFORM lab_action(tok, jsonb_build_object('action', 'command_seen', 'id', cid));
  IF (SELECT seen_at FROM kuma_command WHERE id = cid) IS NULL THEN RAISE EXCEPTION 'A failed rollback cannot be marked as seen'; END IF;
  UPDATE kuma_command SET status = 'verified' WHERE id = cid;

  -- housekeeping: SQL and Python build the same script; only the apt cache is cleaned without asking
  FOR plan IN SELECT value FROM jsonb_array_elements(plans) LOOP
    IF lab_housekeeping_command(plan->>'template') IS DISTINCT FROM plan->>'command' THEN
      RAISE EXCEPTION 'Python and SQL differ on %: %', plan->>'template', lab_housekeeping_command(plan->>'template');
    END IF;
    IF kuma_native_auto_policy(host, plan->>'template') IS DISTINCT FROM
       (CASE WHEN plan->>'template' = 'apt_cache_clean:archives' THEN 'apt_cache_clean' END) THEN
      RAISE EXCEPTION 'Wrong automatic policy for %', plan->>'template';
    END IF;
    r := lab_action(tok, plan || jsonb_build_object('action', 'native_repair_submit', 'reason', E'Repair plan\nFixture', 'auto_claim_hash', repeat('ab', 32)));
    IF r->>'ok' <> 'true' OR (r ? 'auto') IS DISTINCT FROM (plan->>'template' = 'apt_cache_clean:archives') THEN
      RAISE EXCEPTION 'Housekeeping repair % was not queued as expected: %', plan->>'template', r;
    END IF;
    IF kuma_repair_native_valid(jsonb_populate_record(NULL::kuma_command, plan || jsonb_build_object('service', plan->>'template', 'command', (plan->>'command') || E'\nid')),
         jsonb_populate_record(NULL::kuma_repair_native, plan || jsonb_build_object('fingerprint', encode(sha256(convert_to(
           concat_ws(E'\n', host, plan->>'template', (plan->>'command') || E'\nid'), 'UTF8')), 'hex')))) THEN
      RAISE EXCEPTION 'A housekeeping script accepted extra content';
    END IF;
  END LOOP;
  IF lab_repair_enrolled(host, 'compose_up_service:stack:init-db') OR lab_housekeeping_command('compose_up_service:postgres:web') IS NOT NULL
     OR lab_housekeeping_command('journal_vacuum:1M') IS NOT NULL OR lab_housekeeping_command('compose_up_service:a:b;id') IS NOT NULL THEN
    RAISE EXCEPTION 'A housekeeping template is too wide';
  END IF;
  UPDATE lab_settings SET value = jsonb_build_array(host)::text WHERE key = 'site.ssh.protected_hosts';
  DELETE FROM lab_host_protection;
  IF kuma_native_auto_policy(host, 'apt_cache_clean:archives') IS NOT NULL THEN RAISE EXCEPTION 'A protected host was cleaned without asking'; END IF;
END $test$;
ROLLBACK;

BEGIN;
DO $test$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  parent bigint; child bigint; did int; r jsonb; item jsonb;
  ask jsonb := '{"summary": "Down.", "fix_status": "needs_human", "question": {"text": "Leave it off?", "answers": ["Leave it off", "Start it again"]}}';
BEGIN
  INSERT INTO lab_health_incident (check_id, entity, check_name, kind, fails, first_detail, last_detail, ack_at)
    VALUES ('server:192.0.2.70#storm', 'server:192.0.2.70', 'correlated', 'storm', 3, 'x', 'x', now() - interval '1 hour') RETURNING id INTO parent;
  INSERT INTO lab_health_incident (check_id, entity, check_name, kind, fails, first_detail, last_detail, suppressed_by)
    VALUES ('service:192.0.2.70:web#web', 'service:192.0.2.70:web', 'web', 'http', 3, 'x', 'x', parent) RETURNING id INTO child;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(lab_attention()) x WHERE x->>'slug' = 'health' AND x->>'ref' IN (parent::text, child::text)) THEN
    RAISE EXCEPTION 'An acknowledged incident without a handback is in the Inbox';
  END IF;
  INSERT INTO lab_dispatch (source_slug, ref, title, status, report, finished_at)
    VALUES ('health', child::text, 'web', 'done', ask, now() - interval '1 minute') RETURNING id INTO did;
  SELECT x INTO item FROM jsonb_array_elements(lab_attention()) x WHERE x->>'slug' = 'health' AND x->>'ref' = child::text;
  IF item IS NULL OR item->>'parent' IS DISTINCT FROM 'INC-H-' || parent OR item#>>'{dispatch,question,answers,1}' IS DISTINCT FROM 'Start it again' THEN
    RAISE EXCEPTION 'A handback under an acknowledged parent is missing from the Inbox: %', item;
  END IF;
  -- hiding the parent hides it too
  UPDATE lab_health_incident SET snoozed_until = now() + interval '1 day' WHERE id = parent;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(lab_attention()) x WHERE x->>'slug' = 'health' AND x->>'ref' = child::text) THEN
    RAISE EXCEPTION 'A snoozed parent still shows its handbacks';
  END IF;
  UPDATE lab_health_incident SET snoozed_until = NULL WHERE id = parent;

  IF lab_action(tok, jsonb_build_object('action', 'dispatch_answer', 'id', did, 'answer', 'Delete everything', 'by', 'op'))->>'ok' <> 'false'
     OR lab_action(tok, jsonb_build_object('action', 'dispatch_answer', 'id', did, 'answer', 'Leave it off'))->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'An answer that was not offered, or without a person, was accepted';
  END IF;
  r := lab_action(tok, jsonb_build_object('action', 'dispatch_answer', 'id', did, 'answer', 'Leave it off', 'by', 'op'));
  IF r->>'ok' <> 'true' OR (SELECT instructions FROM lab_dispatch WHERE id = (r->>'dispatch_id')::int)
       IS DISTINCT FROM 'The operator answered your question "Leave it off?" with: Leave it off'
     OR (SELECT report#>>'{answered,by}' FROM lab_dispatch WHERE id = did) IS DISTINCT FROM 'op' THEN
    RAISE EXCEPTION 'The answer did not start a new investigation: %', r;
  END IF;
  IF lab_action(tok, jsonb_build_object('action', 'dispatch_answer', 'id', did, 'answer', 'Start it again', 'by', 'op'))->>'ok' <> 'false' THEN
    RAISE EXCEPTION 'A question was answered twice';
  END IF;

  -- acknowledging it after the handback clears it, also when it had been acknowledged before
  UPDATE lab_dispatch SET status = 'done', report = ask, finished_at = now() - interval '1 minute' WHERE id = (r->>'dispatch_id')::int;
  UPDATE lab_health_incident SET ack_at = now() - interval '2 hours' WHERE id = child;
  r := lab_action(tok, jsonb_build_object('action', 'health_ack', 'id', child));
  IF r->>'changed' IS DISTINCT FROM '1'
     OR EXISTS (SELECT 1 FROM jsonb_array_elements(lab_attention()) x WHERE x->>'slug' = 'health' AND x->>'ref' = child::text) THEN
    RAISE EXCEPTION 'An acknowledged handback stays in the Inbox';
  END IF;
END $test$;
ROLLBACK;
