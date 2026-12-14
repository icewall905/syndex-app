BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  job jsonb; out jsonb; shadow jsonb; args jsonb;
  s text; due timestamptz;
  original text := 'This fixture has an old port and enough text for a proposal.';
BEGIN
  UPDATE lab_syndex_setting SET value = CASE key
    WHEN 'wiki.enabled' THEN 'true'::jsonb WHEN 'wiki.pages_per_run' THEN '2'::jsonb
    WHEN 'wiki.idle_minutes' THEN '0'::jsonb WHEN 'wiki.daily_cap' THEN '10'::jsonb
    ELSE '"00:00"'::jsonb END
    WHERE key IN ('wiki.enabled','wiki.pages_per_run','wiki.idle_minutes','wiki.daily_cap','wiki.run_from','wiki.run_to');
  INSERT INTO lab_native_schedule(slug) VALUES ('wiki');
  PERFORM lab_wiki_save('wiki-native-a','Wiki native A',original,'{}',NULL,'operator','test');
  PERFORM lab_wiki_save('wiki-native-b','Wiki native B',original,'{}',NULL,'operator','test');
  IF lab_wiki_next('123')->>'why' IS DISTINCT FROM 'Wiki runs in Syndex'
    THEN RAISE EXCEPTION 'The n8n scheduler must yield to native Wiki'; END IF;

  job := lab_action(token,'{"action":"native_wiki_claim","slug":"wiki"}');
  IF job->>'claimed' IS DISTINCT FROM 'true' OR jsonb_array_length(job->'targets') <> 2
    THEN RAISE EXCEPTION 'Native Wiki did not claim the expected batch: %', job; END IF;
  IF lab_action(token,'{"action":"native_wiki_claim","slug":"wiki"}')->>'claimed' IS DISTINCT FROM 'false'
    THEN RAISE EXCEPTION 'Two workers must not claim the same Wiki batch'; END IF;
  args := jsonb_build_object('slug','wiki','id',job->>'id');

  FOREACH s IN ARRAY ARRAY['wiki-native-a','wiki-native-b'] LOOP
    shadow := lab_action(token,args || jsonb_build_object('action','native_wiki_begin_page','page',s));
    shadow := lab_action(token,jsonb_build_object('action','native_wiki_shadow_finish','id',shadow->'id',
      'verdict','proposed','report',jsonb_build_object('proposed_body',replace(original,'old','new'),'note','fixture evidence')));
    IF s = 'wiki-native-b' THEN
      PERFORM lab_wiki_save(s,'Wiki native B','Operator edit','{}',1,'operator','concurrent edit');
    END IF;
    out := lab_action(token,args || jsonb_build_object('action','native_wiki_apply','page',s,'report_id',shadow->'id'));
    IF out->>'status' IS DISTINCT FROM (CASE WHEN s = 'wiki-native-a' THEN 'updated' ELSE 'stale' END)
      THEN RAISE EXCEPTION 'Unexpected native Wiki outcome for %: %',s,out; END IF;
  END LOOP;
  out := lab_action(token,args || '{"action":"native_wiki_finish"}');
  IF out->>'status' IS DISTINCT FROM 'success'
      OR (SELECT body FROM lab_wiki_page WHERE slug='wiki-native-a') IS DISTINCT FROM replace(original,'old','new')
      OR (SELECT body FROM lab_wiki_page WHERE slug='wiki-native-b') IS DISTINCT FROM 'Operator edit'
      OR (SELECT count(*) FROM lab_wiki_review_log WHERE exec_id=(job->>'id')::bigint) <> 1
      OR lab_action(token,args || '{"action":"run"}')->'run'->>'runtime' IS DISTINCT FROM 'native' THEN
    RAISE EXCEPTION 'Native Wiki must publish its accepted edit, preserve concurrent edits and log its run';
  END IF;

  UPDATE lab_native_schedule SET next_at=clock_timestamp() WHERE slug='wiki';
  DELETE FROM lab_wiki_review_log WHERE slug='wiki-native-a';
  UPDATE lab_wiki_page SET reviewed_at=NULL WHERE slug='wiki-native-a';
  job := lab_action(token,'{"action":"native_wiki_claim","slug":"wiki","mode":"shadow"}');
  IF job->>'claimed' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Expected a second batch'; END IF;
  args := jsonb_build_object('slug','wiki','id',job->>'id');
  s := job #>> '{targets,0,slug}';
  shadow := lab_action(token,args || jsonb_build_object('action','native_wiki_begin_page','page',s));
  out := lab_action(token,args || '{"action":"native_cancel"}');
  IF out->>'status' IS DISTINCT FROM 'canceled' OR EXISTS (
      SELECT FROM lab_wiki_page WHERE slug IN ('wiki-native-a','wiki-native-b') AND review_status='checking') THEN
    RAISE EXCEPTION 'Cancellation must release leased pages and fence further writes';
  END IF;
  IF NOT EXISTS (SELECT FROM lab_wiki_review_attempt
    WHERE slug = s AND exec_id = (args->>'id')::bigint AND status = 'canceled') THEN
    RAISE EXCEPTION 'Cancellation must be visible in the host activity history';
  END IF;
  out := lab_action(token,jsonb_build_object('action','native_wiki_shadow_finish','id',shadow->'id',
    'verdict','proposed','report',jsonb_build_object('proposed_body',original)));
  IF out->>'state' IS DISTINCT FROM 'canceled'
     OR (lab_action(token,args || '{"action":"run"}') #>> '{run,path,1,s}') IS DISTINCT FROM 'canceled'
     OR (SELECT reviewed_at FROM lab_wiki_page WHERE slug='wiki-native-a') IS NOT NULL THEN
    RAISE EXCEPTION 'A canceled batch must stop replay and leave its work eligible for retry';
  END IF;

  UPDATE lab_native_schedule SET next_at=clock_timestamp(), wiki_shadow=true WHERE slug='wiki';
  job := lab_action(token,'{"action":"native_wiki_claim","slug":"wiki"}');
  args := jsonb_build_object('slug','wiki','id',job->>'id');
  s := job #>> '{targets,0,slug}';
  SELECT body INTO original FROM lab_wiki_page WHERE slug=s;
  shadow := lab_action(token,args || jsonb_build_object('action','native_wiki_begin_page','page',s));
  shadow := lab_action(token,jsonb_build_object('action','native_wiki_shadow_finish','id',shadow->'id',
    'verdict','proposed','report',jsonb_build_object('proposed_body', original || ' Proposal-only evidence.')));
  out := lab_action(token,args || jsonb_build_object('action','native_wiki_apply','page',s,'report_id',shadow->'id'));
  IF out->>'status' IS DISTINCT FROM 'proposed'
     OR (SELECT body FROM lab_wiki_page WHERE slug=s) IS DISTINCT FROM original
     OR EXISTS (SELECT FROM lab_wiki_review_log WHERE exec_id=(job->>'id')::bigint) THEN
    RAISE EXCEPTION 'Proposal-only runs must share the lifecycle without applying a Wiki edit';
  END IF;
  PERFORM lab_action(token,args || '{"action":"native_cancel"}');
  SELECT next_at INTO due FROM lab_native_schedule WHERE slug='wiki';
  job := lab_action(token,jsonb_build_object('action','native_wiki_claim','slug','wiki','mode','shadow',
    'targets',jsonb_build_array(jsonb_build_object('slug','wiki-native-a','rev',2))));
  args := jsonb_build_object('slug','wiki','id',job->>'id');
  IF job->>'claimed' IS DISTINCT FROM 'true' OR (SELECT next_at FROM lab_native_schedule WHERE slug='wiki') IS DISTINCT FROM due
     OR EXISTS (SELECT FROM lab_wiki_page WHERE review_status='checking') THEN
    RAISE EXCEPTION 'A pinned proposal-only batch must share the lease without changing the schedule or claiming live pages';
  END IF;
  PERFORM lab_action(token,args || '{"action":"native_cancel"}');
END $$;
ROLLBACK;
