BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key='webhook_token');
  start_turn jsonb := '{"action":"native_assistant_start","slug":"assistant"}';
  first_turn jsonb; second_turn jsonb; replay jsonb;
  model_step jsonb := '{"action":"native_assistant_step","step":{"n":"Answer question","s":"success","type":"lmChatOpenAi","t":1,"ms":2,"tokens_in":20,"tokens_out":5,"output":"private fixture"}}';
  host_step jsonb := '{"action":"native_assistant_step","step":{"n":"Check host","s":"success","type":"ssh","t":3,"ms":2,"tool":"host_diagnostics"}}';
BEGIN
  first_turn := jsonb_build_object('slug','assistant','id',lab_action(token,start_turn)->>'id');
  second_turn := jsonb_build_object('slug','assistant','id',lab_action(token,start_turn)->>'id');
  IF first_turn->>'id' IS NULL OR second_turn->>'id' IS NULL
     OR lab_action(token,start_turn)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Assistant must reserve at most two active turns';
  END IF;
  IF lab_action(token,second_turn || host_step)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A read-only chat must not record a host diagnostic';
  END IF;
  IF lab_action(token,first_turn || '{"action":"native_cancel"}')->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(token,first_turn || model_step)->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(token,first_turn || '{"action":"native_assistant_finish"}')->>'status' IS DISTINCT FROM 'canceled' THEN
    RAISE EXCEPTION 'Assistant cancellation must reject late steps and completion';
  END IF;
  IF lab_action(token,second_turn || model_step)->>'ok' IS DISTINCT FROM 'true'
     OR lab_action(token,second_turn || '{"action":"native_assistant_finish"}')->>'status' IS DISTINCT FROM 'success' THEN
    RAISE EXCEPTION 'An active Assistant turn must record its model step and finish';
  END IF;
  replay := lab_action(token,second_turn || '{"action":"run"}')->'run';
  IF replay->>'runtime' IS DISTINCT FROM 'native' OR replay->>'status' IS DISTINCT FROM 'success'
     OR replay #>> '{path,0,n}' IS DISTINCT FROM 'Answer question'
     OR replay::text LIKE '%private fixture%'
     OR NOT EXISTS (SELECT FROM lab_activity WHERE slug='assistant' AND exec_id=(second_turn->>'id')::bigint
                    AND llm_calls=1 AND tokens_in=20 AND tokens_out=5 AND native_graph IS NOT NULL)
     OR EXISTS (SELECT FROM lab_native_schedule WHERE slug='assistant') THEN
    RAISE EXCEPTION 'Assistant must record private-safe replay metadata without a schedule: %',replay;
  END IF;
  start_turn := start_turn || '{"mode":"say","ready":true}';
  DELETE FROM lab_settings WHERE key = 'assistant.runtime';
  IF lab_action(token,start_turn)->>'runtime' IS DISTINCT FROM 'n8n' THEN
    RAISE EXCEPTION 'Approval-mode ownership must default to n8n';
  END IF;
  INSERT INTO lab_settings (key,value) VALUES ('assistant.runtime','native');
  IF lab_action(token,start_turn || '{"ready":false}')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'An unavailable approval worker must not reserve a run';
  END IF;
  first_turn := jsonb_build_object('slug','assistant','id',lab_action(token,start_turn)->>'id');
  IF first_turn->>'id' IS NULL
     OR (lab_action(token,first_turn || '{"action":"run"}') #>> '{run,trigger}')
        IS DISTINCT FROM 'Assistant chat with approvals' THEN
    RAISE EXCEPTION 'Native approval-mode turn must be identifiable in Replay';
  END IF;
  IF lab_action(token,first_turn || host_step)->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Approval chat did not record its guarded host diagnostic';
  END IF;
  DELETE FROM lab_settings WHERE key = 'assistant.runtime';
  IF lab_action(token,first_turn || '{"action":"native_assistant_finish"}')->>'status'
     IS DISTINCT FROM 'success' OR lab_action(token,start_turn)->>'runtime' IS DISTINCT FROM 'n8n' THEN
    RAISE EXCEPTION 'Rollback must preserve completion of a previously claimed approval turn';
  END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key='webhook_token');
  req jsonb; out jsonb;
  turn_args jsonb := '{"action":"native_assistant_approval","turn":"0123456789ab"}';
BEGIN
  UPDATE kuma_agent_settings SET value='ask' WHERE key='approval_mode';
  req := kuma_gate('{"agent":"assistant","assistant_turn":"0123456789ab","host":"fixture.example.net","command":"true","class":"dangerous","manual_only":true}');
  out := lab_action(tok,turn_args);
  IF req->>'status' IS DISTINCT FROM 'pending' OR out #>> '{requests,0,id}' IS DISTINCT FROM req->>'id' THEN
    RAISE EXCEPTION 'A pending Assistant request must be listed only for its turn';
  END IF;
  out := lab_action(tok,turn_args || jsonb_build_object('turn','0123456789ac','id',req->'id','decision','approve'));
  IF out->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A different turn must not approve the request'; END IF;
  out := lab_action(tok,turn_args || jsonb_build_object('id',req->'id','decision','deny','by','fixture'));
  IF out->>'ok' IS DISTINCT FROM 'true' OR kuma_poll((req->>'id')::int)->>'status' IS DISTINCT FROM 'denied' THEN
    RAISE EXCEPTION 'The existing guard must see the decision made in chat: %',out;
  END IF;
  out := lab_action(tok,turn_args || jsonb_build_object('id',req->'id','decision','approve'));
  IF out->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A decided request must not be approved again'; END IF;
END $$;
ROLLBACK;

BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key='webhook_token');
  result jsonb;
  edit jsonb := '{"action":"native_assistant_wiki_apply","page":"native-assistant-fixture","rev":1,"find":"original port","replacement":"new port","by":"fixture"}';
BEGIN
  PERFORM lab_wiki_save('native-assistant-fixture','Fixture','The original port.', '{}', NULL,'fixture','setup');
  UPDATE lab_wiki_page SET agent_locked=true WHERE slug='native-assistant-fixture';
  IF lab_action(tok,edit)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A locked wiki page must reject an Assistant edit';
  END IF;
  UPDATE lab_wiki_page SET agent_locked=false WHERE slug='native-assistant-fixture';
  result := lab_action(tok,edit);
  IF result->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT body FROM lab_wiki_page WHERE slug='native-assistant-fixture') <> 'The new port.' THEN
    RAISE EXCEPTION 'An approved Assistant edit must save one exact passage: %', result;
  END IF;
  IF lab_action(tok,edit)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'An Assistant edit must reject an old revision';
  END IF;
END $$;
ROLLBACK;
