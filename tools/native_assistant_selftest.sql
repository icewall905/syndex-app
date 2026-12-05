BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key='webhook_token');
  start_turn jsonb := '{"action":"native_assistant_start","slug":"assistant"}';
  first_turn jsonb; second_turn jsonb; replay jsonb;
  model_step jsonb := '{"action":"native_assistant_step","step":{"n":"Answer question","s":"success","type":"lmChatOpenAi","t":1,"ms":2,"tokens_in":20,"tokens_out":5,"output":"private fixture"}}';
BEGIN
  first_turn := jsonb_build_object('slug','assistant','id',lab_action(token,start_turn)->>'id');
  second_turn := jsonb_build_object('slug','assistant','id',lab_action(token,start_turn)->>'id');
  IF first_turn->>'id' IS NULL OR second_turn->>'id' IS NULL
     OR lab_action(token,start_turn)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Assistant must reserve at most two active turns';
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
END $$;
ROLLBACK;
