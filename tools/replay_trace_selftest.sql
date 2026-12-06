-- Replay steps: a running entry shows the work in progress and is replaced when that step finishes.
BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key='webhook_token');
  turn jsonb;
  replay jsonb;
BEGIN
  turn := jsonb_build_object('slug','assistant','id',
    lab_action(token,'{"action":"native_assistant_start","slug":"assistant"}')->>'id');
  IF lab_action(token, turn || '{"action":"native_assistant_step","step":{"n":"Answer question","s":"running",
       "type":"lmChatOpenAi","t":10}}')->>'ok' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'A running model step must be accepted';
  END IF;
  replay := lab_action(token, turn || '{"action":"run"}')->'run';
  IF replay #>> '{path,-1,s}' IS DISTINCT FROM 'running' OR (replay->>'llm_calls')::int <> 0 THEN
    RAISE EXCEPTION 'A running step shows in the path without counting as a model call: %', replay->'path';
  END IF;
  PERFORM lab_action(token, turn || '{"action":"native_assistant_step","step":{"n":"Answer question","s":"success",
    "type":"lmChatOpenAi","t":10,"ms":900,"tokens_in":30,"tokens_out":4,"text":"Look up the item.","calls":["cmdb_item"]}}');
  PERFORM lab_action(token, turn || '{"action":"native_assistant_step","step":{"n":"Read Syndex data","s":"running",
    "type":"postgres","t":920,"tool":"cmdb_item","input":{"key":"server:192.0.2.5"}}}');
  replay := lab_action(token, turn || '{"action":"run"}')->'run';
  IF jsonb_array_length(replay->'path') <> 2 OR replay #>> '{path,0,s}' <> 'success'
     OR replay #>> '{path,1,in,key}' <> 'server:192.0.2.5' OR replay #>> '{models,0,text}' <> 'Look up the item.'
     OR replay #>> '{models,0,calls,0}' <> 'cmdb_item' OR (replay->>'llm_calls')::int <> 1 THEN
    RAISE EXCEPTION 'The finished model step must replace its running entry and keep its reasoning: %', replay;
  END IF;
  PERFORM lab_action(token, turn || '{"action":"native_assistant_step","step":{"n":"Read Syndex data","s":"success",
    "type":"postgres","t":920,"ms":15,"tool":"cmdb_item","input":{"key":"server:192.0.2.5"},"output":"{}"}}');
  replay := lab_action(token, turn || '{"action":"run"}')->'run';
  IF jsonb_array_length(replay->'path') <> 2 OR replay #>> '{path,1,s}' <> 'success' OR replay #> '{path,1}' ? 'in'
     OR replay #>> '{tools,0,input,key}' <> 'server:192.0.2.5' OR (replay->>'tool_count')::int <> 1 THEN
    RAISE EXCEPTION 'The finished tool step must replace its running entry and record the call: %', replay;
  END IF;
  IF lab_path_put('[{"n":"A","s":"running"}]', '{"n":"B","s":"running"}') <> '[{"n":"A","s":"running"},{"n":"B","s":"running"}]'
     OR lab_path_put(NULL, '{"n":"A","s":"success"}') <> '[{"n":"A","s":"success"}]' THEN
    RAISE EXCEPTION 'lab_path_put must only replace a running entry of the same step';
  END IF;
END $$;
ROLLBACK;
