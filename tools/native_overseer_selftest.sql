BEGIN;
DO $$
DECLARE token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
        run jsonb; result jsonb; approval int; exec text; previous_exec text; cid int; rid bigint;
BEGIN
  INSERT INTO lab_native_schedule(slug) VALUES ('overseer');
  PERFORM lab_action(token, '{"action":"native_overseer_enqueue","event":{"source":"browser","title":"Native Overseer fixture"}}');
  IF lab_overseer_error_next(12345)->>'start' IS DISTINCT FROM 'false'
     OR lab_overseer_cmdb_next('12345')->>'start' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'A legacy execution claimed native work';
  END IF;
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  cid := (run #>> '{event,id}')::int;
  IF run->>'claimed' IS DISTINCT FROM 'true' OR run #>> '{event,source}' IS DISTINCT FROM 'browser' THEN
    RAISE EXCEPTION 'Native worker did not claim the browser error: %', run;
  END IF;
  PERFORM lab_action(token, jsonb_build_object('action','native_model_start','slug','overseer','id',exec));
  previous_exec := exec;
  UPDATE lab_native_schedule SET lease_until = clock_timestamp() - interval '1 second' WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  IF run->>'claimed' IS DISTINCT FROM 'true' OR (run #>> '{event,id}')::int IS DISTINCT FROM cid
     OR exec IS NOT DISTINCT FROM previous_exec
     OR NOT EXISTS (SELECT FROM lab_activity WHERE slug = 'overseer' AND exec_id = previous_exec::bigint
        AND status = 'canceled' AND native_trace->>'end' LIKE '%automatic retry%')
     OR lab_action(token, jsonb_build_object('action','native_finish','slug','overseer','id',previous_exec))->>'ok'
        IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'An interrupted case must retry once with a new run ID: %', run;
  END IF;
  PERFORM lab_action(token, jsonb_build_object('action','native_model_start','slug','overseer','id',exec));
  result := lab_action(token, '{"action":"native_finish","slug":"overseer","report":{"summary":"Synthetic check","fix_status":"not_needed"}}'
    || jsonb_build_object('id',exec));
  IF result->>'status' IS DISTINCT FROM 'success' OR (SELECT status FROM lab_overseer WHERE id = cid) IS DISTINCT FROM 'done'
    OR lab_action(token, jsonb_build_object('action','run','slug','overseer','id',exec)) #>> '{graph,nodes,0,name}'
      IS DISTINCT FROM 'Claim case' THEN
    RAISE EXCEPTION 'Native report or replay was not recorded: %', result;
  END IF;

  INSERT INTO lab_cmdb_relation(child,parent,kind,source,state,confidence)
    VALUES ('server:192.0.2.23','server:192.0.2.24','depends_on','fixture','proposed','proposed')
    RETURNING rel_id INTO rid;
  UPDATE lab_native_schedule SET next_at = now() WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  cid := (run #>> '{event,id}')::int;
  IF run #>> '{event,source}' IS DISTINCT FROM 'cmdb'
     OR run #>> '{options,0,operation,decision}' IS DISTINCT FROM 'approve' THEN
    RAISE EXCEPTION 'Native CMDB patrol failed to supply review options';
  END IF;
  previous_exec := exec;
  UPDATE lab_native_schedule SET lease_until = clock_timestamp() - interval '1 second' WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  IF run #>> '{event,source}' IS DISTINCT FROM 'cmdb' OR (run #>> '{event,id}')::int IS DISTINCT FROM cid
     OR exec IS NOT DISTINCT FROM previous_exec
     OR run #>> '{options,0,operation,decision}' IS DISTINCT FROM 'approve' THEN
    RAISE EXCEPTION 'An interrupted patrol must retry the same case with review options: %', run;
  END IF;
  PERFORM lab_action(token, jsonb_build_object('action','native_model_start','slug','overseer','id',exec));
  result := lab_action(token, '{"action":"native_finish","slug":"overseer","report":{"summary":"Fixture relation confirmed","fix_status":"needs_human"},
    "choices":[{"option":0,"reason":"Verified placement in the fixture"}]}' || jsonb_build_object('id',exec));
  SELECT native_approval_id INTO approval FROM lab_overseer WHERE id = cid;
  IF approval IS NULL OR (SELECT state FROM lab_cmdb_relation WHERE rel_id = rid) IS DISTINCT FROM 'proposed'
    OR NOT EXISTS (SELECT FROM kuma_command WHERE id = approval AND status = 'pending' AND class = 'cmdb_change') THEN
    RAISE EXCEPTION 'The native review must wait for an explicit approval: %', result;
  END IF;
  result := lab_action(token, jsonb_build_object('action','kuma_approve','command_id',approval));
  IF result->>'status' IS DISTINCT FROM 'applied' OR (SELECT state FROM lab_cmdb_relation WHERE rel_id = rid) IS DISTINCT FROM 'current'
    OR (SELECT report->>'fix_status' FROM lab_overseer WHERE id = cid) IS DISTINCT FROM 'fixed' THEN
    RAISE EXCEPTION 'The approved change did not apply directly: %', result;
  END IF;
  result := lab_action(token, jsonb_build_object('action','kuma_approve','command_id',approval));
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'A decision was applied twice'; END IF;

  INSERT INTO lab_cmdb_relation(child,parent,kind,source,state,confidence)
    VALUES ('server:192.0.2.25','server:192.0.2.24','depends_on','fixture','proposed','proposed')
    RETURNING rel_id INTO rid;
  UPDATE lab_native_schedule SET next_at = now(), next_patrol_at = now() WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  cid := (run #>> '{event,id}')::int;
  PERFORM lab_action(token, jsonb_build_object('action','native_model_start','slug','overseer','id',exec));
  PERFORM lab_action(token, '{"action":"native_finish","slug":"overseer","report":{"summary":"Fixture relation confirmed","fix_status":"needs_human"},
    "choices":[{"option":0,"reason":"Verified placement in the fixture"}]}' || jsonb_build_object('id',exec));
  SELECT native_approval_id INTO approval FROM lab_overseer WHERE id = cid;
  UPDATE lab_cmdb_relation SET notes = 'Changed by an operator' WHERE rel_id = rid;
  result := lab_action(token, jsonb_build_object('action','kuma_approve','command_id',approval));
  IF result->>'status' IS DISTINCT FROM 'stale'
     OR (SELECT state FROM lab_cmdb_relation WHERE rel_id = rid) IS DISTINCT FROM 'proposed' THEN
    RAISE EXCEPTION 'A stale approval must leave the relation alone: %', result;
  END IF;

  PERFORM lab_ingest(jsonb_build_object('slug','assistant','runs', jsonb_build_array(jsonb_build_object(
    'id', 12345, 'started', now(), 'stopped', now(), 'status','error','error','Collector fixture failure'))));
  IF NOT EXISTS (SELECT FROM lab_overseer WHERE status = 'queued' AND source = 'n8n'
                 AND detail->>'execution_id' = '12345') THEN
    RAISE EXCEPTION 'Existing workflow telemetry must be able to supply errors without starting a workflow';
  END IF;
  UPDATE lab_native_schedule SET next_at = now() WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  cid := (run #>> '{event,id}')::int;
  PERFORM lab_action(token, jsonb_build_object('action','native_model_start','slug','overseer','id',exec,
    'model','{"state":"running"}'::jsonb));
  PERFORM lab_action(token, jsonb_build_object('action','native_cancel','slug','overseer','id',exec));
  result := lab_action(token, jsonb_build_object('action','run','slug','overseer','id',exec));
  IF result #>> '{run,trace,model,state}' IS DISTINCT FROM 'canceled'
     OR result #>> '{run,path,1,s}' IS DISTINCT FROM 'canceled'
     OR jsonb_array_length(result #> '{run,path}') <> 2
     OR NOT EXISTS (SELECT FROM lab_overseer WHERE id = cid AND status = 'canceled')
     OR NOT EXISTS (SELECT FROM lab_activity WHERE slug = 'overseer' AND exec_id = exec::bigint AND native_graph IS NOT NULL)
     OR lab_action(token, jsonb_build_object('action','native_finish','slug','overseer','id',exec))->>'ok'
        IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Cancellation must close the case and replay, and reject a late result';
  END IF;

  PERFORM lab_action(token, '{"action":"native_overseer_enqueue","event":{"source":"browser","title":"Repeated interruption fixture"}}');
  UPDATE lab_native_schedule SET next_at = clock_timestamp() WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  cid := (run #>> '{event,id}')::int;
  UPDATE lab_native_schedule SET lease_until = clock_timestamp() - interval '1 second' WHERE slug = 'overseer';
  run := lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  exec := run->>'id';
  IF run->>'claimed' IS DISTINCT FROM 'true' OR (run #>> '{event,id}')::int IS DISTINCT FROM cid THEN
    RAISE EXCEPTION 'Expected the retry to claim the interrupted case: %', run;
  END IF;
  UPDATE lab_native_schedule SET lease_until = clock_timestamp() - interval '1 second' WHERE slug = 'overseer';
  PERFORM lab_action(token, '{"action":"native_claim","slug":"overseer"}');
  IF NOT EXISTS (SELECT FROM lab_overseer WHERE id = cid AND status = 'failed')
     OR NOT EXISTS (SELECT FROM lab_activity WHERE slug = 'overseer' AND exec_id = exec::bigint
        AND status = 'crashed' AND error = 'Worker lease expired') THEN
    RAISE EXCEPTION 'An exhausted retry must surface as a crash';
  END IF;
END $$;
ROLLBACK;
