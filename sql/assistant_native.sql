-- Interactive Assistant runs share History and Replay. Chat messages stay in the owner's chat.
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS native_graph jsonb;

CREATE OR REPLACE FUNCTION lab_assistant_native_action(act text, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE e bigint; run lab_activity; t timestamptz := clock_timestamp();
        step jsonb; terminal text; repair_ref int; approval_mode boolean := a->>'mode' IS NOT DISTINCT FROM 'say';
BEGIN
  IF act = 'native_assistant_start' THEN
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-assistant'));
    IF approval_mode THEN
      IF (SELECT value FROM lab_settings WHERE key = 'assistant.runtime') IS DISTINCT FROM 'native' THEN
        RETURN '{"ok":false,"runtime":"n8n"}'::jsonb;
      ELSIF a->'ready' IS DISTINCT FROM 'true'::jsonb THEN
        RETURN '{"ok":false,"runtime":"native","error":"Native Assistant approval mode is unavailable"}'::jsonb;
      END IF;
    END IF;
    UPDATE lab_activity SET status='crashed', stopped_at=t, error='Worker lease expired',
      native_trace='{"end":"Worker lease expired"}'
    WHERE slug='assistant' AND runtime='native' AND status='running' AND started_at < t - interval '10 minutes';
    IF (SELECT count(*) FROM lab_activity WHERE slug='assistant' AND runtime='native' AND status='running') >= 2 THEN
      RETURN jsonb_build_object('ok',false,'runtime','native','error','The native Assistant is busy.');
    END IF;
    e := nextval('lab_native_run_seq');
    INSERT INTO lab_activity(slug,exec_id,started_at,status,runtime,trigger,path,native_graph)
      VALUES ('assistant',e,t,'running','native',
        CASE WHEN approval_mode THEN 'Assistant chat with approvals' ELSE 'Read-only Assistant chat' END,
        '[]',lab_native_graph(CASE WHEN approval_mode THEN 'assistant_approval' ELSE 'assistant' END));
    RETURN jsonb_build_object('ok',true,'runtime','native','id',e::text);
  END IF;
  IF coalesce(a->>'id','') !~ '^[1-9][0-9]{0,17}$' THEN
    RETURN jsonb_build_object('ok',false,'error','Invalid Assistant run');
  END IF;
  e := (a->>'id')::bigint;
  SELECT * INTO run FROM lab_activity WHERE slug='assistant' AND runtime='native' AND exec_id=e FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','Assistant run not found'); END IF;
  IF run.trigger = 'Assistant chat with approvals' AND act IN ('native_assistant_finish','native_cancel') THEN
    SELECT id INTO repair_ref FROM kuma_command WHERE exec_id = e AND class = 'repair_native';
  END IF;
  IF run.status = 'running' AND run.started_at < t - interval '10 minutes' THEN
    UPDATE lab_activity SET status='crashed', stopped_at=t, error='Worker lease expired',
      native_trace='{"end":"Worker lease expired"}'
    WHERE slug='assistant' AND exec_id=e RETURNING * INTO run;
  END IF;
  IF run.status <> 'running' THEN RETURN jsonb_build_object('ok',false,'status',run.status,'repair_request',repair_ref); END IF;

  IF act = 'native_assistant_check' THEN
    RETURN '{"ok":true,"status":"running"}';
  ELSIF act = 'native_assistant_step' THEN
    step := a->'step';
    IF coalesce(step->>'n','') NOT IN ('Answer question','Read Syndex data','Queue repair proposal','Check host')
       OR (step->>'n' IN ('Queue repair proposal','Check host') AND run.trigger IS DISTINCT FROM 'Assistant chat with approvals')
       OR coalesce(step->>'s','') NOT IN ('success','error') THEN
      RETURN jsonb_build_object('ok',false,'error','Invalid Assistant step');
    END IF;
    UPDATE lab_activity SET path=path || jsonb_build_array(jsonb_build_object(
      'n',step->>'n','s',step->>'s','type',step->>'type','t',(step->>'t')::bigint,'ms',(step->>'ms')::int,
      'tool',step->>'tool')),
      agent_ran=true, llm_calls=llm_calls + (step->>'n'='Answer question')::int,
      models=CASE WHEN step->>'n'='Answer question' THEN coalesce(models,'[]') || jsonb_build_array(
        jsonb_build_object('node',step->>'n','model',step->>'model','t',(step->>'t')::bigint,'ms',(step->>'ms')::int,
          'in',(step->>'tokens_in')::int,'out',(step->>'tokens_out')::int)) ELSE models END,
      model_ms=model_ms+CASE WHEN step->>'n'='Answer question' THEN coalesce((step->>'ms')::int,0) ELSE 0 END,
      tool_count=tool_count + (step->>'n' <> 'Answer question')::int,
      tool_errors=tool_errors + (step->>'n' <> 'Answer question' AND step->>'s'='error')::int,
      tokens_in=tokens_in+coalesce((step->>'tokens_in')::int,0),
      tokens_out=tokens_out+coalesce((step->>'tokens_out')::int,0)
      WHERE slug='assistant' AND exec_id=e;
    RETURN '{"ok":true}';
  ELSIF act NOT IN ('native_assistant_finish','native_cancel') THEN
    RETURN jsonb_build_object('ok',false,'error','Unsupported Assistant action');
  END IF;
  terminal := CASE WHEN act='native_cancel' THEN 'canceled' WHEN a ? 'error' THEN 'error' ELSE 'success' END;
  UPDATE lab_activity SET status=terminal, stopped_at=t,
    output=CASE WHEN terminal='success' THEN
      CASE WHEN run.trigger='Assistant chat with approvals' THEN 'Assistant approval turn completed.' ELSE 'Read-only turn completed.' END END,
    error=CASE WHEN terminal='error' THEN
      CASE WHEN run.trigger='Assistant chat with approvals' THEN 'Assistant approval turn failed.' ELSE 'Read-only Assistant turn failed.' END END,
    native_trace=nullif(jsonb_strip_nulls(jsonb_build_object('repair_request', repair_ref, 'end',
      CASE WHEN terminal='canceled' THEN 'Canceled by an operator' END)), '{}')
    WHERE slug='assistant' AND exec_id=e;
  RETURN jsonb_build_object('ok',true,'status',terminal,'repair_request',repair_ref);
END $$;

-- A turn may queue one verified native template. Approval and execution remain separate actions.
CREATE OR REPLACE FUNCTION lab_assistant_native_repair(a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE run lab_activity; e bigint;
BEGIN
  IF coalesce(a->>'run_id','') !~ '^[1-9][0-9]{0,17}$' THEN
    RETURN '{"ok":false,"error":"Invalid Assistant run"}'::jsonb;
  END IF;
  e := (a->>'run_id')::bigint;
  SELECT * INTO run FROM lab_activity
    WHERE slug = 'assistant' AND exec_id = e AND runtime = 'native'
      AND trigger = 'Assistant chat with approvals' AND status = 'running'
      AND started_at >= clock_timestamp() - interval '10 minutes' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN '{"ok":false,"error":"The Assistant approval turn is no longer active"}'::jsonb;
  END IF;
  IF EXISTS (SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native') THEN
    RETURN '{"ok":false,"error":"This Assistant turn already queued a repair"}'::jsonb;
  END IF;
  RETURN kuma_repair_native_action(a || jsonb_build_object('action', 'native_repair_submit', 'exec', e));
END $$;

-- The hub supplies the correlation from its authenticated, owner-scoped job.
CREATE OR REPLACE FUNCTION lab_assistant_approval(a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE turn_id text := a->>'turn'; decision text := a->>'decision'; row_id integer;
BEGIN
  IF coalesce(turn_id,'') !~ '^[0-9a-f]{12}$' THEN
    RETURN jsonb_build_object('ok',false,'error','Invalid chat turn');
  END IF;
  IF decision IS NULL THEN
    RETURN jsonb_build_object('requests',coalesce((
      SELECT jsonb_agg(r ORDER BY r.id) FROM (
        SELECT id,host,command,reason,requested_at FROM kuma_command
        WHERE agent='assistant' AND assistant_turn=turn_id AND status='pending'
          AND requested_at + make_interval(mins => coalesce(
            (SELECT value::int FROM kuma_agent_settings WHERE key='approval_timeout_minutes'),15)) > now()
      ) r),'[]'));
  END IF;
  IF decision NOT IN ('approve','deny') OR coalesce(a->>'id','') !~ '^[1-9][0-9]{0,8}$' THEN
    RETURN jsonb_build_object('ok',false,'error','Invalid approval decision');
  END IF;
  SELECT id INTO row_id FROM kuma_command WHERE id=(a->>'id')::int AND agent='assistant'
    AND assistant_turn=turn_id AND status='pending' AND class='dangerous' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok',false,'error','This approval is no longer pending in this chat');
  END IF;
  RETURN kuma_action((SELECT value FROM kuma_agent_settings WHERE key='webhook_token'),
    jsonb_build_object('action',decision,'command_id',row_id,'note','Assistant chat decision by ' || (a->>'by')));
END $$;

-- Private worker action. The hub resolves the approved proposal from the owner's chat.
CREATE OR REPLACE FUNCTION lab_assistant_wiki_apply(a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE p lab_wiki_page; old_text text := a->>'find'; new_text text := a->>'replacement'; pos int;
BEGIN
  SELECT * INTO p FROM lab_wiki_page WHERE slug=a->>'page' FOR UPDATE;
  IF NOT FOUND OR p.deleted_at IS NOT NULL OR p.agent_locked THEN
    RETURN jsonb_build_object('ok',false,'error','The wiki page is unavailable or locked.');
  END IF;
  IF p.rev IS DISTINCT FROM (a->>'rev')::int THEN
    RETURN jsonb_build_object('ok',false,'error','The wiki page changed. Ask for a new proposal.');
  END IF;
  pos := strpos(p.body, old_text);
  IF coalesce(pos,0) = 0 OR new_text IS NULL OR length(old_text)>3000 OR length(new_text)>3000
     OR old_text=new_text OR strpos(substr(p.body,pos+1),old_text)>0 THEN
    RETURN jsonb_build_object('ok',false,'error','The proposed edit no longer matches one exact passage.');
  END IF;
  RETURN lab_wiki_save(p.slug,p.title,overlay(p.body placing new_text from pos for length(old_text)),p.tags,p.rev,
    a->>'by','Approved in Assistant chat');
END $$;
