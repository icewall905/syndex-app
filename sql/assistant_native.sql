-- Interactive Assistant runs share History and Replay. Chat messages stay in the owner's chat.
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS native_graph jsonb;

CREATE OR REPLACE FUNCTION lab_assistant_native_action(act text, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE e bigint; run lab_activity; t timestamptz := clock_timestamp();
        step jsonb; terminal text;
BEGIN
  IF act = 'native_assistant_start' THEN
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-assistant'));
    UPDATE lab_activity SET status='crashed', stopped_at=t, error='Worker lease expired',
      native_trace='{"end":"Worker lease expired"}'
    WHERE slug='assistant' AND runtime='native' AND status='running' AND started_at < t - interval '10 minutes';
    IF (SELECT count(*) FROM lab_activity WHERE slug='assistant' AND runtime='native' AND status='running') >= 2 THEN
      RETURN jsonb_build_object('ok',false,'error','The read-only Assistant is busy.');
    END IF;
    e := nextval('lab_native_run_seq');
    INSERT INTO lab_activity(slug,exec_id,started_at,status,runtime,trigger,path,native_graph)
      VALUES ('assistant',e,t,'running','native','Read-only Assistant chat','[]',lab_native_graph('assistant'));
    RETURN jsonb_build_object('ok',true,'id',e::text);
  END IF;
  IF coalesce(a->>'id','') !~ '^[1-9][0-9]{0,17}$' THEN
    RETURN jsonb_build_object('ok',false,'error','Invalid Assistant run');
  END IF;
  e := (a->>'id')::bigint;
  SELECT * INTO run FROM lab_activity WHERE slug='assistant' AND runtime='native' AND exec_id=e FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','Assistant run not found'); END IF;
  IF run.status = 'running' AND run.started_at < t - interval '10 minutes' THEN
    UPDATE lab_activity SET status='crashed', stopped_at=t, error='Worker lease expired',
      native_trace='{"end":"Worker lease expired"}'
    WHERE slug='assistant' AND exec_id=e RETURNING * INTO run;
  END IF;
  IF run.status <> 'running' THEN RETURN jsonb_build_object('ok',false,'status',run.status); END IF;

  IF act = 'native_assistant_check' THEN
    RETURN '{"ok":true,"status":"running"}';
  ELSIF act = 'native_assistant_step' THEN
    step := a->'step';
    IF coalesce(step->>'n','') NOT IN ('Answer question','Read Syndex data')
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
      tool_count=tool_count + (step->>'n'='Read Syndex data')::int,
      tool_errors=tool_errors + (step->>'n'='Read Syndex data' AND step->>'s'='error')::int,
      tokens_in=tokens_in+coalesce((step->>'tokens_in')::int,0),
      tokens_out=tokens_out+coalesce((step->>'tokens_out')::int,0)
      WHERE slug='assistant' AND exec_id=e;
    RETURN '{"ok":true}';
  ELSIF act NOT IN ('native_assistant_finish','native_cancel') THEN
    RETURN jsonb_build_object('ok',false,'error','Unsupported Assistant action');
  END IF;
  terminal := CASE WHEN act='native_cancel' THEN 'canceled' WHEN a ? 'error' THEN 'error' ELSE 'success' END;
  UPDATE lab_activity SET status=terminal, stopped_at=t,
    output=CASE WHEN terminal='success' THEN 'Read-only turn completed.' END,
    error=CASE WHEN terminal='error' THEN 'Read-only Assistant turn failed.' END,
    native_trace=CASE WHEN terminal='canceled' THEN '{"end":"Canceled by an operator"}'::jsonb END
    WHERE slug='assistant' AND exec_id=e;
  RETURN jsonb_build_object('ok',true,'status',terminal);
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
