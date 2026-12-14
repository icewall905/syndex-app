-- Native IDs are exactly representable in JavaScript and separate from imported workflow IDs.
CREATE SEQUENCE IF NOT EXISTS lab_native_run_seq MINVALUE 8000000000000000 MAXVALUE 9007199254740991;

-- Replay steps. A native agent writes a step as running before it starts it and again when it ends. The finished
-- entry replaces the trailing running entry of the same node, so Live shows the work in progress.
CREATE OR REPLACE FUNCTION lab_path_put(path jsonb, step jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN path->-1->>'s' = 'running' AND path->-1->>'n' = step->>'n'
    THEN jsonb_set(path, '{-1}', step) ELSE coalesce(path, '[]'::jsonb) || jsonb_build_array(step) END
$$;

-- Tool arguments of a running step (what the agent is doing right now), clipped.
CREATE OR REPLACE FUNCTION lab_step_input(i jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN jsonb_typeof(i) = 'object' THEN
    (SELECT jsonb_object_agg(k, lab_left(v, 600)) FROM jsonb_each_text(i) AS x(k, v)) END
$$;

-- Record one native step. Running steps only change the path; finished steps also count model and tool calls.
-- A model step can carry the model's reasoning (text) and the tools it chose (calls).
CREATE OR REPLACE FUNCTION lab_native_trace(sl text, e bigint, step jsonb, model boolean) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE entry jsonb := jsonb_strip_nulls(jsonb_build_object('n', step->>'n', 's', step->>'s',
          'type', step->>'type', 't', (step->>'t')::bigint, 'ms', (step->>'ms')::int, 'tool', lab_left(step->>'tool', 60),
          'cached', lab_left(step->>'cached', 40)));
BEGIN
  IF step->>'s' = 'running' THEN
    UPDATE lab_activity SET path = lab_path_put(path, entry || jsonb_strip_nulls(jsonb_build_object(
        'in', lab_step_input(step->'input'))))
      WHERE slug = sl AND exec_id = e;
    RETURN;
  END IF;
  UPDATE lab_activity SET
      path = lab_path_put(path, entry),
      tools = CASE WHEN step ? 'tool' THEN tools || jsonb_build_array(jsonb_build_object('tool', step->>'tool',
        'input', step->'input', 'output', lab_left(step->>'output', 4000), 'ok', step->>'s' = 'success',
        'at', (step->>'t')::bigint, 'ms', (step->>'ms')::int)) ELSE tools END,
      agent_ran = true, llm_calls = llm_calls + model::int,
      models = CASE WHEN model THEN coalesce(models, '[]') || jsonb_build_array(jsonb_strip_nulls(jsonb_build_object(
        'node', step->>'n', 'model', step->>'model', 't', (step->>'t')::bigint, 'ms', (step->>'ms')::int,
        'in', (step->>'tokens_in')::int, 'out', (step->>'tokens_out')::int,
        'wait_ms', (step->>'wait_ms')::int, 'generation_ms', (step->>'generation_ms')::int,
        'model_metadata', step->'model_metadata',
        'text', lab_left(step->>'text', 2000),
        'calls', CASE WHEN jsonb_typeof(step->'calls') = 'array' THEN step->'calls' END))) ELSE models END,
      model_ms = model_ms + CASE WHEN model THEN coalesce((step->>'ms')::int, 0) ELSE 0 END,
      fallback = fallback OR coalesce((step->>'fallback')::boolean, false),
      tool_count = tool_count + (step ? 'tool')::int,
      tool_errors = tool_errors + (step ? 'tool' AND step->>'s' = 'error')::int,
      tokens_in = tokens_in + coalesce((step->>'tokens_in')::int, 0),
      tokens_out = tokens_out + coalesce((step->>'tokens_out')::int, 0)
   WHERE slug = sl AND exec_id = e;
END $$;

CREATE OR REPLACE FUNCTION lab_native_graph(s text) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN s = 'dispatcher' THEN '{
    "nodes":[{"name":"Collect evidence","type":"postgres","x":0,"y":0},
             {"name":"Investigate","type":"lmChatOpenAi","x":240,"y":0},
             {"name":"Await repair review","type":"postgres","x":480,"y":0},
             {"name":"Run automatic repair","type":"ssh","x":480,"y":120},
             {"name":"Investigate retry","type":"lmChatOpenAi","x":720,"y":0},
             {"name":"Read Syndex data","type":"postgres","x":240,"y":-120},
             {"name":"Check host","type":"ssh","x":240,"y":120},
             {"name":"Verify checks","type":"postgres","x":240,"y":240}],
    "edges":[["Collect evidence","Verify checks","main"],
             ["Collect evidence","Investigate","main"],["Investigate","Await repair review","main"],
             ["Investigate","Run automatic repair","main"],
             ["Investigate","Read Syndex data","main"],["Investigate","Check host","main"],
             ["Await repair review","Investigate retry","main"],["Investigate retry","Await repair review","main"]]
  }'::jsonb WHEN s = 'matrix' THEN '{
    "nodes":[{"name":"Stage reply","type":"postgres","x":0,"y":0},
             {"name":"Deliver reply","type":"httpRequest","x":240,"y":0}],
    "edges":[["Stage reply","Deliver reply","main"]]
  }'::jsonb WHEN s = 'scout' THEN '{
    "nodes":[{"name":"Collect inventory evidence","type":"ssh","x":0,"y":0},
             {"name":"Polish inventory","type":"lmChatOpenAi","x":240,"y":0}],
    "edges":[["Collect inventory evidence","Polish inventory","main"]]
  }'::jsonb WHEN s = 'assistant_approval' THEN '{
    "nodes":[{"name":"Answer question","type":"lmChatOpenAi","x":0,"y":0},
             {"name":"Read Syndex data","type":"postgres","x":240,"y":0},
             {"name":"Queue repair proposal","type":"postgres","x":240,"y":120},
             {"name":"Check host","type":"ssh","x":240,"y":240}],
    "edges":[["Answer question","Read Syndex data","main"],["Answer question","Queue repair proposal","main"],
             ["Answer question","Check host","main"]]
  }'::jsonb WHEN s = 'assistant' THEN '{
    "nodes":[{"name":"Answer question","type":"lmChatOpenAi","x":0,"y":0},
             {"name":"Read Syndex data","type":"postgres","x":240,"y":0}],
    "edges":[["Answer question","Read Syndex data","main"]]
  }'::jsonb WHEN s = 'wiki' THEN '{
    "nodes":[{"name":"Select Wiki pages","type":"postgres","x":0,"y":0},
             {"name":"Review page","type":"lmChatOpenAi","x":230,"y":0},
             {"name":"Record verdict","type":"postgres","x":460,"y":0}],
    "edges":[["Select Wiki pages","Review page","main"],["Review page","Record verdict","main"]]
  }'::jsonb WHEN s = 'wazuh' THEN '{
    "nodes":[{"name":"Build prompt","type":"postgres","x":0,"y":0},
             {"name":"CVE research","type":"httpRequest","x":240,"y":-120},
             {"name":"Analyze alert","type":"lmChatOpenAi","x":480,"y":0},
             {"name":"Check host","type":"ssh","x":720,"y":-120},
             {"name":"Search web","type":"httpRequest","x":720,"y":0},
             {"name":"Read Syndex data","type":"postgres","x":720,"y":120},
             {"name":"Queue repair proposal","type":"postgres","x":960,"y":-120},
             {"name":"Store verdict","type":"postgres","x":1200,"y":0}],
    "edges":[["Build prompt","CVE research","main"],["Build prompt","Analyze alert","main"],
             ["CVE research","Analyze alert","main"],["Analyze alert","Check host","main"],
             ["Analyze alert","Search web","main"],["Analyze alert","Read Syndex data","main"],
             ["Analyze alert","Queue repair proposal","main"],["Queue repair proposal","Store verdict","main"],
             ["Analyze alert","Store verdict","main"]]
  }'::jsonb WHEN s = 'wazuh-check' THEN '{
    "nodes":[{"name":"Build check prompt","type":"postgres","x":0,"y":0},
             {"name":"Investigate","type":"lmChatOpenAi","x":240,"y":0},
             {"name":"Check host","type":"ssh","x":480,"y":-120},
             {"name":"Store check","type":"postgres","x":480,"y":0}],
    "edges":[["Build check prompt","Investigate","main"],["Investigate","Check host","main"],
             ["Investigate","Store check","main"]]
  }'::jsonb WHEN s = 'overseer' THEN '{
    "nodes":[{"name":"Claim case","type":"postgres","x":0,"y":0},
             {"name":"Investigate","type":"lmChatOpenAi","x":240,"y":0},
             {"name":"Store report","type":"postgres","x":480,"y":0}],
    "edges":[["Claim case","Investigate","main"],["Investigate","Store report","main"]]
  }'::jsonb WHEN s = 'status' THEN '{
    "nodes":[{"name":"Status tick","type":"postgres","x":0,"y":0},
             {"name":"Public wording","type":"lmChatOpenAi","x":240,"y":0},
             {"name":"Publish wording","type":"postgres","x":480,"y":0}],
    "edges":[["Status tick","Public wording","main"],["Public wording","Publish wording","main"]]
  }'::jsonb END
$$;

-- Callers own their scheduling policy and claim their domain item in the same transaction.
CREATE OR REPLACE FUNCTION lab_native_lock(s text) RETURNS lab_native_schedule LANGUAGE sql AS $$
  SELECT n FROM lab_native_schedule n WHERE n.slug = s
    AND EXISTS (SELECT FROM lab_agent g WHERE g.slug = s AND g.enabled) FOR UPDATE
$$;

CREATE OR REPLACE FUNCTION lab_native_due(job lab_native_schedule, t timestamptz) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT job.slug IS NOT NULL AND job.next_at <= t AND (job.lease_until IS NULL OR job.lease_until <= t)
$$;

CREATE OR REPLACE FUNCTION lab_native_owns(job lab_native_schedule, e bigint, t timestamptz) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(e = job.run_id AND job.lease_until > t, false)
$$;

CREATE OR REPLACE FUNCTION lab_native_publish(s text, t timestamptz, next_at timestamptz,
  e bigint DEFAULT NULL, schedules jsonb DEFAULT NULL, reason text DEFAULT NULL) RETURNS void LANGUAGE sql AS $$
  UPDATE lab_agent SET last_sync = t,
    meta = (meta - ARRAY['error','error_workflow','calls','webhooks','native_skip']) || jsonb_build_object(
      'active', true, 'runtime', 'native', 'native_next', next_at,
      'schedules', coalesce(schedules, meta->'schedules', '[]'),
      'running', CASE WHEN e IS NULL THEN '[]'::jsonb
                     ELSE jsonb_build_array(jsonb_build_object('id', e::text, 'started', t)) END)
      || CASE WHEN reason IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('native_skip', reason) END
    WHERE slug = s;
$$;

CREATE OR REPLACE FUNCTION lab_native_start(s text, e bigint, t timestamptz, next_at timestamptz,
  lease interval, trigger_text text, initial_path jsonb, trace jsonb, schedules jsonb) RETURNS void LANGUAGE sql AS $$
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_trace, native_graph)
    VALUES (s, e, t, 'running', 'native', trigger_text, initial_path, trace, lab_native_graph(s));
  UPDATE lab_native_schedule n SET run_id = e, lease_until = t + lease, next_at = lab_native_start.next_at WHERE n.slug = s;
  SELECT lab_native_publish(s, t, next_at, e, schedules);
$$;

CREATE OR REPLACE FUNCTION lab_native_terminal_path(path jsonb, state text, t timestamptz)
RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN path->-1->>'s' = 'running' THEN jsonb_set(path, '{-1}', path->-1 || jsonb_build_object(
    's', state, 'ms', greatest(0, round(extract(epoch FROM t) * 1000) - coalesce((path->-1->>'t')::numeric,
      round(extract(epoch FROM t) * 1000))))) ELSE path END
$$;

CREATE OR REPLACE FUNCTION lab_native_terminal_trace(trace jsonb, state text, reason text) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN trace #>> '{model,state}' = 'running' THEN
      jsonb_set(trace, '{model,state}', to_jsonb(state)) ELSE coalesce(trace, '{}') END
    || CASE WHEN reason IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('end', reason) END
$$;

CREATE OR REPLACE FUNCTION lab_native_expire(s text, e bigint, t timestamptz) RETURNS lab_activity
LANGUAGE sql AS $$
  UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = 'Worker lease expired',
    path = lab_native_terminal_path(path, 'crashed', t),
    native_trace = lab_native_terminal_trace(native_trace, 'crashed', 'Worker lease expired')
    WHERE slug = s AND exec_id = e AND status = 'running' RETURNING lab_activity
$$;

CREATE OR REPLACE FUNCTION lab_native_release(s text, t timestamptz, next_at timestamptz, reason text DEFAULT NULL)
RETURNS void LANGUAGE sql AS $$
  UPDATE lab_native_schedule n SET run_id = NULL, lease_until = NULL, next_at = lab_native_release.next_at WHERE n.slug = s;
  SELECT lab_native_publish(s, t, next_at, reason => reason);
$$;

CREATE OR REPLACE FUNCTION lab_native_action(act text, s text, e bigint, a jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE job lab_native_schedule; run lab_activity; tick jsonb; publication jsonb; written int := 0;
        terminal text; started timestamptz;
BEGIN
  IF s = 'overseer' THEN RETURN lab_overseer_native(act, e, a); END IF;
  IF s IS DISTINCT FROM 'status' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native agent');
  END IF;
  job := lab_native_lock(s);
  IF job.slug IS NULL THEN
    RETURN CASE WHEN act = 'native_claim' THEN jsonb_build_object('ok', true, 'claimed', false)
      ELSE jsonb_build_object('ok', false, 'error', 'Native agent is disabled') END;
  END IF;
  started := clock_timestamp();
  IF act = 'native_claim' THEN
    IF NOT lab_native_due(job, started) THEN
      RETURN jsonb_build_object('ok', true, 'claimed', false);
    END IF;
    IF job.run_id IS NOT NULL THEN
      PERFORM lab_native_expire(s, job.run_id, started);
    END IF;
    e := nextval('lab_native_run_seq');
    PERFORM lab_native_start(s, e, started, job.next_at, interval '90 seconds', 'Scheduled status update', '[]', '{}',
      '[{"node":"Syndex","label":"Every 2 minutes","field":"minutes","every":2}]');
    DELETE FROM lab_activity WHERE slug = s AND runtime = 'native' AND started_at < started - interval '180 days';
    RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', e::text);
  END IF;

  IF NOT lab_native_owns(job, e, started) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Native run is no longer active');
  END IF;
  SELECT * INTO STRICT run FROM lab_activity WHERE slug = s AND exec_id = e;
  IF act = 'native_tick' THEN
    IF jsonb_array_length(run.path) <> 0 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The status tick already ran');
    END IF;
    tick := lab_status_tick(true);
    UPDATE lab_activity SET native_trace = jsonb_build_object('tick', jsonb_build_object(
      'changes', coalesce(tick->'changes', '[]'), 'queued', jsonb_array_length(tick->'pending'),
      'busy', coalesce(tick->'busy', 'false'), 'maintenance', coalesce(tick->'maintenance', 'false'))),
      path = jsonb_build_array(jsonb_build_object('n', 'Status tick', 'type', 'postgres',
      't', round(extract(epoch FROM started) * 1000),
      'ms', round(extract(epoch FROM clock_timestamp() - started) * 1000), 's', 'success'))
      WHERE slug = s AND exec_id = e;
    RETURN jsonb_build_object('ok', true, 'tick', tick);
  END IF;

  IF act = 'native_model_start' THEN
    IF jsonb_array_length(run.path) <> 1 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The model step cannot start');
    END IF;
    UPDATE lab_activity SET native_trace = native_trace || jsonb_build_object('model', a->'model'),
      path = path || jsonb_build_array(jsonb_build_object('n', 'Public wording', 'type', 'lmChatOpenAi',
        't', a->'model'->'started', 's', 'running'))
      WHERE slug = s AND exec_id = e;
    RETURN jsonb_build_object('ok', true);
  END IF;

  IF act NOT IN ('native_finish', 'native_cancel') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native action');
  END IF;
  terminal := CASE WHEN act = 'native_cancel' THEN 'canceled'
                   WHEN a ? 'error' THEN 'error' ELSE 'success' END;
  IF terminal = 'success' AND jsonb_array_length(run.path) = 0 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'The status tick has not run');
  END IF;
  IF terminal = 'success' AND jsonb_array_length(coalesce(a->'items', '[]')) > 0 THEN
    publication := lab_status_write(a->'items');
    written := (publication->>'written')::int;
    run.native_trace := coalesce(run.native_trace, '{}') || jsonb_build_object(
      'model', coalesce(run.native_trace->'model', '{}') || coalesce(a->'model', '{}'),
      'publication', publication);
    IF jsonb_array_length(run.path) = 2 THEN run.path := run.path - 1; END IF;
    run.path := run.path || jsonb_build_array(jsonb_build_object('n', 'Public wording', 'type', 'lmChatOpenAi',
      't', a->'model_started', 'ms', a->'model_ms',
      's', CASE WHEN a->>'fallback' = 'true' THEN 'error' ELSE 'success' END),
      jsonb_build_object('n', 'Publish wording', 'type', 'postgres',
        't', round(extract(epoch FROM started) * 1000),
        'ms', round(extract(epoch FROM clock_timestamp() - started) * 1000), 's', 'success'));
  END IF;
  IF terminal <> 'success' THEN
    run.path := lab_native_terminal_path(run.path, terminal, started);
    run.native_trace := lab_native_terminal_trace(run.native_trace, terminal,
      CASE WHEN terminal = 'canceled' THEN 'Canceled by an operator' ELSE a->>'error' END);
  END IF;
  UPDATE lab_activity SET status = terminal, stopped_at = clock_timestamp(), path = run.path,
    native_trace = run.native_trace, error_node = a->>'stage',
    error = lab_left(a->>'error', 300), output = CASE WHEN terminal = 'success'
      THEN CASE WHEN a ? 'items' THEN format('%s status updates processed.', written) ELSE 'No wording needed.' END END,
    agent_ran = a ? 'items', fallback = coalesce((a->>'fallback')::boolean, false),
    llm_calls = CASE WHEN a ? 'model_ms' THEN 1 ELSE 0 END,
    model_ms = coalesce((a->>'model_ms')::bigint, 0), tokens_in = coalesce((a->>'tokens_in')::int, 0),
    tokens_out = coalesce((a->>'tokens_out')::int, 0),
    models = CASE WHEN a ? 'model_ms' THEN jsonb_build_array(jsonb_build_object(
      'node', 'Public wording', 't', a->'model_started', 'ms', a->'model_ms',
      'in', coalesce(a->'tokens_in', '0'), 'out', coalesce(a->'tokens_out', '0'),
      'text', a->'model'->'response', 'error', a->'model'->'error')) END
    WHERE slug = s AND exec_id = e;
  PERFORM lab_native_release(s, clock_timestamp(), run.started_at + interval '2 minutes');
  RETURN jsonb_build_object('ok', true, 'status', terminal, 'written', written);
END $$;
