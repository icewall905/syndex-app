-- Native IDs are exactly representable in JavaScript and separate from imported workflow IDs.
CREATE SEQUENCE IF NOT EXISTS lab_native_run_seq MINVALUE 8000000000000000 MAXVALUE 9007199254740991;

CREATE OR REPLACE FUNCTION lab_native_graph(s text) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN s = 'assistant' THEN '{
    "nodes":[{"name":"Answer question","type":"lmChatOpenAi","x":0,"y":0},
             {"name":"Read Syndex data","type":"postgres","x":240,"y":0}],
    "edges":[["Answer question","Read Syndex data","main"]]
  }'::jsonb WHEN s = 'status' THEN '{
    "nodes":[{"name":"Status tick","type":"postgres","x":0,"y":0},
             {"name":"Public wording","type":"lmChatOpenAi","x":240,"y":0},
             {"name":"Publish wording","type":"postgres","x":480,"y":0}],
    "edges":[["Status tick","Public wording","main"],["Public wording","Publish wording","main"]]
  }'::jsonb END
$$;

CREATE OR REPLACE FUNCTION lab_native_action(act text, s text, e bigint, a jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE job lab_native_schedule; run lab_activity; tick jsonb; publication jsonb; written int := 0;
        terminal text; started timestamptz;
BEGIN
  IF s IS DISTINCT FROM 'status' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native agent');
  END IF;
  SELECT n.* INTO job FROM lab_native_schedule n WHERE n.slug = s
    AND EXISTS (SELECT FROM lab_agent g WHERE g.slug = s AND g.enabled) FOR UPDATE;
  IF NOT FOUND THEN
    RETURN CASE WHEN act = 'native_claim' THEN jsonb_build_object('ok', true, 'claimed', false)
      ELSE jsonb_build_object('ok', false, 'error', 'Native agent is disabled') END;
  END IF;
  started := clock_timestamp();
  IF act = 'native_claim' THEN
    IF job.lease_until > started OR job.next_at > started THEN
      RETURN jsonb_build_object('ok', true, 'claimed', false);
    END IF;
    IF job.run_id IS NOT NULL THEN
      UPDATE lab_activity SET status = 'crashed', stopped_at = started, error = 'Worker lease expired',
        native_trace = coalesce(native_trace, '{}') || '{"end":"Worker lease expired"}'
        WHERE slug = s AND exec_id = job.run_id AND status = 'running';
    END IF;
    e := nextval('lab_native_run_seq');
    INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path)
      VALUES (s, e, started, 'running', 'native', 'Scheduled status update', '[]');
    UPDATE lab_native_schedule SET run_id = e, lease_until = started + interval '90 seconds' WHERE slug = s;
    UPDATE lab_agent SET last_sync = started,
      meta = (meta - 'error') || jsonb_build_object('active', true, 'runtime', 'native',
        'schedules', '[{"node":"Syndex","label":"Every 2 minutes","field":"minutes","every":2}]'::jsonb,
        'running', jsonb_build_array(jsonb_build_object('id', e::text, 'started', started)))
      WHERE slug = s;
    DELETE FROM lab_activity WHERE slug = s AND runtime = 'native' AND started_at < started - interval '180 days';
    RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', e::text);
  END IF;

  IF e IS NULL OR job.run_id IS DISTINCT FROM e OR job.lease_until <= started THEN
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
    -- A model step that was still running ends with the run.
    IF run.path->-1->>'s' = 'running' THEN
      run.path := jsonb_set(run.path, '{-1}', (run.path->-1) || jsonb_build_object('s', 'error',
        'ms', greatest(0, round(extract(epoch FROM started) * 1000) - coalesce((run.path->-1->>'t')::numeric,
          round(extract(epoch FROM started) * 1000)))));
      run.native_trace := jsonb_set(coalesce(run.native_trace, '{}'), '{model,state}',
        to_jsonb(CASE WHEN terminal = 'canceled' THEN 'canceled' ELSE 'error' END));
    END IF;
    run.native_trace := coalesce(run.native_trace, '{}') || jsonb_build_object('end',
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
  UPDATE lab_native_schedule SET run_id = NULL, lease_until = NULL, next_at = run.started_at + interval '2 minutes'
    WHERE slug = s;
  UPDATE lab_agent SET last_sync = clock_timestamp(), meta = meta || jsonb_build_object(
    'running', '[]'::jsonb, 'native_next', run.started_at + interval '2 minutes') WHERE slug = s;
  RETURN jsonb_build_object('ok', true, 'status', terminal, 'written', written);
END $$;
