-- Native Wiki keeps Wiki's page selection and optimistic review writer.
ALTER TABLE lab_native_schedule ADD COLUMN IF NOT EXISTS wiki_shadow boolean NOT NULL DEFAULT false;

CREATE OR REPLACE FUNCTION lab_wiki_native_graph() RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT lab_native_graph('wiki')
$$;

CREATE OR REPLACE FUNCTION lab_wiki_native_release(targets jsonb) RETURNS void LANGUAGE sql AS $$
  UPDATE lab_wiki_page p SET review_status = x.previous_review_status, reviewed_at = x.previous_reviewed_at
  FROM jsonb_to_recordset(coalesce(targets, '[]')) AS
    x(slug text, claimed_at timestamptz, previous_review_status text, previous_reviewed_at timestamptz)
  WHERE p.slug = x.slug AND p.review_status = 'checking' AND p.reviewed_at = x.claimed_at
$$;

CREATE OR REPLACE FUNCTION lab_wiki_record_unfinished(run lab_activity, state text, at_time timestamptz)
RETURNS void LANGUAGE sql AS $$
  INSERT INTO lab_wiki_review_attempt (slug, exec_id, at, status)
  SELECT target->>'slug', run.exec_id, at_time, state
  FROM jsonb_array_elements(coalesce(run.native_trace->'targets', '[]')) target
  WHERE target->>'slug' IS NOT NULL AND NOT EXISTS (
    SELECT FROM jsonb_array_elements(coalesce(run.native_trace->'results', '[]')) result
    WHERE result->>'slug' = target->>'slug'
  )
  ON CONFLICT DO NOTHING
$$;

CREATE OR REPLACE FUNCTION lab_wiki_native_action(act text, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE job lab_native_schedule; run lab_activity; page lab_wiki_page; report lab_wiki_shadow;
        e bigint; targets jsonb; picked jsonb; target jsonb; result jsonb; model jsonb; stamp bigint;
        t timestamptz; tms bigint; verdict text; terminal text; observed text; n int; reason text;
        shadow boolean; manual boolean; schedules jsonb := '[{"node":"Syndex","label":"Every 15 minutes","field":"minutes","every":15}]';
BEGIN
  job := lab_native_lock('wiki');
  IF job.slug IS NULL THEN
    RETURN jsonb_build_object('ok', act = 'native_wiki_claim', 'claimed', false);
  END IF;
  t := clock_timestamp();
  tms := round(extract(epoch FROM t) * 1000);

  IF act = 'native_wiki_claim' THEN
    manual := a ? 'targets';
    IF manual AND (a->>'mode' IS DISTINCT FROM 'shadow' OR jsonb_typeof(a->'targets') IS DISTINCT FROM 'array') THEN
      RETURN jsonb_build_object('ok',false,'error','Explicit Wiki targets require proposal-only mode');
    END IF;
    IF job.lease_until > t OR (NOT manual AND NOT lab_native_due(job, t)) THEN
      UPDATE lab_agent SET last_sync = t WHERE slug = 'wiki' AND last_sync < t - interval '1 minute';
      RETURN jsonb_build_object('ok', true, 'claimed', false, 'why',
        CASE WHEN job.lease_until > t THEN 'A Wiki review is already running' END);
    END IF;
    IF job.run_id IS NOT NULL THEN
      run := lab_native_expire('wiki', job.run_id, t);
      IF run.exec_id IS NOT NULL THEN
        PERFORM lab_wiki_record_unfinished(run, 'expired', t);
        PERFORM lab_wiki_native_release(run.native_trace->'targets');
        UPDATE lab_wiki_shadow SET state = 'canceled', finished_at = t
          WHERE native_run_id = run.exec_id AND state = 'reviewing';
      END IF;
    END IF;
    e := nextval('lab_native_run_seq');
    IF manual THEN
      IF jsonb_array_length(a->'targets') NOT BETWEEN 1 AND 5 OR EXISTS (
        SELECT FROM jsonb_array_elements(a->'targets') x WHERE
        coalesce(x->>'slug','') !~ '^[a-z0-9][a-z0-9-]{0,79}$' OR coalesce(x->>'rev','') !~ '^[1-9][0-9]{0,8}$')
        OR (SELECT count(DISTINCT x->>'slug') FROM jsonb_array_elements(a->'targets') x) <> jsonb_array_length(a->'targets') THEN
        RETURN jsonb_build_object('ok',false,'error','Expected one to five distinct page revisions');
      END IF;
      targets := a->'targets';
    ELSE
      picked := lab_wiki_next(e::text);
      SELECT coalesce(jsonb_agg(jsonb_build_object('slug', p.slug, 'rev', p.rev, 'claimed_at', p.reviewed_at,
        'due_change_id', x.item->'due_change_id', 'previous_reviewed_at', x.item->'previous_reviewed_at',
        'previous_review_status', x.item->'previous_review_status') ORDER BY x.ordinality), '[]') INTO targets
      FROM jsonb_array_elements(coalesce(picked->'pages', '[]')) WITH ORDINALITY AS x(item, ordinality)
        JOIN lab_wiki_page p ON p.slug = x.item->>'slug' AND p.rev = (x.item->>'rev')::int;
    END IF;
    IF jsonb_array_length(targets) = 0 THEN
      UPDATE lab_native_schedule SET run_id = NULL, lease_until = NULL, next_at = t + interval '15 minutes' WHERE slug = 'wiki';
      PERFORM lab_native_publish('wiki', t, t + interval '15 minutes', schedules => schedules, reason => picked->>'why');
      RETURN jsonb_build_object('ok',true,'claimed',false,'why',picked->>'why');
    END IF;
    shadow := job.wiki_shadow OR coalesce(a->>'mode' = 'shadow', false);
    PERFORM lab_native_start('wiki', e, t, CASE WHEN manual THEN job.next_at ELSE t + interval '15 minutes' END,
      interval '7 minutes',
      CASE WHEN shadow THEN 'Proposal-only Wiki review' ELSE 'Scheduled Wiki review' END,
      jsonb_build_array(jsonb_build_object('n','Select Wiki pages','type','postgres','t',tms,'s','success')),
      jsonb_build_object('targets',targets,'results','[]'::jsonb,'shadow',shadow,'manual',manual), schedules);
    RETURN jsonb_build_object('ok',true,'claimed',true,'id',e::text,'targets',targets);
  END IF;

  e := CASE WHEN a->>'id' ~ '^[1-9][0-9]{0,17}$' THEN (a->>'id')::bigint END;
  IF NOT lab_native_owns(job, e, t) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Native Wiki run is no longer active');
  END IF;
  SELECT * INTO STRICT run FROM lab_activity WHERE slug = 'wiki' AND exec_id = e;
  IF act = 'native_wiki_check' THEN RETURN '{"ok":true}'::jsonb; END IF;

  IF act IN ('native_wiki_begin_page','native_wiki_apply') THEN
    SELECT x INTO target FROM jsonb_array_elements(run.native_trace->'targets') x WHERE x->>'slug' = a->>'page';
    IF target IS NULL OR run.native_trace->'results' @> jsonb_build_array(jsonb_build_object('slug',a->>'page')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Page is not pending in this run');
    END IF;
  END IF;
  IF act = 'native_wiki_begin_page' THEN
    IF run.path->-1->>'s' = 'running' OR EXISTS (
      SELECT FROM lab_wiki_shadow WHERE native_run_id = e AND slug = target->>'slug') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A page review already started');
    END IF;
    result := lab_wiki_shadow_action('native_wiki_shadow_begin', jsonb_build_object('slug',target->>'slug','rev',target->'rev'));
    IF result ? 'error' THEN RETURN result; END IF;
    UPDATE lab_wiki_shadow SET native_run_id = e WHERE id = (result->>'id')::bigint;
    UPDATE lab_activity SET path = path || jsonb_build_array(jsonb_build_object(
      'n','Review page','type','lmChatOpenAi','t',tms,'s','running','target',target->>'slug')),
      native_trace = native_trace || jsonb_build_object('model',jsonb_build_object('state','running','page',target->>'slug')),
      agent_ran = true WHERE slug = 'wiki' AND exec_id = e;
    UPDATE lab_native_schedule SET lease_until = t + interval '7 minutes' WHERE slug = 'wiki';
    RETURN result;
  END IF;
  IF act = 'native_wiki_apply' THEN
    SELECT * INTO report FROM lab_wiki_shadow
     WHERE id = (a->>'report_id')::bigint AND native_run_id = e AND slug = target->>'slug' AND rev = (target->>'rev')::int
       AND finished_at IS NOT NULL AND state <> 'canceled';
    IF NOT FOUND OR run.path->-1->>'target' IS DISTINCT FROM target->>'slug' OR run.path->-1->>'s' <> 'running' THEN
      RETURN jsonb_build_object('ok',false,'error','No matching review report');
    END IF;

    SELECT * INTO page FROM lab_wiki_page WHERE slug = report.slug FOR UPDATE;
    IF run.native_trace->>'manual' = 'true' THEN
      observed := CASE WHEN page.agent_locked THEN 'locked' WHEN page.slug IS NULL OR page.deleted_at IS NOT NULL THEN 'missing'
        WHEN page.rev <> report.rev THEN 'stale' ELSE report.state END;
    ELSIF NOT FOUND OR page.deleted_at IS NOT NULL OR page.rev <> report.rev
       OR page.review_status IS DISTINCT FROM 'checking'
       OR page.reviewed_at IS DISTINCT FROM (target->>'claimed_at')::timestamptz
       OR page.due_change_id IS DISTINCT FROM (target->>'due_change_id')::bigint
       OR page.agent_locked OR report.state IN ('locked','stale','missing') THEN
      observed := CASE WHEN page.agent_locked THEN 'locked' ELSE 'stale' END;
    ELSIF lab_maintenance_active() THEN
      observed := 'deferred';
    ELSIF run.native_trace->>'shadow' = 'true' OR report.state = 'error' THEN
      observed := report.state;
    ELSE
      verdict := CASE report.state WHEN 'proposed' THEN 'updated' WHEN 'ok' THEN 'ok' ELSE 'flagged' END;
      result := lab_wiki_review(report.slug, verdict, report.report->>'note', report.report->>'proposed_body', report.rev, e::text);
      observed := coalesce(result->>'status', 'error');
    END IF;
    IF run.native_trace->>'manual' = 'true' OR run.native_trace->>'shadow' = 'true'
       OR observed NOT IN ('ok', 'updated', 'flagged') THEN
      INSERT INTO lab_wiki_review_attempt (slug, exec_id, at, status)
      VALUES (report.slug, e, t,
        CASE WHEN run.native_trace->>'manual' = 'true' OR run.native_trace->>'shadow' = 'true'
          THEN 'preview' ELSE observed END)
      ON CONFLICT DO NOTHING;
    END IF;
    -- The writer clears an applied claim. Release only this page if the claim is still owned.
    PERFORM lab_wiki_native_release(jsonb_build_array(target));
    result := jsonb_build_object('slug',report.slug,'rev',report.rev,'report_id',report.id,'status',observed,'note',report.report->>'note');
    stamp := (run.path->-1->>'t')::bigint;
    model := jsonb_build_object('node','Review page','t',stamp,'target',report.slug,
      'model',report.report #>> '{model,id}','finish',report.report #>> '{model,finish}',
      'ms',report.report #> '{model,ms}','in',report.report #> '{model,tokens_in}','out',report.report #> '{model,tokens_out}');
    UPDATE lab_activity SET native_trace = jsonb_set(native_trace,'{results}',native_trace->'results' || result)
      || jsonb_build_object('model',jsonb_build_object('state',observed,'page',report.slug)),
      path = lab_native_terminal_path(path, CASE WHEN report.state = 'error' THEN 'error' ELSE 'success' END, t)
        || jsonb_build_array(jsonb_build_object('n','Record verdict','type','postgres','t',tms,'s',
          CASE WHEN observed = 'error' THEN 'error' ELSE 'success' END,'target',report.slug)),
      models = coalesce(models,'[]') || CASE WHEN report.report ? 'model' THEN jsonb_build_array(model) ELSE '[]' END,
      llm_calls = llm_calls + (coalesce(report.report ? 'model',false))::int,
      model_ms = model_ms + coalesce((report.report->'model'->>'ms')::bigint,0),
      tokens_in = tokens_in + coalesce((report.report #>> '{model,tokens_in}')::int,0),
      tokens_out = tokens_out + coalesce((report.report #>> '{model,tokens_out}')::int,0)
      WHERE slug = 'wiki' AND exec_id = e;
    UPDATE lab_native_schedule SET lease_until = t + interval '7 minutes' WHERE slug = 'wiki';
    UPDATE lab_agent SET last_sync = t WHERE slug = 'wiki';
    RETURN result || '{"ok":true}';
  END IF;

  IF act NOT IN ('native_wiki_finish','native_cancel') THEN
    RETURN jsonb_build_object('ok',false,'error','Unsupported native Wiki action');
  END IF;
  PERFORM lab_wiki_native_release(run.native_trace->'targets');
  UPDATE lab_wiki_shadow SET state = 'canceled', finished_at = t WHERE native_run_id = e AND state = 'reviewing';
  n := jsonb_array_length(run.native_trace->'results');
  terminal := CASE WHEN act = 'native_cancel' THEN 'canceled'
    WHEN a ? 'error' OR n <> jsonb_array_length(run.native_trace->'targets')
      OR run.native_trace->'results' @> '[{"status":"error"}]' THEN 'error' ELSE 'success' END;
  IF terminal <> 'success' THEN
    PERFORM lab_wiki_record_unfinished(run, CASE WHEN terminal = 'canceled' THEN 'canceled' ELSE 'unfinished' END, t);
  END IF;
  reason := CASE terminal WHEN 'canceled' THEN 'Canceled by an operator'
    WHEN 'error' THEN lab_left(coalesce(a->>'error','One or more Wiki reviews did not finish'),300) END;
  UPDATE lab_activity SET status = terminal, stopped_at = t,
    output = CASE WHEN terminal = 'success' THEN format('%s Wiki page(s) reviewed.',n) END,
    path = lab_native_terminal_path(path, terminal, t),
    native_trace = lab_native_terminal_trace(native_trace, terminal, reason),
    error = CASE WHEN terminal = 'error' THEN reason END WHERE slug = 'wiki' AND exec_id = e;
  PERFORM lab_native_release('wiki', t, job.next_at);
  RETURN jsonb_build_object('ok',true,'status',terminal,'results',run.native_trace->'results');
END $$;
