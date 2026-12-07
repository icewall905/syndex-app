-- Syndex overseer: errors in Syndex itself (browser, hub server, hub workflows) -> one investigation per
-- distinct error, with a fix plan Robin approves on the phone. Idempotent. Apply after lab_agent.sql.

-- The lab_overseer table lives in lab_agent.sql: the incident view (incidents.sql) reads it and is applied first.
ALTER TABLE lab_overseer ADD COLUMN IF NOT EXISTS started_at timestamptz;
ALTER TABLE lab_overseer ADD COLUMN IF NOT EXISTS native_approval_id int;
ALTER TABLE lab_overseer ADD COLUMN IF NOT EXISTS native_retry_from bigint;
ALTER TABLE lab_native_schedule ADD COLUMN IF NOT EXISTS next_patrol_at timestamptz;
CREATE INDEX IF NOT EXISTS lab_overseer_queue ON lab_overseer (id) WHERE status = 'queued';
CREATE UNIQUE INDEX IF NOT EXISTS lab_overseer_native_approval ON lab_overseer(native_approval_id)
  WHERE native_approval_id IS NOT NULL;

-- runs that never reported back (approval waits can take up to the approval timeout)
CREATE OR REPLACE FUNCTION lab_overseer_sweep() RETURNS void LANGUAGE sql AS $$
  UPDATE lab_overseer SET status = 'failed', finished_at = now(), report = jsonb_build_object('summary', 'never finished (timed out after 3 h)')
  WHERE status = 'running' AND coalesce(started_at, first_at) < now() - interval '3 hours';
  UPDATE lab_overseer SET status = 'skipped', finished_at = now(), why = 'investigation queue expired'
  WHERE status = 'queued' AND last_at < now() - interval '6 hours';
$$;

-- same error = same source + message with numbers, ids and hex collapsed
CREATE OR REPLACE FUNCTION lab_overseer_fp(src text, msg text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT md5(src || '|' || regexp_replace(regexp_replace(lower(lab_left(coalesce(msg, ''), 300)),
         '[0-9a-f]{8,}', 'H', 'g'), '[0-9]+', 'N', 'g'));
$$;

CREATE OR REPLACE FUNCTION lab_overseer_error_case(r lab_overseer) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('start', true, 'id', r.id, 'event', to_jsonb(r),
    'recent', (SELECT coalesce(jsonb_agg(jsonb_build_object('title', title, 'source', source, 'hits', hits, 'status', status, 'at', last_at,
                 'summary', report->>'summary') ORDER BY id DESC), '[]') FROM (
                 SELECT * FROM lab_overseer WHERE id <> r.id ORDER BY id DESC LIMIT 8) x));
$$;

CREATE OR REPLACE FUNCTION lab_overseer_error_cap() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT count(*) >= 12 FROM lab_overseer WHERE status IN ('running', 'done', 'failed', 'canceled')
    AND source <> 'cmdb' AND coalesce(started_at, first_at) > now() - interval '24 hours';
$$;

-- A NULL execution ID queues the report. An execution ID retains the legacy webhook's immediate claim.
-- p = {source, title, detail}
CREATE OR REPLACE FUNCTION lab_overseer_report(tok text, p jsonb, exec text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE fp text; t text; r lab_overseer; why text; maintenance boolean; src text := coalesce(p->>'source', 'browser');
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('start', false, 'error', 'unauthorized'); END IF;
  IF jsonb_typeof(p) IS DISTINCT FROM 'object' OR src NOT IN ('browser', 'server', 'n8n') THEN
    RETURN jsonb_build_object('start', false, 'error', 'invalid Overseer event');
  END IF;
  t := lab_left(coalesce(nullif(trim(p->>'title'), ''), 'unknown error'), 300);
  fp := lab_overseer_fp(src, t ||
    CASE WHEN src = 'browser'
         THEN ' | ' || split_part(split_part(coalesce(p #>> '{detail,page}', ''), '#', 1), '?', 1)
                  || ' | ' || left(coalesce(p #>> '{detail,view}', ''), 60)
         ELSE '' END);
  -- Browser noise that is never a Syndex fault: layout notices and a page losing its connection (the report itself
  -- arrived through the hub, so the hub was reachable). Counted, not investigated. Extra regex: overseer.ignore_regex.
  PERFORM pg_advisory_xact_lock(hashtext('lab-overseer'));
  IF EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'overseer') THEN exec := NULL; END IF;
  IF src = 'browser' AND (t ~* '(ResizeObserver loop|^(TypeError: )?(Failed to fetch|Load failed|NetworkError when attempting to fetch)|AbortError|operation was aborted|^Script error\.?$)'
     OR (nullif(lab_setting('overseer.ignore_regex'), '') IS NOT NULL AND t ~* lab_setting('overseer.ignore_regex'))) THEN
    UPDATE lab_overseer SET hits = hits + 1, last_at = now() WHERE id = (
      SELECT id FROM lab_overseer WHERE fingerprint = fp AND status = 'skipped' ORDER BY id DESC LIMIT 1);
    IF NOT FOUND THEN
      INSERT INTO lab_overseer (fingerprint, source, title, detail, status, why, finished_at)
      VALUES (fp, 'browser', t, coalesce(p->'detail', '{}'), 'skipped', 'browser noise (ignored)', now());
    END IF;
    RETURN jsonb_build_object('start', false, 'why', 'browser noise (ignored)');
  END IF;
  PERFORM lab_overseer_sweep();
  maintenance := lab_maintenance_active();
  SELECT * INTO r FROM lab_overseer WHERE fingerprint = fp
    AND (maintenance OR lab_overseer.why IS DISTINCT FROM 'maintenance window')
    AND lab_overseer.why IS DISTINCT FROM 'investigation queue expired'
    AND (status IN ('queued', 'running') OR coalesce(finished_at, last_at) > now() - interval '6 hours') ORDER BY id DESC LIMIT 1;
  IF FOUND THEN
    UPDATE lab_overseer SET hits = hits + 1, last_at = now() WHERE id = r.id;
    RETURN jsonb_build_object('start', false, 'id', r.id, 'why', 'seen');
  END IF;
  why := CASE WHEN maintenance THEN 'maintenance window'
              WHEN exec IS NULL THEN NULL
              WHEN EXISTS (SELECT 1 FROM lab_overseer WHERE status = 'running') THEN 'another investigation is running'
              WHEN lab_overseer_error_cap() THEN 'daily cap (12) reached'
         END;
  INSERT INTO lab_overseer (fingerprint, source, title, detail, status, why, exec_id, finished_at, started_at)
    VALUES (fp, src, t, coalesce(p->'detail', '{}'),
            CASE WHEN why IS NOT NULL THEN 'skipped' WHEN exec IS NULL THEN 'queued' ELSE 'running' END, why,
            CASE WHEN why IS NULL THEN nullif(exec, '')::bigint END, CASE WHEN why IS NOT NULL THEN now() END,
            CASE WHEN why IS NULL AND exec IS NOT NULL THEN now() END)
    RETURNING * INTO r;
  IF r.status = 'running' THEN RETURN lab_overseer_error_case(r); END IF;
  RETURN jsonb_build_object('start', false, 'id', r.id, 'queued', r.status = 'queued', 'why', why);
END $$;

-- This uses Inbox approval as the authorization to apply precisely the recorded CMDB changes.
-- It never sends a shell command or hands the approval to the n8n late-plan runner.
CREATE OR REPLACE FUNCTION lab_overseer_decide(cid int, decision text, note text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE c kuma_command; o lab_overseer; plan jsonb; item jsonb; expected jsonb; actual jsonb;
        ops jsonb := '[]'; outcome text; outcome_detail text;
BEGIN
  SELECT * INTO o FROM lab_overseer WHERE native_approval_id = cid FOR UPDATE;
  SELECT * INTO c FROM kuma_command WHERE id = cid AND class = 'cmdb_change' AND agent = 'overseer' FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF decision NOT IN ('approve', 'deny') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported CMDB decision');
  END IF;
  IF c.status <> 'pending' OR o.id IS NULL OR o.exec_id IS DISTINCT FROM c.exec_id
     OR o.report->>'cmdb_review' IS DISTINCT FROM 'pending'
     OR o.report ? 'operator_close' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'This CMDB review is no longer pending');
  END IF;
  IF decision = 'deny' THEN
    UPDATE kuma_command SET status = 'denied', decided_at = now(), note = lab_left(lab_overseer_decide.note, 1000) WHERE id = cid;
    UPDATE lab_overseer SET report = report || '{"cmdb_review":"denied"}'::jsonb WHERE id = o.id;
    RETURN jsonb_build_object('ok', true, 'changed', 1);
  END IF;
  IF lab_maintenance_active() THEN
    RETURN jsonb_build_object('ok', false, 'error', 'CMDB changes are paused during maintenance');
  END IF;
  SELECT native_trace->'cmdb_plan' INTO plan FROM lab_activity
    WHERE slug = 'overseer' AND exec_id = o.exec_id AND runtime = 'native';
  IF jsonb_typeof(plan) IS DISTINCT FROM 'array' OR jsonb_array_length(plan) NOT BETWEEN 1 AND 3 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'This CMDB review has no valid change set');
  END IF;
  BEGIN
    IF lab_cmdb_is_parked(o.detail->>'subject') OR EXISTS (
      SELECT FROM lab_cmdb_retired WHERE entity = o.detail->>'subject') THEN
      RAISE EXCEPTION 'PLAN_STALE: CI is parked or retired';
    END IF;
    FOR item IN SELECT * FROM jsonb_array_elements(plan) ORDER BY value->>'label' LOOP
      expected := item->'expected';
      IF expected ? 'rel_id' THEN
        SELECT to_jsonb(r) - ARRAY['first_seen','last_seen'] INTO actual FROM lab_cmdb_relation r
          WHERE rel_id = (expected->>'rel_id')::bigint FOR UPDATE;
      ELSE
        SELECT to_jsonb(g) - 'at' INTO actual FROM lab_cmdb_relation_gap g
          WHERE gap_id = (expected->>'gap_id')::bigint FOR UPDATE;
      END IF;
      IF actual IS DISTINCT FROM expected THEN RAISE EXCEPTION 'PLAN_STALE: the CMDB item changed'; END IF;
      ops := ops || jsonb_build_array(item->'operation' || jsonb_build_object('notes', item->>'reason'));
    END LOOP;
    outcome_detail := lab_overseer_cmdb_apply(ops);
    outcome := 'applied';
  EXCEPTION WHEN raise_exception THEN
    outcome := CASE WHEN SQLERRM LIKE 'PLAN_STALE:%' THEN 'stale' ELSE 'failed' END;
    outcome_detail := lab_left(SQLERRM, 1200);
  END;
  UPDATE kuma_command SET status = 'approved', decided_at = now(), claimed_at = now(),
    note = lab_left(concat_ws(E'\n', nullif(lab_overseer_decide.note, ''), outcome_detail), 1000) WHERE id = cid;
  UPDATE lab_overseer SET report = report || jsonb_build_object('cmdb_review', outcome, 'cmdb_result', outcome_detail,
    'fix_status', CASE WHEN outcome = 'applied' AND NOT ops @> '[{"action":"cmdb_discover_gap"}]'
      THEN 'fixed' ELSE 'needs_human' END) WHERE id = o.id;
  UPDATE lab_activity SET native_trace = native_trace || jsonb_build_object('cmdb_review', outcome, 'cmdb_result', outcome_detail)
    WHERE slug = 'overseer' AND exec_id = o.exec_id;
  RETURN jsonb_build_object('ok', outcome = 'applied', 'changed', 1, 'status', outcome,
    'error', CASE WHEN outcome <> 'applied' THEN outcome_detail END);
END $$;

CREATE OR REPLACE FUNCTION lab_overseer_error_next(exec bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r lab_overseer;
BEGIN
  IF exec IS NULL OR exec <= 0 THEN RETURN jsonb_build_object('start', false, 'error', 'invalid execution'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-overseer'));
  IF exec < 8000000000000000 AND EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'overseer') THEN
    RETURN jsonb_build_object('start', false);
  END IF;
  PERFORM lab_overseer_sweep();
  IF lab_maintenance_active()
     OR EXISTS (SELECT FROM lab_overseer WHERE status = 'running') THEN
    RETURN jsonb_build_object('start', false);
  END IF;
  SELECT * INTO r FROM lab_overseer WHERE status = 'queued'
    AND (native_retry_from IS NOT NULL OR NOT lab_overseer_error_cap())
    ORDER BY (native_retry_from IS NOT NULL) DESC, id LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('start', false); END IF;
  UPDATE lab_overseer SET status = 'running', exec_id = exec, started_at = now()
  WHERE id = r.id RETURNING * INTO r;
  RETURN lab_overseer_error_case(r);
END $$;

CREATE OR REPLACE FUNCTION lab_overseer_done(oid int, rep jsonb, failed boolean) RETURNS jsonb LANGUAGE sql AS $$
  UPDATE lab_overseer SET status = CASE WHEN failed THEN 'failed' ELSE 'done' END, report = rep, finished_at = now()
  WHERE id = oid RETURNING jsonb_build_object('ok', true, 'id', id, 'status', status);
$$;

-- Agents page: recent overseer events
CREATE OR REPLACE FUNCTION lab_overseer_view() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'events', coalesce((SELECT jsonb_agg(jsonb_build_object('id', id, 'source', source, 'title', title, 'hits', hits,
        'first_at', first_at, 'last_at', last_at, 'status', status, 'why', why, 'exec_id', exec_id, 'replay', lab_replay_ok('overseer', exec_id::text),
        'fix_status', report->>'fix_status', 'summary', report->>'summary', 'detail', detail) ORDER BY id DESC)
      FROM (SELECT * FROM lab_overseer ORDER BY id DESC LIMIT 40) x), '[]'),
    'counts', (SELECT jsonb_build_object('errors_24h', coalesce(sum(hits) FILTER (WHERE source <> 'cmdb' AND last_at > now() - interval '24 hours'), 0),
        'cmdb_7d', count(*) FILTER (WHERE source = 'cmdb' AND first_at > now() - interval '7 days'),
        'investigated_7d', count(*) FILTER (WHERE status IN ('running', 'done', 'failed', 'canceled') AND first_at > now() - interval '7 days'),
        'fixed_7d', count(*) FILTER (WHERE report->>'fix_status' = 'fixed' AND first_at > now() - interval '7 days'))
      FROM lab_overseer));
$$;

INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('overseer', 'pending:overseer', 'Syndex overseer', 'generic', 'Watches Syndex itself: investigates dashboard, API and hub-workflow errors and proposes one fix plan', '--s5', 'hub', true, 50)
ON CONFLICT (slug) DO NOTHING;


-- ================================================================ CMDB patrol
-- The overseer's main job: keep the CMDB's connections right. Every 2 h it takes ONE configuration item
-- with open gaps or unverified relations, checks it on the hosts, and proposes one change set that
-- Robin approves on the phone. The change set is applied with lab_cmdb_operation (actor 'overseer'),
-- so it lands in the same relation history as UI edits.

-- next case: the heaviest CI not handled in the last 7 days. Returns the same shape as lab_overseer_report.
CREATE OR REPLACE FUNCTION lab_overseer_cmdb_next(exec text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE subj text; w int; r lab_overseer; gaps jsonb; rels jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-overseer'));
  IF EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'overseer')
      AND coalesce(nullif(exec, '')::bigint, 0) < 8000000000000000 THEN
    RETURN jsonb_build_object('start', false, 'why', 'Overseer runs in Syndex');
  END IF;
  PERFORM lab_overseer_sweep();
  IF lab_maintenance_active() THEN RETURN jsonb_build_object('start', false, 'why', 'maintenance window'); END IF;
  IF EXISTS (SELECT 1 FROM lab_overseer WHERE status = 'running') THEN RETURN jsonb_build_object('start', false, 'why', 'another investigation is running'); END IF;
  IF coalesce(lab_setting('overseer.cmdb_patrol'), 'true') = 'false' THEN   -- Settings page (sql/scout.sql)
    RETURN jsonb_build_object('start', false, 'why', 'CMDB patrol is off in Settings');
  END IF;
  IF (SELECT count(*) FROM lab_overseer WHERE source = 'cmdb' AND first_at > now() - interval '24 hours')
     >= coalesce(lab_setting('overseer.daily_cap')::int, 12) THEN
    RETURN jsonb_build_object('start', false, 'why', 'daily CMDB cap reached');
  END IF;
  SELECT c.subject, sum(c.w) INTO subj, w FROM (
      -- a stopped guest has no running NIC to match: its identity gap waits until it runs again (topology_refresh.py)
      SELECT subject, weight + 1 AS w FROM lab_cmdb_relation_gap WHERE status = 'open' AND evidence->>'status' IS DISTINCT FROM 'stopped'
      UNION ALL
      SELECT child, CASE WHEN state = 'proposed' THEN 3 ELSE 2 END FROM lab_cmdb_relation
       WHERE state = 'proposed' OR (state = 'current' AND confidence <> 'verified')) c
   WHERE NOT EXISTS (SELECT 1 FROM lab_overseer o WHERE o.fingerprint = 'cmdb:' || c.subject AND o.first_at > now() - interval '7 days')
     -- retired or deliberately ignored CIs are not patrolled
     AND NOT EXISTS (SELECT 1 FROM lab_cmdb_retired x WHERE x.entity = c.subject)
     AND NOT EXISTS (SELECT 1 FROM lab_cmdb_health_ignore x WHERE x.entity = c.subject AND (x.until IS NULL OR x.until > now()))
     AND NOT lab_cmdb_is_parked(c.subject)   -- switched off on purpose (sql/lab_agent.sql)
   GROUP BY c.subject ORDER BY 2 DESC, 1 LIMIT 1;
  IF subj IS NULL THEN RETURN jsonb_build_object('start', false, 'why', 'nothing left to check this week'); END IF;
  gaps := coalesce((SELECT jsonb_agg(jsonb_build_object('gap_id', gap_id, 'kind', kind, 'reason', reason, 'needed', needed, 'evidence', evidence, 'source', source, 'since', at))
            FROM lab_cmdb_relation_gap WHERE subject = subj AND status = 'open'), '[]');
  rels := coalesce((SELECT jsonb_agg(jsonb_build_object('child', child, 'parent', parent, 'kind', kind, 'state', state, 'confidence', confidence,
                      'source', source, 'evidence', evidence, 'last_seen', last_seen, 'parent_node', lab_cmdb_node(parent)))
            FROM lab_cmdb_relation WHERE child = subj AND (state = 'proposed' OR (state = 'current' AND confidence <> 'verified'))), '[]');
  INSERT INTO lab_overseer (fingerprint, source, title, detail, status, exec_id)
    VALUES ('cmdb:' || subj, 'cmdb', lab_left(format('CMDB %s: %s open gap(s), %s unverified link(s)', coalesce(lab_cmdb_node(subj)->>'name', subj),
              jsonb_array_length(gaps), jsonb_array_length(rels)), 300),
            jsonb_build_object('subject', subj, 'node', lab_cmdb_node(subj), 'gaps', gaps, 'relations', rels),
            'running', nullif(exec, '')::bigint)
    RETURNING * INTO r;
  RETURN jsonb_build_object('start', true, 'id', r.id, 'event', to_jsonb(r),
    'recent', (SELECT coalesce(jsonb_agg(jsonb_build_object('title', title, 'status', status, 'fix', report->>'fix_status', 'summary', lab_left(report->>'summary', 300)) ORDER BY id DESC), '[]')
               FROM (SELECT * FROM lab_overseer WHERE source = 'cmdb' AND id <> r.id ORDER BY id DESC LIMIT 5) x));
END $$;

-- read-only tool for the agent: a CI key (server:192.0.2.7, guest:192.0.2.12:538, service:...) gives its record,
-- anything else is a search over names, addresses, aliases and VM IDs
CREATE OR REPLACE FUNCTION lab_overseer_cmdb_lookup(q text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE k text := trim(coalesce(q, '')); c jsonb;
BEGIN
  IF k ~ '^(server|guest|service|datastore|network|site|cluster|domain):\S+$' AND lab_cmdb_node(k) IS NOT NULL THEN
    c := lab_cmdb_ci(k);
    RETURN (c - 'depends' - 'incidents' - 'jobs') || jsonb_build_object(
      'history', (SELECT coalesce(jsonb_agg(x), '[]') FROM (SELECT x FROM jsonb_array_elements(c->'history') x LIMIT 12) t),
      'downstream', (SELECT coalesce(jsonb_agg(x), '[]') FROM (SELECT x FROM jsonb_array_elements(c->'downstream') x LIMIT 40) t));
  END IF;
  RETURN lab_cmdb_search(k);
END $$;

-- apply an approved change set in one transaction. Pre-checks every op (PLAN_STALE if the CMDB moved on),
-- applies them as actor 'overseer', verifies the result, prints PLAN_OK. Any failure rolls everything back.
CREATE OR REPLACE FUNCTION lab_overseer_cmdb_apply(ops jsonb) RETURNS text LANGUAGE plpgsql AS $$
DECLARE o jsonb; act text; res jsonb; out text := ''; n int := 0;
BEGIN
  IF jsonb_typeof(ops) <> 'array' OR jsonb_array_length(ops) = 0 OR jsonb_array_length(ops) > 12 THEN
    RAISE EXCEPTION 'change set must be 1-12 operations';
  END IF;
  FOR o IN SELECT * FROM jsonb_array_elements(ops) LOOP          -- pre-checks
    act := o->>'action';
    IF act IN ('cmdb_rel_review','cmdb_rel_edit','cmdb_rel_retire') AND NOT EXISTS (SELECT 1 FROM lab_cmdb_relation
         WHERE child = o->>'child' AND parent = o->>'parent' AND kind = o->>'kind' AND state IN ('current','proposed')) THEN
      RAISE EXCEPTION 'PLAN_STALE: % % -> % is no longer live', o->>'kind', o->>'child', o->>'parent';
    ELSIF act IN ('cmdb_gap_resolve','cmdb_gap_dismiss','cmdb_discover_gap') AND NOT EXISTS (SELECT 1 FROM lab_cmdb_relation_gap
         WHERE gap_id = (o->>'gap_id')::bigint AND status = 'open') THEN
      RAISE EXCEPTION 'PLAN_STALE: gap % is no longer open', o->>'gap_id';
    ELSIF act NOT IN ('cmdb_rel_add','cmdb_rel_review','cmdb_rel_edit','cmdb_rel_retire','cmdb_gap_resolve','cmdb_gap_dismiss','cmdb_discover_gap') THEN
      RAISE EXCEPTION 'operation % is not allowed', act;
    END IF;
  END LOOP;
  FOR o IN SELECT * FROM jsonb_array_elements(ops) LOOP          -- apply
    res := lab_cmdb_operation(o || jsonb_build_object('actor', 'overseer', 'source', coalesce(o->>'source', 'overseer')));
    IF coalesce(res->>'ok', 'false') <> 'true' THEN RAISE EXCEPTION '% failed: %', o->>'action', coalesce(res->>'error', res::text); END IF;
    n := n + 1; out := out || format(E'%s %s\n', o->>'action', coalesce(o->>'child', 'gap ' || (o->>'gap_id')));
  END LOOP;
  FOR o IN SELECT * FROM jsonb_array_elements(ops) LOOP          -- verify
    act := o->>'action';
    IF (act = 'cmdb_rel_add' OR (act = 'cmdb_rel_review' AND o->>'decision' = 'approve')) AND NOT EXISTS (SELECT 1 FROM lab_cmdb_relation
         WHERE child = o->>'child' AND parent = o->>'parent' AND kind = o->>'kind' AND state = 'current') THEN
      RAISE EXCEPTION 'verification failed: % % -> % is not current', o->>'kind', o->>'child', o->>'parent';
    ELSIF (act = 'cmdb_rel_retire' OR (act = 'cmdb_rel_review' AND o->>'decision' = 'reject')) AND EXISTS (SELECT 1 FROM lab_cmdb_relation
         WHERE child = o->>'child' AND parent = o->>'parent' AND kind = o->>'kind' AND state IN ('current','proposed')) THEN
      RAISE EXCEPTION 'verification failed: % % -> % is still live', o->>'kind', o->>'child', o->>'parent';
    ELSIF act IN ('cmdb_gap_resolve','cmdb_gap_dismiss') AND EXISTS (SELECT 1 FROM lab_cmdb_relation_gap WHERE gap_id = (o->>'gap_id')::bigint AND status = 'open') THEN
      RAISE EXCEPTION 'verification failed: gap % is still open', o->>'gap_id';
    END IF;
  END LOOP;
  RETURN out || format(E'%s change(s) applied as overseer\nPLAN_OK', n);
END $$;

UPDATE lab_agent SET description = 'CMDB steward: checks gaps and unverified connections on the hosts and proposes fixes; also investigates Syndex errors'
 WHERE slug = 'overseer';

-- Each option identifies an exact pending relation or open gap. The model selects options by index.
CREATE OR REPLACE FUNCTION lab_overseer_options(subject text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(option ORDER BY ordinal, id, label), '[]'::jsonb) FROM (
    SELECT 0 AS ordinal, r.rel_id AS id, d.label, jsonb_build_object(
      'label', d.label || ' ' || r.kind || ' ' || r.child || ' → ' || r.parent,
      'expected', to_jsonb(r) - ARRAY['first_seen','last_seen'],
      'operation', jsonb_build_object('action','cmdb_rel_review','decision',d.decision,
        'child',r.child,'parent',r.parent,'kind',r.kind)) AS option
    FROM (SELECT * FROM lab_cmdb_relation WHERE child = subject
          AND (state = 'proposed' OR state = 'current' AND confidence <> 'verified') ORDER BY rel_id LIMIT 8) r
    CROSS JOIN (VALUES ('Approve', 'approve'), ('Reject', 'reject')) d(label, decision)
    UNION ALL
    SELECT 1, g.gap_id, d.label, jsonb_build_object('label', d.label || ' gap ' || g.gap_id || ' (' || g.kind || ')',
      'expected', to_jsonb(g) - 'at', 'operation', jsonb_build_object('action', d.action, 'gap_id', g.gap_id))
    FROM (SELECT * FROM lab_cmdb_relation_gap WHERE lab_cmdb_relation_gap.subject = lab_overseer_options.subject
          AND status = 'open' ORDER BY weight DESC, gap_id LIMIT 8) g
    CROSS JOIN (VALUES ('Resolve', 'cmdb_gap_resolve'), ('Dismiss', 'cmdb_gap_dismiss'),
                       ('Re-discover', 'cmdb_discover_gap')) d(label, action)
  ) q;
$$;

CREATE OR REPLACE FUNCTION lab_overseer_native(act text, e bigint, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE job lab_native_schedule; t timestamptz; c jsonb; run lab_activity;
        case_id int; opts jsonb; plan jsonb; report jsonb; gate jsonb;
        recovery_message constant text := 'Worker lease expired. One automatic retry was queued.';
        state text; stamp numeric; schedule jsonb :=
          '[{"node":"CMDB patrol","label":"Every 2 hours","field":"hours","every":2}]';
BEGIN
  job := lab_native_lock('overseer');
  t := clock_timestamp();
  stamp := round(extract(epoch FROM t) * 1000);
  IF job.slug IS NULL THEN
    RETURN jsonb_build_object('ok', act = 'native_claim', 'claimed', false);
  END IF;
  IF act = 'native_claim' THEN
    IF NOT lab_native_due(job, t) THEN RETURN jsonb_build_object('ok', true, 'claimed', false); END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-overseer'));
    IF job.run_id IS NOT NULL THEN
      -- Finish/review and recovery take the same schedule lock. A retry gets a new
      -- execution ID, so a late model response from the old worker cannot publish.
      UPDATE lab_overseer SET status = 'queued', native_retry_from = job.run_id,
        exec_id = NULL, started_at = NULL
        WHERE exec_id = job.run_id AND status = 'running' AND native_retry_from IS NULL
          AND native_approval_id IS NULL AND last_at >= t - interval '6 hours';
      IF FOUND THEN
        UPDATE lab_activity SET status = 'canceled', stopped_at = t,
          path = lab_native_terminal_path(path, 'canceled', t),
          native_trace = lab_native_terminal_trace(native_trace, 'canceled', recovery_message)
          WHERE slug = 'overseer' AND exec_id = job.run_id AND status = 'running';
      ELSE
        PERFORM lab_native_expire('overseer', job.run_id, t);
        UPDATE lab_overseer SET status = 'failed', finished_at = t, report = '{"summary":"Native worker lease expired"}'
          WHERE exec_id = job.run_id AND status = 'running';
      END IF;
    END IF;
    e := nextval('lab_native_run_seq');
    c := lab_overseer_error_next(e);
    IF c->>'start' IS DISTINCT FROM 'true' AND coalesce(job.next_patrol_at, t) <= t
       AND NOT lab_maintenance_active() AND NOT EXISTS (SELECT FROM lab_overseer WHERE status = 'running') THEN
      c := lab_overseer_cmdb_next(e::text);
      UPDATE lab_native_schedule SET next_patrol_at = t + interval '2 hours' WHERE slug = 'overseer';
    END IF;
    IF c->>'start' IS DISTINCT FROM 'true' THEN
      UPDATE lab_native_schedule SET run_id = NULL, lease_until = NULL, next_at = t + interval '15 seconds'
        WHERE slug = 'overseer';
      PERFORM lab_native_publish('overseer', t, t + interval '15 seconds', schedules => schedule,
        reason => coalesce(c->>'why', 'No eligible case'));
      RETURN jsonb_build_object('ok', true, 'claimed', false);
    END IF;
    opts := CASE WHEN c #>> '{event,source}' = 'cmdb'
      THEN lab_overseer_options(c #>> '{event,detail,subject}') ELSE '[]'::jsonb END;
    PERFORM lab_native_start('overseer', e, t, job.next_at, interval '3 minutes', c #>> '{event,title}',
      jsonb_build_array(jsonb_build_object('n','Claim case','type','postgres','t',stamp,'s','success')),
      jsonb_build_object('case', c->'id', 'options', opts)
        || jsonb_strip_nulls(jsonb_build_object('previous_run_id', c #>> '{event,native_retry_from}')), schedule);
    RETURN c || jsonb_build_object('ok', true, 'claimed', true, 'id', e::text, 'options', opts);
  END IF;

  IF NOT lab_native_owns(job, e, t) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Native run is no longer active');
  END IF;
  SELECT * INTO STRICT run FROM lab_activity WHERE slug = 'overseer' AND exec_id = e;
  case_id := (run.native_trace->>'case')::int;
  IF act = 'native_model_start' AND jsonb_array_length(run.path) = 1 THEN
    UPDATE lab_activity SET native_trace = native_trace || jsonb_build_object('model', a->'model'),
      path = path || jsonb_build_array(jsonb_build_object('n','Investigate','type','lmChatOpenAi','t',stamp,'s','running'))
      WHERE slug = 'overseer' AND exec_id = e;
    RETURN jsonb_build_object('ok', true);
  END IF;
  IF act NOT IN ('native_finish', 'native_cancel') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported Overseer action');
  END IF;
  state := CASE WHEN act = 'native_cancel' THEN 'canceled' WHEN a ? 'error' THEN 'error' ELSE 'success' END;
  report := CASE WHEN state = 'success' THEN a->'report'
    ELSE jsonb_build_object('summary', coalesce(a->>'error', 'Canceled by an operator')) END;
  IF state = 'success' AND (nullif(report->>'summary', '') IS NULL OR jsonb_array_length(run.path) <> 2) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'An investigation report is required');
  END IF;
  IF state = 'success' AND jsonb_typeof(a->'choices') = 'array'
     AND jsonb_array_length(a->'choices') BETWEEN 1 AND 3 THEN
    opts := run.native_trace->'options';
    SELECT jsonb_agg(option || jsonb_build_object('reason', lab_left(choice->>'reason', 400))) INTO plan
      FROM jsonb_array_elements(a->'choices') choice
      CROSS JOIN LATERAL (SELECT opts->(CASE WHEN choice->>'option' ~ '^[0-9]{1,2}$' THEN (choice->>'option')::int END) AS option) o
      WHERE option IS NOT NULL AND nullif(btrim(choice->>'reason'), '') IS NOT NULL;
    IF jsonb_array_length(plan) = jsonb_array_length(a->'choices')
       AND (SELECT count(DISTINCT option->'expected') FROM jsonb_array_elements(plan) option) = jsonb_array_length(plan) THEN
      gate := kuma_gate(jsonb_build_object('exec', e::text, 'agent', 'overseer', 'service', 'INC-O-' || case_id,
        'host', 'CMDB', 'class', 'cmdb_change', 'reason', E'Repair plan\nReview the proposed CMDB changes',
        'manual_only', true, 'command', E'PLAN_STALE: the review stops if the evidence changed.\n\n' ||
          (SELECT string_agg((option->>'label') || E'\n' ||
          (option->>'reason'), E'\n\n' ORDER BY n) FROM jsonb_array_elements(plan) WITH ORDINALITY p(option,n))));
      report := report || jsonb_build_object('fix_status','needs_human','cmdb_review',
        CASE WHEN gate->>'status' = 'pending' THEN 'pending' ELSE 'blocked' END);
      UPDATE lab_overseer SET native_approval_id = (gate->>'id')::int WHERE id = case_id;
    ELSE plan := NULL;
    END IF;
  END IF;
  IF state = 'canceled' THEN
    UPDATE lab_overseer SET status = 'canceled', finished_at = t,
      report = '{"summary":"Canceled by an operator"}' WHERE id = case_id;
  ELSE
    PERFORM lab_overseer_done(case_id, report, state <> 'success');
  END IF;
  UPDATE lab_activity SET status = state, stopped_at = t, error = a->>'error', error_node = a->>'stage',
    output = CASE WHEN state = 'success' THEN report->>'summary' END,
    agent_ran = jsonb_array_length(run.path) > 1, llm_calls = CASE WHEN a ? 'model' THEN 1 ELSE 0 END,
    model_ms = coalesce((a #>> '{model,ms}')::bigint, 0), tokens_in = coalesce((a #>> '{model,in}')::int,0),
    tokens_out = coalesce((a #>> '{model,out}')::int,0),
    models = CASE WHEN a ? 'model' THEN jsonb_build_array(a->'model' || jsonb_build_object('node','Investigate')) END,
    path = lab_native_terminal_path(run.path, state, t) || CASE WHEN state = 'success' THEN
      jsonb_build_array(jsonb_build_object('n','Store report','type','postgres','t',stamp,'s','success')) ELSE '[]' END,
    native_trace = lab_native_terminal_trace(run.native_trace, state,
      CASE WHEN state <> 'success' THEN report->>'summary' END)
      || jsonb_build_object('report', report, 'cmdb_plan', plan)
      WHERE slug = 'overseer' AND exec_id = e;
  PERFORM lab_native_release('overseer', t, t + interval '15 seconds');
  RETURN jsonb_build_object('ok', true, 'status', state);
END $$;
