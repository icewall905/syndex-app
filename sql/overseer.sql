-- Syndex overseer: errors in Syndex itself (browser, hub server, hub workflows) -> one investigation per
-- distinct error, with a fix plan Robin approves on the phone. Idempotent. Apply after lab_agent.sql.

-- The lab_overseer table lives in lab_agent.sql: the incident view (incidents.sql) reads it and is applied first.

-- runs that never reported back (approval waits can take up to the approval timeout)
CREATE OR REPLACE FUNCTION lab_overseer_sweep() RETURNS void LANGUAGE sql AS $$
  UPDATE lab_overseer SET status = 'failed', finished_at = now(), report = jsonb_build_object('summary', 'never finished (timed out after 3 h)')
  WHERE status = 'running' AND first_at < now() - interval '3 hours';
$$;

-- same error = same source + message with numbers, ids and hex collapsed
CREATE OR REPLACE FUNCTION lab_overseer_fp(src text, msg text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT md5(src || '|' || regexp_replace(regexp_replace(lower(lab_left(coalesce(msg, ''), 300)),
         '[0-9a-f]{8,}', 'H', 'g'), '[0-9]+', 'N', 'g'));
$$;

-- One report. Starts an investigation unless the same error is open or was handled in the last 6 h,
-- another investigation is running, or 12 already ran today. p = {source, title, detail}
CREATE OR REPLACE FUNCTION lab_overseer_report(tok text, p jsonb, exec text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE fp text; t text; r lab_overseer; why text; maintenance boolean;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('start', false, 'error', 'unauthorized'); END IF;
  t := lab_left(coalesce(nullif(trim(p->>'title'), ''), 'unknown error'), 300);
  fp := lab_overseer_fp(coalesce(p->>'source', 'browser'), t ||
    CASE WHEN coalesce(p->>'source', 'browser') = 'browser'
         THEN ' | ' || split_part(split_part(coalesce(p #>> '{detail,page}', ''), '#', 1), '?', 1)
                  || ' | ' || left(coalesce(p #>> '{detail,view}', ''), 60)
         ELSE '' END);
  -- Browser noise that is never a Syndex fault: layout notices and a page losing its connection (the report itself
  -- arrived through the hub, so the hub was reachable). Counted, not investigated. Extra regex: overseer.ignore_regex.
  IF coalesce(p->>'source', 'browser') = 'browser' AND (t ~* '(ResizeObserver loop|^(TypeError: )?(Failed to fetch|Load failed|NetworkError when attempting to fetch)|AbortError|operation was aborted|^Script error\.?$)'
     OR (nullif(lab_setting('overseer.ignore_regex'), '') IS NOT NULL AND t ~* lab_setting('overseer.ignore_regex'))) THEN
    UPDATE lab_overseer SET hits = hits + 1, last_at = now() WHERE id = (
      SELECT id FROM lab_overseer WHERE fingerprint = fp AND status = 'skipped' ORDER BY id DESC LIMIT 1);
    IF NOT FOUND THEN
      INSERT INTO lab_overseer (fingerprint, source, title, detail, status, why, finished_at)
      VALUES (fp, 'browser', t, coalesce(p->'detail', '{}'), 'skipped', 'browser noise (ignored)', now());
    END IF;
    RETURN jsonb_build_object('start', false, 'why', 'browser noise (ignored)');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-overseer'));
  PERFORM lab_overseer_sweep();
  maintenance := lab_maintenance_active();
  SELECT * INTO r FROM lab_overseer WHERE fingerprint = fp
    AND (maintenance OR lab_overseer.why IS DISTINCT FROM 'maintenance window')
    AND (status = 'running' OR coalesce(finished_at, last_at) > now() - interval '6 hours') ORDER BY id DESC LIMIT 1;
  IF FOUND THEN
    UPDATE lab_overseer SET hits = hits + 1, last_at = now() WHERE id = r.id;
    RETURN jsonb_build_object('start', false, 'id', r.id, 'why', 'seen');
  END IF;
  why := CASE WHEN maintenance THEN 'maintenance window'
              WHEN EXISTS (SELECT 1 FROM lab_overseer WHERE status = 'running') THEN 'another investigation is running'
              WHEN (SELECT count(*) FROM lab_overseer WHERE status <> 'skipped' AND source <> 'cmdb' AND first_at > now() - interval '24 hours') >= 12 THEN 'daily cap (12) reached'
         END;
  INSERT INTO lab_overseer (fingerprint, source, title, detail, status, why, exec_id, finished_at)
    VALUES (fp, coalesce(p->>'source', 'browser'), t, coalesce(p->'detail', '{}'),
            CASE WHEN why IS NULL THEN 'running' ELSE 'skipped' END, why,
            CASE WHEN why IS NULL THEN nullif(exec, '')::bigint END, CASE WHEN why IS NOT NULL THEN now() END)
    RETURNING * INTO r;
  RETURN jsonb_build_object('start', why IS NULL, 'id', r.id, 'why', why, 'event', to_jsonb(r),
    'recent', (SELECT coalesce(jsonb_agg(jsonb_build_object('title', title, 'source', source, 'hits', hits, 'status', status, 'at', last_at,
                 'summary', report->>'summary') ORDER BY id DESC), '[]') FROM (
                 SELECT * FROM lab_overseer WHERE id <> r.id ORDER BY id DESC LIMIT 8) x));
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
        'investigated_7d', count(*) FILTER (WHERE status <> 'skipped' AND first_at > now() - interval '7 days'),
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
