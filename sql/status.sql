-- Public status page (status.example.net, hub/static/status.html) and the Status agent that posts incidents to it.
-- Status can run in n8n or in the hub. Both use the same incident transitions and wording leases.
--
-- Components: one per published service (a example.net / example.edu name on the internal Traefik, from the route CIs and
-- their route checks; Sablier routes fall back to backend availability) plus a short Infrastructure list (lab_status_infra).
-- The hub refreshes the public snapshot from current monitoring state.
-- Incidents: open, top-level availability INC-H records that hit a component become status incidents (investigating -> identified when
-- its Dispatcher run finishes -> resolved when the INC-H resolves). lab_status_tick() moves them on and returns the ones
-- whose newest update still has template text; the agent writes the human wording back with lab_status_write().
-- Apply after sql/health.sql and sql/lab_agent.sql (tools/deploy.sh sql sql/status.sql).

CREATE TABLE IF NOT EXISTS lab_status_infra (entity text PRIMARY KEY, name text NOT NULL, sort int NOT NULL DEFAULT 100);
-- rows (which core systems a site lists) are site data: site/sql/

CREATE TABLE IF NOT EXISTS lab_status_incident (
  id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  health_incident bigint UNIQUE,                      -- the INC-H it follows
  title           text NOT NULL,
  impact          text NOT NULL DEFAULT 'minor',      -- minor | major
  state           text NOT NULL DEFAULT 'investigating',  -- investigating | identified | resolved
  components      text[] NOT NULL DEFAULT '{}',
  updates         jsonb NOT NULL DEFAULT '[]',        -- [{at, state, text, by}]
  started_at      timestamptz NOT NULL DEFAULT now(),
  resolved_at     timestamptz,
  dispatch_id     int,
  pending         text                                -- new | identified | resolved: newest update waits for the agent's words
);
-- one status incident can follow several INC-H that hit the same services (a host incident clears and its children
-- become separate incidents; a route and its backend alert in the same run ...)
ALTER TABLE lab_status_incident ADD COLUMN IF NOT EXISTS health_incidents bigint[] NOT NULL DEFAULT '{}';
UPDATE lab_status_incident SET health_incidents = ARRAY[health_incident] WHERE health_incidents = '{}' AND health_incident IS NOT NULL;

-- service label of a Traefik rule: Host(`jellyfin.example.net`) -> jellyfin
-- domains: syndex.toml site.domains, in order; a bare domain gets its label from status.apex_labels
CREATE OR REPLACE FUNCTION lab_status_label(rule text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT coalesce(
    (SELECT substring(rule FROM 'Host\(`([a-z0-9-]+)\.' || lab_site_re(d) || '`\)')
       FROM unnest(lab_site_list('site.domains')) WITH ORDINALITY t(d, i)
      WHERE rule ~ ('Host\(`[a-z0-9-]+\.' || lab_site_re(d) || '`\)') ORDER BY i LIMIT 1),
    (SELECT a.value FROM jsonb_each_text(coalesce(lab_site('status.apex_labels'), '{}')) a
      WHERE rule ~ ('Host\(`' || lab_site_re(a.key) || '`\)') ORDER BY a.key LIMIT 1))
$$;

-- How a service is written on the page: the site's own spelling (status.names), else each word capitalized, with
-- the usual abbreviations in capitals.
CREATE OR REPLACE FUNCTION lab_status_name(label text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT coalesce(lab_site('status.names')->>label,
    (SELECT string_agg(CASE WHEN w IN ('ai', 'api', 'dns', 'gpu', 'llm', 'mcp', 'stt', 'tts', 'vpn') THEN upper(w) ELSE initcap(w) END, ' ' ORDER BY i)
       FROM regexp_split_to_table(label, '-') WITH ORDINALITY u(w, i)))
$$;

-- 'Immich is', 'Immich and Photos are', 'Hub, Mail and 3 more are': the subject of a template update.
CREATE OR REPLACE FUNCTION lab_status_subject(comps text[]) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE cardinality(comps) WHEN 0 THEN 'This is' WHEN 1 THEN comps[1] || ' is' WHEN 2 THEN comps[1] || ' and ' || comps[2] || ' are'
    WHEN 3 THEN comps[1] || ', ' || comps[2] || ' and ' || comps[3] || ' are'
    ELSE comps[1] || ', ' || comps[2] || ' and ' || (cardinality(comps) - 2) || ' more are' END
$$;

CREATE OR REPLACE FUNCTION lab_status_rank(st text) RETURNS int LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE st WHEN 'down' THEN 3 WHEN 'degraded' THEN 2 WHEN 'up' THEN 1 WHEN 'asleep' THEN 1 WHEN 'ignored' THEN 1 ELSE 0 END
$$;

-- Diagnostic checks stay in the private CMDB/Inbox, even when they use HTTP to transport their result.
CREATE OR REPLACE FUNCTION lab_status_availability(kind text, check_name text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT kind IN ('http', 'tcp', 'dns', 'tls', 'container', 'systemd')
     AND check_name NOT IN ('resource-metrics', 'resource-thresholds')
$$;

-- A route's probe can keep failing while its backend is deliberately offline.
CREATE OR REPLACE VIEW lab_status_hidden_entities AS
  WITH hidden AS (
    SELECT entity FROM lab_health_suspended
    UNION
    SELECT entity FROM lab_cmdb_health_ignore WHERE until IS NULL OR until > now()
  )
  SELECT entity FROM hidden
  UNION
  SELECT r.child FROM lab_cmdb_relation r LEFT JOIN hidden h ON h.entity = r.parent
  WHERE r.kind = 'exposed_by' AND r.state = 'current' AND r.child LIKE 'group:route:%'
  GROUP BY r.child HAVING bool_and(h.entity IS NOT NULL);

-- Preserve the published column order on databases restored from older installations.
DO $$
DECLARE columns text;
BEGIN
  SELECT string_agg(format('i.%I', b.attname), ', ' ORDER BY v.attnum NULLS LAST, b.attnum) INTO columns
  FROM pg_attribute b LEFT JOIN pg_attribute v ON v.attname = b.attname AND NOT v.attisdropped
    AND v.attrelid = to_regclass('lab_status_visible_incidents')
  WHERE b.attrelid = 'lab_health_incident'::regclass AND b.attnum > 0 AND NOT b.attisdropped;
  EXECUTE format($view$CREATE OR REPLACE VIEW lab_status_visible_incidents AS
  SELECT %s FROM lab_health_incident i
  WHERE lab_status_availability(i.kind, i.check_name)
    AND coalesce(i.resolution, '') NOT IN ('ignored', 'monitoring suspended')
    AND NOT lab_health_muted(i.check_id)
    AND (i.snoozed_until IS NULL OR i.snoozed_until <= coalesce(i.resolved_at, now()))
    AND NOT EXISTS (SELECT 1 FROM lab_status_hidden_entities p WHERE p.entity = i.entity)$view$, columns);

  SELECT string_agg(format('i.%I', b.attname), ', ' ORDER BY v.attnum NULLS LAST, b.attnum) INTO columns
  FROM pg_attribute b LEFT JOIN pg_attribute v ON v.attname = b.attname AND NOT v.attisdropped
    AND v.attrelid = to_regclass('lab_status_open_incidents')
  WHERE b.attrelid = 'lab_status_visible_incidents'::regclass AND b.attnum > 0 AND NOT b.attisdropped;
  EXECUTE format($view$CREATE OR REPLACE VIEW lab_status_open_incidents AS
  SELECT %s
  FROM lab_status_visible_incidents i
  WHERE i.resolved_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM lab_status_visible_incidents p WHERE p.id = i.suppressed_by)$view$, columns);
END $$;

CREATE OR REPLACE FUNCTION lab_status_components()
RETURNS TABLE (grp text, ckey text, name text, host text, status text, since timestamptz, checks text[], entities text[], sort int)
LANGUAGE sql STABLE AS $$
  WITH hidden AS (SELECT entity FROM lab_status_hidden_entities),
  muted_checks AS (
    SELECT check_id FROM lab_health_incident WHERE resolved_at IS NULL AND snoozed_until > now()
    UNION
    SELECT id FROM lab_health_check WHERE lab_health_muted(id)
  ), availability AS (
    SELECT c.entity, array_agg(c.id) AS checks,
           max(lab_status_rank(s.status)) AS rank,
           min(s.since) FILTER (WHERE s.status IN ('down', 'degraded')) AS since
    FROM lab_health_check c LEFT JOIN lab_health_state s ON s.check_id = c.id
    WHERE c.enabled AND lab_status_availability(c.kind, c.name)
      AND NOT EXISTS (SELECT 1 FROM hidden p WHERE p.entity = c.entity)
      AND NOT EXISTS (SELECT 1 FROM muted_checks m WHERE m.check_id = c.id)
    GROUP BY c.entity
  ), r AS (
    SELECT x.child AS route, x.parent AS backend, lab_status_label(x.evidence->>'rule') AS label,
           substring(x.evidence->>'rule' FROM 'Host\(`([a-z0-9.-]+\.(?:'
             || (SELECT string_agg(lab_site_re(d), '|') FROM unnest(lab_site_list('site.domains')) d) || '))`\)') AS host
    FROM lab_cmdb_relation x
    WHERE x.kind = 'exposed_by' AND x.state = 'current' AND x.child LIKE 'group:route:' || lab_site_text('internal_traefik') || ':%'),
  rs AS (   -- a switched-off route check leaves the page; no route check (Sablier) -> backend availability
    SELECT r.label, r.host, r.route, r.backend,
           CASE WHEN c.id IS NOT NULL THEN ARRAY[c.id] ELSE coalesce(a.checks, '{}') END AS checks,
           CASE WHEN c.id IS NOT NULL THEN s.status
                ELSE (ARRAY['unknown', 'up', 'degraded', 'down'])[a.rank + 1] END AS st,
           CASE WHEN c.id IS NOT NULL THEN s.since ELSE a.since END AS st_since
    FROM r
    LEFT JOIN lab_health_check c ON c.entity = r.route AND c.name = 'route'
    LEFT JOIN lab_health_state s ON s.check_id = c.id
    LEFT JOIN availability a ON a.entity = r.backend
    WHERE r.label IS NOT NULL AND coalesce(c.enabled, true)
      AND NOT EXISTS (SELECT 1 FROM hidden p WHERE p.entity IN (r.route, r.backend))
      AND NOT EXISTS (SELECT 1 FROM muted_checks m WHERE m.check_id = c.id)),
  svc AS (
    SELECT 'Services'::text AS grp, label AS ckey, lab_status_name(label) AS name, min(host) AS host,
           (ARRAY['unknown', 'up', 'degraded', 'down'])[max(lab_status_rank(st)) + 1] AS status,
           min(st_since) FILTER (WHERE st IN ('down', 'degraded')) AS since,
           coalesce(array_agg(DISTINCT evidence.check_id) FILTER (WHERE evidence.check_id IS NOT NULL), '{}') AS checks,
           array_agg(DISTINCT route) || array_agg(DISTINCT backend) AS entities, 100 AS sort
    FROM rs LEFT JOIN LATERAL unnest(rs.checks) evidence(check_id) ON true GROUP BY label),
  inf AS (
    SELECT 'Infrastructure'::text, lower(regexp_replace(i.name, '[^A-Za-z0-9]+', '-', 'g')), i.name, NULL::text,
           (ARRAY['unknown', 'up', 'degraded', 'down'])[coalesce(a.rank, 0) + 1],
           a.since, coalesce(a.checks, '{}'),
           ARRAY[i.entity], i.sort
    FROM lab_status_infra i LEFT JOIN availability a ON a.entity = i.entity
    WHERE NOT EXISTS (SELECT 1 FROM hidden p WHERE p.entity = i.entity)
      AND (a.entity IS NOT NULL OR NOT EXISTS (
        SELECT 1 FROM lab_health_check c JOIN muted_checks m ON m.check_id = c.id
        WHERE c.entity = i.entity AND c.enabled AND lab_status_availability(c.kind, c.name))))
  SELECT * FROM svc WHERE status <> 'unknown'
  UNION ALL SELECT * FROM inf
$$;

-- daily availability (%) of a component's checks, last 30 days (asleep counts as available)
CREATE OR REPLACE FUNCTION lab_status_uptime(ids text[]) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object('d', d, 'pct', pct) ORDER BY d), '[]') FROM (
    SELECT (date_trunc('day', hour AT TIME ZONE 'Europe/Copenhagen'))::date AS d,
           round(100.0 * sum(up + degraded + asleep) / nullif(sum(n - error), 0), 2) AS pct
    FROM lab_health_hourly WHERE check_id = ANY(ids) AND hour > now() - interval '30 days' GROUP BY 1) x
$$;

-- components an INC-H takes down: its CI and what it carries, plus what runs on them (node -> guest -> service) when
-- that is itself down right now (one failing check on a host must not paint every service on it red)
CREATE OR REPLACE FUNCTION lab_status_affected(iid bigint) RETURNS text[] LANGUAGE sql STABLE AS $$
  WITH e1 AS (
    SELECT entity FROM lab_status_visible_incidents
    WHERE (id = iid OR (suppressed_by = iid AND resolved_at IS NULL))
      AND lab_status_availability(kind, check_name)
  ),
  e2 AS (SELECT entity FROM e1 UNION SELECT r.child FROM lab_cmdb_relation r JOIN e1 ON r.parent = e1.entity
          WHERE r.state = 'current' AND r.kind IN ('runs_on', 'hosted_on')),
  e3 AS (SELECT entity FROM e2 UNION SELECT r.child FROM lab_cmdb_relation r JOIN e2 ON r.parent = e2.entity
          WHERE r.state = 'current' AND r.kind IN ('runs_on', 'hosted_on'))
  SELECT coalesce(array_agg(DISTINCT c.name ORDER BY c.name), '{}')
  FROM lab_status_components() c
  WHERE c.entities && (SELECT array_agg(entity) FROM e1)
     OR (c.status IN ('down', 'degraded') AND c.entities && (SELECT array_agg(entity) FROM e3))
$$;

-- lab_status_affected for every open incident at once: lab_status_components() runs once, not once per incident
-- (about 1 s each, so a reboot with ~90 open incidents made every tick take minutes).
CREATE OR REPLACE FUNCTION lab_status_affected_open() RETURNS TABLE (iid bigint, comps text[]) LANGUAGE sql STABLE AS $$
  WITH c AS MATERIALIZED (SELECT name, status, entities FROM lab_status_components()),
  o AS (SELECT id FROM lab_status_open_incidents),
  e1 AS (
    SELECT o.id AS iid, h.entity FROM o JOIN lab_status_visible_incidents h
      ON (h.id = o.id OR (h.suppressed_by = o.id AND h.resolved_at IS NULL))
    WHERE lab_status_availability(h.kind, h.check_name)
  ),
  e2 AS (SELECT iid, entity FROM e1 UNION SELECT e1.iid, r.child FROM lab_cmdb_relation r JOIN e1 ON r.parent = e1.entity
          WHERE r.state = 'current' AND r.kind IN ('runs_on', 'hosted_on')),
  e3 AS (SELECT iid, entity FROM e2 UNION SELECT e2.iid, r.child FROM lab_cmdb_relation r JOIN e2 ON r.parent = e2.entity
          WHERE r.state = 'current' AND r.kind IN ('runs_on', 'hosted_on')),
  a1 AS (SELECT iid, array_agg(entity) AS ents FROM e1 GROUP BY iid),
  a3 AS (SELECT iid, array_agg(entity) AS ents FROM e3 GROUP BY iid)
  SELECT o.id, coalesce((SELECT array_agg(DISTINCT c.name ORDER BY c.name) FROM c
                         WHERE c.entities && a1.ents OR (c.status IN ('down', 'degraded') AND c.entities && a3.ents)), '{}')
  FROM o LEFT JOIN a1 ON a1.iid = o.id LEFT JOIN a3 ON a3.iid = o.id
$$;

-- Append a status update unless it would repeat the newest one (same phase, or the same words): a flapping check
-- must not post "working normally again" twice in a row. phase = what the agent should word (NULL = keep template).
CREATE OR REPLACE FUNCTION lab_status_post(sid bigint, st text, txt text, phase text) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE last jsonb;
BEGIN
  SELECT updates -> (jsonb_array_length(updates) - 1) INTO last FROM lab_status_incident WHERE id = sid;
  IF last IS NOT NULL AND (last->>'state' IS NOT DISTINCT FROM st OR last->>'text' IS NOT DISTINCT FROM txt) THEN
    RETURN false;
  END IF;
  UPDATE lab_status_incident SET updates = updates || jsonb_build_array(jsonb_build_object('at', now(), 'state', st,
    'by', 'status', 'text', txt)), pending = phase WHERE id = sid;
  RETURN true;
END $$;

-- The Status agent's clock (every 2 min): open / identify / resolve incidents, return what still needs wording.
-- Flapping: an INC-H that hits a component whose status incident resolved less than 30 min ago reopens that incident
-- (one "it came back" update, no new "is unavailable" post and no second cause). Still affected = any open public
-- INC-H of the incident, including one suppressed by an open parent (it is still down, only grouped under the parent).
-- lab_status_components() (about 1 s) runs once per tick, inside lab_status_affected_open().
ALTER TABLE lab_status_incident ADD COLUMN IF NOT EXISTS wording_lease_until timestamptz;
ALTER TABLE lab_status_incident ADD COLUMN IF NOT EXISTS wording_revision integer;
CREATE SEQUENCE IF NOT EXISTS lab_status_wording_claim_seq;
ALTER TABLE lab_status_incident ADD COLUMN IF NOT EXISTS wording_claim bigint;

CREATE OR REPLACE FUNCTION lab_status_tick(p_native boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE i record; si lab_status_incident; comps text[]; d lab_dispatch; infra boolean; n int; aff jsonb; live bigint[]; result jsonb;
        changes jsonb := '[]'::jsonb;
BEGIN
  -- A tick still running owns this round: queueing behind it would pile n8n executions up (a host reboot opens many
  -- incidents at once) until they fill every worker slot.
  IF NOT pg_try_advisory_xact_lock(hashtext('lab-status')) THEN
    RETURN jsonb_build_object('pending', '[]'::jsonb, 'busy', true);
  END IF;
  IF p_native IS DISTINCT FROM EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'status') THEN
    RETURN jsonb_build_object('pending', '[]'::jsonb, 'inactive', true);
  END IF;
  -- every open public INC-H, suppressed children included: what keeps a status incident open
  live := ARRAY(SELECT h.id FROM lab_health_incident h
                WHERE h.resolved_at IS NULL AND lab_status_availability(h.kind, h.check_name));
  -- top-level ones (lab_status_open_incidents) with the components they hit, computed once
  SELECT coalesce(jsonb_object_agg(a.iid::text, to_jsonb(a.comps)), '{}') INTO aff
    FROM lab_status_affected_open() a WHERE cardinality(a.comps) > 0;
  FOR i IN SELECT h.id, h.opened_at FROM lab_health_incident h
           WHERE h.id IN (SELECT k::bigint FROM jsonb_object_keys(aff) k) ORDER BY h.id LOOP
    comps := ARRAY(SELECT jsonb_array_elements_text(aff -> i.id::text));
    SELECT * INTO si FROM lab_status_incident WHERE i.id = ANY(health_incidents) ORDER BY id DESC LIMIT 1;
    IF NOT FOUND THEN   -- an open status incident on the same services takes it in
      SELECT * INTO si FROM lab_status_incident WHERE state <> 'resolved' AND components && comps ORDER BY id LIMIT 1;
    END IF;
    IF NOT FOUND THEN   -- ... or one on the same services that resolved a moment ago (flapping)
      SELECT * INTO si FROM lab_status_incident s
      WHERE s.state = 'resolved' AND s.resolved_at > now() - interval '30 minutes' AND s.components && comps
        AND EXISTS (SELECT 1 FROM lab_health_incident h WHERE h.id = ANY(s.health_incidents)
                    AND lab_status_availability(h.kind, h.check_name))
      ORDER BY s.resolved_at DESC LIMIT 1;
    END IF;
    IF NOT FOUND THEN
      infra := EXISTS (SELECT 1 FROM lab_status_infra WHERE name = ANY(comps));
      n := cardinality(comps);
      INSERT INTO lab_status_incident (health_incident, health_incidents, title, impact, components, started_at, updates, pending)
      VALUES (i.id, ARRAY[i.id],
              array_to_string(comps[1:3], ', ') || CASE WHEN n > 3 THEN ' and ' || (n - 3) || ' more' ELSE '' END
                || CASE WHEN n = 1 THEN ' is unavailable' ELSE ' are unavailable' END,
              CASE WHEN infra OR n >= 3 THEN 'major' ELSE 'minor' END, comps, i.opened_at,
              jsonb_build_array(jsonb_build_object('at', now(), 'state', 'investigating', 'by', 'status',
                'text', lab_status_subject(comps) || ' not answering. We are looking into it.')), 'new') RETURNING * INTO si;
      changes := changes || jsonb_build_array(jsonb_build_object('id', si.id, 'title', si.title, 'event', 'opened'));
      CONTINUE;
    END IF;
    UPDATE lab_status_incident SET components = (SELECT array_agg(DISTINCT x ORDER BY x) FROM unnest(components || comps) x),
      health_incidents = CASE WHEN i.id = ANY(health_incidents) THEN health_incidents ELSE health_incidents || i.id END
    WHERE id = si.id;
    IF si.state = 'resolved' THEN   -- it came back: reopen, keeping a cause that is already known
      UPDATE lab_status_incident SET resolved_at = NULL, pending = NULL,
        state = CASE WHEN dispatch_id IS NOT NULL THEN 'identified' ELSE 'investigating' END
      WHERE id = si.id RETURNING * INTO si;
      PERFORM lab_status_post(si.id, si.state, lab_status_subject(si.components) || ' unavailable again. We are looking into it.', NULL);
      changes := changes || jsonb_build_array(jsonb_build_object('id', si.id, 'title', si.title, 'event', 'reopened'));
    ELSIF si.state = 'investigating' THEN   -- its Dispatcher run finished: the cause is known
      SELECT * INTO d FROM lab_dispatch WHERE source_slug = 'health' AND ref IN (SELECT x::text FROM unnest(si.health_incidents || i.id) x)
        AND status = 'done' ORDER BY id DESC LIMIT 1;
      IF FOUND THEN
        UPDATE lab_status_incident SET state = 'identified', dispatch_id = d.id WHERE id = si.id;
        PERFORM lab_status_post(si.id, 'identified', 'We know why ' || lab_status_subject(si.components) || ' unavailable. A fix is being worked on.', 'identified');
        changes := changes || jsonb_build_array(jsonb_build_object('id', si.id, 'title', si.title, 'event', 'identified'));
      END IF;
    END IF;
  END LOOP;
  FOR si IN SELECT * FROM lab_status_incident s WHERE s.state <> 'resolved' AND NOT (s.health_incidents && live) LOOP
    UPDATE lab_status_incident SET state = 'resolved', resolved_at = now() WHERE id = si.id;
    PERFORM lab_status_post(si.id, 'resolved', lab_status_subject(si.components) || ' working normally again.',
      CASE WHEN EXISTS (SELECT 1 FROM lab_health_incident h WHERE h.id = ANY(si.health_incidents)
        AND lab_status_availability(h.kind, h.check_name)) THEN 'resolved' END);
    changes := changes || jsonb_build_array(jsonb_build_object('id', si.id, 'title', si.title, 'event', 'resolved'));
  END LOOP;
  IF lab_maintenance_active() THEN
    -- Keep the template updates and skip the model rewrite for them.
    UPDATE lab_status_incident SET pending = NULL WHERE pending IS NOT NULL;
    RETURN jsonb_build_object('pending', '[]'::jsonb, 'changes', changes, 'maintenance', true);
  END IF;
  UPDATE lab_status_incident s SET pending = NULL
  WHERE s.pending IS NOT NULL AND s.wording_revision = jsonb_array_length(s.updates)
    AND s.wording_lease_until <= clock_timestamp();
  WITH claimed AS (
    UPDATE lab_status_incident s SET wording_lease_until = clock_timestamp() + interval '30 seconds',
      wording_revision = jsonb_array_length(s.updates), wording_claim = nextval('lab_status_wording_claim_seq')
    WHERE s.pending IS NOT NULL AND (s.wording_revision IS DISTINCT FROM jsonb_array_length(s.updates))
      AND EXISTS (SELECT 1 FROM lab_status_visible_incidents v WHERE v.id = ANY(s.health_incidents))
    RETURNING s.*
  )
  SELECT jsonb_build_object('pending', coalesce((
    SELECT jsonb_agg(jsonb_build_object('id', s.id, 'phase', s.pending, 'claim', s.wording_claim::text, 'components', s.components, 'title', s.title,
      'impact', s.impact, 'started_at', s.started_at, 'resolved_at', s.resolved_at,
      'check', h.check_name, 'check_result', lab_left(h.last_detail, 300),
      'cause', (SELECT lab_left(coalesce(dd.report->>'root_cause', '') || ' ' || coalesce(dd.report->>'summary', ''), 1500)
                FROM lab_dispatch dd WHERE dd.id = s.dispatch_id),
      'previous_updates', (SELECT jsonb_agg(u->>'text') FROM jsonb_array_elements(s.updates) u)) ORDER BY s.id)
    FROM claimed s LEFT JOIN lab_health_incident h ON h.id = s.health_incident), '[]')) INTO result;
  RETURN result || jsonb_build_object('changes', changes);
END $$;

CREATE OR REPLACE FUNCTION lab_status_tick() RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_status_tick(false)
$$;

-- The agent's wording: [{id, claim, title?, text}]. Only the current lease can clear an item's pending update.
CREATE OR REPLACE FUNCTION lab_status_write(items jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE it jsonb; n int := 0; saved lab_status_incident; decisions jsonb := '[]'::jsonb;
BEGIN
  FOR it IN SELECT * FROM jsonb_array_elements(coalesce(items, '[]')) LOOP
    UPDATE lab_status_incident SET
      title = CASE WHEN pending = 'new' AND length(trim(coalesce(it->>'title', ''))) BETWEEN 4 AND 90 THEN trim(it->>'title') ELSE title END,
      updates = CASE WHEN length(trim(coalesce(it->>'text', ''))) >= 8
        THEN jsonb_set(updates, ARRAY[(jsonb_array_length(updates) - 1)::text],
                       updates->(jsonb_array_length(updates) - 1) || jsonb_build_object('text', lab_left(trim(it->>'text'), 600), 'by', 'agent'))
        ELSE updates END,
      pending = NULL
    WHERE id = (it->>'id')::bigint AND pending IS NOT NULL
      AND wording_claim::text = it->>'claim' AND wording_lease_until > clock_timestamp()
      AND wording_revision = jsonb_array_length(updates)
    RETURNING * INTO saved;
    IF FOUND THEN
      n := n + 1;
      decisions := decisions || jsonb_build_array(jsonb_build_object('id', saved.id, 'title', saved.title,
        'text', saved.updates->-1->>'text', 'result', CASE WHEN saved.updates->-1->>'by' = 'agent'
          THEN 'published' ELSE 'template' END, 'reason', it->>'reason'));
    ELSE
      decisions := decisions || jsonb_build_array(jsonb_build_object('id', it->'id', 'result', 'expired'));
    END IF;
  END LOOP;
  RETURN jsonb_build_object('ok', true, 'written', n, 'items', decisions);
END $$;

-- What the page shows. Names only: no addresses, hosts or check details.
CREATE OR REPLACE FUNCTION lab_status_view() RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH c AS (SELECT * FROM lab_status_components()),
  public_inc AS (
    SELECT s.* FROM lab_status_incident s
    WHERE EXISTS (SELECT 1 FROM lab_status_visible_incidents h WHERE h.id = ANY(s.health_incidents))
      -- A grouped incident's title and updates may name any of its sources.
      AND NOT EXISTS (
        SELECT 1 FROM lab_health_incident h
        WHERE h.id = ANY(s.health_incidents) AND lab_status_availability(h.kind, h.check_name)
          AND NOT EXISTS (SELECT 1 FROM lab_status_visible_incidents v WHERE v.id = h.id))
  ),
  inc AS (SELECT * FROM public_inc WHERE state <> 'resolved'
           UNION ALL (SELECT * FROM public_inc WHERE state = 'resolved' ORDER BY resolved_at DESC LIMIT 8))
  SELECT jsonb_build_object(
    'generated', now(),
    'overall', CASE WHEN EXISTS (SELECT 1 FROM c WHERE grp = 'Infrastructure' AND status = 'down')
                      OR (SELECT count(*) FROM c WHERE status = 'down') >= 3 THEN 'major'
                    WHEN EXISTS (SELECT 1 FROM c WHERE status IN ('down', 'degraded')) THEN 'partial' ELSE 'ok' END,
    'counts', jsonb_build_object('components', (SELECT count(*) FROM c), 'down', (SELECT count(*) FROM c WHERE status = 'down'),
                                 'degraded', (SELECT count(*) FROM c WHERE status = 'degraded')),
    'components', coalesce((SELECT jsonb_agg(jsonb_build_object('group', grp, 'key', ckey, 'name', name, 'host', host,
        'status', status, 'since', since, 'uptime', lab_status_uptime(checks))
      ORDER BY grp = 'Infrastructure' DESC, lab_status_rank(status) DESC, sort, name) FROM c), '[]'),
    'incidents', coalesce((SELECT jsonb_agg(jsonb_build_object('id', id, 'title', title, 'impact', impact, 'state', state,
        'components', components, 'started_at', started_at, 'resolved_at', resolved_at,
        'updates', (SELECT jsonb_agg(u - 'by' ORDER BY u->>'at' DESC) FROM jsonb_array_elements(updates) u))
      ORDER BY state = 'resolved', started_at DESC) FROM inc), '[]'))
$$;

-- the Status agent on the Agents page (it replaced the Uptime Kuma troubleshooter, whose row was set enabled = false
-- on 2026-11-28; its history stays on /kuma.html)
INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('status', 'pending:status', 'Status agent', 'generic', 'Posts serious problems to status.example.net: opens an incident when a service or core system goes down, says what the cause was once it is known, and closes it when it works again', '--s2', 'pulse', true, 20)
ON CONFLICT (slug) DO NOTHING;
