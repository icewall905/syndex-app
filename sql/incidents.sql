-- Incident index over the retained Kuma and Wazuh records.
-- Inventory keys use the spelling of the source monitor or address, lowercased.
CREATE TABLE IF NOT EXISTS lab_incident_monitor (
  monitor text PRIMARY KEY,
  host text NOT NULL,
  service text NOT NULL
);
CREATE TABLE IF NOT EXISTS lab_incident_host (
  alias text PRIMARY KEY,
  host text NOT NULL,
  server text NOT NULL,
  server_type text NOT NULL DEFAULT ''
);
-- Rows (the Kuma monitor map and host aliases) are site data: site/sql/, applied after the public files.

CREATE TABLE IF NOT EXISTS lab_cmdb_declared_host (
  name text NOT NULL,
  address text NOT NULL,
  groups text[] NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name, address)
);

CREATE TABLE IF NOT EXISTS lab_cmdb_guest (
  host text NOT NULL,
  node text NOT NULL,
  vmid int NOT NULL,
  kind text NOT NULL,
  name text NOT NULL,
  status text NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host, vmid)
);

CREATE TABLE IF NOT EXISTS lab_cmdb_probe (
  host text PRIMARY KEY,
  reached boolean NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS lab_cmdb_observed_service (
  host text NOT NULL,
  service text NOT NULL,
  kind text NOT NULL,
  state text NOT NULL,
  observed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host, service, kind)
);

ALTER TABLE lab_cmdb_observed_service ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Existing monitor mappings take precedence over older declared addresses.
CREATE OR REPLACE VIEW lab_cmdb_host_alias AS
SELECT alias, host, server, server_type
FROM lab_incident_host
UNION ALL
(SELECT DISTINCT ON (n.alias) n.alias, coalesce(h.host, d.address), coalesce(h.server, d.name),
       coalesce(nullif(h.server_type, ''), CASE WHEN 'proxmox' = ANY(d.groups) THEN 'pve' ELSE '' END)
FROM lab_cmdb_declared_host d
CROSS JOIN LATERAL (VALUES (d.name), (d.address)) n(alias)
LEFT JOIN lab_incident_host h ON h.alias = d.address
WHERE NOT EXISTS (SELECT FROM lab_incident_host existing WHERE existing.alias = n.alias)
  AND (n.alias = d.address OR NOT EXISTS (
    SELECT FROM lab_cmdb_declared_host ambiguous WHERE ambiguous.name = d.name AND ambiguous.address <> d.address
  ))
ORDER BY n.alias, d.name);

-- Incident status of an agent case (Overseer case, stand-alone dispatch) from its run status and the agent's fix_status.
CREATE OR REPLACE FUNCTION lab_case_status(run_status text, fix_status text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN run_status IN ('queued', 'running') THEN 'analyzing'
    WHEN run_status IN ('skipped', 'canceled') THEN 'not_investigated'
    WHEN run_status = 'failed' THEN 'agent_error'
    WHEN fix_status IN ('fixed', 'not_needed', 'resolved') THEN 'resolved'
    WHEN fix_status IN ('needs_human', 'failed') THEN 'needs_action'
    ELSE 'agent_report' END;
$$;

CREATE OR REPLACE VIEW lab_incidents AS
WITH sources AS (
  SELECT 'INC-K-' || k.exec_id AS ticket, 'kuma'::text AS source, k.exec_id AS source_id,
         k.received_at AS opened_at, k.updated_at AS updated_at,
         lab_kuma_alert_title(k) AS title,
         lab_left(coalesce(nullif(k.root_cause, ''), nullif(k.title, ''), k.alert_msg), 500) AS summary,
         CASE WHEN k.priority >= 8 THEN 'critical' WHEN k.priority >= 7 THEN 'high'
              WHEN k.priority >= 4 THEN 'medium' ELSE 'unrated' END AS severity,
         k.outcome AS status,
         coalesce(nullif(m.service, ''), lower(k.monitor)) AS service,
         coalesce(m.host, lower(substring(k.target FROM '^(?:[a-zA-Z]+://)?([^:/?#]+)'))) AS host_key,
         k.target,
         k.monitor AS monitor,
         NULL::timestamptz AS recheck_requested_at,
         NULL::timestamptz AS snoozed_until, NULL::timestamptz AS mitigation_applied_at
  FROM kuma_agent_run k
  LEFT JOIN lab_incident_monitor m ON m.monitor = lower(k.monitor)
  WHERE k.alert_status = 0

  UNION ALL

  SELECT 'INC-W-' || g.id, 'wazuh', g.id, g.first_seen,
         greatest(g.last_seen, g.analysis_started_at, g.analyzed_at, g.resolved_at,
                  g.recheck_requested_at, g.mitigation_applied_at, activity.ts),
         coalesce(g.display_description, nullif(g.description, ''), 'Wazuh alert'),
         lab_left(coalesce(nullif(g.summary, ''), g.root_cause), 500),
         CASE WHEN lower(g.severity) IN ('critical', 'high', 'medium', 'low', 'info') THEN lower(g.severity)
              WHEN g.max_level >= 15 THEN 'critical' WHEN g.max_level >= 12 THEN 'high'
              WHEN g.max_level >= 7 THEN 'medium' WHEN g.max_level >= 1 THEN 'low' ELSE 'unrated' END,
         g.status,
         lower(regexp_replace(coalesce(nullif(e.raw #>> '{data,systemd,unit}', ''),
                                       nullif(e.raw #>> '{data,unit}', ''),
                                       nullif(e.raw #>> '{data,container,name}', ''),
                                       CASE WHEN 'sshd' = ANY(g.rule_groups) THEN 'sshd'
                                            WHEN 'nginx' = ANY(g.rule_groups) OR e.raw->>'location' LIKE '/var/log/nginx/%' THEN 'nginx'
                                            WHEN g.rule_id = '87702' THEN 'firewall' END,
                                       substring(g.description FROM '(?i)([a-z0-9_.@-]+[.]service)')),
                             '[.]service$', '', 'i')),
         lower(g.agent), NULL, NULL, g.recheck_requested_at,
         g.snoozed_until, g.mitigation_applied_at
  FROM wazuh_alert_group g
  LEFT JOIN LATERAL (
    SELECT raw FROM wazuh_alert_event WHERE group_id = g.id ORDER BY received_at DESC, id DESC LIMIT 1
  ) e ON true
  LEFT JOIN LATERAL (
    SELECT ts FROM wazuh_group_activity WHERE group_id = g.id ORDER BY ts DESC LIMIT 1
  ) activity ON true

  UNION ALL   -- native health checks (sql/health.sql)

  SELECT 'INC-H-' || i.id, 'health', i.id, i.opened_at, i.updated_at,
         CASE WHEN i.check_name = 'resource-thresholds' THEN
                coalesce(nullif(split_part(i.entity, ':', 3), ''), split_part(i.entity, ':', 2))
                || ': ' || coalesce(nullif(split_part(split_part(i.last_detail, 'alerts: ', 2), ';', 1), ''),
                                    'Resource threshold check')
              WHEN i.kind = 'storm' THEN split_part(i.last_detail, ' | ', 1)
              WHEN i.kind = 'inventory' THEN 'Failed units / containers: ' || split_part(i.last_detail, ':', 1)
              ELSE split_part(i.entity, ':', 3) || CASE WHEN i.entity LIKE 'server:%' THEN split_part(i.entity, ':', 2) ELSE '' END
                || ' down (' || i.check_name || ')' END,
         lab_left(i.last_detail, 500),
         CASE WHEN i.entity LIKE 'server:%' AND i.kind <> 'inventory' THEN 'high' ELSE 'medium' END,
         CASE WHEN i.resolved_at IS NOT NULL THEN 'resolved' WHEN i.suppressed_by IS NOT NULL THEN 'suppressed' ELSE 'needs_action' END,
         lower(split_part(i.entity, ':', 3)), split_part(i.entity, ':', 2), i.entity, NULL,
         NULL::timestamptz, NULL::timestamptz, NULL::timestamptz
  FROM lab_health_incident i

  UNION ALL   -- every Overseer case (sql/overseer.sql): Syndex errors and CMDB patrol, investigated or not

  SELECT 'INC-O-' || o.id, 'overseer', o.id, o.first_at, greatest(o.last_at, o.finished_at),
         CASE o.source WHEN 'cmdb' THEN o.title ELSE 'Syndex ' || o.source || ' error: ' || o.title END,
         lab_left(coalesce(nullif(o.report->>'summary', ''), nullif(o.why, ''), o.title), 500),
         CASE WHEN o.source IN ('cmdb', 'browser') THEN 'low' ELSE 'medium' END,
         lab_case_status(o.status, o.report->>'fix_status'),
         CASE WHEN o.source = 'cmdb' THEN lower(substring(o.title FROM '^CMDB ([^:]+):'))
              WHEN o.source = 'n8n' THEN 'n8n' ELSE 'syndex' END,
         CASE WHEN o.source = 'cmdb' THEN nullif(lower(split_part(o.detail->>'subject', ':', 2)), '') END,
         CASE WHEN o.source = 'cmdb' THEN o.detail->>'subject' END, NULL,
         NULL::timestamptz, NULL::timestamptz, NULL::timestamptz
  FROM lab_overseer o

  UNION ALL   -- Dispatcher runs sent at something without an incident of its own (CMDB "Send agent" on a CI)

  SELECT 'INC-D-' || d.id, 'dispatch', d.id, d.created_at, coalesce(d.finished_at, d.started_at, d.created_at),
         coalesce(d.title, d.ref), lab_left(coalesce(lab_dispatch_summary(d.report), d.instructions), 500), 'medium',
         lab_case_status(CASE d.status WHEN 'queued' THEN 'running' ELSE d.status END, d.report->>'fix_status'),
         nullif(lower(split_part(d.ref, ':', 3)), ''), nullif(lower(split_part(d.ref, ':', 2)), ''), d.ref, NULL,
         NULL::timestamptz, NULL::timestamptz, NULL::timestamptz
  FROM lab_dispatch d WHERE d.source_slug NOT IN ('health', 'wazuh', 'kuma')
)
SELECT s.ticket, s.source, s.source_id, s.opened_at, s.updated_at, s.title, s.summary,
       s.severity, s.status, s.service, coalesce(h.host, s.host_key) AS host,
       coalesce(h.server, s.host_key) AS server, h.server_type, s.target, s.monitor,
       s.recheck_requested_at, s.snoozed_until, s.mitigation_applied_at
FROM sources s LEFT JOIN lab_cmdb_host_alias h ON h.alias = s.host_key;

-- The filter predicate behind the Incidents list. Search (paged) and bulk re-investigate share it,
-- so "Re-investigate all N" acts on exactly the rows the list counts.
CREATE OR REPLACE FUNCTION lab_incident_match(filters jsonb) RETURNS SETOF lab_incidents LANGUAGE sql STABLE AS $$
  WITH args AS (
    SELECT lower(lab_left(coalesce(filters->>'q', ''), 160)) AS q,
           regexp_replace(lower(lab_left(coalesce(filters->>'service', ''), 120)), '[.]service$', '') AS service,
           lower(lab_left(coalesce(filters->>'server', ''), 120)) AS server,
           lower(coalesce(filters->>'server_type', '')) AS server_type,
           lower(coalesce(filters->>'severity', '')) AS severity,
           lower(coalesce(filters->>'source', '')) AS source,
           lower(coalesce(filters->>'status', '')) AS status,
           lower(lab_left(coalesce(filters->>'around', ''), 36)) AS around,
           CASE filters->>'period' WHEN '24h' THEN now() - interval '24 hours'
             WHEN '7d' THEN now() - interval '7 days' WHEN '30d' THEN now() - interval '30 days'
             ELSE '-infinity'::timestamptz END AS since
  ), anchor AS MATERIALIZED (   -- compute the ticket and its host once for the nearby filter
    SELECT i.ticket, i.host, coalesce(g.last_seen, i.updated_at) AS event_at
    FROM lab_incidents i JOIN args a ON lower(i.ticket) = a.around
    LEFT JOIN wazuh_alert_group g ON i.source = 'wazuh' AND g.id = i.source_id
    WHERE i.host IS NOT NULL
  )
  SELECT i.* FROM lab_incidents i CROSS JOIN args a
  WHERE i.updated_at >= a.since
    AND (a.q = '' OR CASE WHEN a.q ~ '^inc-[kwhod]-[0-9]+$' THEN lower(i.ticket) = a.q
         ELSE strpos(lower(concat_ws(' ', i.ticket, i.title, i.summary, i.service, i.host, i.server, i.monitor, i.target)), a.q) > 0 END)
    AND (a.service = '' OR i.service = a.service)
    AND (a.server = '' OR lower(i.server) = a.server OR i.host = a.server
         OR i.host IN (SELECT host FROM lab_cmdb_host_alias WHERE alias = a.server))
    AND (a.server_type = '' OR i.server_type = a.server_type)
    AND (a.severity = '' OR i.severity = a.severity)
    AND (a.source = '' OR i.source = a.source)
    AND (a.status = '' OR i.status = a.status)
    AND (a.around = '' OR EXISTS (
      SELECT FROM anchor t WHERE t.host = i.host AND t.ticket <> i.ticket
        AND coalesce((SELECT g.last_seen FROM wazuh_alert_group g WHERE i.source = 'wazuh' AND g.id = i.source_id),
                     i.updated_at) BETWEEN t.event_at - interval '30 minutes' AND t.event_at + interval '30 minutes'
    ));
$$;

CREATE OR REPLACE FUNCTION lab_incident_search(filters jsonb) RETURNS jsonb LANGUAGE sql STABLE
SET jit = off AS $$
  WITH args AS (
    SELECT CASE WHEN filters->>'page' ~ '^[0-9]{1,5}$'
                THEN greatest(1, (filters->>'page')::int) ELSE 1 END AS page
  ), matched AS MATERIALIZED (
    SELECT * FROM lab_incident_match(filters)
  ), results AS (
    SELECT * FROM matched ORDER BY updated_at DESC, ticket DESC
    LIMIT 50 OFFSET (SELECT (page - 1) * 50 FROM args)
  )
  SELECT jsonb_build_object(
    'total', (SELECT count(*) FROM matched),
    -- what "Re-investigate all" would queue: Wazuh findings not already analysing, fixing or queued
    'recheckable', (SELECT count(*) FROM matched WHERE source = 'wazuh' AND recheck_requested_at IS NULL
                      AND status NOT IN ('analyzing', 'remediating') AND (snoozed_until IS NULL OR snoozed_until <= now())),
    'scheduled', (SELECT count(*) FROM matched WHERE source = 'wazuh' AND snoozed_until > now()),
    'rechecks_queued', (SELECT count(*) FROM matched WHERE recheck_requested_at IS NOT NULL),
    'budget_per_hour', wazuh_setting('max_analyses_per_hour')::int,
    'page', (SELECT page FROM args),
    'rows', coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY updated_at DESC, ticket DESC) FROM results r), '[]'::jsonb)
  );
$$;

-- Incident timeline (CMDB #/timeline): incidents OPENED per bucket in a window, stacked by severity, plus the rows.
-- filters: lab_incident_match keys (q, source, severity, status, server, service, ...) and
--   from / to (ISO, else period 1h|6h|24h|3d|7d|30d before now, default 24h), interval 1m|5m|15m|1h|6h|1d (default 15m,
--   widened until the window has at most 2000 buckets), page (200 rows each, newest first).
CREATE OR REPLACE FUNCTION lab_incident_timeline(filters jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE
SET jit = off AS $$
DECLARE
  steps text[] := ARRAY['1m', '5m', '15m', '1h', '6h', '1d'];
  lens interval[] := ARRAY[interval '1 minute', interval '5 minutes', interval '15 minutes', interval '1 hour', interval '6 hours', interval '1 day'];
  f jsonb := coalesce(filters, '{}');
  t_to timestamptz; t_from timestamptz; idx int; step interval; pg int; res jsonb;
BEGIN
  t_to := CASE WHEN f->>'to' ~ '^\d{4}-\d\d-\d\d' THEN (f->>'to')::timestamptz ELSE now() END;
  t_from := CASE WHEN f->>'from' ~ '^\d{4}-\d\d-\d\d' THEN (f->>'from')::timestamptz
    ELSE t_to - CASE f->>'period' WHEN '1h' THEN interval '1 hour' WHEN '6h' THEN interval '6 hours'
      WHEN '3d' THEN interval '3 days' WHEN '7d' THEN interval '7 days' WHEN '30d' THEN interval '30 days'
      ELSE interval '24 hours' END END;
  IF t_from >= t_to THEN t_from := t_to - interval '1 hour'; END IF;
  idx := coalesce(array_position(steps, f->>'interval'), 3);
  WHILE idx < 6 AND extract(epoch FROM t_to - t_from) / extract(epoch FROM lens[idx]) > 2000 LOOP idx := idx + 1; END LOOP;
  step := lens[idx];
  IF t_to - t_from > step * 2000 THEN t_from := t_to - step * 2000; END IF;
  pg := CASE WHEN f->>'page' ~ '^[0-9]{1,5}$' THEN greatest(1, (f->>'page')::int) ELSE 1 END;

  WITH m AS MATERIALIZED (
    SELECT * FROM lab_incident_match(f - 'period' - 'page') i WHERE i.opened_at >= t_from AND i.opened_at < t_to
  ), grid AS (
    SELECT g AS t FROM generate_series(date_bin(step, t_from, timestamptz '2000-01-01 00:00+00'), t_to - interval '1 microsecond', step) g
  ), counts AS (
    SELECT date_bin(step, opened_at, timestamptz '2000-01-01 00:00+00') AS t, severity, count(*) AS n FROM m GROUP BY 1, 2
  ), buckets AS (
    SELECT g.t, coalesce(sum(c.n), 0) AS total,
           coalesce(jsonb_object_agg(c.severity, c.n) FILTER (WHERE c.severity IS NOT NULL), '{}') AS sev
    FROM grid g LEFT JOIN counts c ON c.t = g.t GROUP BY g.t
  ), page AS (
    SELECT ticket, source, source_id, opened_at, updated_at, severity, status, title, lab_left(summary, 500) AS summary,
           host, server, server_type, service, target, monitor
    FROM m ORDER BY opened_at DESC, ticket DESC LIMIT 200 OFFSET (pg - 1) * 200
  )
  SELECT jsonb_build_object(
    'from', t_from, 'to', t_to, 'interval', steps[idx], 'interval_s', extract(epoch FROM step)::int, 'page', pg, 'page_size', 200,
    'total', (SELECT count(*) FROM m),
    'by_severity', coalesce((SELECT jsonb_object_agg(severity, n) FROM (SELECT severity, count(*) n FROM m GROUP BY 1) x), '{}'),
    'by_source', coalesce((SELECT jsonb_object_agg(source, n) FROM (SELECT source, count(*) n FROM m GROUP BY 1) x), '{}'),
    'buckets', coalesce((SELECT jsonb_agg(jsonb_build_object('t', t, 'n', total, 'sev', sev) ORDER BY t) FROM buckets), '[]'),
    'rows', coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.opened_at DESC, r.ticket DESC) FROM page r), '[]'))
  INTO res;
  RETURN res;
END $$;

-- One incident, whole story: the Incidents page row, a merged timeline (source events, dispatches, guarded
-- commands), the raw per-source detail and linked incidents. lab_view(tok, 'incident', 'INC-H-12'); MCP incident_get.
CREATE OR REPLACE FUNCTION lab_incident_detail(t text) RETURNS jsonb LANGUAGE plpgsql
SET jit = off AS $$
DECLARE
  tk text := upper(btrim(coalesce(t, '')));
  src text; sid bigint; slug text;
  inc jsonb; detail jsonb := '{}'; ev jsonb := '[]'; rel jsonb := '{}';
  disp jsonb; execs bigint[];
  h lab_health_incident; g wazuh_alert_group; k kuma_agent_run; oc lab_overseer;
BEGIN
  IF tk !~ '^INC-[KWHOD]-[0-9]{1,18}$' THEN RETURN jsonb_build_object('ok', false, 'error', 'not a ticket'); END IF;
  src := CASE substr(tk, 5, 1) WHEN 'K' THEN 'kuma' WHEN 'W' THEN 'wazuh' WHEN 'O' THEN 'overseer'
                               WHEN 'D' THEN 'dispatch' ELSE 'health' END;
  sid := split_part(tk, '-', 3)::bigint;
  SELECT to_jsonb(i) INTO inc FROM lab_incidents i WHERE i.ticket = tk;
  IF inc IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'not found', 'ticket', tk); END IF;

  -- dispatches (the Dispatcher) sent at this incident, any source
  SELECT coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'status', d.status, 'exec_id', d.exec_id,
           'instructions', d.instructions, 'summary', lab_dispatch_summary(d.report), 'fix_status', d.report->>'fix_status',
           'needs_action', CASE WHEN jsonb_typeof(d.report->'needs_action') = 'array' THEN d.report->'needs_action' END,
           'at', d.created_at, 'started_at', d.started_at, 'finished_at', d.finished_at,
           'replay', d.exec_id IS NOT NULL AND (d.status = 'running' OR lab_replay_ok('dispatcher', d.exec_id::text)))
           ORDER BY d.id), '[]'),
         array_agg(d.exec_id) FILTER (WHERE d.exec_id IS NOT NULL)
    INTO disp, execs
    FROM lab_dispatch d WHERE CASE WHEN src = 'dispatch' THEN d.id = sid ELSE d.source_slug = src AND d.ref = sid::text END;
  ev := ev || coalesce((SELECT jsonb_agg(jsonb_build_object('at', x->'at', 'kind', 'dispatch', 'actor', 'Dispatcher',
            'text', coalesce(x->>'summary', x->>'instructions'), 'status', x->'status', 'fix_status', x->'fix_status',
            'slug', 'dispatcher', 'exec_id', x->'exec_id', 'replay', x->'replay', 'dispatch_id', x->'id')) FROM jsonb_array_elements(disp) x), '[]');

  IF src = 'health' THEN
    SELECT * INTO h FROM lab_health_incident WHERE id = sid;
    slug := 'health';
    ev := ev || jsonb_build_array(jsonb_build_object('at', h.opened_at, 'kind', 'opened', 'actor', 'health check', 'text', h.first_detail));
    IF h.last_detail IS DISTINCT FROM h.first_detail AND h.resolved_at IS DISTINCT FROM h.updated_at THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', h.updated_at, 'kind', 'update', 'actor', 'health check',
              'text', h.last_detail || ' (' || h.fails || ' failed checks)'));
    END IF;
    IF h.escalated_at IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', h.escalated_at, 'kind', 'escalated', 'text', 'Escalated')); END IF;
    IF h.ack_at IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', h.ack_at, 'kind', 'ack', 'text', coalesce(nullif(h.ack_note, ''), 'Acknowledged'))); END IF;
    IF h.snoozed_until IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', h.snoozed_until, 'kind', 'snooze', 'text', 'Snoozed until here')); END IF;
    IF h.recovery_until IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', h.recovery_until, 'kind', 'recovery', 'text', 'Recovery window ends')); END IF;
    IF h.resolved_at IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', h.resolved_at, 'kind', 'resolved', 'text', 'Resolved: ' || coalesce(h.resolution, '?') || ' after ' || h.fails || ' failed checks (last: ' || h.last_detail || ')')); END IF;
    detail := jsonb_build_object('incident', to_jsonb(h),
      'check', (SELECT jsonb_build_object('id', c.id, 'name', c.name, 'kind', c.kind, 'spec', c.spec, 'enabled', c.enabled,
                  'interval_s', c.interval_s, 'fails_to_alert', c.fails_to_alert) FROM lab_health_check c WHERE c.id = h.check_id),
      'state', (SELECT to_jsonb(s) FROM lab_health_state s WHERE s.check_id = h.check_id),
      'hourly', (SELECT coalesce(jsonb_agg(jsonb_build_object('hour', x.hour, 'n', x.n, 'up', x.up, 'down', x.down,
                   'degraded', x.degraded, 'error', x.error) ORDER BY x.hour), '[]')
                 FROM lab_health_hourly x WHERE x.check_id = h.check_id
                   AND x.hour >= date_trunc('hour', h.opened_at) - interval '2 hours'
                   AND x.hour <= coalesce(h.resolved_at, now()) + interval '2 hours'));
    IF h.kind = 'storm' THEN detail := detail || jsonb_build_object('signature', lab_health_storm_signature(h.id)); END IF;
    rel := jsonb_build_object(
      'parent', (SELECT jsonb_agg(to_jsonb(i)) FROM lab_incidents i WHERE h.suppressed_by IS NOT NULL AND i.ticket = 'INC-H-' || h.suppressed_by),
      'children', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.opened_at) FROM lab_health_incident c
                   JOIN lab_incidents i ON i.ticket = 'INC-H-' || c.id WHERE c.suppressed_by = h.id),
      'status_page', (SELECT jsonb_agg(jsonb_build_object('id', s.id, 'title', s.title, 'state', s.state, 'impact', s.impact,
                        'started_at', s.started_at, 'resolved_at', s.resolved_at,
                        'tickets', (SELECT jsonb_agg('INC-H-' || x) FROM unnest(s.health_incidents) x WHERE x <> h.id)) ORDER BY s.id)
                      FROM lab_status_incident s WHERE h.id = ANY(s.health_incidents)),
      'same_check', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.opened_at DESC) FROM (
                       SELECT i.* FROM lab_health_incident o JOIN lab_incidents i ON i.ticket = 'INC-H-' || o.id
                       WHERE o.check_id = h.check_id AND o.id <> h.id ORDER BY o.opened_at DESC LIMIT 10) i));

  ELSIF src = 'wazuh' THEN
    SELECT * INTO g FROM wazuh_alert_group WHERE id = sid;
    slug := 'wazuh';
    detail := wazuh_action(wazuh_setting('webhook_token'), jsonb_build_object('action', 'detail', 'group_id', sid), NULL);
    ev := ev || jsonb_build_array(jsonb_build_object('at', g.first_seen, 'kind', 'opened', 'actor', 'Wazuh',
            'text', coalesce(g.display_description, g.description)));
    ev := ev || coalesce((SELECT jsonb_agg(jsonb_build_object('at', x->'ts', 'kind', x->'kind', 'actor', x->'actor', 'text', x->'text',
            'status', x->'status', 'slug', 'wazuh', 'exec_id', x->'exec_id', 'replay', x->'replay'))
            FROM jsonb_array_elements(detail->'timeline') x), '[]');
    IF g.resolved_at IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', g.resolved_at, 'kind', 'resolved', 'text', 'Resolved')); END IF;
    execs := coalesce(execs, '{}') || coalesce((SELECT array_agg((x->>'exec_id')::bigint) FROM jsonb_array_elements(detail->'timeline') x
                                                WHERE x->>'exec_id' ~ '^[0-9]+$'), '{}');
    rel := jsonb_build_object(
      'same_bundle', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.updated_at DESC) FROM (
                        SELECT i.* FROM wazuh_alert_group o JOIN lab_incidents i ON i.ticket = 'INC-W-' || o.id
                        WHERE o.id <> g.id AND wazuh_bundle_key(o.description, o.rule_id) = wazuh_bundle_key(g.description, g.rule_id)
                        ORDER BY o.last_seen DESC LIMIT 15) i));

  ELSIF src = 'overseer' THEN
    SELECT * INTO oc FROM lab_overseer WHERE id = sid;
    slug := 'overseer';
    detail := jsonb_build_object('case', to_jsonb(oc));
    ev := ev || jsonb_build_array(jsonb_build_object('at', oc.first_at, 'kind', 'opened',
            'actor', CASE oc.source WHEN 'cmdb' THEN 'CMDB patrol' ELSE 'Syndex ' || oc.source END, 'text', oc.title));
    IF oc.hits > 1 THEN ev := ev || jsonb_build_array(jsonb_build_object('at', oc.last_at, 'kind', 'update',
            'text', 'Seen ' || oc.hits || ' times, last here')); END IF;
    IF oc.status = 'skipped' THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', coalesce(oc.finished_at, oc.first_at), 'kind', 'status', 'actor', 'Overseer',
              'text', 'Not investigated: ' || coalesce(oc.why, 'skipped')));
    ELSIF oc.exec_id IS NOT NULL THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', oc.first_at, 'kind', 'investigation', 'actor', 'Overseer',
              'text', 'Investigation started', 'slug', 'overseer', 'exec_id', oc.exec_id,
              'replay', oc.status = 'running' OR lab_replay_ok('overseer', oc.exec_id::text)));
      execs := coalesce(execs, '{}') || oc.exec_id;
    END IF;
    IF oc.finished_at IS NOT NULL AND oc.status <> 'skipped' THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', oc.finished_at, 'kind', 'analysis', 'actor', 'Overseer',
              'text', coalesce(nullif(oc.report->>'summary', ''), oc.status), 'status', oc.status, 'fix_status', oc.report->>'fix_status',
              'slug', 'overseer', 'exec_id', oc.exec_id));
    END IF;
    IF oc.report ? 'operator_close' THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', oc.report#>>'{operator_close,at}', 'kind', 'resolved',
              'actor', coalesce(nullif(oc.report#>>'{operator_close,by}', ''), 'operator'),
              'text', 'Closed by hand: ' || coalesce(oc.report#>>'{operator_close,note}', '') ||
                      ' (verdict ' || coalesce(oc.report->>'fix_status', '?') || ')'));
    END IF;
    rel := jsonb_build_object('same_case', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.opened_at DESC) FROM (
             SELECT i.* FROM lab_overseer x JOIN lab_incidents i ON i.ticket = 'INC-O-' || x.id
             WHERE x.fingerprint = oc.fingerprint AND x.id <> oc.id ORDER BY x.first_at DESC LIMIT 10) i));

  ELSIF src = 'dispatch' THEN
    slug := 'dispatcher';
    detail := (SELECT jsonb_build_object('dispatch', to_jsonb(d) - 'report', 'report', d.report) FROM lab_dispatch d WHERE d.id = sid);
    ev := ev || jsonb_build_array(jsonb_build_object('at', detail #>> '{dispatch,created_at}', 'kind', 'opened', 'actor', 'Send agent',
            'text', coalesce(detail #>> '{dispatch,title}', detail #>> '{dispatch,ref}')));
    IF detail #>> '{report,operator_close,at}' IS NOT NULL THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', detail #>> '{report,operator_close,at}', 'kind', 'resolved',
              'actor', coalesce(nullif(detail #>> '{report,operator_close,by}', ''), 'operator'),
              'text', 'Closed by hand: ' || coalesce(detail #>> '{report,operator_close,note}', '') ||
                      ' (verdict ' || coalesce(detail #>> '{report,fix_status}', '?') || ')'));
    END IF;
    rel := jsonb_build_object('same_target', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.updated_at DESC) FROM (
             SELECT i.* FROM lab_incidents i WHERE i.target = detail #>> '{dispatch,ref}' AND i.ticket <> tk
             ORDER BY i.updated_at DESC LIMIT 10) i));

  ELSE
    SELECT * INTO k FROM kuma_agent_run WHERE exec_id = sid;
    slug := 'kuma';
    detail := kuma_action((SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token'), jsonb_build_object('action', 'detail', 'id', sid));
    ev := ev || jsonb_build_array(jsonb_build_object('at', k.received_at, 'kind', 'opened', 'actor', 'Uptime Kuma',
            'text', coalesce(k.monitor, '?') || ' down: ' || coalesce(k.alert_msg, ''), 'slug', 'kuma', 'exec_id', k.exec_id,
            'replay', lab_replay_ok('kuma', k.exec_id::text)));
    IF k.outcome <> 'running' THEN
      ev := ev || jsonb_build_array(jsonb_build_object('at', k.updated_at, 'kind', 'analysis', 'actor', 'Kuma troubleshooter',
              'text', coalesce(nullif(k.root_cause, ''), nullif(k.message, ''), k.outcome), 'status', k.outcome));
    END IF;
    IF k.ack_at IS NOT NULL THEN ev := ev || jsonb_build_array(jsonb_build_object('at', k.ack_at, 'kind', 'ack', 'text', coalesce(nullif(k.ack_note, ''), 'Acknowledged'))); END IF;
    ev := ev || coalesce((SELECT jsonb_agg(jsonb_build_object('at', n.created_at, 'kind', 'note', 'text', n.body))
            FROM kuma_agent_note n WHERE n.exec_id = k.exec_id), '[]');
    execs := coalesce(execs, '{}') || k.exec_id;
    rel := jsonb_build_object('same_monitor', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.opened_at DESC) FROM (
             SELECT i.* FROM kuma_agent_run o JOIN lab_incidents i ON i.ticket = 'INC-K-' || o.exec_id
             WHERE o.monitor = k.monitor AND o.exec_id <> k.exec_id ORDER BY o.received_at DESC LIMIT 10) i));
  END IF;

  -- commands the agents ran or asked approval for (SSH guards share kuma_command)
  ev := ev || coalesce((SELECT jsonb_agg(jsonb_build_object('at', c.requested_at, 'kind', 'command', 'actor', c.agent,
            'text', c.command || coalesce(' (' || nullif(c.reason, '') || ')', ''), 'status', c.status, 'decided_at', c.decided_at))
            FROM kuma_command c WHERE c.exec_id = ANY(execs)), '[]');

  rel := rel || jsonb_build_object('nearby', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.updated_at DESC) FROM (
           SELECT * FROM lab_incident_match(jsonb_build_object('around', tk)) ORDER BY updated_at DESC LIMIT 20) i));

  RETURN jsonb_build_object('ok', true, 'ticket', tk, 'source', src, 'source_id', sid, 'slug', slug,
    'incident', inc, 'dispatches', disp,
    'timeline', (SELECT coalesce(jsonb_agg(e ORDER BY (e->>'at')::timestamptz NULLS LAST, e->>'kind' <> 'opened'), '[]') FROM jsonb_array_elements(ev) e),
    'related', jsonb_strip_nulls(rel), 'detail', detail);
END $$;

-- Queue every matching Wazuh finding for a fresh analysis (web search + read-only checks).
-- wazuh_claim_snoozed drains the queue one at a time within max_analyses_per_hour.
-- Kuma outages are past events; the row button sends the Dispatcher for one at a time.
CREATE OR REPLACE FUNCTION lab_incident_reinvestigate(filters jsonb, note text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_ids bigint[]; v_kuma int; v_busy int; v_already int; v_total int; v_sched int; v_budget int := wazuh_setting('max_analyses_per_hour')::int;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  WITH m AS (SELECT * FROM lab_incident_match(filters))
  SELECT count(*) FILTER (WHERE source = 'kuma'),
         count(*) FILTER (WHERE source = 'wazuh' AND status IN ('analyzing', 'remediating')),
         count(*) FILTER (WHERE source = 'wazuh' AND recheck_requested_at IS NOT NULL AND status NOT IN ('analyzing', 'remediating')),
         count(*) FILTER (WHERE source = 'wazuh' AND snoozed_until > now() AND recheck_requested_at IS NULL AND status NOT IN ('analyzing', 'remediating')),
         (SELECT array_agg(source_id::bigint) FROM (
            SELECT source_id FROM m
             WHERE source = 'wazuh' AND recheck_requested_at IS NULL AND status NOT IN ('analyzing', 'remediating')
               AND (snoozed_until IS NULL OR snoozed_until <= now())   -- snoozed / mitigated: a check is already scheduled
             ORDER BY updated_at DESC LIMIT 100) x)
    INTO v_kuma, v_busy, v_already, v_sched, v_ids FROM m;
  UPDATE wazuh_alert_group SET recheck_requested_at = clock_timestamp(), recheck_note = lab_left(nullif(btrim(note), ''), 4000)
   WHERE id = ANY(coalesce(v_ids, '{}')) AND recheck_requested_at IS NULL;
  SELECT count(*) INTO v_total FROM wazuh_alert_group WHERE recheck_requested_at IS NOT NULL;
  RETURN jsonb_build_object('ok', true, 'queued', coalesce(cardinality(v_ids), 0), 'ids', to_jsonb(coalesce(v_ids, '{}')),
    'already_queued', v_already, 'busy', v_busy, 'skipped_kuma', v_kuma, 'skipped_scheduled', v_sched, 'queue_total', v_total,
    'budget_per_hour', v_budget, 'eta_hours', round(v_total::numeric / greatest(v_budget, 1), 1));
END $$;

CREATE OR REPLACE FUNCTION lab_cmdb_snapshot() RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH alias_rows AS MATERIALIZED (
    SELECT alias, host, server, server_type FROM lab_cmdb_host_alias
  ), incident_rows AS MATERIALIZED (
    SELECT host, source, service FROM lab_incidents
  ), addresses AS (
    SELECT host FROM alias_rows
    UNION SELECT host FROM incident_rows WHERE host IS NOT NULL
    UNION SELECT host FROM lab_cmdb_guest
    UNION SELECT coalesce(h.host, p.host) FROM lab_cmdb_probe p LEFT JOIN alias_rows h ON h.alias = p.host
  ), hosts AS (
    SELECT a.host,
           coalesce((SELECT h.server FROM alias_rows h WHERE h.alias = a.host), a.host) AS server,
           CASE WHEN EXISTS (SELECT FROM alias_rows h WHERE h.host = a.host AND server_type = 'pve')
                  OR EXISTS (SELECT FROM lab_cmdb_guest g WHERE g.host = a.host) THEN 'pve' ELSE '' END AS server_type,
           array_remove(ARRAY[
             CASE WHEN EXISTS (SELECT FROM lab_incident_host h WHERE h.host = a.host) THEN 'Kuma mapping' END,
             CASE WHEN EXISTS (SELECT FROM lab_cmdb_declared_host d JOIN alias_rows h ON h.alias = d.address
                                WHERE h.host = a.host) THEN 'Ansible' END,
             CASE WHEN EXISTS (SELECT FROM lab_cmdb_guest g WHERE g.host = a.host) THEN 'Proxmox' END,
             CASE WHEN EXISTS (SELECT FROM incident_rows i WHERE i.host = a.host AND i.source = 'wazuh') THEN 'Wazuh' END
           ]::text[], NULL) AS sources,
           ARRAY(SELECT alias FROM alias_rows h WHERE h.host = a.host AND h.alias <> a.host ORDER BY alias) AS aliases,
           ARRAY(SELECT DISTINCT unnest(d.groups) AS name FROM lab_cmdb_declared_host d
                 JOIN alias_rows h ON h.alias = d.address WHERE h.host = a.host ORDER BY name) AS groups
    FROM addresses a
  ), service_evidence AS (
    SELECT coalesce(h.host, m.host) AS host, m.service, m.monitor,
           'kuma'::text AS source, NULL::text AS kind, NULL::text AS state, NULL::timestamptz AS observed_at, NULL::jsonb AS metadata
    FROM lab_incident_monitor m LEFT JOIN alias_rows h ON h.alias = m.host
    UNION ALL
    SELECT DISTINCT i.host, i.service, NULL::text, 'wazuh'::text, NULL::text, NULL::text, NULL::timestamptz, NULL::jsonb
    FROM incident_rows i WHERE i.source = 'wazuh' AND i.service IS NOT NULL AND i.host IS NOT NULL
    UNION ALL
    SELECT coalesce(h.host, s.host), s.service, NULL, 'host probe', s.kind, s.state, s.observed_at, s.metadata
    FROM lab_cmdb_observed_service s LEFT JOIN alias_rows h ON h.alias = s.host
  ), services AS (
    SELECT host, service, array_remove(array_agg(DISTINCT monitor ORDER BY monitor), NULL) AS monitors,
           array_agg(DISTINCT source ORDER BY source) AS sources,
           coalesce(jsonb_agg(DISTINCT jsonb_build_object('kind', kind, 'state', state, 'at', observed_at, 'metadata', metadata))
                    FILTER (WHERE kind IS NOT NULL), '[]'::jsonb) AS observations
    FROM service_evidence
    GROUP BY host, service
  )
  SELECT jsonb_build_object(
    'servers', coalesce((SELECT jsonb_agg(to_jsonb(h) ORDER BY server, host) FROM hosts h), '[]'::jsonb),
    'services', coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY service, host) FROM services s), '[]'::jsonb),
    'guests', coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY node, vmid) FROM lab_cmdb_guest g), '[]'::jsonb),
    'probes', coalesce((SELECT jsonb_agg(to_jsonb(p) ORDER BY host) FROM lab_cmdb_probe p), '[]'::jsonb),
    'declared_snapshot_at', (SELECT max(observed_at) FROM lab_cmdb_declared_host)
  );
$$;

-- Keep the existing authenticated labagent-view webhook and its other views.
-- lab_view (the one GET endpoint for the hub) lives in sql/agent_api.sql, applied last.
