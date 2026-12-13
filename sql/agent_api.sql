-- Views for external (shell/MCP) agents: hub/server.py /mcp tools lab_brief, agent_health, changes, containers, routes, infra_health.
-- Reached through lab_view(tok, 'mcp_*', arg). Apply after the other schemas (tools/deploy.sh sql).
-- lab_view lives here now (it used to be duplicated in lab_agent.sql and incidents.sql).

-- Settings statistics. Count the latest recorded resolution of each incident, using the
-- source's resolution timestamp instead of the incident view's last activity timestamp.
CREATE OR REPLACE FUNCTION lab_statistics(period text) RETURNS jsonb
LANGUAGE sql STABLE SET jit = off AS $$
  WITH bounds AS (
    SELECT now() AS generated_at,
      (now() AT TIME ZONE 'UTC')::date - CASE period WHEN '7' THEN 6 WHEN '90' THEN 89 ELSE 29 END AS first_day,
      (now() AT TIME ZONE 'UTC')::date AS last_day
  ), date_range AS (
    SELECT *, first_day::timestamp AT TIME ZONE 'UTC' AS since FROM bounds
  ), incidents(source, opened_at, resolved_at) AS (
    SELECT 'health', opened_at, resolved_at FROM lab_health_incident
    UNION ALL
    SELECT 'wazuh', first_seen, CASE WHEN status = 'resolved' THEN resolved_at END FROM wazuh_alert_group
    UNION ALL
    SELECT 'kuma', received_at, CASE WHEN verified = 'up' OR outcome = 'recovered' THEN updated_at END
      FROM kuma_agent_run WHERE alert_status = 0
    UNION ALL
    SELECT 'overseer', first_at, CASE WHEN lab_case_status(status, report->>'fix_status') = 'resolved'
      THEN coalesce((report #>> '{operator_close,at}')::timestamptz, finished_at) END FROM lab_overseer
    UNION ALL
    SELECT 'dispatch', created_at, CASE WHEN lab_case_status(status, report->>'fix_status') = 'resolved'
      THEN coalesce((report #>> '{operator_close,at}')::timestamptz, finished_at) END
      FROM lab_dispatch WHERE source_slug NOT IN ('health', 'wazuh', 'kuma')
  ), incident_events AS (
    SELECT source, opened_at, resolved_at
    FROM incidents CROSS JOIN date_range w
    WHERE opened_at BETWEEN w.since AND w.generated_at OR resolved_at BETWEEN w.since AND w.generated_at
  ), incident_days AS (
    SELECT source, day, count(*) FILTER (WHERE event = 'opened') AS opened,
      count(*) FILTER (WHERE event = 'resolved') AS resolved
    FROM incident_events CROSS JOIN date_range w
    CROSS JOIN LATERAL (VALUES ('opened', opened_at), ('resolved', resolved_at)) dates(event, at)
    CROSS JOIN LATERAL (SELECT (dates.at AT TIME ZONE 'UTC')::date AS day) d
    WHERE dates.at BETWEEN w.since AND w.generated_at
    GROUP BY source, day
  ), runs AS MATERIALIZED (
    SELECT a.slug, (a.started_at AT TIME ZONE 'UTC')::date AS day, a.status, a.tool_count, a.tool_errors,
      a.llm_calls, a.tokens_in, a.tokens_out, a.fallback, a.tools
    FROM lab_activity a CROSS JOIN date_range w WHERE a.started_at BETWEEN w.since AND w.generated_at
  ), run_days AS (
    SELECT day, slug, count(*) AS runs, count(*) FILTER (WHERE status IN ('error', 'crashed')) AS failures,
      sum(tool_count) AS tool_calls, sum(tool_errors) AS tool_errors, sum(llm_calls) AS model_calls,
      sum(tokens_in) AS tokens_in, sum(tokens_out) AS tokens_out, count(*) FILTER (WHERE fallback) AS fallbacks
    FROM runs GROUP BY day, slug
  ), by_agent AS (
    SELECT r.slug, g.name, sum(r.runs) AS runs, sum(r.failures) AS failures, sum(r.tool_calls) AS tool_calls,
      sum(r.tool_errors) AS tool_errors, sum(r.tokens_in) + sum(r.tokens_out) AS tokens
    FROM run_days r JOIN lab_agent g USING (slug) GROUP BY r.slug, g.name
  ), by_tool AS (
    SELECT t->>'tool' AS name, count(*) AS calls, count(*) FILTER (WHERE t->>'ok' = 'false') AS errors
    FROM runs CROSS JOIN LATERAL jsonb_array_elements(tools) t
    WHERE nullif(t->>'tool', '') IS NOT NULL GROUP BY 1 ORDER BY calls DESC, name LIMIT 10
  ), by_source AS (
    SELECT source, sum(opened) AS opened, sum(resolved) AS resolved FROM incident_days GROUP BY source
  ), daily AS (
    SELECT first_day + n AS day, coalesce(i.opened, 0) AS opened, coalesce(i.resolved, 0) AS resolved,
      coalesce(r.runs, 0) AS runs, coalesce(r.failures, 0) AS failures, coalesce(r.tool_calls, 0) AS tool_calls
    FROM date_range w CROSS JOIN LATERAL generate_series(0, last_day - first_day) n
    LEFT JOIN (SELECT day, sum(opened) AS opened, sum(resolved) AS resolved FROM incident_days GROUP BY day) i
      ON i.day = first_day + n
    LEFT JOIN (SELECT day, sum(runs) AS runs, sum(failures) AS failures, sum(tool_calls) AS tool_calls FROM run_days GROUP BY day) r
      ON r.day = first_day + n
  ), check_status AS (
    SELECT CASE
      WHEN s.checked_at IS NULL THEN 'pending'
      WHEN s.checked_at < now() - make_interval(secs => c.interval_s * 3 + 120) THEN 'stale'
      ELSE s.status END AS status
    FROM lab_health_check c LEFT JOIN lab_health_state s ON s.check_id = c.id
    LEFT JOIN lab_health_suspended p ON p.entity = c.entity
    WHERE c.enabled AND p.entity IS NULL AND NOT lab_health_muted(c.id)
  )
  SELECT jsonb_build_object(
    'generated_at', w.generated_at, 'first_day', w.first_day, 'last_day', w.last_day,
    'incidents', (SELECT jsonb_build_object(
      'opened', coalesce(sum(opened), 0), 'resolved', coalesce(sum(resolved), 0),
      'median_resolution_secs', (SELECT percentile_cont(0.5) WITHIN GROUP
        (ORDER BY extract(epoch FROM resolved_at - opened_at))
        FROM incident_events WHERE resolved_at BETWEEN w.since AND w.generated_at AND resolved_at >= opened_at))
      FROM by_source),
    'activity', (SELECT jsonb_build_object(
      'runs', coalesce(sum(runs), 0), 'failures', coalesce(sum(failures), 0),
      'tool_calls', coalesce(sum(tool_calls), 0), 'tool_errors', coalesce(sum(tool_errors), 0),
      'model_calls', coalesce(sum(model_calls), 0), 'fallbacks', coalesce(sum(fallbacks), 0),
      'tokens_in', coalesce(sum(tokens_in), 0), 'tokens_out', coalesce(sum(tokens_out), 0),
      'first_run', (SELECT min(started_at) FROM lab_activity)) FROM run_days),
    'by_source', (SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY opened DESC, resolved DESC, source), '[]') FROM by_source s),
    'by_agent', (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY runs DESC, slug), '[]') FROM by_agent a),
    'top_tools', (SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY calls DESC, name), '[]') FROM by_tool t),
    'daily', (SELECT jsonb_agg(to_jsonb(d) ORDER BY day) FROM daily d),
    'current', jsonb_build_object(
      'checks', (SELECT coalesce(jsonb_object_agg(status, n), '{}')
                 FROM (SELECT status, count(*) AS n FROM check_status GROUP BY status) c),
      'approvals', (SELECT count(*) FROM kuma_command WHERE status = 'pending'),
      'queued', jsonb_array_length(lab_fix_queue())
    )
  ) FROM date_range w;
$$;

CREATE OR REPLACE FUNCTION lab_view(tok text, v text, s text) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  IF v = 'incidents' THEN RETURN lab_incident_search(coalesce(nullif(s, ''), '{}')::jsonb);
  ELSIF v = 'incident_timeline' THEN RETURN lab_incident_timeline(coalesce(nullif(s, ''), '{}')::jsonb);
  ELSIF v = 'incident' THEN RETURN lab_incident_detail(s);   -- one ticket, sql/incidents.sql
  ELSIF v = 'header' THEN RETURN lab_header();
  -- every CMDB view (inventory, cmdb_*, topology, blast, gaps) lives in lab_cmdb_view (sql/cmdb_topology.sql)
  ELSIF v IN ('inventory','topology','blast','gaps') OR left(v, 5) = 'cmdb_' THEN RETURN lab_cmdb_view(v, s);
  ELSIF v = 'health' OR left(v, 7) = 'health_' THEN RETURN lab_health_view(v, coalesce(s, ''));   -- sql/health.sql
  ELSIF left(v, 6) = 'patch_' THEN RETURN lab_patch_view(v, coalesce(s, ''));   -- sql/patching.sql
  ELSIF left(v, 5) = 'wiki_' THEN RETURN lab_wiki_view(v, coalesce(s, ''));     -- sql/wiki.sql
  ELSIF v = 'watchdog' THEN
    RETURN (
      WITH installed AS (
        -- a native agent without a schedule has no collector: its runs, not last_sync, show it is alive
        SELECT slug, last_sync, lab_agent_duty_meta(slug, meta) meta FROM lab_agent g WHERE enabled
          AND (EXISTS (SELECT FROM lab_native_schedule n WHERE n.slug = g.slug)
            OR workflow_id NOT LIKE 'pending:%' AND NOT lab_agent_runtime_native(slug))
      )
      SELECT jsonb_build_object(
        'ready', EXISTS (SELECT 1 FROM installed)
          AND NOT EXISTS (SELECT 1 FROM installed WHERE last_sync IS NULL
            OR last_sync < now() - interval '10 minutes'
            OR meta->'active' = 'false'::jsonb OR nullif(meta->>'error', '') IS NOT NULL)
          AND EXISTS (SELECT 1 FROM lab_health_state WHERE checked_at > now() - interval '10 minutes'),
        'maintenance', lab_maintenance_active(),
        'agents', coalesce((SELECT jsonb_agg(jsonb_build_object(
          'slug', slug, 'last_sync', last_sync, 'active', meta->'active', 'error', meta->'error'
        ) ORDER BY slug) FROM installed), '[]'::jsonb)
      ));
  ELSIF v = 'agent' THEN RETURN lab_agent_view(tok, s);
  ELSIF v = 'overseer' THEN RETURN lab_overseer_view();  -- sql/overseer.sql
  ELSIF v = 'scout' THEN RETURN lab_scout_view();        -- sql/scout.sql
  ELSIF v = 'scout_devices' THEN RETURN lab_scout_devices(s);   -- sql/scout_inventory.sql
  ELSIF v = 'scout_reporting' THEN RETURN lab_scout_reporting_observations();
  ELSIF v = 'settings' THEN RETURN lab_settings_view();
  ELSIF v = 'statistics' THEN RETURN lab_statistics(s);
  ELSIF v = 'status' THEN RETURN lab_status_view();      -- sql/status.sql (status.example.net)
  ELSIF v = 'mcp_brief' THEN RETURN lab_mcp_brief();
  ELSIF v = 'mcp_items' THEN RETURN lab_mcp_cap((SELECT jsonb_agg(i.j || jsonb_build_object('class', i.cls) ORDER BY i.ord DESC NULLS LAST)
                                     FROM lab_mcp_items() i WHERE s = '' OR i.cls = s), 300);
  ELSIF v = 'mcp_health' THEN RETURN lab_mcp_health(CASE WHEN s ~ '^[0-9]{1,3}$' THEN s::int ELSE 7 END);
  ELSIF v = 'mcp_containers' THEN RETURN lab_mcp_containers(coalesce(s, ''));
  ELSIF v = 'mcp_routes' THEN RETURN lab_mcp_routes(coalesce(s, ''));
  ELSIF v = 'mcp_infra' THEN RETURN lab_mcp_infra(coalesce(s, ''));
  ELSIF v = 'mcp_changes' THEN
    IF left(s, 1) = '{' THEN
      RETURN lab_mcp_changes(coalesce((s::jsonb->>'hours')::int, 48), 60, coalesce(s::jsonb->>'kind', ''));
    END IF;
    RETURN lab_mcp_changes(CASE WHEN s ~ '^[0-9]{1,4}$' THEN s::int ELSE 48 END);
  ELSIF v = 'kuma' THEN RETURN kuma_stats((SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token'))
                               || jsonb_build_object('agent_view', lab_agent_view(tok, 'kuma'));
  ELSE RETURN lab_overview(tok);
  END IF;
END $$;


-- first n items of a jsonb array plus how many were left out
CREATE OR REPLACE FUNCTION lab_mcp_cap(a jsonb, n int) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT jsonb_build_object('count', jsonb_array_length(coalesce(a, '[]')),
    'items', coalesce((SELECT jsonb_agg(e ORDER BY i) FROM jsonb_array_elements(coalesce(a, '[]')) WITH ORDINALITY t(e, i) WHERE i <= n), '[]'));
$$;


-- ---------------------------------------------------------------- infrastructure feeds (MCP containers / routes / infra_health)
-- Built only from data the hub already collects. Docker/systemd rows are a snapshot (tools/collect_inventory.py import,
-- cmdb_worker discovery jobs), so every feed reports its observed_at; Traefik routes and Proxmox placement come from
-- the 6-hourly topology refresh (agents-cmdb-topology.timer on 192.0.2.29); CMDB health checks run every ~2 min.
-- Backup and capacity checks cover the configured critical datasets and volumes.

-- one row per observed container with a derived health: restarting | unhealthy | starting | exited_error | stopped |
-- exited_ok | asleep (Sablier) | excepted (listed in the failed-units inventory check's except) | healthy | running.
-- Exit 0 = one-shot finished; 130/137/143 = stopped on purpose.
CREATE OR REPLACE FUNCTION lab_mcp_container_rows() RETURNS TABLE (host text, host_name text, container text, project text,
  health text, status text, image text, observed_at timestamptz) LANGUAGE sql STABLE AS $$
  SELECT o.host, e.details->>'name', o.service, o.metadata->>'compose_project',
    CASE WHEN h.status = 'asleep' AND o.state <> 'running' THEN 'asleep'
         WHEN o.state <> 'running' AND lab_inventory_excepted(o.host, o.service) THEN 'excepted'
         WHEN o.state = 'restarting' THEN 'restarting'
         WHEN o.metadata->>'status_text' ~* '\(unhealthy\)' THEN 'unhealthy'
         WHEN o.metadata->>'status_text' ~* '\(health: starting\)' THEN 'starting'
         WHEN o.state = 'exited' AND o.metadata->>'status_text' ~ '^Exited \(0\)' THEN 'exited_ok'
         WHEN o.state = 'exited' AND o.metadata->>'status_text' ~ '^Exited \((130|137|143)\)' THEN 'stopped'
         WHEN o.state IN ('exited', 'dead') THEN 'exited_error'
         WHEN o.metadata->>'status_text' ~* '\(healthy\)' THEN 'healthy'
         ELSE o.state END,
    o.metadata->>'status_text', o.metadata->>'image', o.observed_at
  FROM lab_cmdb_observed_service o
  LEFT JOIN lab_cmdb_entity e ON e.entity = 'server:' || o.host
  LEFT JOIN lab_cmdb_health h ON h.entity = 'service:' || o.host || ':' || o.service
  WHERE o.kind = 'docker';
$$;

-- s: {"host": ip or name, "state": problem (default) | unhealthy | restarting | exited | running | all, "q": text, "limit": n}
CREATE OR REPLACE FUNCTION lab_mcp_containers(s text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH a AS (SELECT CASE WHEN s ~ '^\s*\{' THEN s::jsonb ELSE jsonb_build_object('host', nullif(s, '')) END a),
  p AS (SELECT nullif(a->>'host', '') host, coalesce(nullif(a->>'state', ''), 'problem') st, nullif(a->>'q', '') q,
               CASE WHEN a->>'limit' ~ '^[0-9]{1,3}$' THEN greatest((a->>'limit')::int, 1) ELSE 60 END lim FROM a),
  r AS (SELECT c.* FROM lab_mcp_container_rows() c, p
        WHERE (p.host IS NULL OR c.host = p.host OR c.host_name ILIKE p.host)
          AND (p.q IS NULL OR concat_ws(' ', c.container, c.project, c.image, c.host_name) ILIKE '%' || p.q || '%')),
  f AS (SELECT r.* FROM r, p WHERE CASE p.st
          WHEN 'problem' THEN r.health IN ('restarting', 'unhealthy', 'exited_error')
          WHEN 'exited' THEN r.health IN ('exited_error', 'exited_ok', 'stopped', 'excepted')
          WHEN 'running' THEN r.health IN ('running', 'healthy', 'unhealthy', 'starting')
          WHEN 'all' THEN true ELSE r.health = p.st END)
  SELECT jsonb_build_object(
    'observed_at', (SELECT max(observed_at) FROM r),
    'age_hours', (SELECT round(extract(epoch FROM now() - max(observed_at)) / 3600) FROM r),
    'note', 'docker ps snapshot, not live: verify on the host (docker ps -a) before acting',
    'by_health', (SELECT jsonb_object_agg(health, n) FROM (SELECT health, count(*) n FROM r GROUP BY 1) x),
    'hosts', (SELECT count(DISTINCT host) FROM r),
    'filter', (SELECT st FROM p))
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('host', host, 'host_name', host_name, 'container', container,
         'project', project, 'health', health, 'status', status, 'image', image))
         ORDER BY array_position(ARRAY['restarting','unhealthy','exited_error','starting'], health), host, container) FROM f),
       (SELECT lim FROM p));
$$;

-- Traefik routes (group:route:<traefik>:<router>) with their backend, the CI it resolves to and that CI's health check.
-- s: {"q": text matched against router, rule, backend, target, "problem": true = only unmapped / backend not up, "limit": n}
CREATE OR REPLACE FUNCTION lab_mcp_routes(s text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH a AS (SELECT CASE WHEN s ~ '^\s*\{' THEN s::jsonb ELSE jsonb_build_object('q', nullif(s, '')) END a),
  p AS (SELECT nullif(a->>'q', '') q, coalesce((a->>'problem')::boolean, false) prob,
               CASE WHEN a->>'limit' ~ '^[0-9]{1,3}$' THEN greatest((a->>'limit')::int, 1) ELSE 60 END lim FROM a),
  r AS (
    SELECT split_part(x.child, ':', 4) router, x.evidence->>'traefik' traefik, x.evidence->>'rule' rule,
           x.evidence->>'backend' backend, x.parent target, coalesce(e.details->>'name', x.parent) target_name,
           coalesce(h.status, 'unchecked') target_health, x.requirement, x.last_seen, x.child key
    FROM lab_cmdb_relation x
    LEFT JOIN lab_cmdb_entity e ON e.entity = x.parent
    LEFT JOIN lab_cmdb_health h ON h.entity = x.parent
    WHERE x.child LIKE 'group:route:%' AND x.kind = 'exposed_by' AND x.state = 'current'
    UNION ALL
    SELECT split_part(g.subject, ':', 4), g.evidence->>'traefik', g.evidence->>'rule', g.evidence->>'backend', NULL, NULL,
           'unmapped', NULL, g.at, g.subject
    FROM lab_cmdb_relation_gap g
    WHERE g.subject LIKE 'group:route:%' AND g.status = 'open' AND g.kind = 'exposed_by'
      AND NOT EXISTS (SELECT 1 FROM lab_cmdb_relation x WHERE x.child = g.subject AND x.kind = 'exposed_by' AND x.state = 'current')),
  f AS (SELECT r.* FROM r, p
        WHERE (p.q IS NULL OR concat_ws(' ', r.router, r.rule, r.backend, r.target, r.target_name) ILIKE '%' || p.q || '%')
          AND (NOT p.prob OR r.target_health NOT IN ('up', 'asleep', 'ignored', 'unchecked')))
  SELECT jsonb_build_object(
    'refreshed_at', (SELECT max(last_seen) FROM r WHERE target IS NOT NULL),
    'source', (SELECT (summary->'traefik'->>'status') || coalesce(': ' || nullif(summary->'traefik'->>'detail', ''), '')
               FROM lab_cmdb_refresh WHERE summary ? 'traefik' ORDER BY refresh_id DESC LIMIT 1),
    'total', (SELECT count(*) FROM r),
    'by_target_health', (SELECT jsonb_object_agg(target_health, n) FROM (SELECT target_health, count(*) n FROM r GROUP BY 1) x),
    'note', CASE WHEN EXISTS (SELECT 1 FROM r WHERE rule IS NOT NULL) THEN NULL
                 ELSE 'host rules not collected yet: match on router name or backend; the wiki page of the service names its domain' END)
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('router', router, 'rule', rule, 'traefik', traefik,
         'backend', backend, 'target', target, 'target_name', NULLIF(target_name, target), 'target_health', target_health,
         'optional', CASE WHEN requirement = 'optional' THEN true END))
         ORDER BY array_position(ARRAY['down','unmapped'], target_health), router) FROM f), (SELECT lim FROM p));
$$;

-- s: {"kind": summary (default) | units | guests | storage | checks | patches | certs, "host": ip or name, "limit": n}
--   summary  every feed with its freshness and problem counts, plus the feeds that have no collector
--   units    failed systemd units;  guests  Proxmox guests (status filter via "state");  storage  datastores and their guests
--   checks   CMDB health checks that are not up (down / asleep / ignored)
--   patches  hosts with pending security updates / reboot / collector error (all hosts with "host");  certs  TLS expiry by hostname
CREATE OR REPLACE FUNCTION lab_mcp_infra(s text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH a AS (SELECT CASE WHEN s ~ '^\s*\{' THEN s::jsonb ELSE jsonb_build_object('kind', nullif(s, '')) END a),
  p AS (SELECT coalesce(nullif(a->>'kind', ''), 'summary') view, nullif(a->>'host', '') host, nullif(a->>'state', '') st,
               CASE WHEN a->>'limit' ~ '^[0-9]{1,3}$' THEN greatest((a->>'limit')::int, 1) ELSE 60 END lim FROM a),
  srv AS (SELECT split_part(entity, ':', 2) ip, details->>'name' name FROM lab_cmdb_entity WHERE entity LIKE 'server:%'),
  hostok AS (SELECT ip FROM srv, p WHERE p.host IS NULL OR srv.ip = p.host OR srv.name ILIKE p.host),
  units AS (SELECT o.host, s2.name host_name, o.service unit, o.observed_at FROM lab_cmdb_observed_service o
            LEFT JOIN srv s2 ON s2.ip = o.host WHERE o.kind = 'systemd' AND o.state = 'failed'
              AND NOT lab_inventory_excepted(o.host, o.service)),
  guests AS (SELECT g.node, g.host node_ip, g.vmid, g.kind guest_kind, g.name, g.status, g.observed_at FROM lab_cmdb_guest g),
  ds AS (SELECT split_part(x.parent, ':', 3) node_ip, split_part(x.parent, ':', 4) datastore, count(*) guests,
                jsonb_agg(split_part(x.child, ':', 3)::int ORDER BY split_part(x.child, ':', 3)::int) vmids, max(x.last_seen) last_seen
         FROM lab_cmdb_relation x WHERE x.kind = 'uses_storage' AND x.state = 'current' GROUP BY 1, 2),
  checks AS (SELECT h.entity, h.status, h.detail, h.checked_at FROM lab_cmdb_health h WHERE h.status <> 'up'),
  lastref AS (SELECT * FROM lab_cmdb_refresh ORDER BY refresh_id DESC LIMIT 1)
  SELECT CASE (SELECT view FROM p)
  WHEN 'units' THEN jsonb_build_object('observed_at', (SELECT max(observed_at) FROM units),
      'note', 'systemctl snapshot, not live: verify with systemctl --failed. Intended failures (health/checks/' || coalesce(lab_site_text('worker'), '<host>') || '.toml failed-units except) are left out',
      'excepted', (SELECT count(*) FROM lab_cmdb_observed_service o WHERE o.kind = 'systemd' AND o.state = 'failed' AND lab_inventory_excepted(o.host, o.service)))
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('host', host, 'host_name', host_name, 'unit', unit)) ORDER BY host, unit)
                    FROM units WHERE host IN (SELECT ip FROM hostok) OR (SELECT host FROM p) IS NULL), (SELECT lim FROM p))
  WHEN 'guests' THEN jsonb_build_object('observed_at', (SELECT max(observed_at) FROM guests),
      'by_status', (SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) n FROM guests GROUP BY 1) x))
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_build_object('node', node, 'node_ip', node_ip, 'vmid', vmid, 'kind', guest_kind, 'name', name, 'status', status)
                      ORDER BY status <> 'stopped', node, vmid)
                    FROM guests g, p WHERE (p.host IS NULL OR g.node_ip = p.host OR g.node ILIKE p.host OR g.name ILIKE p.host)
                      AND (p.st IS NULL OR g.status = p.st)), (SELECT lim FROM p))
  WHEN 'storage' THEN jsonb_build_object('note', 'which guest uses which datastore; usage/free space is not collected yet')
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_build_object('node_ip', node_ip, 'node', (SELECT name FROM srv WHERE ip = ds.node_ip),
                      'datastore', datastore, 'guests', guests, 'vmids', vmids) ORDER BY node_ip, datastore)
                    FROM ds, p WHERE p.host IS NULL OR ds.node_ip IN (SELECT ip FROM hostok)), (SELECT lim FROM p))
  WHEN 'patches' THEN jsonb_build_object('observed_at', (SELECT max(observed_at) FROM lab_host_patch),
      'note', 'apt-get -s against each host''s current package lists (daily sweep); security = from a -security pocket')
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('host', hp.host,
         'name', (SELECT details->>'name' FROM lab_cmdb_entity WHERE entity = 'server:' || hp.host),
         'security', NULLIF(hp.security_n, 0), 'security_pkgs', (SELECT jsonb_agg(x->>'name') FROM (SELECT x FROM jsonb_array_elements(hp.security) x LIMIT 8) q),
         'security_since', hp.security_since, 'other', NULLIF(hp.other_n, 0),
         'reboot', CASE WHEN hp.reboot_required OR hp.kernel_pending THEN coalesce('since ' || to_char(hp.reboot_since, 'YYYY-MM-DD'), 'yes') END,
         'kernel', CASE WHEN hp.kernel_pending THEN hp.kernel_running || ' -> ' || hp.kernel_installed END,
         'error', CASE WHEN hp.checked_at > coalesce(hp.observed_at, '-infinity') THEN hp.error END,
         'protected', (SELECT why FROM lab_patch_protected() x WHERE x.host = hp.host LIMIT 1),
         'observed_at', hp.observed_at))
         ORDER BY hp.security_n DESC, (hp.reboot_required OR hp.kernel_pending) DESC, hp.other_n DESC, hp.host)
       FROM lab_host_patch hp, p WHERE (p.host IS NULL OR hp.host IN (SELECT ip FROM hostok))
         AND (p.host IS NOT NULL OR hp.security_n > 0 OR hp.reboot_required OR hp.kernel_pending OR hp.error IS NOT NULL)), (SELECT lim FROM p))
  WHEN 'certs' THEN jsonb_build_object('observed_at', (SELECT max(observed_at) FROM lab_tls_cert), 'note', 'soonest expiry first; probed with SNI at the Traefik that routes the hostname')
    || lab_mcp_cap((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('hostname', hostname, 'traefik', traefik, 'not_after', not_after,
         'days', round(extract(epoch FROM not_after - now()) / 86400), 'issuer', issuer, 'verified', verified, 'error', error)) ORDER BY not_after NULLS FIRST)
       FROM lab_tls_cert), (SELECT lim FROM p))
  WHEN 'checks' THEN lab_mcp_cap((SELECT jsonb_agg(jsonb_build_object('ci', entity, 'status', status, 'detail', lab_left(detail, 200), 'checked_at', checked_at)
                      ORDER BY status <> 'down', entity) FROM checks), (SELECT lim FROM p))
  ELSE jsonb_build_object(
    'containers', (SELECT jsonb_build_object('observed_at', max(observed_at), 'total', count(*),
        'restarting', count(*) FILTER (WHERE health = 'restarting'), 'unhealthy', count(*) FILTER (WHERE health = 'unhealthy'),
        'exited_error', count(*) FILTER (WHERE health = 'exited_error'), 'excepted', count(*) FILTER (WHERE health = 'excepted'),
        'hosts', count(DISTINCT host), 'tool', 'containers')
      FROM lab_mcp_container_rows()),
    'systemd', (SELECT jsonb_build_object('observed_at', max(observed_at), 'units', count(*),
        'failed', count(*) FILTER (WHERE state = 'failed' AND NOT lab_inventory_excepted(host, service)),
        'excepted', count(*) FILTER (WHERE state = 'failed' AND lab_inventory_excepted(host, service)),
        'hosts', count(DISTINCT host), 'tool', 'infra_health kind=units') FROM lab_cmdb_observed_service WHERE kind = 'systemd'),
    'proxmox_guests', (SELECT jsonb_build_object('observed_at', max(observed_at), 'total', count(*), 'stopped', count(*) FILTER (WHERE status = 'stopped'),
        'tool', 'infra_health kind=guests') FROM guests),
    'datastores', (SELECT jsonb_build_object('refreshed_at', max(last_seen), 'total', count(*), 'tool', 'infra_health kind=storage') FROM ds),
    'routes', (SELECT jsonb_build_object('refreshed_at', max(last_seen), 'total', count(*), 'tool', 'routes')
      FROM lab_cmdb_relation WHERE child LIKE 'group:route:%' AND kind = 'exposed_by' AND state = 'current'),
    'health_checks', (SELECT jsonb_build_object('last_check', max(checked_at), 'total', count(*),
        'down', count(*) FILTER (WHERE status = 'down'), 'asleep', count(*) FILTER (WHERE status = 'asleep'), 'tool', 'infra_health kind=checks')
      FROM lab_cmdb_health),
    'backup_and_capacity', (SELECT coalesce(jsonb_agg(jsonb_build_object(
      'check', c.id, 'kind', c.kind, 'status', coalesce(s.status, 'pending'),
      'detail', s.detail, 'checked_at', s.checked_at) ORDER BY c.kind, c.id), '[]')
      FROM lab_health_check c LEFT JOIN lab_health_state s ON s.check_id = c.id
      WHERE c.enabled AND c.kind IN ('backup', 'artifact', 'disk')),
    'topology_refresh', (SELECT jsonb_build_object('finished_at', finished_at, 'status', status,
        'sources', (SELECT jsonb_object_agg(k, v->>'status' || coalesce(' (' || nullif(v->>'detail', '') || ')', '')) FROM jsonb_each(summary) t(k, v)))
      FROM lastref),
    'patches', (SELECT jsonb_build_object('observed_at', max(observed_at), 'hosts', count(*) FILTER (WHERE observed_at IS NOT NULL),
        'not_reached', count(*) FILTER (WHERE error IS NOT NULL AND checked_at > coalesce(observed_at, '-infinity')),
        'security_pending_hosts', count(*) FILTER (WHERE security_n > 0),
        'security_pending_30d', count(*) FILTER (WHERE security_since < now() - interval '30 days'),
        'reboot_required', count(*) FILTER (WHERE reboot_required OR kernel_pending),
        'last_patch_run', (SELECT jsonb_build_object('run_id', run_id, 'mode', mode, 'at', min(started_at),
                             'by_status', jsonb_object_agg(status, n)) FROM (
                             SELECT run_id, mode, status, count(*) n, min(started_at) started_at FROM lab_patch_run
                             WHERE run_id = (SELECT run_id FROM lab_patch_run ORDER BY id DESC LIMIT 1) GROUP BY 1, 2, 3) q GROUP BY run_id, mode),
        'tool', 'infra_health kind=patches') FROM lab_host_patch),
    'certificates', (SELECT jsonb_build_object('observed_at', max(observed_at), 'hostnames', count(*),
        'expiring_14d', count(*) FILTER (WHERE not_after < now() + interval '14 days'),
        'invalid', count(*) FILTER (WHERE verified IS NOT TRUE),
        'soonest', min(not_after), 'tool', 'infra_health kind=certs') FROM lab_tls_cert),
    'not_collected', jsonb_build_object(
      'edge_traefik_certs', 'certs come from the internal Traefik' || coalesce(' (' || lab_site_text('internal_traefik') || ')', '') || ' Host rules; the edge Traefik has no rule data'))
  END;
$$;


-- The priority brief, short (target < 8k chars). Every open item is put in exactly one section and checked against
-- what the hub knows now: Kuma monitor state, the Wazuh group's last alert, snooze / patch / plan state.
-- Every open item, in exactly one class (act_now, needs_robin, agent_problem, likely_resolved, in_progress, patchable,
-- waiting_on_vendor, scheduled), checked against what the hub knows now. j.tickets lists the INC-* refs.
CREATE OR REPLACE FUNCTION lab_mcp_items() RETURNS TABLE (cls text, j jsonb, ord timestamptz) LANGUAGE sql STABLE AS $$
  WITH wz AS (
    SELECT g.*, substring(g.description FROM '^CVE-[0-9]+-[0-9]+ affects (.+)$') pkg,
           g.analysis->>'patch_available' = 'false' OR g.analysis->>'awaiting_patch' = 'true'
             OR g.analysis->>'batch_followup' = 'vendor' vendor,
           g.analysis->>'plan_decided' = 'true' decided,
           (g.snoozed_until > now() OR
            (g.snoozed_until IS NOT NULL AND g.analysis->>'batch_followup' IN ('evidence', 'host', 'vendor'))) snoozed
    FROM wazuh_alert_group g WHERE g.status IN ('needs_action', 'error', 'analyzing', 'remediating')),
  wcls AS (
    SELECT w.*, CASE
      WHEN w.status IN ('analyzing', 'remediating') AND coalesce(w.analysis_started_at, w.last_seen) < now() - interval '2 hours' THEN 'agent_problem'
      -- a queued CVE mitigation template waits for Robin's approval like any repair plan
      WHEN w.status = 'remediating' AND w.analysis->>'guarded_plan_ready' = 'true'
           AND w.analysis->>'cve_change' = 'mitigate' THEN 'needs_robin'
      WHEN w.status IN ('analyzing', 'remediating') OR w.recheck_requested_at IS NOT NULL THEN 'in_progress'
      WHEN w.status = 'error' THEN 'agent_problem'
      -- A verified temporary mitigation also marks the plan decided. Keep tracking the patch.
      WHEN w.decided AND w.mitigation_applied_at IS NULL THEN 'needs_robin'
      WHEN w.vendor THEN 'waiting_on_vendor'
      WHEN w.snoozed THEN 'scheduled'
      WHEN w.pkg IS NULL AND w.last_seen < now() - interval '48 hours' THEN 'likely_resolved'
      WHEN w.pkg IS NULL OR w.severity IN ('high', 'critical') THEN 'act_now'
      ELSE 'patchable' END cls
    FROM wz w),
  -- CVE findings bundle per host + package: one line for "5 CVEs in linux-image-... on 192.0.2.45"
  wbundle AS (
    SELECT cls, jsonb_build_object(
      'tickets', jsonb_agg('INC-W-' || id ORDER BY id), 'host', agent,
      'what', CASE WHEN max(pkg) IS NOT NULL THEN count(*) || ' CVE' || CASE WHEN count(*) > 1 THEN 's' ELSE '' END || ' in ' || max(pkg) ELSE max(description) END,
      'severity', (array_agg(severity ORDER BY wazuh_sev_rank(severity) DESC))[1],
      'why', CASE cls
        WHEN 'waiting_on_vendor' THEN CASE
          WHEN bool_or(mitigation_applied_at IS NOT NULL AND coalesce(mitigation->>'kind', '') = 'existing_control')
            THEN 'mitigated (existing control)'
          WHEN bool_or(mitigation_applied_at IS NOT NULL)
            THEN 'mitigated (applied ' || to_char(min(mitigation_applied_at), 'YYYY-MM-DD') || ')'
          WHEN bool_or(analysis->>'guarded_plan_ready' = 'true' AND analysis->>'cve_change' = 'mitigate')
            THEN 'mitigation ready for approval'
          ELSE 'no mitigation: ' || coalesce(nullif(max(analysis->'mitigation_research'->>'blocker'), ''),
                                              max(analysis->'mitigation_research'->>'status'), 'no patch yet') END
            || coalesce(', next patch check ' || to_char(min(snoozed_until), 'YYYY-MM-DD'), '')
        WHEN 'scheduled' THEN CASE WHEN bool_or(analysis->>'batch_followup' IN ('evidence', 'host'))
                                    THEN 'automatic evidence recheck ' ELSE 'snoozed, re-check ' END
                                  || to_char(min(snoozed_until), 'YYYY-MM-DD HH24:MI')
        WHEN 'patchable' THEN 'patch available or unknown, not snoozed'
        WHEN 'needs_robin' THEN CASE WHEN bool_or(analysis->>'guarded_plan_ready' = 'true' AND analysis->>'cve_change' = 'mitigate')
                                     THEN 'mitigation ready for approval (' || coalesce(max(analysis->'mitigation'->>'template'), 'CVE template') || ')'
                                     ELSE 'repair plan answered (declined or failed), finding still open: close it out' END
        WHEN 'likely_resolved' THEN 'no new alert since ' || to_char(max(last_seen), 'YYYY-MM-DD HH24:MI')
        WHEN 'in_progress' THEN string_agg(DISTINCT CASE WHEN recheck_requested_at IS NOT NULL THEN 're-check queued' ELSE status END, ', ')
        WHEN 'agent_problem' THEN CASE WHEN bool_or(status = 'error') THEN 'Wazuh analysis failed'
                                       ELSE 'stuck in ' || max(status) || ' since ' || to_char(min(coalesce(analysis_started_at, last_seen)), 'YYYY-MM-DD HH24:MI') END
        ELSE coalesce(lab_left(max(summary), 160), 'open') END,
      'last_alert', max(last_seen)) j, max(last_seen) ord
    FROM wcls GROUP BY cls, agent, coalesce(pkg, id::text)),
  -- Kuma: DOWN runs still unacknowledged / not handled in the last 7 days, judged by the monitor's state now
  kr AS (
    SELECT r.*, kuma_monitor_up(r.monitor) up_now, lab_kuma_alert_title(r) alert_title,
           (SELECT max(received_at) FROM kuma_agent_run u WHERE u.monitor = r.monitor AND u.alert_status = 1) last_up
    FROM kuma_agent_run r
    WHERE r.alert_status = 0 AND r.ack_at IS NULL AND r.received_at > now() - interval '7 days'
      AND (r.attention OR r.outcome IN ('agent_error', 'not_investigated', 'no_outcome'))),
  kitems AS (
    SELECT CASE WHEN up_now THEN 'likely_resolved' ELSE 'act_now' END cls,
      jsonb_build_object('tickets', jsonb_build_array('INC-K-' || exec_id), 'host', target, 'what', alert_title,
        'why', CASE WHEN up_now THEN 'monitor UP again' || coalesce(' since ' || to_char(last_up, 'YYYY-MM-DD HH24:MI'), '') || '; outcome was ' || outcome
                    ELSE 'monitor still DOWN; outcome ' || outcome END) j, received_at ord
    FROM kr),
  -- monitors down right now that have no open ticket above
  kdown AS (
    SELECT 'act_now' cls, jsonb_build_object('host', max(target), 'what', monitor || ' is DOWN', 'why', 'last DOWN alert ' || to_char(max(received_at), 'YYYY-MM-DD HH24:MI')) j, max(received_at) ord
    FROM kuma_agent_run d WHERE d.received_at > now() - interval '30 days' AND d.monitor IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM kr WHERE kr.monitor = d.monitor) AND NOT kuma_muted(d.monitor)
    GROUP BY monitor HAVING kuma_monitor_up(monitor) = false),
  approvals AS (
    SELECT 'needs_robin' cls, jsonb_build_object('ref', 'approval #' || id, 'host', host, 'what', coalesce(service, class),
      'why', CASE WHEN class = 'repair_plan' THEN 'repair plan waiting for approval in the app' ELSE 'command flagged by the safety filter' END) j, requested_at ord
    FROM kuma_command WHERE status = 'pending'),
  scout AS (
    SELECT 'needs_robin' cls, jsonb_build_object('ref', 'scout #' || id, 'host', subject, 'what', title, 'why', 'Scout finding (' || kind || ') to decide') j, created_at ord
    FROM lab_scout_finding WHERE status = 'open' AND kind IN ('new', 'missing', 'removal', 'changed')),
  runs AS (   -- failed runs nobody acknowledged, one line per agent + failing node + error
    SELECT 'agent_problem' cls, jsonb_build_object('agent', a.slug, 'what', count(*) || '× failed in ' || coalesce(a.error_node, '?'),
      'why', lab_left(coalesce(a.error, a.status), 160), 'last_run', max(a.exec_id),
      'later_ok', false) j, max(a.started_at) ord
    FROM lab_activity a WHERE a.status IN ('error', 'crashed') AND a.ack_at IS NULL AND NOT lab_run_recovered(a) AND a.started_at > now() - interval '14 days'
    GROUP BY a.slug, a.error_node, lab_left(coalesce(a.error, a.status), 160)),
  stale AS (
    SELECT 'agent_problem' cls, jsonb_build_object('agent', slug, 'what', 'collector has not synced', 'why', 'last sync ' || coalesce(to_char(last_sync, 'YYYY-MM-DD HH24:MI'), 'never')) j, last_sync ord
    FROM lab_agent g WHERE enabled AND (last_sync IS NULL OR last_sync < now() - interval '15 minutes')
      AND (EXISTS (SELECT FROM lab_native_schedule n WHERE n.slug = g.slug)
        OR workflow_id NOT LIKE 'pending:%' AND NOT lab_agent_runtime_native(slug))),
  -- containers restarting / unhealthy in the docker snapshot (only while the snapshot is under 48h old)
  ctr AS (
    SELECT 'act_now' cls, jsonb_build_object('host', c.host, 'what', 'container ' || c.container || ' ' || c.health,
      'why', coalesce(c.status, c.health) || ', observed ' || to_char(c.observed_at, 'YYYY-MM-DD HH24:MI') || ' (snapshot; check docker ps)',
      'ci', 'service:' || c.host || ':' || c.container) j, c.observed_at ord
    FROM lab_mcp_container_rows() c WHERE c.health IN ('restarting', 'unhealthy') AND c.observed_at > now() - interval '48 hours'
      AND NOT EXISTS (SELECT 1 FROM lab_health_incident i
                      WHERE i.entity = 'service:' || c.host || ':' || c.container AND i.resolved_at IS NULL)
      AND NOT EXISTS (
        SELECT 1 FROM lab_health_check hc JOIN lab_health_state hs ON hs.check_id = hc.id
        WHERE hc.entity = 'service:' || c.host || ':' || c.container AND hc.enabled AND hc.kind = 'container'
          AND hs.checked_at > c.observed_at AND hs.checked_at > now() - make_interval(secs => 3 * hc.interval_s)
          AND hs.status IN ('up', 'asleep'))),
  -- CMDB health checks failing now (asleep / ignored are not failures)
  chk AS (
    SELECT 'act_now' cls, jsonb_build_object('ci', h.entity, 'host', split_part(h.entity, ':', 2), 'what', coalesce(e.details->>'name', h.entity) || ' health check down',
      'why', lab_left(h.detail, 160) || ', checked ' || to_char(h.checked_at, 'YYYY-MM-DD HH24:MI')) j, h.checked_at ord
    FROM lab_cmdb_health h LEFT JOIN lab_cmdb_entity e ON e.entity = h.entity WHERE h.status = 'down'
      AND NOT EXISTS (SELECT 1 FROM lab_health_check c WHERE c.entity = h.entity)),   -- typed checks report as INC-H (hitems), parked checks stay quiet
  -- topology refresh (routes, guest placement) stale or a source failed
  topo AS (
    SELECT 'agent_problem' cls, jsonb_build_object('agent', 'cmdb-topology', 'what', CASE WHEN r.finished_at < now() - interval '8 hours' OR r.finished_at IS NULL
        THEN 'topology refresh has not finished since ' || coalesce(to_char(r.finished_at, 'YYYY-MM-DD HH24:MI'), 'start') ELSE 'topology refresh source failed' END,
      'why', coalesce((SELECT string_agg(k || ': ' || coalesce(v->>'detail', 'failed'), '; ') FROM jsonb_each(r.summary) t(k, v) WHERE v->>'status' = 'failed'),
                      'agents-cmdb-topology.timer on ' || coalesce(lab_site_text('jumphost'), 'the jumphost') || ', every 6h')) j, r.started_at ord
    FROM (SELECT * FROM lab_cmdb_refresh ORDER BY refresh_id DESC LIMIT 1) r
    WHERE r.finished_at IS NULL AND r.started_at < now() - interval '1 hour' OR r.finished_at < now() - interval '8 hours'
       OR EXISTS (SELECT 1 FROM jsonb_each(r.summary) t(k, v) WHERE v->>'status' = 'failed')),
  -- native health checks: open INC-H (act_now), carried ones only counted on the parent; broken checks = agent_problem
  hitems AS (
    SELECT 'act_now' cls, jsonb_build_object('tickets', jsonb_build_array('INC-H-' || i.id), 'host', split_part(i.entity, ':', 2),
      'ci', i.entity, 'what', lab_health_alert_title(i),
      'why', lab_left(i.last_detail, 160) || ' · ' || i.fails || ' failures since ' || to_char(i.opened_at, 'YYYY-MM-DD HH24:MI')
             || coalesce(' · carries ' || nullif((SELECT count(*) FROM lab_health_incident c WHERE c.suppressed_by = i.id AND c.resolved_at IS NULL), 0) || ' more', '')
             || CASE WHEN i.ack_at IS NOT NULL THEN ' · acknowledged' ELSE '' END) j, i.opened_at ord
    FROM lab_health_incident i WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL
    UNION ALL
    SELECT 'agent_problem', jsonb_build_object('ci', c.entity, 'what', 'health check ' || c.name || ' cannot run',
      'why', lab_left(s.detail, 160) || ' (fix health/checks/' || coalesce(c.file, '?') || ')'), s.since
    FROM lab_health_check c JOIN lab_health_state s ON s.check_id = c.id WHERE c.enabled AND s.status = 'error' AND s.errors >= 3),
  allitems AS (
    SELECT cls, j, ord FROM hitems UNION ALL SELECT cls, j, ord FROM wbundle UNION ALL SELECT * FROM kitems UNION ALL SELECT * FROM kdown UNION ALL SELECT * FROM approvals
    UNION ALL SELECT * FROM scout UNION ALL SELECT * FROM runs UNION ALL SELECT * FROM stale
    UNION ALL SELECT * FROM ctr UNION ALL SELECT * FROM chk UNION ALL SELECT * FROM topo)
  SELECT cls, j, ord FROM allitems;
$$;


CREATE OR REPLACE FUNCTION lab_mcp_brief() RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH sec AS (SELECT cls, jsonb_agg(j ORDER BY ord DESC NULLS LAST) a FROM lab_mcp_items() GROUP BY cls)
  SELECT jsonb_build_object(
    'generated_at', now(),
    'legend', 'act_now: broken now, worth fixing. needs_robin: waits on a human decision in the app (a pending CVE mitigation proposal is one). agent_problem: the built-in agents failed. likely_resolved: open record but live state says fine (evidence in why) - verify, then incident_resolve. patchable: CVE with a patch, not urgent. waiting_on_vendor / scheduled: nothing to do until the date; waiting_on_vendor why says mitigated (existing control / applied date), mitigation ready for approval, or no mitigation: <blocker>.',
    'act_now', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'act_now'), 10),
    'needs_robin', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'needs_robin'), 8),
    'agent_problems', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'agent_problem'), 8),
    'likely_resolved', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'likely_resolved'), 8),
    'in_progress', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'in_progress'), 5),
    'patchable', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'patchable'), 6),
    'waiting_on_vendor', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'waiting_on_vendor'), 5),
    'scheduled', lab_mcp_cap((SELECT a FROM sec WHERE cls = 'scheduled'), 5),
    'agents', (SELECT jsonb_object_agg(slug, jsonb_build_object(
        'runs_24h', (SELECT count(*) FROM lab_activity x WHERE x.slug = g.slug AND x.started_at > now() - interval '24 hours'),
        'failed_24h', (SELECT count(*) FROM lab_activity x WHERE x.slug = g.slug AND x.started_at > now() - interval '24 hours' AND x.status IN ('error', 'crashed')),
        'llm_fallback_24h', (SELECT count(*) FROM lab_activity x WHERE x.slug = g.slug AND x.started_at > now() - interval '24 hours' AND x.fallback)))
      FROM lab_agent g WHERE g.enabled));
$$;


-- Recurring weak spots of the built-in agents over the last d days, grouped so patterns show without reading runs.
CREATE OR REPLACE FUNCTION lab_mcp_health(d int) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH a AS (SELECT * FROM lab_activity WHERE started_at > now() - make_interval(days => greatest(1, least(d, 90)))),
  norm AS (SELECT a.*, lab_left(regexp_replace(coalesce(a.error, ''), '[0-9a-f]{8,}|[0-9]+', 'N', 'g'), 140) nerr FROM a),
  llm AS (SELECT a.slug, m->>'node' node, lab_left(regexp_replace(coalesce(m->>'error', '?'), '[0-9]{3,}(?! )|[0-9a-f]{8,}', 'N', 'g'), 120) err, a.exec_id, a.started_at
          FROM a, jsonb_array_elements(CASE WHEN jsonb_typeof(a.models) = 'array' THEN a.models ELSE '[]' END) m WHERE m->>'ok' = 'false'),
  tl AS (SELECT a.slug, t->>'tool' tool, lab_left(regexp_replace(coalesce(t->>'output', t->>'error', '?'), '[0-9]{4,}|[0-9a-f]{8,}', 'N', 'g'), 120) err, a.exec_id, a.started_at
         FROM a, jsonb_array_elements(CASE WHEN jsonb_typeof(a.tools) = 'array' THEN a.tools ELSE '[]' END) t WHERE t->>'ok' = 'false'),
  -- what tools answered (outputs only: plan scripts and prompts mention these words too)
  tout AS (SELECT a.slug, a.exec_id, a.started_at, t->>'tool' tool, coalesce(t->>'output', '') || ' ' || coalesce(t->>'error', '') x
           FROM a, jsonb_array_elements(CASE WHEN jsonb_typeof(a.tools) = 'array' THEN a.tools ELSE '[]' END) t),
  stale AS (SELECT slug, lab_left(regexp_replace(m[1], '[0-9]+([.-][0-9]+)*', 'N', 'g'), 100) reason, exec_id, started_at
            FROM tout, regexp_matches(x, 'PLAN_STALE: *([^"\\\n]{1,100})', 'g') m),
  limits AS (SELECT slug, tool, CASE WHEN x ~ 'TOOL BUDGET USED' THEN 'tool budget used up' WHEN x ~* 'rate.?limit|too many requests|\m429\M' THEN 'rate limited'
                                     WHEN x ~* 'context length|maximum context' THEN 'context too long' END kind, exec_id, started_at
             FROM tout WHERE x ~* 'TOOL BUDGET USED|rate.?limit|too many requests|\m429\M|context length|maximum context')
  SELECT jsonb_build_object(
    'days', d,
    'per_agent', (SELECT jsonb_object_agg(slug, o) FROM (SELECT slug, jsonb_build_object('runs', count(*),
        'agent_runs', count(*) FILTER (WHERE agent_ran), 'failed', count(*) FILTER (WHERE status = 'error'), 'crashed', count(*) FILTER (WHERE status = 'crashed'),
        'llm_fallback_runs', count(*) FILTER (WHERE fallback), 'tool_errors', sum(tool_errors), 'tokens_in', sum(tokens_in),
        'median_secs', round(percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM stopped_at - started_at))::numeric)) o
      FROM a GROUP BY slug) s),
    'run_failures', coalesce((SELECT jsonb_agg(x ORDER BY (x->>'n')::int DESC) FROM (SELECT jsonb_build_object('agent', slug, 'node', error_node, 'error', nerr,
        'n', count(*), 'last_at', max(started_at), 'last_run', max(exec_id), 'unacked', count(*) FILTER (WHERE ack_at IS NULL)) x
      FROM norm WHERE status IN ('error', 'crashed') GROUP BY slug, error_node, nerr ORDER BY count(*) DESC LIMIT 15) q), '[]'),
    'llm_errors', coalesce((SELECT jsonb_agg(x ORDER BY (x->>'n')::int DESC) FROM (SELECT jsonb_build_object('agent', slug, 'node', node, 'error', err,
        'n', count(*), 'runs', count(DISTINCT exec_id), 'last_at', max(started_at), 'last_run', max(exec_id)) x
      FROM llm GROUP BY slug, node, err ORDER BY count(*) DESC LIMIT 12) q), '[]'),
    'tool_errors', coalesce((SELECT jsonb_agg(x ORDER BY (x->>'n')::int DESC) FROM (SELECT jsonb_build_object('agent', slug, 'tool', tool, 'error', err,
        'n', count(*), 'last_at', max(started_at), 'last_run', max(exec_id)) x
      FROM tl GROUP BY slug, tool, err ORDER BY count(*) DESC LIMIT 12) q), '[]'),
    'plan_stale', coalesce((SELECT jsonb_agg(x ORDER BY (x->>'n')::int DESC) FROM (SELECT jsonb_build_object('agent', slug, 'reason', reason,
        'n', count(*), 'last_run', max(exec_id)) x FROM stale GROUP BY slug, reason ORDER BY count(*) DESC LIMIT 10) q), '[]'),
    'limits', coalesce((SELECT jsonb_agg(jsonb_build_object('agent', slug, 'tool', tool, 'kind', kind, 'runs', n, 'last_run', l) ORDER BY n DESC) FROM (
        SELECT slug, tool, kind, count(DISTINCT exec_id) n, max(exec_id) l FROM limits GROUP BY slug, tool, kind) q), '[]'),
    'repair_plans', (SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) n FROM kuma_command
        WHERE requested_at > now() - make_interval(days => d) GROUP BY status) q),
    'dispatches', (SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) n FROM lab_dispatch
        WHERE created_at > now() - make_interval(days => d) GROUP BY status) q));
$$;


-- What changed in the last h hours, newest first: reboots (Kuma), outages, repair plans, Wazuh fixes, dispatches,
-- CMDB discoveries/edits/health flips, Scout device changes. Bulk CMDB relation churn is only counted.
CREATE OR REPLACE FUNCTION lab_mcp_changes(h int, lim int, prefix text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH since AS (SELECT now() - make_interval(hours => greatest(1, least(h, 2160))) t),
  ev AS (
    SELECT received_at at, 'reboot' kind, coalesce(target, monitor) subject, coalesce(title, monitor) what, 'INC-K-' || exec_id ref
      FROM kuma_agent_run, since WHERE received_at > t AND outcome IN ('reboot_window', 'reboot_all_clear')
    UNION ALL
    SELECT received_at, 'outage', coalesce(target, monitor), lab_kuma_alert_title(k) || ' (' || outcome || ')', 'INC-K-' || exec_id
      FROM kuma_agent_run k, since WHERE received_at > t AND alert_status = 0 AND outcome NOT IN ('reboot_window', 'reboot_all_clear', 'reboot_dup')
    UNION ALL
    SELECT coalesce(decided_at, requested_at), 'repair_plan_' || status, host, lab_left(coalesce(service, '') || ': ' || coalesce(split_part(reason, E'\n', 3), class), 160), 'approval #' || id
      FROM kuma_command, since WHERE coalesce(decided_at, requested_at) > t
    UNION ALL
    SELECT coalesce(finished_at, requested_at), 'wazuh_fix_' || status, (SELECT agent FROM wazuh_alert_group g WHERE g.id = group_id), lab_left(coalesce(summary, note, ''), 160), 'INC-W-' || group_id
      FROM wazuh_remediation, since WHERE coalesce(finished_at, requested_at) > t
    UNION ALL
    SELECT resolved_at, 'wazuh_' || status, agent, lab_left(coalesce(display_description, description), 160), 'INC-W-' || id
      FROM wazuh_alert_group, since WHERE resolved_at > t
    UNION ALL
    SELECT coalesce(d.finished_at, d.created_at), 'dispatch_' || d.status, d.source_slug || ':' || d.ref,
           lab_left(CASE WHEN i.id IS NOT NULL THEN lab_health_alert_title(i)
                     WHEN k.alert_status = 0 THEN lab_kuma_alert_title(k) ELSE d.title END, 160), 'dispatch #' || d.id
      FROM lab_dispatch d
      LEFT JOIN lab_health_incident i ON d.source_slug = 'health' AND d.ref = i.id::text
      LEFT JOIN kuma_agent_run k ON d.source_slug = 'kuma' AND d.ref = k.exec_id::text
      CROSS JOIN since WHERE coalesce(d.finished_at, d.created_at) > t
    UNION ALL
    SELECT at, 'cmdb_' || kind || CASE WHEN kind = 'health' THEN '_' || coalesce(evidence->>'status', '?') ELSE '' END, entity,
           lab_left(coalesce(evidence->>'message', evidence->>'note', evidence->>'description', evidence::text), 160), coalesce(actor, '')
      FROM lab_cmdb_history, since WHERE at > t AND kind IN ('discovery', 'gap', 'retire', 'health_check')
    UNION ALL   -- health flips: latest per CI only
    SELECT * FROM (SELECT DISTINCT ON (entity) at, 'cmdb_health_' || coalesce(evidence->>'status', '?'), entity,
           coalesce(lab_cmdb_node(entity)->>'name', entity) || ' is ' || coalesce(evidence->>'status', '?'), coalesce(actor, '')
      FROM lab_cmdb_history h, since WHERE at > t AND kind = 'health'
        AND EXISTS (SELECT 1 FROM lab_cmdb_history x WHERE x.entity = h.entity AND x.kind = 'health' AND x.at > t AND x.evidence->>'status' <> 'up')
      ORDER BY entity, id DESC) hf
    UNION ALL
    SELECT created_at, 'scout_' || kind, subject, lab_left(title, 160), 'scout #' || id
      FROM lab_scout_finding, since WHERE created_at > t
    UNION ALL   -- native health incidents
    SELECT opened_at, 'health_down', entity, lab_left(check_name || ': ' || first_detail, 160), 'INC-H-' || id
      FROM lab_health_incident, since WHERE opened_at > t
    UNION ALL
    SELECT resolved_at, 'health_resolved', entity, lab_left(check_name || ': ' || coalesce(resolution, '') || ' · ' || last_detail, 160), 'INC-H-' || id
      FROM lab_health_incident, since WHERE resolved_at > t)
  SELECT jsonb_build_object('since', (SELECT t FROM since), 'hours', h,
    'counts', (SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM ev GROUP BY kind) q),
    'cmdb_bulk', (SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_cmdb_history, since
                   WHERE at > t AND kind IN ('relation', 'dedupe', 'edit') GROUP BY kind) q),
    'events', coalesce((SELECT jsonb_agg(jsonb_build_object('at', at, 'kind', kind, 'subject', subject, 'what', what, 'ref', ref) ORDER BY at DESC)
      FROM (SELECT * FROM ev WHERE starts_with(kind, prefix) ORDER BY at DESC LIMIT lim) q), '[]'));
$$;

CREATE OR REPLACE FUNCTION lab_mcp_changes(h int, lim int DEFAULT 60) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT lab_mcp_changes(h, lim, '');
$$;
