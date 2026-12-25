-- Syndex native health checks (health/README.md). Typed checks are defined in health/checks/*.toml, pushed here by
-- tools/health.py sync, run by tools/cmdb_worker.py health, and alert as INC-H-<n> incidents.
-- Apply BEFORE lab_agent.sql / incidents.sql / cmdb_topology.sql (their sql functions and views read these tables).
-- Every function here is plpgsql, so the lab_cmdb_* tables it uses only need to exist at call time.

CREATE TABLE IF NOT EXISTS lab_health_check (
  id             text PRIMARY KEY,                 -- <entity>#<name>
  entity         text NOT NULL,
  name           text NOT NULL,
  kind           text NOT NULL CHECK (kind IN ('http','tcp','tls','dns','container','systemd','disk','backup','artifact','inventory','patches','certs')),
  spec           jsonb NOT NULL,                   -- the whole [[check]] table as written
  hash           text NOT NULL,                    -- tools/health_engine.spec_hash(); results must quote it
  interval_s     int NOT NULL DEFAULT 120,
  fails_to_alert int NOT NULL DEFAULT 3,
  enabled        boolean NOT NULL DEFAULT true,
  file           text,
  sync_id        text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS lab_health_check_entity ON lab_health_check(entity);
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'lab_health_check'::regclass
             AND conname = 'lab_health_check_kind_check' AND pg_get_constraintdef(oid) NOT LIKE '%certs%') THEN
    ALTER TABLE lab_health_check DROP CONSTRAINT lab_health_check_kind_check;
    ALTER TABLE lab_health_check ADD CONSTRAINT lab_health_check_kind_check
      CHECK (kind IN ('http', 'tcp', 'tls', 'dns', 'container', 'systemd', 'disk', 'backup', 'artifact', 'inventory', 'patches', 'certs'));
  END IF;
END $$;

-- A monitoring hold is independent of the check definition and survives a file sync.
CREATE TABLE IF NOT EXISTS lab_health_suspension (
  entity text PRIMARY KEY,
  suspended_at timestamptz NOT NULL DEFAULT now(),
  actor text NOT NULL
);

-- One installation-wide pause for alerting. Probes and incident recovery keep running.
CREATE TABLE IF NOT EXISTS lab_health_monitoring_pause (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  paused_until timestamptz NOT NULL,
  changed_at timestamptz NOT NULL,
  actor text NOT NULL
);

CREATE OR REPLACE FUNCTION lab_health_monitoring_paused() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM lab_health_monitoring_pause WHERE paused_until > statement_timestamp());
$$;

CREATE OR REPLACE FUNCTION lab_health_monitoring_pause_state() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT jsonb_build_object('until', paused_until, 'changed_at', changed_at)
    FROM lab_health_monitoring_pause), '{}');
$$;

CREATE OR REPLACE FUNCTION lab_health_owned_scope(root text) RETURNS TABLE(entity text)
LANGUAGE sql STABLE AS $$
  WITH RECURSIVE owned(entity) AS (
    SELECT root
    UNION
    SELECT r.child FROM owned o JOIN lab_cmdb_relation r ON r.parent = o.entity
    WHERE r.state = 'current' AND r.requirement = 'required'
      AND r.kind IN ('runs_on', 'hosted_on', 'exposed_by')
  )
  SELECT owned.entity FROM owned
$$;

CREATE OR REPLACE VIEW lab_health_suspended AS
  SELECT o.entity FROM lab_health_suspension p CROSS JOIN LATERAL lab_health_owned_scope(p.entity) o
  UNION
  SELECT o.entity FROM lab_cmdb_retired r CROSS JOIN LATERAL lab_health_owned_scope(r.entity) o WHERE r.removed_manually;

-- latest result per check; the real result, even while the CI is ignored (ignore applies to the CI aggregate)
CREATE TABLE IF NOT EXISTS lab_health_state (
  check_id   text PRIMARY KEY REFERENCES lab_health_check(id) ON DELETE CASCADE,
  status     text NOT NULL,
  detail     text NOT NULL DEFAULT '',
  latency_ms int,
  checked_at timestamptz NOT NULL DEFAULT now(),
  since      timestamptz NOT NULL DEFAULT now(),   -- when status last changed
  fails      int NOT NULL DEFAULT 0,               -- consecutive down
  oks        int NOT NULL DEFAULT 0,               -- consecutive up / degraded / asleep
  errors     int NOT NULL DEFAULT 0                -- consecutive error (the check itself is broken)
);

ALTER TABLE lab_health_state ADD COLUMN IF NOT EXISTS observed_at timestamptz;
ALTER TABLE lab_health_state ADD COLUMN IF NOT EXISTS last_observed_ok_at timestamptz;
UPDATE lab_health_state SET last_observed_ok_at = coalesce(observed_at, checked_at)
WHERE last_observed_ok_at IS NULL AND status IN ('up', 'degraded', 'down');

-- A check muted from the Health tab: it keeps running and shows its real result, but it never counts toward
-- its CI's status, the per-check counts or the status page, and never opens an incident. until NULL = until unmuted.
CREATE TABLE IF NOT EXISTS lab_health_mute (
  check_id text PRIMARY KEY REFERENCES lab_health_check(id) ON DELETE CASCADE,
  until    timestamptz,
  reason   text NOT NULL DEFAULT '',
  muted_by text NOT NULL DEFAULT '',
  at       timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION lab_health_muted(check_id text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM lab_health_mute m WHERE m.check_id = $1 AND (m.until IS NULL OR m.until > now()));
$$;

-- The status a check counts with: its result, or 'ignored' while muted.
CREATE OR REPLACE FUNCTION lab_health_effective(check_id text, status text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN status IS NOT NULL AND lab_health_muted($1) THEN 'ignored' ELSE status END;
$$;

-- checks edited in the app: the live spec differs from its file until `tools/health.py edits --write` copies it back.
-- file_spec/file_hash = the file's version when first edited; sync keeps the app edit while the file still has that version.
CREATE TABLE IF NOT EXISTS lab_health_edited (
  id        text PRIMARY KEY REFERENCES lab_health_check(id) ON DELETE CASCADE,
  file_spec jsonb NOT NULL,
  file_hash text NOT NULL,
  actor     text,
  edited_at timestamptz NOT NULL DEFAULT now()
);

-- A check correction an agent proposed that Syndex tests and applies itself (setting kuma.auto_check_fix).
-- testing -> applied (two trial runs agreed) or refused (it stays in the Inbox for the operator) -> undone.
CREATE TABLE IF NOT EXISTS lab_check_fix (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  dispatch_id    int NOT NULL,
  check_id       text NOT NULL,
  entity         text NOT NULL,
  action         text NOT NULL,                    -- container, path or replace_keyword, never anything that hides a failure
  change_from    text,
  change_to      text NOT NULL,                    -- the proposal's exact "to": lab_dispatch_apply_monitoring matches it
  evidence       text,
  check_hash     text NOT NULL,                    -- the check the proposal was made for
  old_spec       jsonb NOT NULL,
  new_spec       jsonb NOT NULL,
  status         text NOT NULL CHECK (status IN ('testing','applied','refused','undone')),
  samples        int NOT NULL DEFAULT 0,
  last_sample_at timestamptz,
  detail         text,                             -- why it was refused, or what the last trial saw
  outcome        text,                             -- first real result of the corrected check
  outcome_detail text,
  created_at     timestamptz NOT NULL DEFAULT now(),
  decided_at     timestamptz,
  undone_at      timestamptz,
  undone_by      text,
  seen_at        timestamptz,
  UNIQUE (dispatch_id, check_id)
);
CREATE INDEX IF NOT EXISTS lab_check_fix_check ON lab_check_fix(check_id, created_at DESC);

-- checks removed in the app (the service is gone): sync skips them until `tools/health.py sync --only <id>` restores one
CREATE TABLE IF NOT EXISTS lab_health_removed (
  id         text PRIMARY KEY,
  entity     text NOT NULL,
  file       text,
  reason     text,
  actor      text,
  removed_at timestamptz NOT NULL DEFAULT now()
);

-- hourly rollup for uptime % and latency; kept 90 days
CREATE TABLE IF NOT EXISTS lab_health_hourly (
  check_id text NOT NULL REFERENCES lab_health_check(id) ON DELETE CASCADE,
  hour     timestamptz NOT NULL,
  n int NOT NULL DEFAULT 0, up int NOT NULL DEFAULT 0, degraded int NOT NULL DEFAULT 0,
  down int NOT NULL DEFAULT 0, asleep int NOT NULL DEFAULT 0, error int NOT NULL DEFAULT 0,
  lat_sum bigint NOT NULL DEFAULT 0, lat_n int NOT NULL DEFAULT 0, lat_max int NOT NULL DEFAULT 0,
  PRIMARY KEY (check_id, hour)
);

-- INC-H-<id>. One open incident per check. suppressed_by: the host/guest it runs on already has an open incident,
-- so this one is shown under it, not as its own Inbox item.
CREATE TABLE IF NOT EXISTS lab_health_incident (
  id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  entity        text NOT NULL,
  check_id      text NOT NULL,                     -- no FK: the record outlives a removed check
  check_name    text NOT NULL,
  kind          text NOT NULL,
  opened_at     timestamptz NOT NULL DEFAULT now(),
  updated_at    timestamptz NOT NULL DEFAULT now(),
  resolved_at   timestamptz,
  resolution    text,                              -- recovered | ignored | check removed | resolved by <who>
  first_detail  text NOT NULL,
  last_detail   text NOT NULL,
  fails         int NOT NULL DEFAULT 0,
  suppressed_by bigint REFERENCES lab_health_incident(id),
  ack_at        timestamptz,
  ack_note      text
);
CREATE UNIQUE INDEX IF NOT EXISTS lab_health_incident_open ON lab_health_incident(check_id) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS lab_health_incident_entity ON lab_health_incident(entity, opened_at DESC);
ALTER TABLE lab_health_incident ADD COLUMN IF NOT EXISTS escalated_at timestamptz;
ALTER TABLE lab_health_incident ADD COLUMN IF NOT EXISTS recovery_until timestamptz;
-- Snooze (approval card / Inbox): no automatic investigation and no Inbox item until then; afterwards it starts fresh
ALTER TABLE lab_health_incident ADD COLUMN IF NOT EXISTS snoozed_until timestamptz;


CREATE OR REPLACE FUNCTION lab_health_rank(s text) RETURNS int LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE s WHEN 'down' THEN 5 WHEN 'degraded' THEN 4 WHEN 'error' THEN 3 WHEN 'asleep' THEN 2 WHEN 'up' THEN 1 ELSE 0 END;
$$;

-- true when a CI has any health check: a typed check from health/checks, or the legacy TCP port in its CMDB details.
-- KPI tiles and lists both use this, so the count equals the list.
CREATE OR REPLACE FUNCTION lab_health_checked(k text, details jsonb) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT coalesce(details->>'port', '') <> '' OR EXISTS (SELECT 1 FROM lab_health_check c WHERE c.entity = k AND c.enabled);
$$;


-- Recompute the CI's row in lab_cmdb_health (what topology, Scout, KPIs and the UI read) from its typed checks:
-- worst status wins; an active ignore makes it 'ignored' with the real result in the detail.
CREATE OR REPLACE FUNCTION lab_health_aggregate(k text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE w record; prev text; st text; det text; ign boolean;
BEGIN
  SELECT c.name, lab_health_effective(c.id, s.status) AS status, s.status AS real, s.detail, s.checked_at INTO w
  FROM lab_health_check c JOIN lab_health_state s ON s.check_id = c.id
  WHERE c.entity = k AND c.enabled AND c.kind <> 'inventory'
  ORDER BY lab_health_rank(lab_health_effective(c.id, s.status)) DESC, s.checked_at DESC LIMIT 1;
  IF NOT FOUND THEN RETURN NULL; END IF;
  ign := EXISTS (SELECT 1 FROM lab_cmdb_health_ignore i WHERE i.entity = k AND (i.until IS NULL OR i.until > now()));
  st := CASE WHEN ign THEN 'ignored' ELSE w.status END;
  det := lab_left(CASE WHEN ign THEN 'Last check: ' || w.status || ' (' || w.name || ': ' || w.detail || ')'
                       WHEN w.status = 'ignored' THEN 'Muted check: ' || w.real || ' (' || w.name || ': ' || w.detail || ')'
                       WHEN w.status = 'up' THEN w.name || ': ' || w.detail
                       ELSE w.name || ': ' || lab_health_detail_text(k, w.detail) END, 240);   -- plain words (sql/lab_agent.sql)
  SELECT status INTO prev FROM lab_cmdb_health WHERE entity = k;
  INSERT INTO lab_cmdb_health(entity, status, detail, checked_at)
  VALUES (k, st, det, (SELECT max(s.checked_at) FROM lab_health_check c JOIN lab_health_state s ON s.check_id = c.id WHERE c.entity = k AND c.enabled AND c.kind <> 'inventory'))
  ON CONFLICT (entity) DO UPDATE SET status = EXCLUDED.status, detail = EXCLUDED.detail, checked_at = EXCLUDED.checked_at;
  IF prev IS DISTINCT FROM st THEN
    INSERT INTO lab_cmdb_history(entity, kind, evidence) VALUES (k, 'health', jsonb_build_object('status', st, 'check', w.name));
  END IF;
  RETURN st;
END $$;


-- Backup and certificate warnings open Inbox incidents before they become critical.
-- Only down results can trigger outage escalation or dispatch.
CREATE OR REPLACE FUNCTION lab_health_failing(kind text, status text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT status = 'down' OR (status = 'degraded' AND kind IN ('backup', 'certs'));
$$;


-- Resolve a host-only route to a service only when one CI owns matching check
-- evidence. The address of a shared host by itself does not identify a service.
CREATE OR REPLACE FUNCTION lab_health_route_service(route text, route_host text)
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT min(candidate.entity)
  FROM (
    SELECT r.parent AS entity
    FROM lab_cmdb_relation r
    WHERE r.child = route AND r.kind = 'exposed_by' AND r.state = 'current'
      AND r.requirement = 'required' AND r.parent LIKE 'service:%'
    UNION
    SELECT c.entity
    FROM lab_cmdb_relation r
    JOIN lab_cmdb_relation placement ON placement.parent = r.parent
      AND placement.kind = 'runs_on' AND placement.state = 'current'
    JOIN lab_health_check c ON c.entity = placement.child AND c.enabled
    WHERE r.child = route AND r.kind = 'exposed_by' AND r.state = 'current'
      AND r.requirement = 'required' AND r.parent LIKE 'server:%'
      AND c.entity LIKE 'service:%'
      AND c.name NOT IN ('resource-metrics', 'resource-thresholds')
      AND (
        (c.kind = 'http' AND (
          lower(substring(c.spec->>'url' FROM '^https?://([^/?#]+)')) = lower(route_host)
          OR lower(substring(c.spec->>'url' FROM '^https?://([^/?#]+)'))
             = lower(substring(r.evidence->>'backend' FROM '^https?://([^/?#]+)'))))
        OR (c.kind = 'tcp' AND lower((c.spec->>'host') || ':' || (c.spec->>'port'))
            = lower(substring(r.evidence->>'backend' FROM '^https?://([^/?#]+)')))
      )
  ) candidate
  HAVING count(*) = 1
$$;

-- Traefik routes to the same backend endpoint share one Inbox incident.
CREATE OR REPLACE FUNCTION lab_health_route_parent(c lab_health_check, child_id bigint)
RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT i.id
  FROM lab_cmdb_relation me
  JOIN lab_health_incident i ON i.resolved_at IS NULL AND i.suppressed_by IS NULL
  WHERE me.kind = 'exposed_by' AND me.state = 'current' AND me.child = c.entity
    AND me.requirement = 'required'
    AND i.id IS DISTINCT FROM child_id
    AND i.kind IN ('http', 'tcp', 'dns', 'tls', 'container', 'systemd')
    AND i.check_name NOT IN ('resource-metrics', 'resource-thresholds')
    AND (i.entity = me.parent
      OR i.entity = lab_health_route_service(c.entity, c.spec->>'host_header')
      OR ((child_id IS NULL OR i.id < child_id) AND i.entity <> c.entity AND EXISTS (
        SELECT 1 FROM lab_cmdb_relation sib
        WHERE sib.kind = 'exposed_by' AND sib.state = 'current' AND sib.requirement = 'required'
          AND sib.child = i.entity
          AND nullif(rtrim(sib.evidence->>'backend', '/'), '') = rtrim(me.evidence->>'backend', '/')
      )))
  ORDER BY (i.entity LIKE 'group:route:%'), i.id
  LIMIT 1
$$;

-- Open / update / resolve the check's incident after a result was stored.
CREATE OR REPLACE FUNCTION lab_health_incident_step(c lab_health_check, s lab_health_state) RETURNS void LANGUAGE plpgsql AS $$
DECLARE open_i lab_health_incident; parent_id bigint; ign boolean; new_id bigint;
        paused boolean := lab_health_monitoring_paused();
        failing boolean := lab_health_failing(c.kind, s.status); muted boolean := lab_health_muted(c.id);
BEGIN
  SELECT * INTO open_i FROM lab_health_incident WHERE check_id = c.id AND resolved_at IS NULL;
  ign := muted OR EXISTS (SELECT 1 FROM lab_cmdb_health_ignore i WHERE i.entity = c.entity AND (i.until IS NULL OR i.until > now()));
  -- Keep the original grouping through staggered recovery. A child becomes
  -- eligible for its own alert only after its next failing observation.
  IF NOT paused AND NOT ign AND failing AND open_i.suppressed_by IS NOT NULL AND EXISTS (
    SELECT 1 FROM lab_health_incident p WHERE p.id = open_i.suppressed_by AND p.resolved_at IS NOT NULL
  ) THEN
    UPDATE lab_health_incident SET suppressed_by = NULL WHERE id = open_i.id;
    open_i.suppressed_by := NULL;
  END IF;
  IF NOT paused AND NOT ign AND c.kind <> 'certs' AND failing AND s.fails >= c.fails_to_alert AND open_i.suppressed_by IS NULL
     AND (open_i.id IS NULL OR c.entity LIKE 'group:route:%' OR c.entity LIKE 'service:%') THEN
    -- a reboot of the Proxmox node (or a stopped guest) explains everything on its guests: one node event carries it
    IF c.kind NOT IN ('inventory', 'backup') AND c.entity NOT LIKE 'group:backup:%' THEN
      parent_id := lab_health_node_carrier(c.entity, coalesce(open_i.opened_at, now()));
    END IF;
    -- dependency-aware: an open incident on what this CI runs on (or another check of the same CI) carries it
    IF parent_id IS NULL THEN
    SELECT i.id INTO parent_id FROM lab_health_incident i
    WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL AND i.kind <> 'certs'
      AND i.id IS DISTINCT FROM open_i.id
      AND i.check_name NOT IN ('resource-metrics', 'resource-thresholds')
      AND c.name NOT IN ('resource-metrics', 'resource-thresholds') AND (
          (i.entity = c.entity AND (open_i.id IS NULL OR i.id < open_i.id))
       OR i.entity IN (SELECT r.parent FROM lab_cmdb_relation r WHERE r.child = c.entity AND r.state = 'current'
                         AND r.kind IN ('runs_on', 'hosted_on', 'resolves_to', 'depends_on', 'uses_storage'))
       OR i.entity IN (SELECT r2.parent FROM lab_cmdb_relation r1 JOIN lab_cmdb_relation r2 ON r2.child = r1.parent
                       WHERE r1.child = c.entity AND r1.state = 'current' AND r2.state = 'current'
                         AND r1.kind IN ('runs_on', 'hosted_on', 'resolves_to', 'depends_on', 'uses_storage')
                         AND r2.kind IN ('runs_on', 'hosted_on', 'resolves_to', 'depends_on', 'uses_storage')))
    ORDER BY i.opened_at LIMIT 1;
    IF parent_id IS NULL AND c.entity LIKE 'group:route:%' THEN
      parent_id := lab_health_route_parent(c, open_i.id);
    ELSIF parent_id IS NULL AND c.entity LIKE 'service:%'
        AND c.kind IN ('http', 'tcp', 'dns', 'tls', 'container', 'systemd')
        AND c.name NOT IN ('resource-metrics', 'resource-thresholds') THEN
      -- When a route reported first, keep that incident as the visible alert.
      SELECT i.id INTO parent_id
      FROM lab_health_incident i JOIN lab_health_check route ON route.id = i.check_id AND route.enabled
      WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL
        AND i.entity LIKE 'group:route:%' AND i.check_name = 'route'
        AND (open_i.id IS NULL OR i.id < open_i.id)
        AND c.entity = lab_health_route_service(i.entity, route.spec->>'host_header')
      ORDER BY i.id LIMIT 1;
    END IF;
    END IF;
  END IF;
  IF open_i.id IS NOT NULL THEN
    IF ign OR s.status = 'asleep' OR (s.status IN ('up', 'degraded') AND NOT failing AND s.oks >= 2) THEN
      UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), last_detail = s.detail,
        resolution = CASE WHEN muted THEN 'muted' WHEN ign THEN 'ignored' WHEN s.status = 'asleep' THEN 'stopped by Sablier' ELSE 'recovered' END
      WHERE id = open_i.id;
      IF open_i.suppressed_by IS NOT NULL THEN PERFORM lab_health_storm_close(open_i.suppressed_by); END IF;
    ELSIF failing THEN
      IF parent_id IS NOT NULL THEN
        -- Keep the group flat when this incident was already carrying routes.
        UPDATE lab_health_incident SET suppressed_by = parent_id, updated_at = now()
        WHERE resolved_at IS NULL AND (id = open_i.id OR suppressed_by = open_i.id);
        PERFORM lab_health_storm_close(parent_id);   -- no-op unless the carrier is a group
      END IF;
      IF NOT paused AND c.spec->'critical' = 'true'::jsonb AND s.status = 'down'
        AND s.fails >= c.fails_to_alert AND s.since <= now() - interval '45 minutes' THEN
        UPDATE lab_health_incident SET escalated_at = now()
        WHERE id = (SELECT p.id FROM lab_health_incident p
          WHERE p.id = coalesce(parent_id, open_i.suppressed_by)
            AND p.resolved_at IS NULL AND p.escalated_at IS NULL
          FOR UPDATE SKIP LOCKED);
      END IF;
      UPDATE lab_health_incident SET last_detail = s.detail, fails = s.fails, updated_at = now(),
        escalated_at = CASE
          WHEN NOT paused AND s.status = 'down' AND open_i.escalated_at IS NULL AND open_i.suppressed_by IS NULL
            AND parent_id IS NULL AND s.oks = 0 AND s.fails >= c.fails_to_alert
            AND s.since <= now() - CASE WHEN c.spec->'critical' = 'true'::jsonb THEN interval '45 minutes'
              -- any other outage escalates once after health_escalate_hours, so an acknowledgement is not a mute
              ELSE make_interval(hours => coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_escalate_hours'), '')::int, 6)) END
          THEN now() ELSE open_i.escalated_at END
      WHERE id = open_i.id;
    END IF;
    RETURN;
  END IF;
  IF paused OR ign OR NOT failing OR s.fails < c.fails_to_alert THEN RETURN; END IF;
  -- a backup group (group:backup:<pbs>:<guest>) is carried by an open incident on its PBS server
  IF parent_id IS NULL AND c.entity LIKE 'group:backup:%' THEN
    SELECT i.id INTO parent_id FROM lab_health_incident i
    WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL AND i.entity = 'server:' || split_part(c.entity, ':', 3)
    ORDER BY i.opened_at LIMIT 1;
  END IF;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails, suppressed_by)
  VALUES (c.entity, c.id, c.name, c.kind, s.detail, s.detail, s.fails, parent_id) RETURNING id INTO new_id;
  -- Many unrelated-looking failures on one host in a short window are one problem (lab_health_correlate).
  IF parent_id IS NULL AND lab_health_storm_member(c.entity, c.name, c.kind) THEN
    PERFORM lab_health_correlate(lab_health_host(c.entity));
  END IF;
  -- Failures on many hosts at once are one lab-wide problem (lab_health_labwide).
  PERFORM lab_health_labwide();
  SELECT suppressed_by INTO parent_id FROM lab_health_incident WHERE id = new_id;
  IF parent_id IS NOT NULL THEN PERFORM lab_health_storm_close(parent_id); END IF;   -- refresh a carrying group's headline
  IF parent_id IS NULL AND s.status = 'down' AND c.name <> 'resource-thresholds' THEN
    PERFORM lab_health_auto_dispatch(new_id);
  END IF;
END $$;

-- A new INC-H that nothing else carries goes to the Dispatcher on its own (what the Kuma troubleshooter did for Kuma
-- alerts). Settings in lab_settings: health_auto_dispatch ('true' default) and health_auto_dispatch_per_hour ('4').
-- The job is queued, never started here: lab_fix_next (the hub, every 2 min) starts it, one fix agent at a time.
CREATE OR REPLACE FUNCTION lab_health_auto_dispatch(iid bigint, followup boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r jsonb; per_hour int; instruction text;
BEGIN
  IF coalesce((SELECT value FROM lab_settings WHERE key = 'health_auto_dispatch'), 'true') <> 'true' THEN
    RETURN jsonb_build_object('ok', false, 'why', 'off');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  per_hour := coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_auto_dispatch_per_hour'), '')::int, 4);
  IF (SELECT count(*) FROM lab_dispatch WHERE source_slug = 'health' AND instructions LIKE 'Auto:%' AND created_at > now() - interval '1 hour') >= per_hour THEN
    RETURN jsonb_build_object('ok', false, 'why', 'rate limit');
  END IF;
  instruction := CASE WHEN followup THEN
    'Auto: follow-up on a still-failing check. Read the last report, gather fresh evidence, and propose a plan only if the same issue still needs action.'
    ELSE 'Auto: this health check just alerted. Find the cause (verify on the host), and propose one fix plan if a change on a host would fix it.' END;
  r := lab_dispatch_create('health', iid::text, instruction);
  IF r->>'run' = 'dispatch' THEN   -- created as running; hand it to the queue so the hub actually starts it
    UPDATE lab_dispatch SET status = 'queued', started_at = NULL WHERE id = (r->>'dispatch_id')::int;
  END IF;
  RETURN r;
END $$;

CREATE OR REPLACE FUNCTION lab_health_auto_dispatch(iid bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  RETURN lab_health_auto_dispatch(iid, false);
END $$;


-- ---------------------------------------------------------------- correlated host incidents ("storms")
-- When health_storm_min (default 3) visible incidents open on the same host (lab_health_host) within
-- health_storm_window_min (default 30) minutes and no CMDB parent carries them, they are one problem: a correlated
-- incident on the host (kind 'storm', check_id '<host>#storm', no check behind it) carries them all, takes the one
-- automatic investigation, and closes when its last child recovers. Later failures on the host join it while it is open.
CREATE OR REPLACE FUNCTION lab_health_storm_member(entity text, check_name text, kind text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT kind NOT IN ('certs', 'inventory', 'backup', 'storm')
    AND check_name NOT IN ('resource-metrics', 'resource-thresholds')
    AND entity NOT LIKE 'group:backup:%';
$$;

-- What the carried failures have in common: failure classes, kinds, time spread. Text is for people, jsonb for the agent.
CREATE OR REPLACE FUNCTION lab_health_storm_signature(storm bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH m AS (
    SELECT i.*, CASE
        WHEN i.last_detail ~ '0001-01-01' THEN 'containers never started (Created)'
        WHEN i.last_detail ~* 'does not exist' THEN 'containers missing'
        WHEN i.last_detail ~* 'container (stopped|exited)|crashed|restart' THEN 'containers stopped or crashing'
        WHEN i.last_detail ~ 'HTTP 50[234]' THEN 'proxy gets no answer from the backend (502/503/504)'
        WHEN i.last_detail ~* 'nothing is listening|connection refused' THEN 'nothing listening on the port'
        WHEN i.last_detail ~* 'unreachable|timed out|timeout' THEN 'unreachable or timing out'
        WHEN i.last_detail ~* 'is not running|failed unit|inactive' THEN 'systemd units not running'
        ELSE 'other failures' END AS class
    FROM lab_health_incident i WHERE i.resolved_at IS NULL AND i.kind <> 'storm'
      AND (i.suppressed_by = storm OR i.suppressed_by IN (   -- a lab-wide incident carries host storms and node events
        SELECT n.id FROM lab_health_incident n WHERE n.suppressed_by = storm AND n.kind = 'storm' AND n.resolved_at IS NULL))),
  c AS (SELECT class, count(*) AS n, jsonb_agg(DISTINCT coalesce(lab_cmdb_node(entity)->>'name', split_part(entity, ':', 3), entity)) AS cis
        FROM m GROUP BY class)
  SELECT jsonb_build_object(
    'failing', (SELECT count(*) FROM m),
    'cis', (SELECT count(DISTINCT entity) FROM m),
    'hosts', (SELECT count(DISTINCT coalesce(lab_health_host(entity), entity)) FROM m),
    'first_opened', (SELECT min(opened_at) FROM m), 'last_opened', (SELECT max(opened_at) FROM m),
    'spread_min', (SELECT round(extract(epoch FROM max(opened_at) - min(opened_at)) / 60) FROM m),
    'kinds', (SELECT coalesce(jsonb_object_agg(kind, n), '{}') FROM (SELECT kind, count(*) AS n FROM m GROUP BY kind) k),
    'classes', (SELECT coalesce(jsonb_agg(jsonb_build_object('class', class, 'count', n, 'cis', cis) ORDER BY n DESC, class), '[]') FROM c),
    'text', (SELECT string_agg(n || ' ' || class, ', ' ORDER BY n DESC, class) FROM c));
$$;

CREATE OR REPLACE FUNCTION lab_health_storm_refresh(storm bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE i lab_health_incident; sig jsonb; head text;
BEGIN
  SELECT * INTO i FROM lab_health_incident WHERE id = storm AND kind = 'storm';
  IF NOT FOUND THEN RETURN; END IF;
  sig := lab_health_storm_signature(storm);
  IF coalesce((sig->>'failing')::int, 0) = 0 THEN RETURN; END IF;
  head := CASE i.check_name
    WHEN 'node event' THEN lab_health_node_why(storm)
    WHEN 'lab-wide' THEN 'Lab-wide failure on ' || (sig->>'hosts') || ' hosts'
    ELSE coalesce(lab_cmdb_node(i.entity)->>'name', split_part(i.entity, ':', 2)) END;
  UPDATE lab_health_incident SET updated_at = now(), fails = (sig->>'failing')::int,
    last_detail = head || ': ' || (sig->>'failing') || ' checks on ' || (sig->>'cis') || ' items failed within '
      || (sig->>'spread_min') || ' min | ' || coalesce(sig->>'text', '')
  WHERE id = storm;
END $$;

-- Returns the open storm incident for the host (creating it when the threshold is reached), or NULL.
CREATE OR REPLACE FUNCTION lab_health_correlate(host text) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE storm bigint; created boolean := false; members bigint[];
        min_n int := coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_storm_min'), '')::int, 3);
        win interval := make_interval(mins => coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_storm_window_min'), '')::int, 30));
BEGIN
  IF host IS NULL OR min_n < 2 THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-health-storm:' || host));
  SELECT id INTO storm FROM lab_health_incident WHERE check_id = host || '#storm' AND resolved_at IS NULL;
  SELECT array_agg(i.id) INTO members FROM lab_health_incident i
  WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL AND i.id IS DISTINCT FROM storm
    AND lab_health_storm_member(i.entity, i.check_name, i.kind)
    AND (i.snoozed_until IS NULL OR i.snoozed_until <= now())
    AND (storm IS NOT NULL OR i.opened_at > now() - win)
    AND lab_health_host(i.entity) = host;
  IF storm IS NULL THEN
    IF coalesce(cardinality(members), 0) < min_n THEN RETURN NULL; END IF;
    INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails, opened_at)
    VALUES (host, host || '#storm', 'correlated', 'storm', 'correlated failures', 'correlated failures', 0,
            (SELECT min(opened_at) FROM lab_health_incident WHERE id = ANY(members)))
    RETURNING id INTO storm;
    created := true;
  END IF;
  IF members IS NOT NULL THEN
    UPDATE lab_health_incident SET suppressed_by = storm, updated_at = now()
    WHERE resolved_at IS NULL AND (id = ANY(members) OR suppressed_by = ANY(members));
  END IF;
  PERFORM lab_health_storm_refresh(storm);
  IF created THEN
    UPDATE lab_health_incident SET first_detail = last_detail WHERE id = storm;
    PERFORM lab_health_auto_dispatch(storm);
  END IF;
  RETURN storm;
END $$;

-- A storm closes once nothing it carries is open; otherwise its summary follows the remaining children.
CREATE OR REPLACE FUNCTION lab_health_storm_close(storm bigint) RETURNS void LANGUAGE plpgsql AS $$
DECLARE up bigint;
BEGIN
  SELECT suppressed_by INTO up FROM lab_health_incident WHERE id = storm AND kind = 'storm' AND resolved_at IS NULL;
  IF NOT FOUND THEN RETURN; END IF;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE suppressed_by = storm AND resolved_at IS NULL) THEN
    PERFORM lab_health_storm_refresh(storm);
  ELSE
    UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), resolution = 'all checks recovered'
    WHERE id = storm;
  END IF;
  IF up IS NOT NULL THEN PERFORM lab_health_storm_close(up); END IF;   -- a lab-wide incident follows its groups
END $$;

-- ---------------------------------------------------------------- node events and lab-wide failures
-- The hub reads every Proxmox node's uptime and its stopped guests from the resource probes (lab_health_node_observe,
-- every 2 min). A failure on a guest of a node that rebooted within health_node_window_min (default 30) minutes of the
-- failure, or on a guest the node reports stopped, is carried by one node event ('<node>#node', kind 'storm'): one Inbox
-- item per node instead of one per check. It closes when its last child recovers. A reboot is not investigated on its
-- own; stopped guests are (they may be stopped by accident).
CREATE TABLE IF NOT EXISTS lab_health_node_state (
  node        text PRIMARY KEY,                    -- server:<ip> of a Proxmox node
  booted_at   timestamptz,
  stopped     text[] NOT NULL DEFAULT '{}',        -- guest:<node ip>:<vmid> the node reports not running
  observed_at timestamptz NOT NULL DEFAULT now()
);

-- The guest CI behind a server CI: server resolves_to guest, or server runs_on guest (both are in use).
CREATE OR REPLACE FUNCTION lab_health_guest_of(host text) RETURNS text LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN (SELECT min(g) FROM (
    SELECT r.child AS g FROM lab_cmdb_relation r
    WHERE r.parent = host AND r.kind = 'resolves_to' AND r.state = 'current' AND r.child LIKE 'guest:%'
    UNION ALL
    SELECT r.parent FROM lab_cmdb_relation r
    WHERE r.child = host AND r.kind IN ('runs_on', 'hosted_on') AND r.state = 'current' AND r.parent LIKE 'guest:%') x);
END $$;

-- The Proxmox node (server:<ip> known to lab_health_node_state) a CI depends on: the node itself or the node of its guest.
CREATE OR REPLACE FUNCTION lab_health_node(e text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE h text := lab_health_host(e); g text; n text;
BEGIN
  IF h IS NULL THEN RETURN NULL; END IF;
  IF EXISTS (SELECT 1 FROM lab_health_node_state s WHERE s.node = h) THEN RETURN h; END IF;
  g := lab_health_guest_of(h);
  n := 'server:' || split_part(g, ':', 2);   -- guest:<node ip>:<vmid>
  IF g IS NOT NULL AND EXISTS (SELECT 1 FROM lab_health_node_state s WHERE s.node = n) THEN RETURN n; END IF;
  RETURN NULL;
END $$;

-- The open node event that explains a failure on e that started at `at` (created when needed), or NULL.
CREATE OR REPLACE FUNCTION lab_health_node_carrier(e text, at timestamptz) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE v_node text := lab_health_node(e); ns lab_health_node_state; g text; win interval; ev bigint;
        rebooted boolean; stopped boolean;
BEGIN
  IF v_node IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO ns FROM lab_health_node_state WHERE node = v_node;
  win := make_interval(mins => coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_node_window_min'), '')::int, 30));
  rebooted := ns.booted_at IS NOT NULL AND at BETWEEN ns.booted_at - win AND ns.booted_at + win;
  g := lab_health_guest_of(lab_health_host(e));
  stopped := g IS NOT NULL AND ns.observed_at > now() - interval '10 minutes' AND g = ANY(ns.stopped);
  IF NOT (rebooted OR stopped) THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-health-node:' || v_node));
  SELECT id INTO ev FROM lab_health_incident WHERE check_id = v_node || '#node' AND resolved_at IS NULL;
  IF ev IS NULL THEN
    INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails, opened_at)
    VALUES (v_node, v_node || '#node', 'node event', 'storm', 'node event', 'node event', 0, least(now(), at))
    RETURNING id INTO ev;
    IF stopped AND NOT rebooted THEN PERFORM lab_health_auto_dispatch(ev); END IF;
  END IF;
  RETURN ev;
END $$;

-- Headline of a node event: '<node> rebooted <time> UTC, guests stopped: a, b'.
CREATE OR REPLACE FUNCTION lab_health_node_why(ev bigint) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE i lab_health_incident; ns lab_health_node_state; win interval; boot text; down text;
BEGIN
  SELECT * INTO i FROM lab_health_incident WHERE id = ev;
  SELECT * INTO ns FROM lab_health_node_state WHERE node = i.entity;
  win := make_interval(mins => coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_node_window_min'), '')::int, 30));
  IF ns.booted_at IS NOT NULL AND ns.booted_at >= i.opened_at - win THEN
    boot := 'rebooted ' || to_char(ns.booted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC';
  END IF;
  SELECT 'guests stopped: ' || string_agg(DISTINCT coalesce(lab_cmdb_node(x.g)->>'name', x.g), ', ') INTO down
  FROM (SELECT lab_health_guest_of(lab_health_host(c.entity)) AS g FROM lab_health_incident c
        WHERE c.suppressed_by = ev AND c.resolved_at IS NULL) x
  WHERE x.g = ANY(ns.stopped);
  RETURN coalesce(lab_cmdb_node(i.entity)->>'name', split_part(i.entity, ':', 2)) || ' '
    || coalesce(nullif(concat_ws(', ', boot, down), ''), 'node event');
END $$;

-- Move open failures that a node event explains under it (flat), and close host / lab-wide groups this empties.
CREATE OR REPLACE FUNCTION lab_health_node_adopt() RETURNS int LANGUAGE plpgsql AS $$
DECLARE r record; ev bigint; n int := 0;
BEGIN
  FOR r IN SELECT i.id, i.entity, i.opened_at, i.suppressed_by FROM lab_health_incident i
    LEFT JOIN lab_health_incident p ON p.id = i.suppressed_by
    WHERE i.resolved_at IS NULL AND i.kind NOT IN ('storm', 'certs', 'inventory', 'backup')
      AND i.entity NOT LIKE 'group:backup:%'
      AND (i.suppressed_by IS NULL OR (p.kind = 'storm' AND p.check_name IN ('correlated', 'lab-wide')))
    ORDER BY i.id
  LOOP
    ev := lab_health_node_carrier(r.entity, r.opened_at);
    CONTINUE WHEN ev IS NULL OR ev = r.suppressed_by;
    UPDATE lab_health_incident SET suppressed_by = ev, updated_at = now()
    WHERE resolved_at IS NULL AND (id = r.id OR suppressed_by = r.id) AND kind <> 'storm';
    n := n + 1;
  END LOOP;
  IF n > 0 THEN
    UPDATE lab_health_incident s SET resolved_at = now(), updated_at = now(), resolution = 'grouped under a node event'
    WHERE s.kind = 'storm' AND s.check_name IN ('correlated', 'lab-wide') AND s.resolved_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM lab_health_incident c WHERE c.suppressed_by = s.id AND c.resolved_at IS NULL);
  END IF;
  FOR ev IN SELECT id FROM lab_health_incident WHERE kind = 'storm' AND check_name = 'node event' AND resolved_at IS NULL LOOP
    PERFORM lab_health_storm_close(ev);   -- refresh the headline, or close an event with nothing left
  END LOOP;
  RETURN n;
END $$;

-- Hub input: {"nodes": [{"node": "server:<ip>", "booted_at": <epoch>, "stopped": ["guest:<ip>:<vmid>", ...]}]}.
-- A boot time that moves by less than 5 minutes is sampling jitter, not a new boot.
CREATE OR REPLACE FUNCTION lab_health_node_observe(p jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r jsonb; n int := 0; boot timestamptz;
BEGIN
  FOR r IN SELECT * FROM jsonb_array_elements(coalesce(p->'nodes', '[]')) LOOP
    CONTINUE WHEN coalesce(r->>'node', '') !~ '^server:[^:]+$';
    boot := CASE WHEN jsonb_typeof(r->'booted_at') = 'number' THEN to_timestamp((r->>'booted_at')::float8) END;
    INSERT INTO lab_health_node_state(node, booted_at, stopped, observed_at)
    VALUES (r->>'node', boot,
            coalesce((SELECT array_agg(x) FROM jsonb_array_elements_text(coalesce(r->'stopped', '[]')) x WHERE x LIKE 'guest:%'), '{}'),
            now())
    ON CONFLICT (node) DO UPDATE SET
      booted_at = CASE WHEN lab_health_node_state.booted_at IS NULL OR EXCLUDED.booted_at IS NULL
                         OR abs(extract(epoch FROM EXCLUDED.booted_at - lab_health_node_state.booted_at)) > 300
                       THEN coalesce(EXCLUDED.booted_at, lab_health_node_state.booted_at) ELSE lab_health_node_state.booted_at END,
      stopped = EXCLUDED.stopped, observed_at = now();
    n := n + 1;
  END LOOP;
  RETURN jsonb_build_object('ok', true, 'nodes', n, 'adopted', lab_health_node_adopt());
END $$;

-- Visible failures on health_labwide_hosts (default 5) or more hosts within health_labwide_window_min (default 15)
-- minutes are one lab-wide problem (DNS, the router, the jumphost, the hub): 'lab#storm' carries them, host storms and
-- node events included, takes the one automatic investigation, and closes when its last group closes.
CREATE OR REPLACE FUNCTION lab_health_labwide() RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE lw bigint; created boolean := false; members bigint[]; hosts int;
        min_hosts int := coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_labwide_hosts'), '')::int, 5);
        win interval := make_interval(mins => coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'health_labwide_window_min'), '')::int, 15));
BEGIN
  IF min_hosts < 2 THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-health-labwide'));
  SELECT id INTO lw FROM lab_health_incident WHERE check_id = 'lab#storm' AND resolved_at IS NULL;
  SELECT array_agg(i.id), count(DISTINCT coalesce(lab_health_host(i.entity), i.entity)) INTO members, hosts
  FROM lab_health_incident i
  WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL AND i.id IS DISTINCT FROM lw
    AND i.kind NOT IN ('certs', 'inventory', 'backup') AND i.entity NOT LIKE 'group:backup:%'
    AND (i.snoozed_until IS NULL OR i.snoozed_until <= now())
    AND i.opened_at > now() - win;
  IF lw IS NULL THEN
    IF coalesce(hosts, 0) < min_hosts THEN RETURN NULL; END IF;
    INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, fails, opened_at)
    VALUES ('lab', 'lab#storm', 'lab-wide', 'storm', 'lab-wide failure', 'lab-wide failure', 0,
            (SELECT min(opened_at) FROM lab_health_incident WHERE id = ANY(members)))
    RETURNING id INTO lw;
    created := true;
  END IF;
  IF members IS NOT NULL THEN
    UPDATE lab_health_incident SET suppressed_by = lw, updated_at = now() WHERE id = ANY(members);
  END IF;
  PERFORM lab_health_storm_refresh(lw);
  IF created THEN
    UPDATE lab_health_incident SET first_detail = last_detail WHERE id = lw;
    PERFORM lab_health_auto_dispatch(lw);
  END IF;
  RETURN lw;
END $$;

-- The queue owns re-dispatch. Fresh failing checks keep their incident even after acknowledgement.
CREATE OR REPLACE FUNCTION lab_health_dispatch_due() RETURNS void LANGUAGE plpgsql AS $$
DECLARE candidate record; storm bigint;
BEGIN
  -- Sweep storms whose children closed some other way (check removed, resolved by hand, suspended).
  FOR storm IN SELECT id FROM lab_health_incident WHERE kind = 'storm' AND resolved_at IS NULL LOOP
    PERFORM lab_health_storm_close(storm);
  END LOOP;
  SELECT i.id, d.count = 1 AS followup INTO candidate
  FROM lab_health_incident i
  JOIN lab_health_check c ON c.id = i.check_id AND c.enabled
  JOIN lab_health_state s ON s.check_id = c.id
  CROSS JOIN LATERAL (
    SELECT count(*) AS count,
      bool_or(x.instructions LIKE 'Auto:%' AND x.finished_at < now() - interval '30 minutes'
        AND (x.status = 'failed' OR (x.status = 'done' AND (
          x.report->>'fix_status' IN ('fixed', 'not_needed')
          OR starts_with(x.report->>'summary', 'The fix plan was not approved in time.')
          OR starts_with(x.report->>'summary', 'The approved plan did not pass its verification.'))))) AS retry
    FROM lab_dispatch x WHERE x.source_slug = 'health' AND x.ref = i.id::text
      AND x.created_at > coalesce(i.snoozed_until, '-infinity')   -- an expired snooze counts as a new alert
  ) d
  WHERE i.resolved_at IS NULL AND i.suppressed_by IS NULL
    AND i.check_name <> 'resource-thresholds'
    AND (i.recovery_until IS NULL OR i.recovery_until <= clock_timestamp())
    AND (i.snoozed_until IS NULL OR i.snoozed_until <= now())
    AND s.status = 'down' AND s.fails >= c.fails_to_alert
    AND s.checked_at > now() - make_interval(secs => 3 * c.interval_s)
    AND NOT EXISTS (SELECT 1 FROM lab_cmdb_health_ignore mute WHERE mute.entity = i.entity
                    AND (mute.until IS NULL OR mute.until > now()))
    AND (d.count = 0 OR (d.count = 1 AND d.retry AND (c.spec->'critical' = 'true'::jsonb OR i.escalated_at IS NOT NULL)))
  ORDER BY (c.spec->'critical' = 'true'::jsonb OR i.escalated_at IS NOT NULL) DESC NULLS LAST,
    coalesce((c.spec->>'priority')::int, 100), i.opened_at, i.id
  LIMIT 1;
  IF FOUND THEN PERFORM lab_health_auto_dispatch(candidate.id, candidate.followup); END IF;
END $$;


-- ---------------------------------------------------------------- check corrections applied by Syndex
-- The check a monitoring proposal leads to. Used for the trial and when it is applied, so both are the same check.
CREATE OR REPLACE FUNCTION lab_monitoring_spec(spec jsonb, kind text, p jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p->'drop_keyword' = 'true'::jsonb THEN (x - 'keyword') || '{"expect_status":[200]}'::jsonb ELSE x END
  FROM (SELECT spec || CASE WHEN kind = 'container' THEN jsonb_build_object('container', p->>'to')
                            WHEN p ? 'keyword' THEN jsonb_build_object('keyword', p->>'keyword')
                            ELSE jsonb_build_object('url', p->>'to') END AS x) q
$$;

-- The trial of a corrected web check is stricter than the check: a direct 2xx answer. A redirect to a sign-in page proves nothing.
CREATE OR REPLACE FUNCTION lab_check_fix_trial(spec jsonb) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN spec->>'kind' = 'http' THEN spec || '{"follow_redirects":false,"expect_status":["200-299"]}'::jsonb ELSE spec END
$$;

-- Why Syndex must leave this correction to the operator (NULL = it may apply it). Checked before the first trial and before applying.
CREATE OR REPLACE FUNCTION lab_check_fix_blocked(f lab_check_fix) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE c lab_health_check; up int; bad text; word text := lower(btrim(coalesce(f.new_spec->>'keyword', '')));
BEGIN
  SELECT * INTO c FROM lab_health_check WHERE id = f.check_id;
  IF c.id IS NULL OR NOT c.enabled OR c.hash <> f.check_hash THEN RETURN 'The check changed since the investigation.'; END IF;
  IF f.action NOT IN ('container', 'path', 'replace_keyword') THEN RETURN 'This change can hide a failure.'; END IF;
  IF c.entity LIKE 'group:route:%' THEN RETURN 'Route checks are generated; correct route_overrides.toml.'; END IF;
  IF lab_health_muted(c.id) OR lab_cmdb_is_parked(c.entity)
     OR EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity = c.entity) THEN
    RETURN 'Monitoring of this item is muted, parked or on hold.';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident i WHERE i.check_id = c.id AND i.resolved_at IS NULL) THEN
    RETURN 'The incident is already closed.';
  END IF;
  IF EXISTS (SELECT 1 FROM lab_check_fix o WHERE o.check_id = c.id AND o.id IS DISTINCT FROM f.id
             AND (o.status = 'applied' AND o.decided_at > now() - interval '7 days'
               OR o.status = 'undone' AND o.undone_at > now() - interval '90 days')) THEN
    RETURN 'This check was corrected automatically before.';
  END IF;
  IF (SELECT count(*) FROM lab_check_fix o WHERE o.status IN ('applied', 'undone') AND o.decided_at > now() - interval '24 hours') >= 6 THEN
    RETURN 'Six checks were already corrected in the last 24 hours.';
  END IF;
  IF f.action <> 'container' AND coalesce(c.spec->>'method', 'GET') <> 'GET' THEN RETURN 'Only a GET check can be tried safely.'; END IF;
  IF f.action = 'path' AND f.new_spec->>'url' ~ '^https?://[^/]+/?$' THEN
    RETURN 'The start page proves less than the old path.';
  END IF;
  IF f.action = 'replace_keyword' AND (length(word) < 4 OR word ~ '[<>]'
      OR word ~ '^(html|head|body|title|script|style|meta|link|href|http|https|true|false|null|doctype|content|charset|utf-8|name|data|page|home|login|log in|sign in)$'
      OR word ~ '(error|exception|unavailable|not found|bad gateway|timed? ?out|maintenance|denied|forbidden|unauthori[sz]ed|failed|failure|offline|starting|nginx|apache|traefik|it works)') THEN
    RETURN 'The new text is too general or reads like an error page.';
  END IF;
  IF f.action = 'container' AND (EXISTS (SELECT 1 FROM lab_health_check o WHERE o.id <> c.id AND o.enabled AND o.kind = 'container'
        AND o.spec->>'host' = c.spec->>'host' AND lower(o.spec->>'container') = lower(f.change_to))
      OR EXISTS (SELECT 1 FROM lab_cmdb_entity e WHERE e.entity <> c.entity
        AND lower(e.entity) = lower('service:' || (c.spec->>'host') || ':' || f.change_to)
        AND e.entity NOT IN (SELECT entity FROM lab_cmdb_retired))) THEN
    RETURN 'The new container is already known as another service.';
  END IF;
  -- The workload is up: its other live checks say so. A container trial reads the running container itself.
  SELECT count(*) FILTER (WHERE s.status = 'up' AND s.checked_at > now() - make_interval(secs => o.interval_s * 3 + 120)),
         min(o.name) FILTER (WHERE s.status = 'down')
    INTO up, bad
    FROM lab_health_check o JOIN lab_health_state s ON s.check_id = o.id
   WHERE o.entity = c.entity AND o.id <> c.id AND o.enabled AND o.kind IN ('http', 'tcp', 'container', 'systemd');
  IF bad IS NOT NULL THEN RETURN 'Another check of this workload is down (' || bad || ').'; END IF;
  IF up = 0 AND f.action <> 'container' THEN RETURN 'No other check confirms that the workload is up.'; END IF;
  RETURN NULL;
END $$;

-- Queue the corrections of investigations that finished in the last hour, close trials that never got an answer, and note
-- the first real result of an applied correction. Runs with every batch of health results.
CREATE OR REPLACE FUNCTION lab_check_fix_step() RETURNS void LANGUAGE plpgsql AS $$
DECLARE d record; p jsonb; opts jsonb; c lab_health_check; f lab_check_fix; why text;
BEGIN
  UPDATE lab_check_fix x SET outcome = s.status, outcome_detail = s.detail
    FROM lab_health_state s
   WHERE x.status = 'applied' AND x.outcome IS NULL AND s.check_id = x.check_id AND s.checked_at > x.decided_at
     AND s.status <> 'error';
  UPDATE lab_check_fix SET status = 'refused', decided_at = now(), detail = 'No trial result within 30 minutes.'
   WHERE status = 'testing' AND created_at < now() - interval '30 minutes';
  IF coalesce((SELECT value FROM kuma_agent_settings WHERE key = 'auto_check_fix'), 'false') <> 'true' THEN
    UPDATE lab_check_fix SET status = 'refused', decided_at = now(), detail = 'Automatic check corrections were switched off.' WHERE status = 'testing';
    RETURN;
  END IF;
  IF lab_health_monitoring_paused() THEN RETURN; END IF;
  FOR d IN SELECT x.id, lab_dispatch_monitoring_options(x) AS opts FROM lab_dispatch x WHERE x.status = 'done' AND x.finished_at > now() - interval '1 hour'
             AND jsonb_typeof(x.report->'monitoring_fixes') = 'array' ORDER BY x.id LOOP
    opts := d.opts;
    FOR p IN SELECT x FROM jsonb_array_elements(opts) x WHERE x->>'action' IN ('container', 'path', 'replace_keyword') LOOP
      CONTINUE WHEN EXISTS (SELECT 1 FROM lab_check_fix o WHERE o.dispatch_id = d.id AND o.check_id = p->>'check_id');
      SELECT * INTO c FROM lab_health_check WHERE id = p->>'check_id';
      f := NULL;
      f.dispatch_id := d.id; f.check_id := c.id; f.entity := c.entity; f.action := p->>'action'; f.change_from := p->>'from';
      f.change_to := p->>'to'; f.evidence := p->>'evidence'; f.check_hash := c.hash; f.old_spec := c.spec;
      f.new_spec := lab_monitoring_spec(c.spec, c.kind, p);
      why := CASE
        WHEN (SELECT count(*) FROM jsonb_array_elements(opts) o WHERE o->>'check_id' = c.id
                AND o->>'action' IN ('container', 'path', 'replace_keyword')) > 1 THEN 'The investigation proposed more than one correction.'
        WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(opts) o WHERE o->>'action' = 'park') THEN 'The investigation also suggests parking the workload.'
        WHEN EXISTS (SELECT 1 FROM lab_check_fix o WHERE o.check_id = c.id AND o.status = 'testing') THEN 'Another correction of this check is being tested.'
        ELSE lab_check_fix_blocked(f) END;
      INSERT INTO lab_check_fix (dispatch_id, check_id, entity, action, change_from, change_to, evidence, check_hash, old_spec, new_spec,
                                 status, detail, decided_at)
      VALUES (f.dispatch_id, f.check_id, f.entity, f.action, f.change_from, f.change_to, f.evidence, f.check_hash, f.old_spec, f.new_spec,
              CASE WHEN why IS NULL THEN 'testing' ELSE 'refused' END, why, CASE WHEN why IS NOT NULL THEN now() END)
      ON CONFLICT DO NOTHING;
    END LOOP;
  END LOOP;
END $$;

-- One trial: the old and the new check, run by the health worker in the same pass. Two agreeing trials apply the correction.
CREATE OR REPLACE FUNCTION lab_check_fix_result(r jsonb) RETURNS text LANGUAGE plpgsql AS $$
DECLARE f lab_check_fix; why text; res jsonb; seen text := coalesce(r->'old'->>'detail', '');
BEGIN
  IF coalesce(r->>'id', '') !~ '^[0-9]{1,18}$' THEN RETURN 'stale'; END IF;
  SELECT * INTO f FROM lab_check_fix WHERE id = (r->>'id')::bigint AND status = 'testing' FOR UPDATE;
  IF NOT FOUND OR f.check_hash IS DISTINCT FROM r->>'hash' OR f.last_sample_at > now() - interval '45 seconds'
     OR coalesce(r->'old'->>'status', 'error') = 'error' OR coalesce(r->'new'->>'status', 'error') = 'error' THEN RETURN 'stale'; END IF;
  IF coalesce((SELECT value FROM kuma_agent_settings WHERE key = 'auto_check_fix'), 'false') <> 'true' THEN RETURN 'stale'; END IF;
  why := CASE
    WHEN r->'old'->>'status' <> 'down' THEN 'The current check passes again.'
    -- the failure must be the kind this correction answers; anything else means the workload itself has a problem
    WHEN NOT CASE f.action WHEN 'container' THEN seen LIKE 'no container named %'
                           WHEN 'replace_keyword' THEN seen ~ '^HTTP 2[0-9][0-9] but keyword '
                           ELSE seen ~ '^HTTP (404|410), expected ' OR seen ~ '^HTTP 2[0-9][0-9] but keyword ' END
      THEN 'The failure is not an outdated check: ' || lab_left(seen, 160)
    WHEN r->'new'->>'status' <> 'up' THEN 'The corrected check failed its trial: ' || lab_left(coalesce(r->'new'->>'detail', ''), 160)
    ELSE lab_check_fix_blocked(f) END;
  IF why IS NOT NULL THEN
    UPDATE lab_check_fix SET status = 'refused', detail = why, decided_at = now(), last_sample_at = now() WHERE id = f.id;
    RETURN 'refused';
  END IF;
  UPDATE lab_check_fix SET samples = samples + 1, last_sample_at = now(), detail = lab_left(r->'new'->>'detail', 240) WHERE id = f.id;
  IF f.samples + 1 < 2 THEN RETURN 'testing'; END IF;
  res := lab_dispatch_apply_monitoring(f.dispatch_id, f.check_id, f.change_to, 'dispatcher');
  IF res->>'ok' IS DISTINCT FROM 'true' THEN
    UPDATE lab_check_fix SET status = 'refused', detail = coalesce(res->>'error', 'The correction could not be applied.'), decided_at = now() WHERE id = f.id;
    RETURN 'refused';
  END IF;
  UPDATE lab_check_fix SET status = 'applied', decided_at = clock_timestamp() WHERE id = f.id;
  INSERT INTO lab_cmdb_history(entity, kind, evidence) VALUES (f.entity, 'health_check', jsonb_build_object(
    'change', 'corrected automatically', 'check', split_part(f.check_id, '#', 2), 'from', f.change_from, 'to', f.change_to,
    'reason', f.evidence, 'dispatch', f.dispatch_id));
  RETURN 'applied';
END $$;

-- Put the check back as it was. It goes through health_edit, so the old version also returns to the check's file.
CREATE OR REPLACE FUNCTION lab_check_fix_undo(fix_id bigint, p_by text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE f lab_check_fix; res jsonb;
BEGIN
  SELECT * INTO f FROM lab_check_fix WHERE id = fix_id AND status = 'applied' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'This correction is not active.'); END IF;
  IF (SELECT spec FROM lab_health_check WHERE id = f.check_id) IS DISTINCT FROM f.new_spec THEN
    RETURN jsonb_build_object('ok', false, 'error', 'The check was edited after this correction. Edit it in the Index instead.');
  END IF;
  res := lab_health_action(jsonb_build_object('action', 'health_edit', 'id', f.check_id, 'spec', f.old_spec, 'actor', coalesce(nullif(p_by, ''), 'operator')));
  IF res->>'ok' IS DISTINCT FROM 'true' THEN RETURN res; END IF;
  UPDATE lab_check_fix SET status = 'undone', undone_at = now(), undone_by = lab_left(coalesce(nullif(p_by, ''), 'operator'), 60), seen_at = coalesce(seen_at, now()) WHERE id = f.id;
  RETURN jsonb_build_object('ok', true, 'changed', 1);
END $$;

-- Rows for "Handled automatically" (kuma_auto_actions). Negative ids keep them apart from repair commands.
CREATE OR REPLACE FUNCTION lab_check_fix_rows() RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN (SELECT coalesce(jsonb_agg(to_jsonb(r) || jsonb_build_object('notice', CASE WHEN r.result_state <> 'running' AND r.status = 'applied' THEN
      jsonb_strip_nulls(jsonb_build_object(
        'title', lab_left('Corrected the ' || r.check_name || ' check of ' || r.title, 100),
        'body', r.result, 'cause', r.wrong, 'ticket', r.ticket,
        'next', CASE WHEN r.result_state = 'bad' THEN 'The problem is not solved. Open the incident to see why.' END,
        'level', CASE WHEN r.result_state = 'bad' THEN 'alert' ELSE 'routine' END)) END) ORDER BY r.id), '[]')
  FROM (SELECT -f.id AS id, 'dispatcher' AS agent, split_part(f.entity, ':', 2) AS host, f.check_id AS service, d.exec_id,
          'check_fix' AS class, f.status, '' AS command, NULL::text AS reason, 'auto: check correction' AS note,
          f.decided_at AS requested_at, f.seen_at IS NOT NULL AS seen, split_part(f.check_id, '#', 2) AS check_name,
          CASE WHEN d.source_slug = 'health' THEN 'INC-H-' || d.ref ELSE 'INC-D-' || d.id END AS ticket,
          coalesce(lab_cmdb_node(f.entity)->>'name', f.entity) AS title,
          coalesce(nullif(f.evidence, ''), 'The check no longer matched the workload.') AS wrong,
          'Corrected the check: ' || f.change_from || ' → ' || f.change_to AS did, f.change_from, f.change_to,
          CASE WHEN f.status = 'undone' THEN 'unknown' WHEN f.outcome IS NULL THEN 'running'
               WHEN f.outcome = 'down' THEN 'bad' ELSE 'ok' END AS result_state,
          CASE WHEN f.status = 'undone' THEN 'Undone by ' || f.undone_by || '. The old check is back.'
               WHEN f.outcome IS NULL THEN 'Two trials passed. Waiting for the next result.'
               WHEN f.outcome = 'down' THEN 'The corrected check fails: ' || lab_left(coalesce(f.outcome_detail, ''), 200)
               ELSE 'The check passes after two trials.' END AS result
        FROM lab_check_fix f LEFT JOIN lab_dispatch d ON d.id = f.dispatch_id
        WHERE f.status IN ('applied', 'undone') AND f.decided_at > now() - interval '7 days'
        ORDER BY f.id DESC LIMIT 30) r);
END $$;

-- When the newest investigation of an incident (or of one workload of a storm) ended by handing it to the operator, else
-- NULL. The Inbox shows such an incident until it is acknowledged after that time, whatever happened to its parent.
-- plpgsql: lab_dispatch is created later (sql/lab_agent.sql).
CREATE OR REPLACE FUNCTION lab_health_handback_at(incident bigint) RETURNS timestamptz LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN (SELECT max(q.finished_at) FROM (
    SELECT DISTINCT ON (coalesce(d.context->>'repair_target', '')) d.finished_at, d.status, d.report
      FROM lab_dispatch d
     WHERE d.source_slug = 'health' AND d.ref = incident::text OR d.context->>'repair_storm' = incident::text
     ORDER BY coalesce(d.context->>'repair_target', ''), d.id DESC) q
   WHERE q.status = 'done' AND q.report->>'fix_status' = 'needs_human');
END $$;

CREATE OR REPLACE FUNCTION lab_health_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; r jsonb; c lab_health_check; s lab_health_state; st text; n int := 0; stale int := 0; sus text[];
        gateway text; previous lab_health_state; observed timestamptz; pause_minutes text; changed timestamptz;
  http_up text[] := '{}'; followups jsonb;
  touched text[] := '{}'; k text; removed jsonb; kept jsonb; lat int; iid text; nspec jsonb; bad text; backend text; route_check text;
BEGIN
  PERFORM set_config('lab.actor', lab_left(coalesce(nullif(a->>'actor', ''), CASE WHEN op = 'health_results' THEN 'health' ELSE 'deploy' END), 60), true);

  IF op = 'health_monitoring_pause' THEN
    pause_minutes := coalesce(a->>'minutes', '');
    IF pause_minutes NOT IN ('0', '5', '15', '30', '60') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Choose 5, 15, 30, or 60 minutes, or resume monitoring.');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    changed := clock_timestamp();
    INSERT INTO lab_health_monitoring_pause (paused_until, changed_at, actor)
    VALUES (changed + make_interval(mins => pause_minutes::int), changed,
            lab_left(coalesce(nullif(a->>'by', ''), current_setting('lab.actor')), 60))
    ON CONFLICT (singleton) DO UPDATE SET paused_until = EXCLUDED.paused_until,
      changed_at = EXCLUDED.changed_at, actor = EXCLUDED.actor;
    RETURN jsonb_build_object('ok', true, 'monitoring_pause', lab_health_monitoring_pause_state());
  ELSIF op IN ('health_suspend', 'health_resume', 'health_archive_item') THEN
    k := a->>'entity';
    IF k IS NULL OR (NOT EXISTS (SELECT 1 FROM lab_cmdb_keys() item WHERE item=k)
      AND NOT EXISTS (SELECT 1 FROM lab_health_check WHERE entity=k)
      AND NOT EXISTS (SELECT 1 FROM lab_health_suspension WHERE entity=k)) THEN
      RETURN jsonb_build_object('error', 'Unknown Index item');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    IF op <> 'health_resume' THEN
      IF op = 'health_archive_item' THEN
        IF a->>'confirm_entity' IS DISTINCT FROM k THEN
          RETURN jsonb_build_object('error', 'Confirm the Index item to remove');
        END IF;
        INSERT INTO lab_cmdb_retired(entity, by, reason, removed_manually)
        VALUES (k, current_setting('lab.actor'), 'Removed from the Index', true)
        ON CONFLICT (entity) DO UPDATE SET removed_manually=true;
      ELSE
        INSERT INTO lab_health_suspension(entity, actor) VALUES (k, current_setting('lab.actor'))
        ON CONFLICT DO NOTHING;
      END IF;
      UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), resolution = 'monitoring suspended'
      WHERE resolved_at IS NULL AND entity IN (SELECT entity FROM lab_health_owned_scope(k));
      UPDATE lab_health_incident SET suppressed_by = NULL
      WHERE resolved_at IS NULL AND suppressed_by IN (SELECT id FROM lab_health_incident WHERE resolved_at IS NOT NULL);
      PERFORM lab_fix_skip_recovered();
    ELSE
      DELETE FROM lab_health_suspension WHERE entity=k;
      UPDATE lab_health_state hs SET fails=0, oks=0, errors=0
      FROM lab_health_check hc WHERE hs.check_id=hc.id AND hc.entity IN (SELECT entity FROM lab_health_owned_scope(k))
        AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=hc.entity);
    END IF;
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    VALUES (k, 'health_check', jsonb_build_object('change', CASE op WHEN 'health_suspend' THEN 'monitoring suspended' WHEN 'health_archive_item' THEN 'removed from Index' ELSE 'monitoring resumed' END));
    RETURN jsonb_build_object('ok', true, 'checks', (SELECT count(*) FROM lab_health_check
      WHERE enabled AND entity IN (SELECT entity FROM lab_health_owned_scope(k))));

  ELSIF op = 'health_sync_batch' THEN
    -- tools/health.py sync: up to 25 validated checks per call, all tagged with the same sync_id
    IF coalesce(a->>'sync_id', '') !~ '^[a-f0-9-]{8,40}$' THEN RETURN jsonb_build_object('error', 'Invalid sync id'); END IF;
    IF jsonb_typeof(a->'checks') IS DISTINCT FROM 'array' OR jsonb_array_length(a->'checks') > 25 THEN
      RETURN jsonb_build_object('error', 'checks: array of at most 25');
    END IF;
    removed := '[]'; kept := '[]';
    FOR r IN SELECT * FROM jsonb_array_elements(a->'checks') LOOP
      IF (a->>'restore')::boolean IS TRUE THEN
        DELETE FROM lab_health_removed WHERE id = r->>'id';
      ELSIF EXISTS (SELECT 1 FROM lab_health_removed WHERE id = r->>'id') THEN
        removed := removed || to_jsonb(r->>'id');   -- removed in the app: leave it out
        CONTINUE;
      END IF;
      IF coalesce(r->>'entity', '') !~ '^(server|service|guest|group:route|group:backup):[^[:cntrl:]]+$' OR length(r->>'entity') > 480 OR coalesce(r->>'name', '') !~ '^[a-z0-9][a-z0-9_-]{0,39}$'
         OR r->>'id' IS DISTINCT FROM (r->>'entity') || '#' || (r->>'name') OR coalesce(r->>'hash', '') !~ '^[a-f0-9]{16}$'
         OR r->>'kind' NOT IN ('http','tcp','tls','dns','container','systemd','disk','backup','artifact','inventory','patches','certs')
         OR jsonb_typeof(r->'spec') IS DISTINCT FROM 'object' THEN
        RETURN jsonb_build_object('error', 'Invalid check ' || coalesce(r->>'id', '?'));
      END IF;
      SELECT * INTO c FROM lab_health_check WHERE id = r->>'id';
      IF c.id IS NOT NULL AND EXISTS (SELECT 1 FROM lab_health_edited e WHERE e.id = c.id) THEN
        IF (a->>'restore')::boolean IS NOT TRUE AND r->>'hash' = (SELECT file_hash FROM lab_health_edited WHERE id = c.id)
           AND c.spec <> r->'spec' THEN
          UPDATE lab_health_check SET sync_id = a->>'sync_id', file = lab_left(r->>'file', 200) WHERE id = c.id;   -- file unchanged: keep the app edit
          kept := kept || to_jsonb(c.id);
          CONTINUE;
        END IF;
        DELETE FROM lab_health_edited WHERE id = c.id;   -- the file now has the edit, changed since, or --only: the file wins
      END IF;
      INSERT INTO lab_health_check(id, entity, name, kind, spec, hash, interval_s, fails_to_alert, enabled, file, sync_id)
      VALUES (r->>'id', r->>'entity', r->>'name', r->>'kind', r->'spec', r->>'hash',
              greatest(60, coalesce((r->>'interval')::int, 120)), least(60, greatest(1, coalesce((r->>'fails_to_alert')::int, 3))),
              coalesce((r->>'enabled')::boolean, true), lab_left(r->>'file', 200), a->>'sync_id')
      ON CONFLICT (id) DO UPDATE SET entity = EXCLUDED.entity, name = EXCLUDED.name, kind = EXCLUDED.kind, spec = EXCLUDED.spec,
        hash = EXCLUDED.hash, interval_s = EXCLUDED.interval_s, fails_to_alert = EXCLUDED.fails_to_alert, enabled = EXCLUDED.enabled,
        file = EXCLUDED.file, sync_id = EXCLUDED.sync_id,
        updated_at = CASE WHEN lab_health_check.hash = EXCLUDED.hash AND lab_health_check.enabled = EXCLUDED.enabled
                          THEN lab_health_check.updated_at ELSE now() END;
      IF c.id IS NULL OR c.hash <> r->>'hash' OR c.enabled <> coalesce((r->>'enabled')::boolean, true) THEN
        INSERT INTO lab_cmdb_history(entity, kind, evidence)
        VALUES (r->>'entity', 'health_check', jsonb_build_object('change', CASE WHEN c.id IS NULL THEN 'added' ELSE 'changed' END,
                'check', r->>'name', 'kind', r->>'kind', 'file', r->>'file', 'note', r->'spec'->>'note'));
        -- A cadence change keeps the last observation and any recovery streak.
        DELETE FROM lab_health_state WHERE check_id = r->>'id' AND c.id IS NOT NULL AND c.hash <> r->>'hash'
          AND (c.spec - 'interval') IS DISTINCT FROM ((r->'spec') - 'interval');
        n := n + 1;
      END IF;
    END LOOP;
    RETURN jsonb_build_object('ok', true, 'changed', n, 'skipped', removed, 'kept_edits', kept);

  ELSIF op = 'health_sync_finish' THEN
    -- every check not in this sync was removed from the files: drop it (state cascades), close its incident
    IF coalesce(a->>'sync_id', '') !~ '^[a-f0-9-]{8,40}$' OR coalesce(a->>'total', '') !~ '^[0-9]{1,6}$' THEN
      RETURN jsonb_build_object('error', 'Invalid sync');
    END IF;
    SELECT count(*) INTO n FROM lab_health_check WHERE sync_id = a->>'sync_id';
    IF n <> (a->>'total')::int THEN
      RETURN jsonb_build_object('error', format('Sync incomplete: %s of %s checks arrived, nothing removed', n, a->>'total'));
    END IF;
    SELECT coalesce(jsonb_agg(id), '[]') INTO removed FROM lab_health_check WHERE sync_id IS DISTINCT FROM a->>'sync_id';
    UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), resolution = 'check removed'
    WHERE resolved_at IS NULL AND check_id IN (SELECT jsonb_array_elements_text(removed));
    UPDATE lab_health_incident SET suppressed_by = NULL
    WHERE resolved_at IS NULL AND suppressed_by IN (SELECT id FROM lab_health_incident WHERE resolved_at IS NOT NULL);
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    SELECT entity, 'health_check', jsonb_build_object('change', 'removed', 'check', name, 'kind', kind)
    FROM lab_health_check WHERE sync_id IS DISTINCT FROM a->>'sync_id';
    SELECT array_agg(DISTINCT entity) INTO touched FROM lab_health_check WHERE sync_id IS DISTINCT FROM a->>'sync_id';
    DELETE FROM lab_health_check WHERE sync_id IS DISTINCT FROM a->>'sync_id';
    FOREACH k IN ARRAY coalesce(touched, '{}') LOOP
      IF lab_health_aggregate(k) IS NULL THEN   -- no typed checks left: the legacy TCP check (if any) takes over next pass
        DELETE FROM lab_cmdb_health WHERE entity = k;
      END IF;
    END LOOP;
    RETURN jsonb_build_object('ok', true, 'total', n, 'removed', removed);

  ELSIF op = 'health_results' THEN
    -- tools/cmdb_worker.py health: up to 50 results per call
    IF jsonb_typeof(a->'results') IS DISTINCT FROM 'array' OR jsonb_array_length(a->'results') > 50 THEN
      RETURN jsonb_build_object('error', 'results: array of at most 50');
    END IF;
    -- Serialize recovery and automatic queue claims. No network probes run under this lock.
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    gateway := lab_site_text('network.recovery_check');
    sus := ARRAY(SELECT entity FROM lab_health_suspended);   -- once per batch: the view costs ~0.3 s
    FOR r IN SELECT * FROM jsonb_array_elements(a->'results') LOOP
      SELECT * INTO c FROM lab_health_check WHERE id = r->>'id' AND hash = r->>'hash' AND enabled
        AND NOT (lab_health_check.entity = ANY(sus));
      st := r->>'status';
      IF NOT FOUND OR st IS NULL OR st NOT IN ('up','degraded','down','asleep','error') THEN stale := stale + 1; CONTINUE; END IF;
      observed := (r->>'observed_at')::timestamptz;
      IF observed > clock_timestamp() + interval '30 seconds' THEN stale := stale + 1; CONTINUE; END IF;
      IF coalesce((a->>'recovering')::boolean, false) AND NOT EXISTS (
        SELECT 1 FROM lab_health_incident i JOIN lab_health_state g ON g.check_id = gateway
        WHERE i.check_id = c.id AND i.resolved_at IS NULL AND i.recovery_until > clock_timestamp()
          AND g.status = 'up'
      ) THEN stale := stale + 1; CONTINUE; END IF;
      IF c.id = gateway THEN
        SELECT * INTO previous FROM lab_health_state WHERE check_id = c.id FOR UPDATE;
      END IF;
      lat := CASE WHEN coalesce(r->>'latency_ms', '') ~ '^[0-9]{1,7}$' THEN (r->>'latency_ms')::int END;
      INSERT INTO lab_health_state AS x (check_id, status, detail, latency_ms, checked_at, since, fails, oks, errors, observed_at, last_observed_ok_at)
      VALUES (c.id, st, lab_left(coalesce(r->>'detail', ''), 240), lat, now(), now(),
              lab_health_failing(c.kind, st)::int, (st IN ('up','degraded','asleep') AND NOT lab_health_failing(c.kind, st))::int, (st = 'error')::int, observed, CASE WHEN st IN ('up','degraded','down') THEN coalesce(observed, now()) END)
      ON CONFLICT (check_id) DO UPDATE SET status = EXCLUDED.status, detail = EXCLUDED.detail, latency_ms = EXCLUDED.latency_ms,
        checked_at = now(), since = CASE WHEN x.status = EXCLUDED.status THEN x.since ELSE now() END,
        fails = CASE WHEN lab_health_failing(c.kind, EXCLUDED.status) THEN x.fails + 1 ELSE 0 END,
        oks = CASE WHEN EXCLUDED.status IN ('up','degraded','asleep') AND NOT lab_health_failing(c.kind, EXCLUDED.status) THEN x.oks + 1 ELSE 0 END,
        errors = CASE WHEN EXCLUDED.status = 'error' THEN x.errors + 1 ELSE 0 END,
        observed_at = EXCLUDED.observed_at,
        last_observed_ok_at = coalesce(EXCLUDED.last_observed_ok_at, x.last_observed_ok_at)
      WHERE EXCLUDED.observed_at IS NULL OR EXCLUDED.observed_at > coalesce(x.observed_at, x.checked_at)
      RETURNING * INTO s;
      IF NOT FOUND THEN stale := stale + 1; CONTINUE; END IF;
      IF c.id = gateway AND previous.status = 'down' AND st = 'up' THEN
        -- Include contemporaneous network failures when the topology lacks an explicit dependency.
        UPDATE lab_health_incident i SET recovery_until = clock_timestamp() + interval '2 minutes'
        FROM lab_health_check hc
        WHERE hc.id = i.check_id AND hc.enabled
          AND hc.kind IN ('http','tcp','tls','dns') AND i.resolved_at IS NULL
          AND (hc.id = gateway OR i.opened_at >= previous.since - interval '5 minutes'
            OR EXISTS (SELECT 1 FROM lab_cmdb_relation d
                       WHERE d.child = i.entity AND d.state = 'current'
                         AND (d.parent = c.entity OR EXISTS (
                           SELECT 1 FROM lab_cmdb_relation host
                           WHERE host.child = c.entity AND host.parent = d.parent AND host.state = 'current'
                             AND host.kind IN ('runs_on','hosted_on')))
                         AND d.kind IN ('depends_on','resolves_to','hosted_on','runs_on')));
      END IF;
      INSERT INTO lab_health_hourly AS h (check_id, hour, n, up, degraded, down, asleep, error, lat_sum, lat_n, lat_max)
      VALUES (c.id, date_trunc('hour', now()), 1, (st = 'up')::int, (st = 'degraded')::int, (st = 'down')::int,
              (st = 'asleep')::int, (st = 'error')::int, coalesce(lat, 0), (lat IS NOT NULL)::int, coalesce(lat, 0))
      ON CONFLICT (check_id, hour) DO UPDATE SET n = h.n + 1, up = h.up + EXCLUDED.up, degraded = h.degraded + EXCLUDED.degraded,
        down = h.down + EXCLUDED.down, asleep = h.asleep + EXCLUDED.asleep, error = h.error + EXCLUDED.error,
        lat_sum = h.lat_sum + EXCLUDED.lat_sum, lat_n = h.lat_n + EXCLUDED.lat_n, lat_max = greatest(h.lat_max, EXCLUDED.lat_max);
      PERFORM lab_health_incident_step(c, s);
      IF c.id = gateway AND st = 'down' THEN
        UPDATE lab_health_state SET oks = 0 WHERE check_id IN (
          SELECT check_id FROM lab_health_incident WHERE recovery_until IS NOT NULL AND resolved_at IS NULL);
        UPDATE lab_health_incident SET recovery_until = NULL WHERE recovery_until IS NOT NULL AND resolved_at IS NULL;
      END IF;
      IF coalesce((a->>'recovering')::boolean, false) AND lab_health_failing(c.kind, st) THEN
        UPDATE lab_health_incident SET recovery_until = NULL WHERE check_id = c.id AND resolved_at IS NULL;
      END IF;
      IF c.kind = 'http' AND st = 'up' AND coalesce(c.spec->>'method', 'GET') IN ('GET', 'HEAD')
        AND NOT c.entity = ANY(http_up) THEN http_up := http_up || c.entity; END IF;
      IF NOT c.entity = ANY(touched) THEN touched := touched || c.entity; END IF;
      n := n + 1;
    END LOOP;
    FOREACH k IN ARRAY touched LOOP PERFORM lab_health_aggregate(k); END LOOP;
    IF n > 0 AND (coalesce((a->>'recovering')::boolean, false) OR gateway IS NOT NULL) THEN
      PERFORM lab_fix_skip_recovered();
    END IF;
    IF NOT coalesce((a->>'internal')::boolean, false) THEN PERFORM lab_inventory_eval(); PERFORM lab_check_fix_step(); END IF;
    IF random() < 0.01 THEN DELETE FROM lab_health_hourly WHERE hour < now() - interval '90 days'; END IF;
    IF cardinality(http_up) > 0 AND coalesce((a->>'container_followups')::boolean, false) THEN
      SELECT jsonb_agg(jsonb_build_object('id', hc.id, 'hash', hc.hash, 'spec', hc.spec) ORDER BY hc.id)
      INTO followups
      FROM lab_health_check hc JOIN lab_health_state hs ON hs.check_id = hc.id
      WHERE hc.enabled AND hc.kind = 'container' AND hc.entity = ANY(http_up)
        AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=hc.entity)
        AND hs.checked_at <= now() - interval '60 seconds'
        AND (hs.status IN ('down', 'degraded') OR (hs.status = 'up' AND EXISTS (
          SELECT 1 FROM lab_health_incident i WHERE i.check_id = hc.id AND i.resolved_at IS NULL)));
    END IF;
    RETURN jsonb_build_object('ok', true, 'recorded', n, 'stale', stale,
      'container_followups', coalesce(followups, '[]'::jsonb));

  ELSIF op = 'health_trials' THEN
    -- tools/cmdb_worker.py health: trial runs of check corrections (view health_due "trials")
    IF jsonb_typeof(a->'results') IS DISTINCT FROM 'array' OR jsonb_array_length(a->'results') > 50 THEN
      RETURN jsonb_build_object('error', 'results: array of at most 50');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    RETURN jsonb_build_object('ok', true, 'trials', coalesce((SELECT jsonb_object_agg(coalesce(x->>'id', '?'), lab_check_fix_result(x))
      FROM jsonb_array_elements(a->'results') x), '{}'));

  ELSIF op = 'health_fix_undo' THEN
    IF coalesce(a->>'id', '') !~ '^-?[0-9]{1,18}$' THEN RETURN jsonb_build_object('ok', false, 'error', 'Invalid correction'); END IF;
    RETURN lab_check_fix_undo(abs((a->>'id')::bigint), a->>'by');

  ELSIF op = 'health_ack' THEN
    -- Acknowledge the current notification. A later critical escalation can request attention once.
    IF coalesce(a->>'id', '') !~ '^[0-9]{1,18}$' THEN RETURN jsonb_build_object('error', 'Invalid incident'); END IF;
    UPDATE lab_health_incident SET ack_at = now(), ack_note = nullif(lab_left(a->>'note', 300), ''), updated_at = now()
    WHERE id = (a->>'id')::bigint AND resolved_at IS NULL
      AND (ack_at IS NULL OR ack_at < escalated_at OR ack_at < lab_health_handback_at(id));
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', true, 'changed', n);

  ELSIF op IN ('health_snooze', 'health_ignore') THEN
    -- Hide an open incident from the Inbox: snooze for 1-30 days, or ignore it until it recovers
    -- (a later failure opens a new incident). The Inbox and follow-up dispatches skip snoozed incidents.
    IF coalesce(a->>'id', '') !~ '^[0-9]{1,18}$' THEN RETURN jsonb_build_object('error', 'Invalid incident'); END IF;
    IF op = 'health_snooze' AND coalesce(a->>'days', '') !~ '^([1-9]|[12][0-9]|30)$' THEN
      RETURN jsonb_build_object('error', 'days: 1-30');
    END IF;
    UPDATE lab_health_incident SET updated_at = now(),
      snoozed_until = CASE WHEN op = 'health_ignore' THEN 'infinity'::timestamptz ELSE now() + make_interval(days => (a->>'days')::int) END,
      ack_note = coalesce(nullif(lab_left(a->>'note', 300), ''), ack_note)
    WHERE id = (a->>'id')::bigint AND resolved_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', true, 'changed', n,
      'snoozed_until', (SELECT snoozed_until FROM lab_health_incident WHERE id = (a->>'id')::bigint));

  ELSIF op IN ('health_mute', 'health_unmute') THEN
    -- Mute one check (Health tab): it keeps running, but its CI, counts and Inbox ignore it.
    -- A mute needs a reason and ends by itself (days blank = 30), so none is forgotten; days 0 = until unmuted, on purpose.
    SELECT * INTO c FROM lab_health_check WHERE id = a->>'id';
    IF c.id IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'Unknown check'); END IF;
    IF op = 'health_mute' AND coalesce(a->>'days', '') !~ '^(0|[1-9][0-9]{0,2})?$' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'days: 1-999, 0 for no end, blank for 30');
    END IF;
    IF op = 'health_mute' AND btrim(coalesce(a->>'reason', '')) = '' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Say why it is muted');
    END IF;
    IF op = 'health_mute' THEN
      INSERT INTO lab_health_mute(check_id, until, reason, muted_by)
      VALUES (c.id, CASE WHEN a->>'days' = '0' THEN NULL ELSE now() + make_interval(days => coalesce(nullif(a->>'days', ''), '30')::int) END,
              lab_left(coalesce(a->>'reason', ''), 300), lab_left(coalesce(nullif(a->>'by', ''), current_setting('lab.actor', true), ''), 60))
      ON CONFLICT (check_id) DO UPDATE SET until = EXCLUDED.until, reason = EXCLUDED.reason, muted_by = EXCLUDED.muted_by, at = now();
    ELSE
      DELETE FROM lab_health_mute WHERE check_id = c.id;
    END IF;
    GET DIAGNOSTICS n = ROW_COUNT;
    SELECT * INTO s FROM lab_health_state WHERE check_id = c.id;
    IF s.check_id IS NOT NULL THEN
      PERFORM lab_health_incident_step(c, s);   -- muting resolves its open incident; unmuting may open one again
      PERFORM lab_health_aggregate(c.entity);
    END IF;
    INSERT INTO lab_cmdb_history(entity, kind, evidence) VALUES (c.entity, 'health_check', jsonb_build_object(
      'change', CASE op WHEN 'health_mute' THEN 'check muted' ELSE 'check unmuted' END, 'check', c.name,
      'reason', nullif(a->>'reason', '')));
    RETURN jsonb_build_object('ok', true, 'changed', n);

  ELSIF op = 'health_unsnooze' THEN
    IF coalesce(a->>'id', '') !~ '^[0-9]{1,18}$' THEN RETURN jsonb_build_object('error', 'Invalid incident'); END IF;
    UPDATE lab_health_incident SET snoozed_until = NULL, updated_at = now() WHERE id = (a->>'id')::bigint AND resolved_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', true, 'changed', n);

  ELSIF op = 'health_resolve' THEN
    -- close an incident by hand (evidence required); the next failure streak opens a new one
    IF coalesce(a->>'id', '') !~ '^[0-9]{1,18}$' OR length(coalesce(a->>'note', '')) < 5 THEN
      RETURN jsonb_build_object('error', 'Give the incident id and a note with the evidence');
    END IF;
    UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), ack_note = lab_left(a->>'note', 300),
      resolution = 'resolved by ' || coalesce(nullif(current_setting('lab.actor', true), ''), 'ui')
    WHERE id = (a->>'id')::bigint AND resolved_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n > 0 AND (SELECT kind FROM lab_health_incident WHERE id = (a->>'id')::bigint) = 'storm' THEN
      -- A correlated host incident has no check of its own: resolving it resolves the group it carries.
      WITH closed AS (
        UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), ack_note = lab_left(a->>'note', 300),
          resolution = 'resolved by ' || coalesce(nullif(current_setting('lab.actor', true), ''), 'ui') || ' (with INC-H-' || (a->>'id') || ')'
        WHERE suppressed_by = (a->>'id')::bigint AND resolved_at IS NULL RETURNING check_id)
      UPDATE lab_health_state SET fails = 0 WHERE check_id IN (SELECT check_id FROM closed);
    END IF;
    UPDATE lab_health_incident SET suppressed_by = NULL WHERE suppressed_by = (a->>'id')::bigint AND resolved_at IS NULL;
    UPDATE lab_health_state SET fails = 0 WHERE n > 0 AND check_id = (SELECT check_id FROM lab_health_incident WHERE id = (a->>'id')::bigint);
    RETURN jsonb_build_object('ok', true, 'changed', n);

  ELSIF op = 'health_edit' THEN
    -- Edit a check in the app. entity/name/kind stay; the worker validates the spec (bad host, url, ...) before running it.
    SELECT * INTO c FROM lab_health_check WHERE id = a->>'id';
    IF c.id IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'Unknown check'); END IF;
    nspec := a->'spec';
    IF jsonb_typeof(nspec) IS DISTINCT FROM 'object' THEN RETURN jsonb_build_object('ok', false, 'error', 'The check must be a JSON object'); END IF;
    nspec := nspec || jsonb_build_object('entity', c.entity, 'name', c.name, 'kind', c.kind);
    bad := CASE
      WHEN length(nspec::text) > 8000 THEN 'The check is too large'
      WHEN coalesce(nspec->>'note', '') = '' THEN 'note is required: say what passing proves'
      WHEN nspec ? 'interval' AND (jsonb_typeof(nspec->'interval') <> 'number' OR (nspec->>'interval')::numeric NOT BETWEEN 60 AND 86400
                                   OR (nspec->>'interval')::numeric % 60 <> 0) THEN 'interval: a multiple of 60 seconds, 60-86400'
      WHEN nspec ? 'fails_to_alert' AND (jsonb_typeof(nspec->'fails_to_alert') <> 'number'
                                         OR (nspec->>'fails_to_alert')::numeric NOT BETWEEN 1 AND 60) THEN 'fails_to_alert: 1-60'
      WHEN nspec ? 'enabled' AND jsonb_typeof(nspec->'enabled') <> 'boolean' THEN 'enabled: true or false'
      WHEN c.kind = 'http' AND coalesce(nspec->>'url', '') !~ '^https?://' THEN 'url: http:// or https://'
      WHEN c.kind IN ('tcp', 'tls', 'container', 'systemd', 'disk', 'backup', 'artifact') AND coalesce(nspec->>'host', '') = '' THEN 'host is required'
      WHEN c.kind = 'tcp' AND (jsonb_typeof(nspec->'port') IS DISTINCT FROM 'number' OR (nspec->>'port')::numeric NOT BETWEEN 1 AND 65535) THEN 'port: 1-65535'
    END;
    IF bad IS NOT NULL THEN RETURN jsonb_build_object('ok', false, 'error', bad); END IF;
    IF nspec = c.spec THEN RETURN jsonb_build_object('ok', true, 'changed', 0); END IF;
    INSERT INTO lab_health_edited(id, file_spec, file_hash, actor) VALUES (c.id, c.spec, c.hash, current_setting('lab.actor', true))
    ON CONFLICT (id) DO UPDATE SET actor = EXCLUDED.actor, edited_at = now();
    UPDATE lab_health_check SET spec = nspec, hash = left(md5((nspec - 'note')::text), 16),
      interval_s = coalesce((nspec->>'interval')::int, 120), fails_to_alert = coalesce((nspec->>'fails_to_alert')::int, 3),
      enabled = coalesce((nspec->>'enabled')::boolean, true), updated_at = now()
    WHERE id = c.id;
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    VALUES (c.entity, 'health_check', jsonb_build_object('change', 'edited in the app', 'check', c.name, 'kind', c.kind, 'file', c.file, 'note', nspec->>'note'));
    IF (c.spec - 'interval' - 'note') IS DISTINCT FROM (nspec - 'interval' - 'note') THEN DELETE FROM lab_health_state WHERE check_id = c.id; END IF;
    IF NOT coalesce((nspec->>'enabled')::boolean, true) THEN
      UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), resolution = 'check turned off in the app'
      WHERE resolved_at IS NULL AND check_id = c.id;
    END IF;
    RETURN jsonb_build_object('ok', true, 'changed', 1, 'file', c.file);

  ELSIF op = 'health_revert' THEN
    -- Undo the app edits of a check: back to its file version
    SELECT * INTO c FROM lab_health_check WHERE id = a->>'id';
    SELECT file_spec, file_hash INTO nspec, bad FROM lab_health_edited WHERE id = a->>'id';
    IF c.id IS NULL OR nspec IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'This check has no app edits'); END IF;
    UPDATE lab_health_check SET spec = nspec, hash = bad, interval_s = coalesce((nspec->>'interval')::int, 120),
      fails_to_alert = coalesce((nspec->>'fails_to_alert')::int, 3), enabled = coalesce((nspec->>'enabled')::boolean, true), updated_at = now()
    WHERE id = c.id;
    DELETE FROM lab_health_edited WHERE id = c.id;
    IF (c.spec - 'interval' - 'note') IS DISTINCT FROM (nspec - 'interval' - 'note') THEN DELETE FROM lab_health_state WHERE check_id = c.id; END IF;
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    VALUES (c.entity, 'health_check', jsonb_build_object('change', 'app edit reverted to the file', 'check', c.name, 'kind', c.kind, 'file', c.file));
    RETURN jsonb_build_object('ok', true, 'changed', 1);

  ELSIF op = 'health_remove' THEN
    -- "Remove" on a check whose service no longer exists: drop it now and keep later syncs from bringing it back
    SELECT * INTO c FROM lab_health_check WHERE id = a->>'id';
    IF c.id IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'Unknown check'); END IF;
    INSERT INTO lab_health_removed(id, entity, file, reason, actor)
    VALUES (c.id, c.entity, c.file, nullif(lab_left(a->>'reason', 300), ''), current_setting('lab.actor', true))
    ON CONFLICT (id) DO UPDATE SET removed_at = now(), reason = EXCLUDED.reason, actor = EXCLUDED.actor;
    UPDATE lab_health_incident SET resolved_at = now(), updated_at = now(), resolution = 'check removed in the app'
    WHERE resolved_at IS NULL AND check_id = c.id;
    UPDATE lab_health_incident SET suppressed_by = NULL
    WHERE resolved_at IS NULL AND suppressed_by IN (SELECT id FROM lab_health_incident WHERE resolved_at IS NOT NULL);
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    VALUES (c.entity, 'health_check', jsonb_build_object('change', 'removed', 'check', c.name, 'kind', c.kind,
            'note', 'removed in the app' || coalesce(': ' || nullif(lab_left(a->>'reason', 300), ''), '')));
    DELETE FROM lab_health_check WHERE id = c.id;
    IF lab_health_aggregate(c.entity) IS NULL THEN DELETE FROM lab_cmdb_health WHERE entity = c.entity; END IF;
    RETURN jsonb_build_object('ok', true, 'removed', c.id, 'file', c.file);

  ELSIF op = 'health_dispatch' THEN
    -- "Send agent" on a degraded/down CMDB item: its open INC-H if it has one, otherwise the item itself (source 'ci')
    k := a->>'entity';
    IF coalesce(k, '') = '' OR lab_cmdb_node(k) IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'Unknown CMDB item'); END IF;
    IF EXISTS (SELECT 1 FROM lab_health_suspended WHERE entity = k)
       OR EXISTS (SELECT 1 FROM lab_cmdb_retired WHERE entity = k)
       OR lab_cmdb_is_parked(k) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'This item is not actively monitored');
    END IF;
    IF a->'verification_only' = 'true'::jsonb AND lab_dispatch_runtime() <> 'native' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Verify health requires the native Dispatcher');
    END IF;
    st := (SELECT status FROM lab_cmdb_health WHERE entity = k);
    IF st IS NULL OR (st NOT IN ('degraded', 'down')
        AND NOT (coalesce(a->'verification_only', 'false') = 'true'::jsonb AND st = 'up'
                 AND lab_dispatch_runtime() = 'native')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'It is ' || coalesce(st, 'not checked') || ', not degraded or down');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    PERFORM lab_fix_sweep();
    IF EXISTS (SELECT 1 FROM lab_dispatch d WHERE d.status IN ('queued', 'running')
      AND ((d.source_slug = 'ci' AND d.ref = k) OR (d.source_slug = 'health' AND EXISTS (
        SELECT 1 FROM lab_health_incident i WHERE i.id::text = d.ref AND i.entity = k)))) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'An agent is already working on this item');
    END IF;
    SELECT i.id::text INTO iid FROM lab_health_incident i WHERE i.entity = k AND i.resolved_at IS NULL
    ORDER BY i.suppressed_by IS NULL DESC, i.opened_at LIMIT 1;
    r := lab_dispatch_create(CASE WHEN iid IS NULL THEN 'ci' ELSE 'health' END, coalesce(iid, k),
      CASE WHEN a->'verification_only' = 'true'::jsonb THEN 'Verification only' ELSE a->>'instructions' END);
    IF r->>'dispatch_id' IS NOT NULL THEN
      IF k LIKE 'group:route:%' THEN
        SELECT lab_health_route_service(k, route.spec->>'host_header'), route.id INTO backend, route_check
        FROM lab_health_check route WHERE route.entity = k AND route.name = 'route' AND route.enabled LIMIT 1;
      END IF;
      UPDATE lab_dispatch SET context = context || jsonb_strip_nulls(jsonb_build_object(
        'service_health_dispatch', true, 'route_backend_ci', backend, 'route_check_id', route_check)) WHERE id = (r->>'dispatch_id')::int;
    END IF;
    RETURN r || jsonb_build_object('ticket', 'INC-H-' || iid);
  END IF;
  RETURN jsonb_build_object('error', 'Unknown health action');
END $$;


CREATE OR REPLACE FUNCTION lab_health_row(c lab_health_check) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN lab_health_row(c, EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity = c.entity));
END $$;

-- paused given by the caller: lab_health_suspended costs ~0.3 s, so a list computes it once, not once per check
CREATE OR REPLACE FUNCTION lab_health_row(c lab_health_check, paused boolean) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE s lab_health_state; m lab_health_mute;
BEGIN
  SELECT * INTO s FROM lab_health_state WHERE check_id = c.id;
  SELECT * INTO m FROM lab_health_mute WHERE check_id = c.id AND (until IS NULL OR until > now());
  RETURN jsonb_build_object('id', c.id, 'entity', c.entity, 'name', c.name, 'kind', c.kind, 'file', c.file, 'enabled', c.enabled,
    'interval', c.interval_s, 'fails_to_alert', c.fails_to_alert, 'note', c.spec->>'note',
    'target', coalesce(c.spec->>'url', c.spec->>'host' || coalesce(':' || (c.spec->>'port'), '') || coalesce(' ' || (c.spec->>'container'), '')
                       || coalesce(' ' || (c.spec->>'unit'), ''), (c.spec->>'server') || ' ' || (c.spec->>'query')),
    'status', CASE WHEN paused OR m.check_id IS NOT NULL THEN 'ignored' ELSE s.status END,
    'real_status', s.status,
    'muted', CASE WHEN m.check_id IS NOT NULL THEN jsonb_build_object('until', m.until, 'reason', m.reason, 'by', m.muted_by, 'at', m.at) END,
    'detail', CASE WHEN paused THEN 'Monitoring suspended' ELSE s.detail END, 'latency_ms', s.latency_ms,
    'summary', CASE WHEN NOT paused AND m.check_id IS NULL AND s.status IN ('down', 'degraded', 'error') THEN lab_health_detail_text(c.entity, s.detail) END,
    'checked_at', s.checked_at, 'observed_at', s.observed_at, 'last_observed_ok_at', s.last_observed_ok_at,
    'freshness', CASE
      WHEN NOT c.enabled THEN 'disabled' WHEN paused THEN 'suspended'
      WHEN s.checked_at IS NULL THEN 'pending'
      WHEN s.checked_at < now() - make_interval(secs => c.interval_s * 3 + 120) THEN 'stale'
      WHEN s.status = 'error' THEN 'probe_error' ELSE 'fresh' END,
    'since', s.since,
    'fails', s.fails, 'errors', s.errors);
END $$;


-- lab_view('health*', s)
--   health_due       worker: due typed checks (spec + hash) and legacy TCP checks of CIs without typed checks
--   health           every typed check with its latest result (+ counts); s = status filter
--   health_ci        s = entity: its checks, 7-day hourly rollup, incidents
--   health_incidents open (s = '' or 'open') or recent (s = 'all') INC-H incidents
--   health_keys      every service/server/guest key (validation)
--   health_coverage  worklist for check authors: CIs lacking a real check, most important first; s = limit
CREATE OR REPLACE FUNCTION lab_health_view(v text, s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE lim int := CASE WHEN s ~ '^[0-9]{1,4}$' THEN s::int ELSE 50 END; gateway text;
BEGIN
  IF v = 'health_due' AND s = 'recovery' THEN
    gateway := lab_site_text('network.recovery_check');
    RETURN jsonb_build_object('gateway_pending', EXISTS (
      SELECT 1 FROM lab_health_incident WHERE check_id = gateway AND resolved_at IS NULL
        AND recovery_until > statement_timestamp()), 'checks', coalesce((
      SELECT jsonb_agg(jsonb_build_object('id', c.id, 'hash', c.hash, 'spec', c.spec) ORDER BY c.id)
      FROM lab_health_check c JOIN lab_health_incident i ON i.check_id = c.id
      WHERE c.enabled AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity) AND c.id <> gateway AND i.resolved_at IS NULL AND i.recovery_until > statement_timestamp()), '[]'));
  ELSIF v = 'health_due' THEN
    RETURN jsonb_build_object(
      'gateway', (SELECT jsonb_build_object('id', c.id, 'hash', c.hash, 'spec', c.spec)
        FROM lab_health_check c WHERE c.enabled AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity) AND c.kind IN ('http','tcp','tls','dns')
          AND c.id = lab_site_text('network.recovery_check')),
      'checks', coalesce((SELECT jsonb_agg(jsonb_build_object('id', c.id, 'hash', c.hash, 'spec', c.spec) ORDER BY c.id)
        FROM lab_health_check c LEFT JOIN lab_health_state x ON x.check_id = c.id
        WHERE c.enabled AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity)
          AND c.kind <> 'inventory' AND (x.checked_at IS NULL OR x.checked_at < now() - make_interval(secs => c.interval_s - 10)
                             OR (s = 'all'))), '[]'),
      'legacy', coalesce((SELECT jsonb_object_agg(e.entity, jsonb_build_object('target', e.details->>'target', 'port', (e.details->>'port')::int))
        FROM lab_cmdb_entity e WHERE coalesce(e.details->>'port', '') <> ''
          AND NOT EXISTS (SELECT 1 FROM lab_health_check c WHERE c.entity = e.entity AND c.enabled)
          AND e.entity NOT IN (SELECT entity FROM lab_cmdb_retired)
          AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=e.entity)), '{}'),
      -- check corrections to try: the old and the new check, run in the same pass (lab_check_fix_result)
      'trials', CASE WHEN s = 'all' THEN '[]'::jsonb ELSE coalesce((SELECT jsonb_agg(jsonb_build_object('id', f.id, 'hash', f.check_hash,
          'old', f.old_spec, 'new', lab_check_fix_trial(f.new_spec)) ORDER BY f.id)
        FROM lab_check_fix f WHERE f.status = 'testing'
          AND (f.last_sample_at IS NULL OR f.last_sample_at < now() - interval '45 seconds')), '[]') END,
      -- patches / certs checks judge collected data (sql/patching.sql), not a live probe
      'feeds', CASE WHEN EXISTS (SELECT 1 FROM lab_health_check c LEFT JOIN lab_health_state x ON x.check_id = c.id
                                 WHERE c.enabled AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity) AND c.kind IN ('patches', 'certs')
                                   AND (x.checked_at IS NULL OR x.checked_at < now() - make_interval(secs => c.interval_s - 10) OR s = 'all'))
                    THEN lab_patch_feeds() END);
  ELSIF v = 'health_removed_items' THEN
    RETURN coalesce((SELECT jsonb_agg(entity ORDER BY retired_at DESC)
      FROM lab_cmdb_retired WHERE removed_manually), '[]');
  ELSIF v = 'health_badge' THEN
    -- top-bar count (common.js healthBadge): same set and predicate as cmdb_summary.health and the Service health list
    RETURN (WITH hc AS (SELECT h.status, h.checked_at > now() - c.stale_after AS fresh
                          FROM lab_health_cis() c LEFT JOIN lab_cmdb_health h USING (entity))
      SELECT jsonb_build_object('down', count(*) FILTER (WHERE status = 'down' AND fresh),
                                'degraded', count(*) FILTER (WHERE status = 'degraded' AND fresh)) FROM hc);
  ELSIF v = 'health' THEN
    RETURN jsonb_build_object(
      'counts', (SELECT jsonb_build_object('checks', count(*), 'cis', count(DISTINCT c.entity),
                   'up', count(*) FILTER (WHERE x.st = 'up'), 'degraded', count(*) FILTER (WHERE x.st = 'degraded'),
                   'down', count(*) FILTER (WHERE x.st = 'down'), 'asleep', count(*) FILTER (WHERE x.st = 'asleep'),
                   'error', count(*) FILTER (WHERE x.st = 'error'), 'pending', count(*) FILTER (WHERE x.st IS NULL),
                   'muted', count(*) FILTER (WHERE x.st = 'ignored'),
                   'stale', count(*) FILTER (WHERE x.checked_at < now() - make_interval(secs => c.interval_s * 3 + 120)),
                   'by_kind', (SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_health_check c WHERE enabled
                     AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity) GROUP BY kind) q))
                 FROM lab_health_check c LEFT JOIN LATERAL (SELECT y.*, lab_health_effective(c.id, y.status) AS st
                   FROM lab_health_state y WHERE y.check_id = c.id) x ON true WHERE c.enabled
                   AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity)),
      'open_incidents', (SELECT count(*) FROM lab_health_incident WHERE resolved_at IS NULL),
      'checks', coalesce((SELECT jsonb_agg(lab_health_row(c, c.entity = ANY(sus.a)) ORDER BY lab_health_rank(x.st) DESC, c.id)
        FROM lab_health_check c LEFT JOIN LATERAL (SELECT y.*, lab_health_effective(c.id, y.status) AS st
          FROM lab_health_state y WHERE y.check_id = c.id) x ON true
        CROSS JOIN (SELECT coalesce(array_agg(entity), '{}') AS a FROM lab_health_suspended) sus
        WHERE s = '' OR coalesce(x.st, 'pending') = s OR (s = 'muted' AND x.st = 'ignored')), '[]'));
  ELSIF v = 'health_ci' THEN
    RETURN jsonb_build_object('entity', s, 'can_verify', lab_dispatch_runtime() = 'native',
      'monitoring_suspended', EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=s),
      'monitoring_suspended_here', EXISTS (SELECT 1 FROM lab_health_suspension p WHERE p.entity=s),
      'checks', coalesce((SELECT jsonb_agg(lab_health_row(c) || jsonb_build_object(
          'spec', c.spec, 'edited', (SELECT e.edited_at FROM lab_health_edited e WHERE e.id = c.id),
          'uptime_24h', (SELECT round(100.0 * sum(up + degraded + asleep) / nullif(sum(n - error), 0), 2) FROM lab_health_hourly h WHERE h.check_id = c.id AND h.hour > now() - interval '24 hours'),
          'uptime_7d', (SELECT round(100.0 * sum(up + degraded + asleep) / nullif(sum(n - error), 0), 2) FROM lab_health_hourly h WHERE h.check_id = c.id AND h.hour > now() - interval '7 days'),
          'hourly', (SELECT coalesce(jsonb_agg(jsonb_build_object('hour', hour, 'n', n, 'up', up, 'degraded', degraded, 'down', down, 'asleep', asleep,
                       'error', error, 'avg_ms', CASE WHEN lat_n > 0 THEN lat_sum / lat_n END, 'max_ms', lat_max) ORDER BY hour), '[]')
                     FROM lab_health_hourly h WHERE h.check_id = c.id AND h.hour > now() - interval '7 days'))
        ORDER BY c.name) FROM lab_health_check c WHERE c.entity = s), '[]'),
      'incidents', coalesce((SELECT jsonb_agg(to_jsonb(i) || jsonb_build_object('ticket', 'INC-H-' || i.id) ORDER BY i.opened_at DESC)
        FROM (SELECT * FROM lab_health_incident WHERE entity = s ORDER BY opened_at DESC LIMIT 20) i), '[]'),
      -- the latest Dispatcher job sent at this item (Send agent, or auto-dispatch of one of its INC-H)
      'dispatch', (SELECT jsonb_build_object('id', d.id, 'status', d.status, 'exec_id', d.exec_id, 'at', d.created_at, 'finished_at', d.finished_at,
                     'source', d.source_slug, 'ref', d.ref, 'summary', lab_dispatch_summary(d.report), 'fix_status', d.report->>'fix_status')
        FROM lab_dispatch d WHERE (d.source_slug = 'ci' AND d.ref = s)
           OR (d.source_slug = 'health' AND d.ref IN (SELECT id::text FROM lab_health_incident WHERE entity = s))
        ORDER BY d.id DESC LIMIT 1));
  ELSIF v = 'health_incidents' AND s = 'resource_recoveries' THEN
    RETURN jsonb_build_object(
      'checked_at', statement_timestamp(),
      'items', coalesce((SELECT jsonb_agg(jsonb_build_object('id', i.id, 'entity', i.entity, 'resolved_at', i.resolved_at)
                                         ORDER BY i.resolved_at, i.id)
        FROM lab_health_incident i
        WHERE i.check_name = 'resource-thresholds' AND i.resolution = 'recovered'
          AND i.resolved_at > statement_timestamp() - interval '24 hours'), '[]'));
  ELSIF v = 'health_incidents' THEN
    RETURN coalesce((SELECT jsonb_agg(to_jsonb(i) || jsonb_build_object('ticket', 'INC-H-' || i.id, 'name', coalesce(lab_cmdb_node(i.entity)->>'name', i.entity))
                       ORDER BY i.resolved_at IS NULL DESC, i.opened_at DESC)
      FROM (SELECT * FROM lab_health_incident WHERE CASE WHEN s = 'all' THEN opened_at > now() - interval '30 days' ELSE resolved_at IS NULL END
            ORDER BY opened_at DESC LIMIT 200) i), '[]');
  ELSIF v = 'health_edits' THEN   -- tools/health.py edits: checks edited in the app, to copy back into their files
    RETURN coalesce((SELECT jsonb_agg(jsonb_build_object('id', c.id, 'file', c.file, 'spec', c.spec, 'file_spec', e.file_spec,
                       'actor', e.actor, 'edited_at', e.edited_at) ORDER BY c.file, c.id)
                     FROM lab_health_edited e JOIN lab_health_check c ON c.id = e.id), '[]');
  ELSIF v = 'health_keys' THEN   -- tools/health.py validate: is this entity a CMDB item? (routes: tools/route_checks.py)
    RETURN coalesce((SELECT jsonb_agg(k ORDER BY k) FROM lab_cmdb_keys() k
                     WHERE k LIKE 'service:%' OR k LIKE 'server:%' OR k LIKE 'guest:%' OR k LIKE 'group:route:%' OR k LIKE 'group:backup:%'), '[]');
  ELSIF v = 'health_coverage' THEN
    RETURN (WITH ci AS (
        SELECT k FROM lab_cmdb_keys() k WHERE k LIKE 'service:%' OR k LIKE 'server:%'),
      kuma AS (SELECT 'service:' || host || ':' || service AS k, string_agg(monitor, ', ') monitors FROM lab_incident_monitor GROUP BY 1),
      route AS (SELECT r.parent AS k, string_agg(DISTINCT r.evidence->>'backend', ', ') backends,
                       string_agg(DISTINCT split_part(substring(r.child FROM 13), ':', 2), ', ') routers
                FROM lab_cmdb_relation r WHERE r.kind = 'exposed_by' AND r.state = 'current' GROUP BY r.parent),
      obs AS (SELECT 'service:' || host || ':' || service AS k, min(kind) okind, max(state) ostate, max(metadata->>'ports') ports
              FROM lab_cmdb_observed_service GROUP BY 1),
      typed AS (SELECT entity k, string_agg(DISTINCT kind, ',') kinds, bool_or(kind NOT IN ('tcp')) real_check FROM lab_health_check WHERE enabled GROUP BY entity),
      rows AS (
        SELECT ci.k, kuma.monitors, route.backends, route.routers, obs.okind, obs.ostate, obs.ports, typed.kinds,
               e.details->>'port' legacy_port, coalesce(e.details->>'name', split_part(ci.k, ':', 3)) cname,
               CASE WHEN kuma.k IS NOT NULL THEN 1 WHEN route.k IS NOT NULL THEN 2
                    WHEN coalesce(obs.ports, '') ~ '->' OR e.details->>'port' IS NOT NULL THEN 3
                    WHEN ci.k LIKE 'server:%' THEN 4 WHEN obs.okind = 'docker' THEN 5 ELSE 6 END tier,
               coalesce(typed.real_check, false) done
        FROM ci LEFT JOIN kuma USING (k) LEFT JOIN route USING (k) LEFT JOIN obs USING (k) LEFT JOIN typed USING (k)
        LEFT JOIN lab_cmdb_entity e ON e.entity = ci.k)
      SELECT jsonb_build_object(
        'tiers', '{"1":"monitored by Uptime Kuma","2":"has a Traefik route","3":"published port / legacy TCP check","4":"server","5":"other container","6":"other (mostly systemd units)"}'::jsonb,
        'counts', (SELECT jsonb_object_agg(tier, jsonb_build_object('total', total, 'done', done)) FROM
                     (SELECT tier, count(*) total, count(*) FILTER (WHERE done) done FROM rows GROUP BY tier) q),
        'todo', coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('entity', k, 'name', cname, 'tier', tier, 'kuma', monitors,
                   'routers', routers, 'backends', backends, 'observed', okind || coalesce(' ' || ostate, ''), 'ports', ports,
                   'legacy_tcp_port', legacy_port, 'has', kinds, 'file', 'health/checks/' || split_part(k, ':', 2) || '.toml'))
                   ORDER BY tier, k)
                 FROM (SELECT * FROM rows WHERE NOT done AND tier <= 5 ORDER BY tier, k LIMIT lim) t), '[]')));
  END IF;
  RETURN jsonb_build_object('error', 'unknown health view');
END $$;


-- every CI that has a health check, with how old its result may get before it counts as stale.
-- The CMDB summary tiles, the health list (cmdb.js) and lab_cmdb_cis all use this set.
CREATE OR REPLACE FUNCTION lab_health_cis() RETURNS TABLE (entity text, stale_after interval) LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN QUERY
  SELECT c.entity, greatest(interval '15 minutes', make_interval(secs => max(c.interval_s) * 2 + 300))
    FROM lab_health_check c WHERE c.enabled AND c.kind <> 'inventory'
      AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=c.entity) GROUP BY c.entity
  UNION ALL
  SELECT e.entity, interval '15 minutes' FROM lab_cmdb_entity e
   WHERE coalesce(e.details->>'port', '') <> ''
     AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=e.entity)
     AND NOT EXISTS (SELECT 1 FROM lab_health_check c WHERE c.entity = e.entity AND c.enabled AND c.kind <> 'inventory');
END $$;


-- ---------------------------------------------------------------- inventory: failed units / errored containers
-- One `kind = "inventory"` check (health/checks/192.0.2.152.toml, name failed-units) turns every failed systemd unit and
-- every restarting / unhealthy / exited-with-error container from the daily discovery sweep into ONE INC-H incident
-- (not one per unit). Its `except` list records the intended ones ({host, name, reason}, * = wildcard); infra_health
-- and the containers feed hide them too. Evaluated here after each health worker batch, once per interval.

-- true when (host, unit-or-container) is a recorded exception
CREATE OR REPLACE FUNCTION lab_inventory_excepted(h text, n text) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN EXISTS (SELECT 1 FROM lab_health_check c, jsonb_array_elements(coalesce(c.spec->'except', '[]')) x
    WHERE c.kind = 'inventory' AND c.enabled AND (x->>'host' = h OR x->>'host' = '*')
      AND regexp_replace(n, '\.service$', '') LIKE
          replace(replace(replace(regexp_replace(x->>'name', '\.service$', ''), '\', '\\'), '_', '\_'), '*', '%'));
END $$;

-- what the inventory check counts: failed units and errored containers not excepted, from hosts the latest sweep
-- reached (rows more than 36 h older than that sweep belong to a host it no longer reaches: listed as stale)
CREATE OR REPLACE FUNCTION lab_inventory_problems() RETURNS TABLE (host text, host_name text, kind text, name text,
  state text, observed_at timestamptz, excepted boolean, stale boolean) LANGUAGE plpgsql STABLE AS $$
DECLARE newest timestamptz;
BEGIN
  SELECT max(o.observed_at) INTO newest FROM lab_cmdb_observed_service o WHERE o.kind IN ('systemd', 'docker');
  RETURN QUERY
  SELECT x.host, x.host_name, x.kind, x.name, x.state, x.observed_at,
         (lab_inventory_excepted(x.host, x.name) OR EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity='server:' || x.host)), x.observed_at < newest - interval '36 hours'
  FROM (
    SELECT o.host, e.details->>'name' host_name, 'unit'::text kind, o.service name, o.state, o.observed_at
      FROM lab_cmdb_observed_service o LEFT JOIN lab_cmdb_entity e ON e.entity = 'server:' || o.host
     WHERE o.kind = 'systemd' AND o.state = 'failed'
    UNION ALL
    SELECT r.host, r.host_name, 'container', r.container, r.health, r.observed_at
      FROM lab_mcp_container_rows() r WHERE r.health IN ('restarting', 'unhealthy', 'exited_error', 'excepted')
  ) x;
END $$;

CREATE OR REPLACE FUNCTION lab_inventory_eval() RETURNS void LANGUAGE plpgsql AS $$
DECLARE c lab_health_check; st text; det text; n int; newest timestamptz;
BEGIN
  FOR c IN SELECT k.* FROM lab_health_check k LEFT JOIN lab_health_state x ON x.check_id = k.id
           WHERE k.kind = 'inventory' AND k.enabled
             AND NOT EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=k.entity)
             AND (x.checked_at IS NULL OR x.checked_at < now() - make_interval(secs => k.interval_s - 40)) LOOP
    SELECT max(o.observed_at) INTO newest FROM lab_cmdb_observed_service o WHERE o.kind IN ('systemd', 'docker');
    SELECT count(*), string_agg(coalesce(p.host_name, p.host) || ' ' || p.name || CASE WHEN p.kind = 'container' THEN ' (' || p.state || ')' ELSE '' END,
                                ', ' ORDER BY p.host, p.name)
      INTO n, det FROM lab_inventory_problems() p WHERE NOT p.excepted AND NOT p.stale;
    IF newest IS NULL OR newest < now() - make_interval(hours => coalesce((c.spec->>'max_age_hours')::int, 30)) THEN
      st := 'error'; det := 'discovery sweep is stale (last ' || coalesce(to_char(newest, 'YYYY-MM-DD HH24:MI'), 'never') || ')';
    ELSIF n = 0 THEN
      st := 'up'; det := 'no failed units or errored containers outside the exception list';
    ELSE
      st := 'down'; det := n || ' failed: ' || det;
    END IF;
    PERFORM lab_health_action(jsonb_build_object('action', 'health_results', 'internal', true,
      'results', jsonb_build_array(jsonb_build_object('id', c.id, 'hash', c.hash, 'status', st, 'detail', det))));
  END LOOP;
END $$;
