-- Labagent hub: registry of homelab agents + generic per-execution activity log (syndex). Idempotent.
CREATE TABLE IF NOT EXISTS lab_settings (key text PRIMARY KEY, value text NOT NULL);
INSERT INTO lab_settings VALUES ('webhook_token', md5(random()::text) || md5(random()::text)) ON CONFLICT DO NOTHING;
-- new INC-H incidents go to the Dispatcher on their own (lab_health_auto_dispatch in sql/health.sql)
INSERT INTO lab_settings VALUES ('health_auto_dispatch', 'true'), ('health_auto_dispatch_per_hour', '4') ON CONFLICT DO NOTHING;
INSERT INTO lab_settings VALUES ('dispatcher_health_fast_path', 'off') ON CONFLICT DO NOTHING;
-- Scout findings (the rest of the Scout lives in sql/scout.sql); here because lab_attention (LANGUAGE sql) reads it
CREATE TABLE IF NOT EXISTS lab_scout_finding (
  id serial PRIMARY KEY, run_id int, kind text NOT NULL CHECK (kind IN ('new','missing','back','removal','retired','polished')),
  subject text NOT NULL, title text NOT NULL, detail jsonb NOT NULL DEFAULT '{}',
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','approved','dismissed','done')),
  created_at timestamptz NOT NULL DEFAULT now(), decided_at timestamptz, decided_by text, note text);
CREATE UNIQUE INDEX IF NOT EXISTS lab_scout_finding_open ON lab_scout_finding (kind, subject) WHERE status = 'open';
-- changed: a known address answers with another MAC, opened ports or changed OS (sql/scout_inventory.sql)
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'lab_scout_finding_kind_check' AND pg_get_constraintdef(oid) LIKE '%changed%') THEN
    ALTER TABLE lab_scout_finding DROP CONSTRAINT IF EXISTS lab_scout_finding_kind_check;
    ALTER TABLE lab_scout_finding ADD CONSTRAINT lab_scout_finding_kind_check
      CHECK (kind IN ('new','missing','back','removal','retired','polished','changed'));
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS lab_agent (
  slug         text PRIMARY KEY,
  workflow_id  text NOT NULL UNIQUE,
  name         text NOT NULL,
  kind         text NOT NULL DEFAULT 'generic',  -- generic | kuma | wazuh
  description  text,
  color        text NOT NULL DEFAULT '--s1',      -- CSS token for identity
  icon         text NOT NULL DEFAULT 'bot',
  agent_only   boolean NOT NULL DEFAULT false,    -- record only executions in which an agent node ran
  enabled      boolean NOT NULL DEFAULT true,
  sort         int NOT NULL DEFAULT 100,
  last_exec_id bigint NOT NULL DEFAULT 0,
  last_sync    timestamptz
);
ALTER TABLE lab_agent ADD COLUMN IF NOT EXISTS meta jsonb NOT NULL DEFAULT '{}';  -- active, schedules, running (from the collector)

CREATE TABLE IF NOT EXISTS lab_native_schedule (
  slug text PRIMARY KEY REFERENCES lab_agent(slug) ON DELETE CASCADE,
  next_at timestamptz NOT NULL DEFAULT now(),
  run_id bigint,
  lease_until timestamptz
);

INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('wazuh', 'pending:wazuh', 'Wazuh alert agent', 'wazuh', 'Triages Wazuh security alerts (level >= 10) and recommends fixes', '--s7', 'shield', true, 10),
  ('kuma', 'pending:kuma', 'Uptime Kuma troubleshooter', 'kuma', 'Investigates Uptime Kuma DOWN alerts over SSH and reports back', '--s2', 'pulse', false, 20),
  ('matrix', 'pending:matrix', 'Homelab chat agent', 'generic', 'Matrix homelab super agent: answers chat requests, runs SSH and searches the KB', '--s3', 'chat', true, 30),
  ('dispatcher', 'pending:dispatcher', 'Dispatcher', 'generic', 'Investigates dispatched Inbox items and reports evidence and repair options.', '--s5', 'compass', true, 40)
ON CONFLICT (slug) DO NOTHING;
-- Assistant page (/assistant.html, n8n syndex-assistant built by lab_build.py)
INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('assistant', 'pending:assistant', 'Syndex Assistant', 'generic', 'Chat on the Assistant page: the whole lab loaded into context (~64k tokens), Syndex MCP and wiki, SSH checks and approved changes', '--s4', 'chat', true, 35)
ON CONFLICT (slug) DO NOTHING;

CREATE TABLE IF NOT EXISTS lab_activity (
  slug        text NOT NULL REFERENCES lab_agent(slug) ON DELETE CASCADE,
  exec_id     bigint NOT NULL,
  started_at  timestamptz NOT NULL,
  stopped_at  timestamptz,
  status      text NOT NULL,             -- n8n execution status
  trigger     text,                      -- what started it (user message, alert line)
  output      text,                      -- final agent answer
  tools       jsonb NOT NULL DEFAULT '[]',
  tool_count  int NOT NULL DEFAULT 0,
  tool_errors int NOT NULL DEFAULT 0,
  llm_calls   int NOT NULL DEFAULT 0,
  fallback    boolean NOT NULL DEFAULT false,
  agent_ran   boolean NOT NULL DEFAULT false,
  error       text,
  error_node  text,
  ack_at      timestamptz,
  PRIMARY KEY (slug, exec_id)
);
CREATE INDEX IF NOT EXISTS lab_activity_started ON lab_activity (started_at DESC);
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS path jsonb;            -- [{n, type, t, ms, s}] node execution order
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS runtime text NOT NULL DEFAULT 'n8n';
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS native_trace jsonb;
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS native_graph jsonb;
CREATE OR REPLACE FUNCTION lab_run_recovered(a lab_activity) RETURNS boolean LANGUAGE sql STABLE AS $$
  -- a native run that died with its worker (lease expired, hub restart) is recovered once a later run of the same
  -- work (same trigger) succeeded
  SELECT (a.status = 'crashed' AND a.runtime = 'native'
          AND (a.error = 'Worker lease expired' OR a.error LIKE '%; requeued')   -- the worker died; the work was queued again
          AND EXISTS (SELECT 1 FROM lab_activity b WHERE b.slug = a.slug AND b.trigger = a.trigger
                        AND b.started_at > a.started_at AND b.status IN ('success', 'partial')))
  OR a.error_node IS NOT NULL AND (
    EXISTS (SELECT 1 FROM lab_activity b
      WHERE b.slug = a.slug AND b.started_at > coalesce(a.stopped_at, a.started_at) AND b.status = 'success'
        AND b.path @> jsonb_build_array(jsonb_build_object('n', a.error_node, 's', 'success')))
    OR (coalesce(a.error, '') ~* '(connection timed out|host is unreachable|no route to host|connection refused|ETIMEDOUT|EHOSTUNREACH|ECONNREFUSED)'
      AND EXISTS (SELECT 1 FROM lab_health_check c JOIN lab_health_state h ON h.check_id = c.id
        WHERE c.id = lab_site('network.recovery_agent_checks')->a.slug->>a.error_node
          AND c.enabled AND h.status = 'up' AND h.oks >= 2
          AND h.since > coalesce(a.stopped_at, a.started_at)
          AND h.checked_at > now() - make_interval(secs => 3 * c.interval_s)))
  );
$$;

ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS models jsonb;          -- [{node, t, ms, in, out, text}] one per LLM call
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS tokens_in int NOT NULL DEFAULT 0;
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS tokens_out int NOT NULL DEFAULT 0;
ALTER TABLE lab_activity ADD COLUMN IF NOT EXISTS model_ms bigint NOT NULL DEFAULT 0;

-- "Dispatch agent" from the hub: a generic local-LLM agent sent at one attention item with Robin's instructions
CREATE TABLE IF NOT EXISTS lab_dispatch (
  id           serial PRIMARY KEY,
  source_slug  text NOT NULL,
  ref          text NOT NULL,
  title        text,
  context      jsonb NOT NULL DEFAULT '{}',
  instructions text,
  status       text NOT NULL DEFAULT 'queued',   -- queued | running | done | failed | skipped
  exec_id      bigint,
  report       jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  finished_at  timestamptz
);
CREATE INDEX IF NOT EXISTS lab_dispatch_ref ON lab_dispatch (source_slug, ref);
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS started_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS investigation_started_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS evidence_ready_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS investigation_progress_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS investigation_retries int NOT NULL DEFAULT 0;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS investigation_retry_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS previous_exec_id bigint;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS decision_at timestamptz;
ALTER TABLE lab_dispatch ADD COLUMN IF NOT EXISTS fast_assessment jsonb;

-- Overseer cases (sql/overseer.sql). Defined here because the incident view (incidents.sql, INC-O-<id>) reads it.
CREATE TABLE IF NOT EXISTS lab_overseer (
  id          serial PRIMARY KEY,
  fingerprint text NOT NULL,
  source      text NOT NULL,                  -- browser | server | n8n | cmdb
  title       text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}',    -- first report: page, stack, status, workflow, node ...
  hits        int NOT NULL DEFAULT 1,
  first_at    timestamptz NOT NULL DEFAULT now(),
  last_at     timestamptz NOT NULL DEFAULT now(),
  status      text NOT NULL DEFAULT 'running', -- running | done | failed | skipped
  why         text,                           -- skipped: busy / daily cap
  exec_id     bigint,
  report      jsonb,
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS lab_overseer_fp ON lab_overseer (fingerprint, last_at DESC);
CREATE INDEX IF NOT EXISTS lab_overseer_first ON lab_overseer (first_at DESC);

-- Earlier versions reported closed-before-start health investigations as failures.
UPDATE lab_dispatch d SET status = 'skipped',
  report = d.report || jsonb_build_object('summary', CASE h.resolution
    WHEN 'recovered' THEN 'The check recovered before the investigation started.'
    WHEN 'check removed' THEN 'The check was removed before the investigation started.'
    ELSE 'The health incident closed before the investigation started.' END)
FROM lab_health_incident h
WHERE d.source_slug = 'health' AND d.ref = h.id::text AND d.status = 'failed'
  AND d.started_at IS NULL AND d.exec_id IS NULL
  AND d.report->>'summary' = 'dropped: the incident resolved before an agent was free to look at it';

-- ---------------------------------------------------------------- shared fix-agent queue (Dispatcher + Wazuh fix agent)
-- The server a CI lives on: itself for a server, else its current runs_on / hosted_on parent (one or two hops).
CREATE OR REPLACE FUNCTION lab_health_host(e text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE p text;
BEGIN
  IF e LIKE 'server:%' THEN RETURN e; END IF;
  -- A Traefik route fails where its backend runs (the exposed_by server, or the host of the exposed_by service),
  -- not where Traefik runs: a 502 on a route is a symptom of the backend host.
  IF e LIKE 'group:route:%' THEN
    SELECT CASE WHEN r.parent LIKE 'server:%' THEN r.parent ELSE lab_health_host(r.parent) END INTO p
    FROM lab_cmdb_relation r
    WHERE r.child = e AND r.kind = 'exposed_by' AND r.state = 'current' AND r.parent NOT LIKE 'group:route:%'
    ORDER BY (r.requirement = 'required') DESC, (r.parent LIKE 'server:%') DESC, r.parent LIMIT 1;
    IF p IS NOT NULL THEN RETURN p; END IF;
  END IF;
  SELECT CASE WHEN r1.parent LIKE 'server:%' THEN r1.parent ELSE r2.parent END INTO p
  FROM lab_cmdb_relation r1
  LEFT JOIN lab_cmdb_relation r2 ON r2.child = r1.parent AND r2.state = 'current'
    AND r2.kind IN ('runs_on', 'hosted_on') AND r2.parent LIKE 'server:%'
  WHERE r1.child = e AND r1.state = 'current' AND r1.kind IN ('runs_on', 'hosted_on')
    AND (r1.parent LIKE 'server:%' OR r2.parent IS NOT NULL)
  ORDER BY (r1.parent LIKE 'server:%') DESC, r1.parent LIMIT 1;
  RETURN p;
END $$;

-- CMDB lifecycle: a parked CI is switched off on purpose (a guest kept for later, a spare box). It stays in the CMDB;
-- agents do not investigate it, the CMDB patrol skips it and its health incidents are snoozed (sql/cmdb_operations.sql).
CREATE TABLE IF NOT EXISTS lab_cmdb_parked (
  entity text PRIMARY KEY, parked_at timestamptz NOT NULL DEFAULT now(), by text, reason text);
CREATE OR REPLACE FUNCTION lab_cmdb_is_parked(k text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM lab_cmdb_parked p WHERE p.entity = k OR p.entity = lab_health_host(k)
                    OR (k LIKE 'service:%' AND p.entity LIKE 'guest:%' AND EXISTS (
                          SELECT 1 FROM lab_cmdb_relation r WHERE r.child = k AND r.parent = p.entity AND r.state = 'current')));
$$;

-- Group route symptoms with their backend workload when its mapping is unambiguous.
CREATE OR REPLACE FUNCTION lab_storm_repair_checks(storm bigint)
RETURNS TABLE (id bigint, target text, entity text, check_id text, kind text, detail text)
LANGUAGE sql STABLE AS $$
  SELECT i.id, coalesce(backend.parent, i.entity), i.entity, i.check_id, i.kind, i.last_detail
  FROM lab_health_incident i JOIN lab_health_check c ON c.id = i.check_id AND c.enabled
  LEFT JOIN LATERAL (
    SELECT min(r.parent) AS parent FROM lab_cmdb_relation r
    WHERE i.entity LIKE 'group:route:%' AND r.child = i.entity AND r.kind = 'exposed_by'
      AND r.state = 'current' AND r.parent LIKE 'service:%'
    HAVING count(DISTINCT r.parent) = 1
  ) backend ON true
  WHERE i.suppressed_by = storm AND i.resolved_at IS NULL
    AND coalesce(i.snoozed_until, '-infinity') <= now()
    AND NOT lab_cmdb_is_parked(coalesce(backend.parent, i.entity))
    AND EXISTS (SELECT 1 FROM lab_health_incident p WHERE p.id = storm AND p.kind = 'storm'
      AND p.resolved_at IS NULL AND coalesce(p.snoozed_until, '-infinity') <= now());
$$;

CREATE OR REPLACE FUNCTION lab_fix_skip_recovered() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  UPDATE lab_dispatch d SET status = 'skipped', finished_at = now(),
    report = jsonb_build_object('summary', 'No active checks remain for this repair target.')
  WHERE d.status = 'queued' AND d.context ? 'repair_storm' AND NOT EXISTS (
    SELECT 1 FROM lab_storm_repair_checks((d.context->>'repair_storm')::bigint) c
    WHERE c.target = d.context->>'repair_target');
  -- Do this before expiring waiting jobs: a closed check no longer needs automatic investigation.
  UPDATE lab_dispatch d SET status = 'skipped', finished_at = now(),
    report = jsonb_build_object('summary', CASE h.resolution
      WHEN 'recovered' THEN 'The check recovered before the investigation started.'
      WHEN 'check removed' THEN 'The check was removed before the investigation started.'
      ELSE 'The health incident closed before the investigation started.' END)
  FROM lab_health_incident h
  WHERE d.status = 'queued' AND d.source_slug = 'health' AND d.instructions LIKE 'Auto:%'
    AND h.id::text = d.ref AND h.resolved_at IS NOT NULL
    AND NOT (coalesce(d.context, '{}') ? 'recurring_repair' AND h.resolution = 'recovered');
  -- Parked CIs (switched off on purpose) are not investigated automatically.
  UPDATE lab_dispatch d SET status = 'skipped', finished_at = now(),
    report = jsonb_build_object('summary', h.entity || ' is parked in the CMDB (switched off on purpose); not investigated.', 'parked', true)
  FROM lab_health_incident h
  WHERE d.status = 'queued' AND d.source_slug = 'health' AND d.instructions LIKE 'Auto:%'
    AND h.id::text = d.ref AND lab_cmdb_is_parked(h.entity);
  -- One investigation per root cause: an incident carried by a parent waits for the parent's investigation.
  UPDATE lab_dispatch d SET status = 'skipped', finished_at = now(),
    report = jsonb_build_object('summary', 'Carried by INC-H-' || h.suppressed_by || '; that incident is investigated instead.',
                                'carried_by', h.suppressed_by)
  FROM lab_health_incident h
  WHERE d.status = 'queued' AND d.source_slug = 'health' AND d.instructions LIKE 'Auto:%'
    AND h.id::text = d.ref AND h.resolved_at IS NULL AND h.suppressed_by IS NOT NULL
    AND NOT (coalesce(d.context, '{}') ? 'recurring_repair');
  -- ...and one per host: services on a host that an earlier automatic investigation (last 30 min) already covers.
  UPDATE lab_dispatch d SET status = 'skipped', finished_at = now(),
    report = jsonb_build_object('summary', 'Same host (' || x.host || ') as INC-H-' || x.ref || ', already investigated by dispatch #' || x.id || '.',
                                'covered_by', x.id)
  FROM (SELECT d2.id AS did, o.id, o.ref, lab_health_host(h2.entity) AS host
          FROM lab_dispatch d2 JOIN lab_health_incident h2 ON h2.id::text = d2.ref
          JOIN LATERAL (
            SELECT o.id, o.ref FROM lab_dispatch o JOIN lab_health_incident oh ON oh.id::text = o.ref
            WHERE o.source_slug = 'health' AND o.instructions LIKE 'Auto:%' AND o.id <> d2.id
              AND o.status IN ('queued', 'running', 'done')
              AND o.created_at BETWEEN d2.created_at - interval '30 minutes' AND d2.created_at
              AND (o.status <> 'queued' OR o.id < d2.id)
              AND lab_health_host(oh.entity) = lab_health_host(h2.entity)
            ORDER BY o.id LIMIT 1) o ON true
         WHERE d2.status = 'queued' AND d2.source_slug = 'health' AND d2.instructions LIKE 'Auto:%'
           AND NOT (coalesce(d2.context, '{}') ? 'recurring_repair')
           AND lab_recurring_candidate(d2.id) IS NULL
           AND h2.kind <> 'storm'   -- the correlated host incident is the one investigation for the whole group
           AND lab_health_host(h2.entity) IS NOT NULL) x
  WHERE d.id = x.did;
END $$;

-- A report the Dispatcher expects to clear on its own is held (fix_status 'watching', native_dispatch_finish).
-- Look again: recovered -> the run ends as not_needed without bothering the operator; still failing at the time
-- the Dispatcher named, or after 90 minutes without a verdict -> the handback is published and the incident is
-- marked escalated (an acknowledgement no longer covers it; the Dispatcher gives it priority).
-- Returns how many held reports were looked at.
CREATE OR REPLACE FUNCTION lab_dispatch_recheck() RETURNS int LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; i lab_health_incident; held jsonb; probe jsonb; n int := 0;
BEGIN
  FOR d IN SELECT * FROM lab_dispatch WHERE status = 'done' AND report->>'fix_status' = 'watching' AND report ? 'held' LOOP
    held := d.report->'held';
    SELECT * INTO i FROM lab_health_incident WHERE d.source_slug = 'health' AND id::text = d.ref;
    probe := CASE WHEN i.id IS NOT NULL AND i.resolved_at IS NULL
                  THEN lab_dispatch_probe(d.id, d.exec_id, (held->>'since')::timestamptz) END;
    IF i.id IS NOT NULL AND (i.resolved_at IS NOT NULL OR probe->>'status' = 'up') THEN
      UPDATE lab_dispatch SET finished_at = now(), report = (report - 'held') || jsonb_build_object(
          'fix_status', 'not_needed', 'recovery', 'recovered', 'recovered_at', now(), 'needs_action', '[]'::jsonb,
          'recheck', 'The check recovered on its own before anyone needed to act.')
        WHERE id = d.id;
      UPDATE lab_health_incident SET ack_at = now(), ack_note = 'verified by dispatcher #' || d.id
       WHERE id = i.id AND ack_at IS NULL;
      UPDATE lab_activity SET output = d.report->>'summary' WHERE slug = 'dispatcher' AND exec_id = d.exec_id;
    ELSIF now() >= (held->>'at')::timestamptz OR d.finished_at <= now() - interval '90 minutes' THEN
      UPDATE lab_dispatch SET finished_at = now(), report = (report - 'held') || jsonb_build_object(
          'fix_status', 'needs_human', 'needs_action', coalesce(held->'needs_action', '[]'::jsonb),
          'recheck', 'Still failing when the Dispatcher looked again at '
                     || to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC.')
        WHERE id = d.id;
      UPDATE lab_health_incident SET escalated_at = now(), updated_at = now()
       WHERE id = i.id AND resolved_at IS NULL AND escalated_at IS NULL;
      UPDATE lab_activity SET output = d.report->>'summary' WHERE slug = 'dispatcher' AND exec_id = d.exec_id;
    END IF;
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- Put an interrupted native investigation back in the queue once, keeping its old Replay.
CREATE OR REPLACE FUNCTION lab_dispatch_requeue(eid bigint, at_time timestamptz, reason text,
    idle_before timestamptz DEFAULT NULL) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  UPDATE lab_dispatch d SET status = 'queued', previous_exec_id = d.exec_id, exec_id = NULL, started_at = NULL,
    investigation_started_at = NULL, evidence_ready_at = NULL, investigation_progress_at = NULL,
    investigation_retries = investigation_retries + 1, investigation_retry_at = at_time + interval '45 seconds'
  WHERE d.exec_id = eid AND d.status = 'running' AND d.investigation_retries = 0
    AND d.created_at > at_time - interval '12 hours'
    AND NOT (coalesce(d.report, '{}') ? 'repair_request')
    AND (idle_before IS NULL OR
      coalesce(d.investigation_progress_at, d.evidence_ready_at, d.started_at, d.created_at) < idle_before)
    AND EXISTS (SELECT FROM lab_activity a WHERE a.slug = 'dispatcher' AND a.exec_id = eid
      AND a.runtime = 'native' AND a.status = 'running')
    AND NOT EXISTS (SELECT FROM kuma_command c WHERE c.exec_id = eid AND c.class = 'repair_native');
  IF NOT FOUND THEN RETURN false; END IF;
  UPDATE lab_activity SET status = CASE WHEN idle_before IS NULL THEN 'error' ELSE 'crashed' END,
    stopped_at = at_time, error = lab_left(reason || '. One retry queued.', 2000),
    path = lab_native_terminal_path(path, CASE WHEN idle_before IS NULL THEN 'error' ELSE 'crashed' END, at_time)
  WHERE slug = 'dispatcher' AND exec_id = eid AND status = 'running';
  RETURN true;
END $$;

-- Runs independently of the model worker. The row update fences late reports and proposals.
CREATE OR REPLACE FUNCTION lab_dispatch_watchdog() RETURNS int LANGUAGE plpgsql AS $$
DECLARE expired int;
BEGIN
  WITH stale AS (
    UPDATE lab_dispatch d SET status = 'done', finished_at = clock_timestamp(), decision_at = clock_timestamp(),
      report = jsonb_build_object('fix_status','needs_human','partial',true,'partial_reason','deadline',
        'summary','Investigation deadline reached. Review the observations saved in Replay.')
    WHERE d.status = 'running' AND NOT (coalesce(d.report, '{}') ? 'repair_request')
      AND d.started_at <= now() - interval '4 minutes'
      AND EXISTS (SELECT FROM lab_activity a WHERE a.slug = 'dispatcher' AND a.exec_id = d.exec_id
        AND a.runtime = 'native' AND a.status = 'running')
    RETURNING exec_id, report
  )
  UPDATE lab_activity a SET status = 'success', stopped_at = clock_timestamp(), output = stale.report->>'summary',
    path = lab_native_terminal_path(a.path, 'error', clock_timestamp())
  FROM stale WHERE a.slug = 'dispatcher' AND a.exec_id = stale.exec_id;
  GET DIAGNOSTICS expired = ROW_COUNT;
  RETURN expired;
END $$;

CREATE OR REPLACE FUNCTION lab_fix_sweep() RETURNS void LANGUAGE sql AS $$
  SELECT lab_fix_skip_recovered();
  SELECT lab_dispatch_recheck();
  SELECT lab_dispatch_requeue(d.exec_id, now(), 'Native investigation stopped making progress for 8 minutes',
    now() - interval '8 minutes')
  FROM lab_dispatch d JOIN lab_activity a ON a.slug = 'dispatcher' AND a.exec_id = d.exec_id
  WHERE d.status = 'running' AND d.investigation_retries = 0 AND a.status = 'running' AND a.runtime = 'native'
    AND coalesce(d.investigation_progress_at, d.evidence_ready_at, d.started_at, d.created_at) < now() - interval '8 minutes';
  WITH expired AS (
    UPDATE lab_dispatch d SET status = 'failed', finished_at = now(),
      report = jsonb_build_object('summary', CASE
        WHEN coalesce(d.started_at, d.created_at) < now() - interval '90 minutes'
          THEN 'never finished (timed out after 90 min)'
        ELSE 'Native investigation stopped making progress for 8 minutes' END)
    WHERE d.status = 'running' AND (
      coalesce(d.started_at, d.created_at) < now() - interval '90 minutes'
      OR (NOT (coalesce(d.report, '{}') ? 'repair_request')
        AND coalesce(d.investigation_progress_at, d.evidence_ready_at, d.started_at, d.created_at) < now() - interval '8 minutes'
        AND EXISTS (SELECT FROM lab_activity a WHERE a.slug = 'dispatcher' AND a.exec_id = d.exec_id
          AND a.runtime = 'native' AND a.status = 'running')))
    RETURNING exec_id, report->>'summary' AS reason
  )
  UPDATE lab_activity a SET status = 'crashed', stopped_at = now(), error = expired.reason,
    path = lab_native_terminal_path(path, 'crashed', now())
  FROM expired
  WHERE a.slug = 'dispatcher' AND a.runtime = 'native' AND a.status = 'running' AND a.exec_id = expired.exec_id;
  UPDATE lab_dispatch SET status = 'failed', finished_at = now(), report = jsonb_build_object('summary', 'waited in the queue for 12 h and was dropped')
  WHERE status = 'queued' AND created_at < now() - interval '12 hours';
  UPDATE wazuh_remediation SET status = 'failed', finished_at = now(), summary = 'waited in the queue for 12 h and was dropped'
  WHERE status = 'queued' AND requested_at < now() - interval '12 hours';
$$;

CREATE OR REPLACE FUNCTION lab_fix_busy() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM lab_dispatch WHERE status = 'running' AND coalesce(started_at, created_at) > now() - interval '90 minutes')
      OR EXISTS (SELECT 1 FROM wazuh_remediation WHERE status = 'running' AND requested_at > now() - interval '60 minutes');
$$;

-- Both collectors still share the queue view. Native investigation positions exclude legacy Wazuh jobs.
CREATE OR REPLACE FUNCTION lab_dispatch_runtime() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM lab_settings WHERE key = 'dispatcher.runtime') = 'native'
              THEN 'native' ELSE 'n8n' END
$$;

CREATE OR REPLACE FUNCTION lab_fix_queue() RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH runtime AS (SELECT lab_dispatch_runtime() = 'native' AS native),
  jobs AS (
    SELECT 'dispatch' AS kind, d.id::bigint AS id, 'dispatcher' AS slug, d.source_slug AS source,
      d.ref, d.title, greatest(d.created_at, d.investigation_retry_at) AS at,
      CASE WHEN NOT runtime.native THEN greatest(d.created_at, d.investigation_retry_at)
        WHEN incident.escalated_at IS NOT NULL OR incident.kind = 'storm' THEN d.created_at - interval '5 minutes'
        WHEN coalesce(d.instructions, '') NOT LIKE 'Auto:%' THEN d.created_at - interval '3 minutes'
        ELSE d.created_at END AS priority_at,
      CASE WHEN d.investigation_retry_at > now() THEN 'retry backoff'
        WHEN d.source_slug = 'health' AND d.instructions LIKE 'Auto:%' AND lab_maintenance_active()
          THEN 'maintenance window'
        WHEN d.source_slug = 'health' AND d.instructions LIKE 'Auto:%' AND lab_health_monitoring_paused()
          THEN 'monitoring paused'
        WHEN incident.recovery_until > now() THEN 'recovery confirmation'
        ELSE 'waiting for an investigation slot' END AS blocker,
      runtime.native
    FROM lab_dispatch d CROSS JOIN runtime
    LEFT JOIN lab_health_incident incident ON d.source_slug = 'health' AND incident.id::text = d.ref
    WHERE d.status = 'queued'
    UNION ALL
    SELECT 'wazuh', r.id, 'wazuh', 'wazuh', r.group_id::text, coalesce(g.display_description, g.description),
      r.requested_at, r.requested_at, 'waiting for a remediation slot', runtime.native
    FROM wazuh_remediation r JOIN wazuh_alert_group g ON g.id = r.group_id CROSS JOIN runtime
    WHERE r.status = 'queued'
  ), ranked AS (
    SELECT *, row_number() OVER (
      PARTITION BY CASE WHEN native THEN kind ELSE '' END
      ORDER BY (blocker <> 'waiting for an investigation slot' AND kind = 'dispatch' AND native), priority_at, id
    ) AS position
    FROM jobs
  )
  SELECT coalesce(jsonb_agg(to_jsonb(ranked) - 'native' - 'priority_at' ORDER BY at, id), '[]') FROM ranked;
$$;

CREATE OR REPLACE FUNCTION lab_fix_next_owned(owner text, recurring_claim_hash text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q jsonb; maintenance boolean; health_paused boolean; dispatch_owner text; eid bigint; recurring jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  dispatch_owner := lab_dispatch_runtime();
  IF owner IS NULL OR owner NOT IN ('native', 'n8n') OR (owner = 'native' AND dispatch_owner <> 'native') THEN
    RETURN jsonb_build_object('kind', 'none', 'why', 'another runtime owns Dispatcher');
  END IF;
  PERFORM kuma_sweep();   -- keep run cleanup on the scheduled tick even when no Overview is open
  PERFORM lab_fix_sweep();
  IF (owner = 'n8n' AND lab_fix_busy()) OR (owner = 'native' AND EXISTS (
    SELECT FROM lab_dispatch d LEFT JOIN lab_activity a ON a.slug = 'dispatcher' AND a.exec_id = d.exec_id
    WHERE d.status = 'running' AND NOT (coalesce(d.report, '{}') ? 'repair_request')
      AND coalesce(d.started_at, d.created_at) > now() - interval '90 minutes'
      AND (a.runtime IS DISTINCT FROM 'native' OR a.status = 'running')
  )) THEN RETURN jsonb_build_object('kind', 'none', 'why', 'busy'); END IF;
  maintenance := lab_maintenance_active();
  health_paused := lab_health_monitoring_paused();
  IF NOT maintenance AND NOT health_paused THEN PERFORM lab_health_dispatch_due(); END IF;
  SELECT job INTO q FROM jsonb_array_elements(lab_fix_queue()) AS queue(job)
  LEFT JOIN lab_dispatch dispatch ON job->>'kind' = 'dispatch' AND dispatch.id = (job->>'id')::bigint
  WHERE (owner <> 'native' OR dispatch.id IS NOT NULL)
    AND (dispatch.investigation_retry_at IS NULL OR dispatch.investigation_retry_at <= now())
    AND (owner <> 'native' OR NOT lab_recurring_waiting(dispatch.id))
  AND NOT EXISTS (
    SELECT 1 FROM lab_dispatch d WHERE job->>'kind' = 'dispatch' AND d.id = (job->>'id')::bigint
      AND d.source_slug = 'health' AND d.instructions LIKE 'Auto:%'
      AND (maintenance OR health_paused OR EXISTS (
        SELECT 1 FROM lab_health_incident i WHERE i.id::text = d.ref
          AND ((i.resolved_at IS NOT NULL
            AND NOT (coalesce(d.context, '{}') ? 'recurring_repair' AND i.resolution = 'recovered'))
            OR (i.resolved_at IS NULL AND i.recovery_until > clock_timestamp())))))
  ORDER BY CASE WHEN owner = 'native' THEN (job->>'position')::int END,
    (job->>'at')::timestamptz, (job->>'id')::bigint LIMIT 1;
  IF q IS NULL THEN RETURN jsonb_build_object('kind', 'none', 'why', CASE WHEN maintenance THEN 'maintenance window'
    WHEN health_paused THEN 'monitoring paused' ELSE 'empty' END); END IF;
  IF q->>'kind' = 'dispatch' THEN
    IF owner <> dispatch_owner THEN
      RETURN jsonb_build_object('kind', 'none', 'why', 'Dispatcher is waiting for its owning runtime');
    END IF;
    IF owner = 'native' THEN
      recurring := lab_recurring_offer((q->>'id')::int, recurring_claim_hash);
      IF recurring IS NOT NULL THEN RETURN recurring; END IF;
    END IF;
    IF owner = 'native' THEN eid := nextval('lab_native_run_seq'); END IF;
    -- An Overview poll can sweep a recovered incident between selection and claim.
    UPDATE lab_dispatch d SET status = 'running', started_at = now(), exec_id = coalesce(eid, exec_id)
    WHERE d.id = (q->>'id')::int AND d.status = 'queued'
      AND NOT (d.source_slug = 'health' AND d.instructions LIKE 'Auto:%' AND EXISTS (
        SELECT 1 FROM lab_health_incident i WHERE i.id::text = d.ref
          AND ((i.resolved_at IS NOT NULL
            AND NOT (coalesce(d.context, '{}') ? 'recurring_repair' AND i.resolution = 'recovered'))
            OR (i.resolved_at IS NULL AND i.recovery_until > clock_timestamp()))));
    IF NOT FOUND THEN RETURN jsonb_build_object('kind', 'none', 'why', 'dispatch no longer queued'); END IF;
    IF owner = 'native' THEN
      INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_graph)
      VALUES ('dispatcher', eid, now(), 'running', 'native', lab_left(q->>'title', 400),
        jsonb_build_array(jsonb_build_object('n', 'Collect evidence', 'type', 'postgres',
          't', round(extract(epoch FROM clock_timestamp()) * 1000), 's', 'running')),
        lab_native_graph('dispatcher'));
    END IF;
    RETURN jsonb_build_object('kind', 'dispatch', 'id', q->>'id')
      || CASE WHEN owner = 'native' THEN jsonb_build_object('exec_id', eid::text) ELSE '{}'::jsonb END;
  END IF;
  IF owner = 'native' THEN
    RETURN jsonb_build_object('kind', 'none', 'why', 'Wazuh is waiting for the legacy collector');
  END IF;
  UPDATE wazuh_remediation SET status = 'running', requested_at = now() WHERE id = (q->>'id')::bigint;
  RETURN jsonb_build_object('kind', 'wazuh', 'id', q->>'id', 'group_id', q->>'ref', 'token', wazuh_setting('webhook_token'));
END $$;

CREATE OR REPLACE FUNCTION lab_fix_next_owned(owner text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_fix_next_owned(owner, NULL)
$$;

CREATE OR REPLACE FUNCTION lab_fix_next() RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_fix_next_owned('n8n')
$$;



CREATE OR REPLACE FUNCTION lab_token_ok(tok text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT coalesce(tok, '') <> '' AND tok = (SELECT value FROM lab_settings WHERE key = 'webhook_token');
$$;

-- Replay Theater reads lab_activity only: a run has a replay iff the collector stored it.
-- Every payload that renders a replay link carries 'replay' from this, so pages never show a dead link.
CREATE OR REPLACE FUNCTION lab_replay_ok(s text, e text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT e ~ '^[0-9]{1,18}$' AND EXISTS (SELECT 1 FROM lab_activity WHERE slug = s AND exec_id = e::bigint);
$$;

-- Collector: which agents to poll. have = runs already stored above the watermark (the watermark trails
-- by an hour so long runs, which n8n's execution list hides while they run, are not skipped).
CREATE OR REPLACE FUNCTION lab_agent_runtime_native(s text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT CASE s
    WHEN 'wazuh' THEN wazuh_runtime() = 'native'
    WHEN 'dispatcher' THEN lab_dispatch_runtime() = 'native'
    WHEN 'assistant' THEN coalesce((SELECT value FROM lab_settings WHERE key='assistant.runtime') = 'native', false)
    WHEN 'scout' THEN lab_scout_runtime() = 'native'
    WHEN 'matrix' THEN lab_matrix_runtime() = 'native'
    ELSE false END
$$;

CREATE OR REPLACE FUNCTION lab_agent_duty_meta(s text, metadata jsonb) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN s = 'scout' THEN lab_scout_agent_meta(metadata - 'webhooks')
    WHEN s = 'matrix' THEN lab_matrix_agent_meta(metadata - 'webhooks')
    WHEN lab_agent_runtime_native(s) THEN
      (metadata - ARRAY['error','error_workflow','calls','webhooks','schedules'])
        || jsonb_build_object('active',true,'runtime','native','running',
          (SELECT coalesce(jsonb_agg(jsonb_build_object('id',a.exec_id::text,'started',a.started_at)
            ORDER BY a.started_at),'[]') FROM lab_activity a
           WHERE a.slug=s AND a.runtime='native' AND a.status='running'))
    ELSE metadata - 'webhooks' END
$$;

DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'lab_agents_due' AND NOT 'have' = ANY (coalesce(proargnames, '{}'))) THEN
    DROP FUNCTION lab_agents_due();
  END IF;
END $$;
CREATE OR REPLACE FUNCTION lab_agents_due() RETURNS TABLE (slug text, workflow_id text, kind text, agent_only boolean, last_exec_id bigint, have bigint[])
LANGUAGE sql STABLE AS $$
  SELECT g.slug, g.workflow_id, g.kind, g.agent_only, g.last_exec_id,
         coalesce((SELECT array_agg(a.exec_id) FROM lab_activity a WHERE a.slug = g.slug AND a.runtime = 'n8n' AND a.exec_id > g.last_exec_id), '{}')
  FROM lab_agent g WHERE g.enabled AND g.workflow_id NOT LIKE 'pending:%'
    AND NOT EXISTS (SELECT FROM lab_native_schedule n WHERE n.slug = g.slug)
    AND NOT lab_agent_runtime_native(g.slug)
  ORDER BY g.sort;   -- pending: workflow not pushed yet (tools/push_workflow.py --register)
$$;

-- Collector: store one agent's batch. p = {slug, watermark, runs:[...], kuma:[[exec, payload], ...]}
CREATE OR REPLACE FUNCTION lab_ingest(p jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r jsonb; k jsonb; n int := 0; s text := p->>'slug'; report_workflow_errors boolean;
BEGIN
  report_workflow_errors := s IN ('dispatcher', 'scout', 'assistant', 'status', 'wiki')
    AND EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'overseer');
  FOR r IN SELECT * FROM jsonb_array_elements(coalesce(p->'runs', '[]')) LOOP
    IF report_workflow_errors AND r->>'status' IN ('error', 'crashed')
      AND (r->>'stopped')::timestamptz > now() - interval '1 hour' AND NOT EXISTS (
        SELECT FROM lab_activity WHERE slug = s AND exec_id = (r->>'id')::bigint AND status IN ('error', 'crashed')) THEN
      PERFORM lab_overseer_report((SELECT value FROM lab_settings WHERE key = 'webhook_token'),
        jsonb_build_object('source','n8n','title',format('%s · %s: %s', s, coalesce(r->>'error_node','unknown step'),
          coalesce(nullif(r->>'error',''),'execution failed')), 'detail',jsonb_build_object('workflow',s,
            'execution_id',r->>'id','node',r->>'error_node','observed_at',r->>'stopped')), NULL);
    END IF;
    INSERT INTO lab_activity (slug, exec_id, started_at, stopped_at, status, trigger, output, tools, tool_count, tool_errors,
                              llm_calls, fallback, agent_ran, error, error_node, path, models, tokens_in, tokens_out, model_ms)
    VALUES (s, (r->>'id')::bigint, (r->>'started')::timestamptz, (r->>'stopped')::timestamptz, r->>'status',
            lab_left(r->>'trigger', 2000), lab_left(r->>'output', 8000), coalesce(r->'tools', '[]'),
            coalesce((r->>'tool_count')::int, 0), coalesce((r->>'tool_errors')::int, 0), coalesce((r->>'llm_calls')::int, 0),
            coalesce((r->>'fallback')::boolean, false), coalesce((r->>'agent_ran')::boolean, false),
            lab_left(r->>'error', 2000), r->>'error_node', r->'path', r->'models',
            coalesce((r->>'tokens_in')::int, 0), coalesce((r->>'tokens_out')::int, 0), coalesce((r->>'model_ms')::bigint, 0))
    ON CONFLICT (slug, exec_id) DO UPDATE SET stopped_at = EXCLUDED.stopped_at, status = EXCLUDED.status,
      trigger = EXCLUDED.trigger, output = EXCLUDED.output, tools = EXCLUDED.tools, tool_count = EXCLUDED.tool_count,
      tool_errors = EXCLUDED.tool_errors, llm_calls = EXCLUDED.llm_calls, fallback = EXCLUDED.fallback,
      agent_ran = EXCLUDED.agent_ran, error = EXCLUDED.error, error_node = EXCLUDED.error_node,
      path = EXCLUDED.path, models = EXCLUDED.models, tokens_in = EXCLUDED.tokens_in, tokens_out = EXCLUDED.tokens_out,
      model_ms = EXCLUDED.model_ms WHERE lab_activity.runtime = 'n8n';
    IF FOUND THEN n := n + 1; END IF;
  END LOOP;
  FOR k IN SELECT * FROM jsonb_array_elements(coalesce(p->'kuma', '[]')) LOOP
    PERFORM kuma_log(k->>0, k->1);
  END LOOP;
  UPDATE lab_agent SET last_sync = now(), meta = coalesce(p->'meta', meta),
    last_exec_id = greatest(last_exec_id, coalesce((p->>'watermark')::bigint, 0)) WHERE slug = s
    AND NOT EXISTS (SELECT FROM lab_native_schedule n WHERE n.slug = s)
    AND NOT lab_agent_runtime_native(s);
  DELETE FROM lab_activity WHERE started_at < now() - interval '180 days';
  RETURN jsonb_build_object('slug', s, 'stored', n);
END $$;

-- tool args as an object: langchain tools wrap them as {"query": "<json string>"}
CREATE OR REPLACE FUNCTION lab_tool_args(i jsonb) RETURNS jsonb LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF jsonb_typeof(i -> 'query') = 'string' AND left(ltrim(i ->> 'query'), 1) = '{' THEN
    BEGIN RETURN (i ->> 'query')::jsonb; EXCEPTION WHEN others THEN RETURN i; END;
  END IF;
  RETURN coalesce(i, '{}');
END $$;

CREATE INDEX IF NOT EXISTS lab_dispatch_exec ON lab_dispatch (exec_id);

-- n8n is authoritative. Only the authenticated stop workflow calls this after a terminal result.
CREATE OR REPLACE FUNCTION lab_run_stop_sync(p_slug text, p_id text, p_status text) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF p_id IS NULL OR p_id !~ '^[1-9][0-9]{0,17}$' OR coalesce(p_status, '') NOT IN ('canceled', 'finished') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid execution outcome');
  END IF;
  UPDATE lab_agent SET meta = jsonb_set(meta, '{running}', (
    SELECT coalesce(jsonb_agg(run), '[]'::jsonb) FROM jsonb_array_elements(meta->'running') run
    WHERE run->>'id' IS DISTINCT FROM p_id))
    WHERE slug = p_slug AND jsonb_typeof(meta->'running') = 'array';

  IF p_status = 'canceled' AND p_slug = 'dispatcher' THEN
    UPDATE lab_dispatch SET status = 'skipped', finished_at = now(),
        report = coalesce(report, '{}') || '{"summary":"Execution canceled by an operator."}'::jsonb
    WHERE exec_id = p_id::bigint AND status = 'running';
  ELSIF p_status = 'canceled' AND p_slug = 'wazuh' THEN
    WITH stopped_repairs AS (
      UPDATE wazuh_remediation SET status = 'failed', finished_at = now(), summary = 'Execution canceled by an operator.'
      WHERE exec_id = p_id AND status IN ('planning', 'running') RETURNING group_id
    )
    UPDATE wazuh_alert_group SET status = 'needs_action', analyzed_at = now(),
      summary = lab_left('Execution canceled by an operator. ' || coalesce(summary, ''), 2000)
    WHERE (exec_id = p_id AND status IN ('analyzing', 'remediating'))
      OR (status = 'remediating' AND id IN (SELECT group_id FROM stopped_repairs));
    UPDATE wazuh_group_activity SET status = 'failed', data = coalesce(data, '{}') || '{"answer":"Execution canceled by an operator."}'
    WHERE exec_id = p_id AND kind = 'investigation' AND status = 'running';
  END IF;
  RETURN jsonb_build_object('ok', true, 'status', p_status);
END $$;

CREATE OR REPLACE FUNCTION lab_run_outcome(a lab_activity) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN a.status = 'canceled' THEN 'canceled'
    WHEN a.status IN ('error', 'crashed') THEN 'failed'
    WHEN a.status = 'partial' THEN 'partial'
    WHEN a.slug = 'dispatcher' AND EXISTS (
      SELECT FROM lab_dispatch d WHERE d.exec_id = a.exec_id AND d.report->'partial' = 'true'::jsonb
    ) THEN 'partial'
    WHEN a.slug = 'dispatcher' AND EXISTS (
      SELECT FROM lab_dispatch d WHERE d.exec_id = a.exec_id AND d.report->>'recovery' = 'verified'
        AND d.report->>'fix_status' = 'not_needed'
    ) THEN 'recovered'
    WHEN a.slug = 'dispatcher' AND EXISTS (
      SELECT 1 FROM kuma_command k WHERE k.exec_id = a.exec_id AND k.agent = a.slug AND k.status = 'pending'
    ) THEN 'approval'
    WHEN EXISTS (
      SELECT 1 FROM lab_dispatch d WHERE a.slug = 'dispatcher' AND d.exec_id = a.exec_id
        AND d.status = 'done' AND d.report->>'fix_status' = 'fixed'
    ) THEN 'verified'
    WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(a.tools) t WHERE t->>'output' ILIKE '%TOOL BUDGET USED%')
      THEN 'budget'
    WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(a.tools) t WHERE t->>'output' ILIKE '%BLOCKED:%')
      OR (a.agent_ran AND nullif(trim(a.output), '') IS NULL) THEN 'incomplete'
    WHEN a.agent_ran THEN 'reported'
    ELSE 'no_work'
  END;
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_timing(e bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('queue_s', extract(epoch FROM coalesce(previous.started_at, d.investigation_started_at) - d.created_at),
    'evidence_s', extract(epoch FROM d.evidence_ready_at - d.investigation_started_at),
    'decision_s', extract(epoch FROM d.decision_at - d.created_at),
    'approval_s', (SELECT sum(extract(epoch FROM k.decided_at - k.requested_at))
      FROM kuma_command k WHERE k.exec_id = d.exec_id AND k.decided_at >= k.requested_at
        AND (k.class = 'repair_native' OR (k.agent = 'dispatcher' AND k.class = 'repair_plan'
             AND k.requested_at >= d.decision_at))),
    'after_decision_s', CASE WHEN d.finished_at IS NOT NULL AND d.decision_at IS NOT NULL
      THEN greatest(0, extract(epoch FROM d.finished_at - d.decision_at)) END,
    'retry_s', CASE WHEN previous.stopped_at IS NOT NULL THEN
      extract(epoch FROM d.investigation_started_at - previous.stopped_at) END,
    'previous_run_id', previous.exec_id::text,
    'previous_run_s', extract(epoch FROM previous.stopped_at - previous.started_at),
    'model_wait_s', (SELECT sum((m->>'wait_ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(previous.models, '[]') || coalesce(a.models, '[]')) m),
    'generation_s', (SELECT sum((m->>'generation_ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(previous.models, '[]') || coalesce(a.models, '[]')) m),
    'tool_s', (SELECT sum((t->>'ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(previous.tools, '[]') || coalesce(a.tools, '[]')) t))
  FROM lab_dispatch d
  LEFT JOIN lab_activity a ON a.slug = 'dispatcher' AND a.exec_id = d.exec_id
  LEFT JOIN lab_activity previous ON previous.slug = 'dispatcher' AND previous.exec_id = d.previous_exec_id
  WHERE d.exec_id = e ORDER BY d.id DESC LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lab_wazuh_timing(a lab_activity) RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(a.native_trace->'timing', '{}') || jsonb_strip_nulls(jsonb_build_object(
    'evidence_s', (SELECT sum((p->>'ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(a.path, '[]')) p
      WHERE p->>'n' IN ('Build prompt','CVE research') AND p->>'tool' IS NULL),
    'model_wait_s', (SELECT sum((m->>'wait_ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(a.models, '[]')) m),
    'generation_s', (SELECT sum((m->>'generation_ms')::numeric) / 1000 FROM jsonb_array_elements(coalesce(a.models, '[]')) m),
    'tool_s', (SELECT sum((t->>'ms')::numeric) / 1000 FROM jsonb_array_elements(a.tools) t)));
$$;

CREATE OR REPLACE FUNCTION lab_run_row(a lab_activity) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('slug', a.slug, 'id', a.exec_id, 'at', a.started_at,
    'secs', round(extract(epoch FROM a.stopped_at - a.started_at)), 'status', a.status, 'runtime', a.runtime,
    'outcome', lab_run_outcome(a), 'timing', CASE WHEN a.slug = 'dispatcher' THEN lab_dispatch_timing(a.exec_id)
      WHEN a.slug = 'wazuh' AND a.runtime = 'native' THEN lab_wazuh_timing(a) END,
    'trigger', lab_left(a.trigger, 240), 'output', lab_left(a.output, 240), 'tool_count', a.tool_count, 'tool_errors', a.tool_errors,
    'tools_used', (SELECT coalesce(jsonb_agg(DISTINCT t->>'tool'), '[]') FROM jsonb_array_elements(a.tools) t),
    'llm_calls', a.llm_calls, 'fallback', a.fallback, 'error', lab_left(a.error, 300), 'error_node', a.error_node,
    'ack', a.ack_at IS NOT NULL, 'tokens_in', a.tokens_in, 'tokens_out', a.tokens_out, 'has_path', a.path IS NOT NULL);
$$;

-- Resource alert names from a health check detail. Two formats: the engine's list diff
-- ('HTTP 200, alerts: A, B; no longer alerts: C') and the older dump ('alerts = ["A", "B"], expected [...]').
CREATE OR REPLACE FUNCTION lab_health_alert_items(detail text) RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN detail ~ '(^|, )alerts: ' THEN string_to_array(substring(detail FROM '(?:^|, )alerts: ([^;]*)'), ', ')
    WHEN detail ~ 'alerts = \[' THEN
      string_to_array(replace(substring(detail FROM 'alerts = \[([^\]]*)'), '"', ''), ', ')
  END;
$$;

-- One resource alert ('GuestMemory 302', 'FilesystemCapacity /') in plain words; guests get their CMDB name.
CREATE OR REPLACE FUNCTION lab_health_alert_phrase(entity text, item text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE
  kind text := split_part(item, ' ', 1);
  arg text := nullif(substr(item, length(split_part(item, ' ', 1)) + 2), '');
  vmid text := split_part(arg, ' ', 1);
  rest text := nullif(substr(arg, length(split_part(arg, ' ', 1)) + 2), '');
  guest text;
BEGIN
  IF kind LIKE 'Guest%' THEN
    guest := coalesce(lab_cmdb_node('guest:' || split_part(entity, ':', 2) || ':' || vmid)->>'name', 'guest') || ' (' || vmid || ')';
  END IF;
  RETURN CASE kind
    WHEN 'FilesystemCapacity' THEN 'disk ' || coalesce(arg, '') || ' nearly full'
    WHEN 'GuestFilesystemCapacity' THEN guest || ' disk ' || coalesce(rest, '') || ' nearly full'
    WHEN 'ProxmoxDatastoreCapacity' THEN 'datastore ' || coalesce(arg, '') || ' nearly full'
    WHEN 'HostCpu' THEN 'CPU maxed out'
    WHEN 'HostMemory' THEN 'memory nearly full'
    WHEN 'GuestCpu' THEN guest || ' CPU maxed out'
    WHEN 'GuestMemory' THEN guest || ' memory nearly full'
    WHEN 'GpuTemperature' THEN 'GPU running hot'
    WHEN 'HostTemperature' THEN CASE WHEN arg = 'Tctl' THEN 'CPU (Tctl)' ELSE coalesce(arg, 'a') || ' sensor' END || ' running hot'
    WHEN 'DriveTemperature' THEN 'drive ' || coalesce(arg, '') || ' running hot'
    WHEN 'SmartFailure' THEN 'drive ' || coalesce(arg, '') || ' failing its SMART health check'
    ELSE item
  END;
END $$;

-- Current value of one resource alert from the detail's 'readings: A=93.2, B=91' part, with its unit.
CREATE OR REPLACE FUNCTION lab_health_alert_reading(detail text, item text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT r.v || CASE WHEN item ~ 'Temperature' THEN ' °C' ELSE '%' END
  FROM (SELECT split_part(x, '=', 2) AS v
          FROM unnest(string_to_array(substring(detail FROM 'readings: ([^;]*)'), ', ')) x
         WHERE split_part(x, '=', 1) = item LIMIT 1) r
  WHERE r.v ~ '^-?[0-9.]+$';
$$;

-- Why a network attempt failed, in plain words (Python/OS error text from the health engine).
CREATE OR REPLACE FUNCTION lab_health_net_reason(r text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN r ILIKE '%connection refused%' THEN 'nothing is listening on that port'
    WHEN r ILIKE '%no route to host%' OR r ILIKE '%host is unreachable%' OR r ILIKE '%network is unreachable%' THEN 'the host is unreachable'
    WHEN r ILIKE '%handshake%timed out%' THEN 'the secure (TLS) handshake timed out'
    WHEN r ILIKE '%timed out%' OR r ILIKE '%timeout%' THEN 'it timed out'
    WHEN r ILIKE '%no address associated%' OR r ILIKE '%name or service not known%' OR r ILIKE '%nodename nor servname%'
      OR r ILIKE '%temporary failure in name resolution%' THEN 'the hostname does not resolve (DNS)'
    WHEN r ILIKE '%certificate_verify_failed%' OR r ILIKE '%certificate verify failed%' THEN 'the certificate is not trusted'
    WHEN r ILIKE '%connection reset%' THEN 'the connection was cut off (reset)'
    WHEN r ILIKE '%permission denied%' THEN 'login was refused (permission denied)'
    ELSE r
  END;
$$;

-- An HTTP status code with what it usually means.
CREATE OR REPLACE FUNCTION lab_http_code_text(code text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT 'HTTP ' || code || coalesce(' (' || CASE code
    WHEN '400' THEN 'bad request' WHEN '401' THEN 'login required' WHEN '403' THEN 'access denied'
    WHEN '404' THEN 'not found' WHEN '429' THEN 'rate limited' WHEN '500' THEN 'server error'
    WHEN '502' THEN 'bad gateway: the app behind the proxy is not answering'
    WHEN '503' THEN 'service unavailable' WHEN '504' THEN 'gateway timeout: the app behind the proxy took too long'
  END || ')', '');
$$;

-- What a failing health check means, in plain words (Inbox text, titles, the CMDB health line; the raw
-- detail stays the evidence). One rule per message in tools/health_engine.py; first match wins.
CREATE OR REPLACE FUNCTION lab_health_detail_text(entity text, detail text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE m text[];
BEGIN
  IF detail IS NULL OR detail = '' THEN RETURN detail; END IF;
  -- resource alerts from the metrics endpoint
  IF lab_health_alert_items(detail) IS NOT NULL THEN
    RETURN (SELECT string_agg(lab_health_alert_phrase(entity, it) || coalesce(' (' || lab_health_alert_reading(detail, it) || ')', ''), '; ' ORDER BY ord)
              FROM unnest(lab_health_alert_items(detail)) WITH ORDINALITY u(it, ord) WHERE it <> '')
      || CASE WHEN detail ~ 'no longer alerts: ' THEN ' (an accepted alert has cleared: '
           || substring(detail FROM 'no longer alerts: ([^;]*)') || ')' ELSE '' END;
  END IF;
  -- the check could not look (SSH probe / worker side)
  m := regexp_match(detail, '^host (\S+) unreachable over SSH \((.*)\)$');
  IF m IS NOT NULL THEN RETURN 'could not check: host ' || m[1] || ' is not reachable over SSH (' || lab_health_net_reason(m[2]) || ')'; END IF;
  IF detail ~ 'needs? syndex-ro v2' THEN RETURN 'could not check: the read-only probe (syndex-ro) is not installed on this host'; END IF;
  m := regexp_match(detail, '^secret (\S+) is not set');
  IF m IS NOT NULL THEN RETURN 'could not check: the secret ' || m[1] || ' is missing on the health worker'; END IF;
  m := regexp_match(detail, '^cannot read (.*?): (.*)$');
  IF m IS NOT NULL THEN RETURN 'could not check: reading ' || m[1] || ' failed (' || lab_health_net_reason(m[2]) || ')'; END IF;
  IF detail ~ '^check crashed: ' THEN RETURN 'could not check: the check itself crashed (' || substring(detail FROM '^check crashed: (.*)$') || ')'; END IF;
  IF detail ~ '^invalid check: ' THEN RETURN 'could not check: the check definition is invalid (' || substring(detail FROM '^invalid check: (.*)$') || ')'; END IF;
  -- HTTP
  m := regexp_match(detail, '^no HTTP answer: (.*)$');
  IF m IS NOT NULL THEN RETURN 'the web service is not answering: ' || lab_health_net_reason(m[1]); END IF;
  m := regexp_match(detail, '^HTTP ([0-9]{3}), expected (.*)$');
  IF m IS NOT NULL THEN RETURN 'the web service answered ' || lab_http_code_text(m[1]) || ' instead of ' || CASE WHEN m[2] ~ '^200-[34]99$' THEN 'a normal answer (' || m[2] || ')' ELSE m[2] END; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3} but keyword ''(.*)'' not in the page$');
  IF m IS NOT NULL THEN RETURN 'the page loaded but does not contain “' || m[1] || '”'; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3} and the page contains ''(.*)''$');
  IF m IS NOT NULL THEN RETURN CASE WHEN m[1] ILIKE '%404 page not found%' THEN 'no route: the proxy answered “404 page not found”'
                                    ELSE 'the page shows “' || m[1] || '”' END; END IF;
  IF detail ~ '^HTTP [0-9]{3} but the body is not JSON' THEN RETURN 'the service answered, but not with the expected JSON'; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3} but JSON has no (.*)$');
  IF m IS NOT NULL THEN RETURN 'the service answered, but the field “' || m[1] || '” is missing'; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3} in ([0-9]+) ms \(slower than ([0-9]+) ms\)$');
  IF m IS NOT NULL THEN RETURN 'slow: answered in ' || m[1] || ' ms (limit ' || m[2] || ' ms)'; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3}, (\S+) = (.*), expected (.*)$');
  IF m IS NOT NULL THEN RETURN '“' || m[1] || '” is ' || m[2] || ', expected ' || m[3]; END IF;
  -- TCP
  IF detail ~ '^TCP connection failed and no container' THEN RETURN 'the port is closed, and the container no longer exists on the host'; END IF;
  m := regexp_match(detail, '^TCP connection failed \((.*)\)$');
  IF m IS NOT NULL THEN RETURN 'cannot connect: ' || lab_health_net_reason(m[1]); END IF;
  -- TLS
  m := regexp_match(detail, '^(unverified )?certificate for (\S+) expires ([0-9-]+) \((-?[0-9]+) days\)');
  IF m IS NOT NULL THEN RETURN CASE WHEN m[4]::int < 0 THEN 'the certificate for ' || m[2] || ' expired ' || abs(m[4]::int) || ' days ago (' || m[3] || ')'
                                    ELSE 'the certificate for ' || m[2] || ' expires in ' || m[4] || ' days (' || m[3] || ')' END
                              || CASE WHEN m[1] IS NOT NULL THEN ', and it is not trusted (self-signed or unknown issuer)' ELSE '' END; END IF;
  m := regexp_match(detail, '^certificate invalid for (\S+): (.*)$');
  IF m IS NOT NULL THEN RETURN 'the certificate for ' || m[1] || ' is not valid: ' || m[2]; END IF;
  m := regexp_match(detail, '^TLS handshake failed: (.*)$');
  IF m IS NOT NULL THEN RETURN 'secure (TLS) connection failed: ' || lab_health_net_reason(m[1]); END IF;
  m := regexp_match(detail, '^([0-9]+) of ([0-9]+) hostnames: (.*)$');
  IF m IS NOT NULL THEN RETURN m[1] || ' of ' || m[2] || ' certificates expired, expire within days or are invalid: ' || m[3]; END IF;
  -- DNS
  m := regexp_match(detail, '^no DNS answer from (\S+): (.*)$');
  IF m IS NOT NULL THEN RETURN 'the DNS server ' || m[1] || ' did not answer (' || lab_health_net_reason(m[2]) || ')'; END IF;
  m := regexp_match(detail, '^DNS (NXDOMAIN|SERVFAIL|REFUSED|FORMERR|NOTIMP|[0-9]+) for (.*)$');
  IF m IS NOT NULL THEN RETURN CASE m[1] WHEN 'NXDOMAIN' THEN 'the name ' || m[2] || ' does not exist in DNS'
                                         WHEN 'SERVFAIL' THEN 'the DNS server failed to look up ' || m[2]
                                         WHEN 'REFUSED' THEN 'the DNS server refused to look up ' || m[2]
                                         ELSE 'DNS error ' || m[1] || ' for ' || m[2] END || ' (' || m[1] || ')'; END IF;
  m := regexp_match(detail, '^(\S+) returned no (\S+) record for (.*)$');
  IF m IS NOT NULL THEN RETURN 'the DNS server ' || m[1] || ' has no ' || m[2] || ' record for ' || m[3]; END IF;
  m := regexp_match(detail, '^(\S+) -> (.*), expected one of (.*)$');
  IF m IS NOT NULL THEN RETURN m[1] || ' resolves to ' || m[2] || ', expected ' || m[3]; END IF;
  -- containers and services
  m := regexp_match(detail, '^no container named (\S+) on (\S+)');
  IF m IS NOT NULL THEN RETURN 'the container ' || m[1] || ' does not exist on ' || m[2] || ' (removed or renamed?)'; END IF;
  m := regexp_match(detail, '^container restarting in a loop \(last exit (-?[0-9]+)\)');
  IF m IS NOT NULL THEN RETURN 'the container keeps crashing and restarting (last exit code ' || m[1] || ')'; END IF;
  m := regexp_match(detail, '^container (\w+) \(exit code (-?[0-9]+)\) since (\S+ \S+) UTC');
  IF m IS NOT NULL THEN RETURN 'the container stopped on ' || m[3] || ' UTC (' ||
    CASE m[2] WHEN '0' THEN 'it exited normally, exit code 0' WHEN '137' THEN 'killed: out of memory or stopped by force, exit code 137'
              WHEN '143' THEN 'stopped by a shutdown signal, exit code 143' ELSE 'it crashed, exit code ' || m[2] END || ')'; END IF;
  m := regexp_match(detail, '^container running but (.*)$');
  IF m IS NOT NULL THEN RETURN 'the container is running but reports itself ' || m[1]; END IF;
  IF detail ~ '^container running, healthcheck starting' THEN RETURN 'the container is still starting up'; END IF;
  m := regexp_match(detail, '^(\S+) (failed|inactive|activating|deactivating|reloading) \((\S+?)(, result (\S+))?\)$');
  IF m IS NOT NULL THEN RETURN 'the service ' || m[1] || ' ' || CASE m[2] WHEN 'failed' THEN 'has failed' WHEN 'inactive' THEN 'is not running'
    WHEN 'activating' THEN 'is still starting' ELSE 'is ' || m[2] END || coalesce(' (' || nullif(m[5], 'success') || ')', ''); END IF;
  -- disks and backups
  m := regexp_match(detail, '^(\S+) filesystem is ([0-9]+)% full$');
  IF m IS NOT NULL THEN RETURN 'disk ' || CASE m[1] WHEN 'root' THEN '/' ELSE m[1] END || ' is ' || m[2] || '% full'; END IF;
  IF detail ~ 'latest complete snapshot is [0-9.]+ hours old' THEN
    RETURN 'last complete backup' || coalesce(' of ' || substring(detail FROM '^\S+ ([^:]+):'), '') || ' is '
      || CASE WHEN substring(detail FROM 'is ([0-9.]+) hours')::numeric < 48
              THEN round(substring(detail FROM 'is ([0-9.]+) hours')::numeric) || ' hours'
              ELSE round(substring(detail FROM 'is ([0-9.]+) hours')::numeric / 24) || ' days' END
      || ' old' || coalesce(' (limit ' || trim_scale(round(substring(detail FROM 'limit ([0-9]+) h')::numeric / 24, 1)) || ' days)', '');
  END IF;
  m := regexp_match(detail, '^\S+ ([^:]+): no complete snapshot');
  IF m IS NOT NULL THEN RETURN 'there is no complete backup of ' || m[1]; END IF;
  m := regexp_match(detail, '^\S+ ([^:]+): latest snapshot failed PBS verification');
  IF m IS NOT NULL THEN RETURN 'the latest backup of ' || m[1] || ' failed its verification (it may not restore)'; END IF;
  m := regexp_match(detail, '^\S+ ([^:]+): no snapshot passed PBS verification within ([0-9]+) hours');
  IF m IS NOT NULL THEN RETURN 'no backup of ' || m[1] || ' has been verified in the last ' || m[2] || ' hours'; END IF;
  IF detail ~ '^the last restore test failed or none has run' THEN RETURN 'the monthly restore test failed, or has not run yet'; END IF;
  m := regexp_match(detail, '^(\S+): no matching backup');
  IF m IS NOT NULL THEN RETURN 'no backup found for ' || m[1]; END IF;
  -- collected data (patches, certificates, inventory)
  m := regexp_match(detail, '^patch data is (.*) old');
  IF m IS NOT NULL THEN RETURN 'no fresh update data: the daily sweep last reached this host ' || m[1] || ' ago (offline?)'; END IF;
  IF detail ~ '^no patch data for this host yet' THEN RETURN 'no update data yet: the daily sweep has not reached this host'; END IF;
  IF detail ~ '^(no certificate data|certificate data is stale)' THEN RETURN 'no fresh certificate data (the certificate sweep has not run)'; END IF;
  IF detail ~ '^[0-9]+ failed: ' THEN
    RETURN split_part(detail, ' ', 1) || ' failed services or containers: ' || substring(detail FROM '^[0-9]+ failed: (.*)$');
  END IF;
  RETURN detail;
END $$;

-- What is wrong in a few words, for titles and phone/watch notifications ("<CI>: <headline>").
-- The full sentence is lab_health_detail_text; what it means is lab_health_hint.
CREATE OR REPLACE FUNCTION lab_health_headline(entity text, detail text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE m text[]; t text;
BEGIN
  IF detail IS NULL OR detail = '' THEN RETURN 'check failed'; END IF;
  t := lab_health_detail_text(entity, detail);
  IF lab_health_alert_items(detail) IS NOT NULL THEN RETURN lab_left(t, 80); END IF;
  IF t ~ '^could not check: ' THEN
    m := regexp_match(detail, '^host (\S+) unreachable over SSH');
    RETURN CASE WHEN m IS NOT NULL THEN 'cannot check: no SSH to ' || m[1] ELSE lab_left('cannot check: ' || substring(t FROM '^could not check: (.*)$'), 80) END;
  END IF;
  m := regexp_match(detail, '^HTTP ([0-9]{3}), expected');
  IF m IS NOT NULL THEN RETURN 'HTTP error ' || m[1] || coalesce(' (' || CASE m[1] WHEN '502' THEN 'app behind the proxy is down'
                                                      WHEN '504' THEN 'app behind the proxy too slow'
                                                      ELSE substring(lab_http_code_text(m[1]) FROM '\((.*)\)$') END || ')', ''); END IF;
  m := regexp_match(detail, '^no HTTP answer: (.*)$');
  IF m IS NOT NULL THEN RETURN 'not answering (' || lab_health_net_reason(m[1]) || ')'; END IF;
  m := regexp_match(detail, '^HTTP [0-9]{3} in ([0-9]+) ms \(slower than ([0-9]+) ms\)$');
  IF m IS NOT NULL THEN RETURN 'slow: ' || m[1] || ' ms (limit ' || m[2] || ' ms)'; END IF;
  m := regexp_match(detail, '^TCP connection failed \((.*)\)$');
  IF m IS NOT NULL THEN RETURN 'cannot connect (' || lab_health_net_reason(m[1]) || ')'; END IF;
  IF detail ~ '^TCP connection failed and no container' THEN RETURN 'container is gone'; END IF;
  m := regexp_match(detail, '^(unverified )?certificate for (\S+) expires ([0-9-]+) \((-?[0-9]+) days\)');
  IF m IS NOT NULL THEN RETURN CASE WHEN m[4]::int < 0 THEN 'certificate expired' ELSE 'certificate expires in ' || m[4] || ' days' END; END IF;
  m := regexp_match(detail, '^no container named (\S+)');
  IF m IS NOT NULL THEN RETURN 'container ' || m[1] || ' is gone'; END IF;
  IF detail ~ '^container restarting in a loop' THEN RETURN 'container keeps crashing'; END IF;
  m := regexp_match(detail, '^container (\w+) \(exit code (-?[0-9]+)\)');
  IF m IS NOT NULL THEN RETURN CASE m[2] WHEN '0' THEN 'container stopped' WHEN '137' THEN 'container killed (out of memory?)'
                                         WHEN '143' THEN 'container was shut down' ELSE 'container crashed (exit ' || m[2] || ')' END; END IF;
  m := regexp_match(detail, '^container running but (.*)$');
  IF m IS NOT NULL THEN RETURN 'container ' || m[1]; END IF;
  m := regexp_match(detail, '^([0-9]+) failed: (.*)$');
  IF m IS NOT NULL THEN RETURN m[1] || ' failed service' || CASE WHEN m[1] = '1' THEN '' ELSE 's' END || ': ' || lab_left(m[2], 70); END IF;
  RETURN lab_left(t, 80);
END $$;

-- What a failing check usually means, one plain sentence (Inbox "what's needed", notifications).
CREATE OR REPLACE FUNCTION lab_health_hint(detail text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE m text[];
BEGIN
  IF detail IS NULL OR detail = '' THEN RETURN NULL; END IF;
  IF lab_health_alert_items(detail) IS NOT NULL THEN RETURN 'A resource on the host crossed its alert limit.'; END IF;
  IF detail ~ '^(host \S+ unreachable over SSH|secret \S+ is not set|cannot read |check crashed: |invalid check: )' OR detail ~ 'needs? syndex-ro v2' THEN
    RETURN 'The service itself may be fine: Syndex cannot look at it, so fix the check or its access.';
  END IF;
  m := regexp_match(detail, '^HTTP ([0-9]{3}), expected');
  IF m IS NOT NULL THEN RETURN CASE
    WHEN m[1] = '503' THEN 'The web server is up but says it cannot serve right now: still starting, overloaded, or something it needs is down.'
    WHEN m[1] = '502' THEN 'The proxy works, but the app behind it is not running or not answering.'
    WHEN m[1] = '504' THEN 'The proxy works, but the app behind it answers too slowly.'
    WHEN m[1] IN ('401', '403') THEN 'The service is up but refuses the check: a login, token or access rule changed.'
    WHEN m[1] = '404' THEN 'The service is up but the page is gone: moved, renamed, or the app''s config changed.'
    WHEN m[1] ~ '^5' THEN 'The service is up but failing internally; its logs say why.'
    ELSE 'The service is up but answers differently than expected.' END; END IF;
  IF detail ~ '^no HTTP answer: ' OR detail ~ '^TCP connection failed \(' THEN RETURN CASE
    WHEN detail ILIKE '%refused%' THEN 'The host is up but the service is not running.'
    WHEN detail ILIKE '%unreachable%' OR detail ILIKE '%no route%' THEN 'The whole host looks down or cut off from the network.'
    ELSE 'The service is down, hung, or the host is unreachable.' END; END IF;
  IF detail ~ ' ms \(slower than ' THEN RETURN 'It works, just slower than its limit. Usually load; act only if it lasts.'; END IF;
  IF detail ~ 'but keyword .* not in the page|and the page contains ' THEN RETURN 'The page loads but shows the wrong content (an error page or a login screen).'; END IF;
  IF detail ~ '^(unverified )?certificate for .* \(-[0-9]+ days\)' THEN RETURN 'Browsers and apps now refuse the site: renew the certificate.'; END IF;
  IF detail ~ '^(unverified )?certificate for ' THEN RETURN 'Renew the certificate before it expires.'; END IF;
  IF detail ~ '^no container named |no container' THEN RETURN 'The container was removed or renamed; update the check if that was on purpose.'; END IF;
  IF detail ~ '^container restarting in a loop' THEN RETURN 'It crashes right after starting; its logs say why.'; END IF;
  m := regexp_match(detail, '^container \w+ \(exit code (-?[0-9]+)\)');
  IF m IS NOT NULL THEN RETURN CASE m[1]
    WHEN '137' THEN 'Docker killed it, usually for running out of memory, and it did not come back. Start it again; raise its memory limit if it repeats.'
    WHEN '0' THEN 'It stopped cleanly and did not come back. Start it again if it should run.'
    WHEN '143' THEN 'Something shut it down and it did not come back. Start it again if it should run.'
    ELSE 'It crashed and did not come back; its logs say why.' END; END IF;
  IF detail ~ '^container running but ' THEN RETURN 'It runs, but its own health check fails; its logs say why.'; END IF;
  IF detail ~ ' (failed|inactive) \(' OR detail ~ '^[0-9]+ failed: ' THEN RETURN 'A service stopped or failed; its journal says why.'; END IF;
  IF detail ~ 'filesystem is [0-9]+% full' THEN RETURN 'Free space or grow the disk before it fills.'; END IF;
  IF detail ~ 'snapshot|restore test|no matching backup' THEN RETURN 'Backups are missing or stale: a restore now could lose data.'; END IF;
  IF detail ~ '^DNS |no DNS answer|returned no .* record|expected one of' THEN RETURN 'Names do not resolve as expected, so things that use this name may fail.'; END IF;
  RETURN NULL;
END $$;

-- One plain sentence for a failed dispatcher run (the workflow only says "stopped without an answer").
CREATE OR REPLACE FUNCTION lab_dispatch_summary(rep jsonb) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  RETURN CASE
    WHEN rep->>'summary' IS DISTINCT FROM 'The dispatcher agent stopped without an answer.' THEN lab_report_summary(coalesce(rep->>'summary', rep->>'error'))
    WHEN rep->>'error' ~ 'did not match expected schema' THEN 'The agent crashed before it finished: it called one of its tools without the required “'
      || coalesce(substring(rep->>'error' FROM '→ at (\S+)'), '?') || '” field. It did not report what it found. Send it again.'
    WHEN rep->>'error' ~* 'timed? ?out|timeout' THEN 'The agent ran out of time before it reported. Send it again.'
    WHEN rep->>'error' ~* 'rate limit|429|overloaded|quota' THEN 'The AI model was busy or over its limit, so the agent stopped. Send it again later.'
    WHEN coalesce(rep->>'error', 'no output') = 'no output' THEN 'The agent ended without a report (n8n stopped or restarted). Send it again.'
    ELSE 'The agent crashed before it reported (' || lab_left(rep->>'error', 120) || '). Send it again.'
  END;
END $$;

CREATE OR REPLACE FUNCTION lab_health_alert_title(i lab_health_incident) RETURNS text LANGUAGE sql STABLE AS $$
  -- a closed incident is named by its fault: its last detail is the recovery ("HTTP 200 in 13 ms")
  SELECT CASE WHEN i.kind = 'storm' THEN split_part(CASE WHEN i.resolved_at IS NULL THEN coalesce(i.last_detail, i.first_detail) ELSE i.first_detail END, ' | ', 1) ELSE   -- already '<host>: ...'
    coalesce(lab_cmdb_node(i.entity)->>'name', i.entity) || ': ' || CASE
      WHEN i.kind = 'tls' AND i.first_detail ~ 'expires .* \(-[0-9]+ days?\)' THEN 'certificate expired'
      ELSE lab_health_headline(i.entity, CASE WHEN i.resolved_at IS NULL THEN coalesce(i.last_detail, i.first_detail) ELSE i.first_detail END)
    END END;
$$;

CREATE OR REPLACE FUNCTION lab_kuma_alert_title(k kuma_agent_run) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(k.monitor, k.target, 'Kuma monitor') || ' · ' ||
    CASE k.monitor_type WHEN 'http' THEN 'HTTP' WHEN 'port' THEN 'TCP' WHEN 'ping' THEN 'ping'
      WHEN 'dns' THEN 'DNS' WHEN 'keyword' THEN 'HTTP keyword' ELSE 'monitor' END || ' check: ' ||
    CASE WHEN k.alert_msg ~* 'status code [0-9]{3}' THEN 'HTTP ' || substring(lower(k.alert_msg) FROM 'status code ([0-9]{3})')
      WHEN k.alert_msg ~* 'timed out|timeout|ETIMEDOUT' THEN 'timed out'
      WHEN k.alert_msg ~* 'connection refused|ECONNREFUSED' THEN 'connection refused'
      ELSE coalesce(lab_left(nullif(k.alert_msg, ''), 90), 'probe failed') END;
$$;

-- Agents sometimes put their whole JSON report into "summary": unwrap it (also when truncated) to the inner text.
CREATE OR REPLACE FUNCTION lab_report_summary(t text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF t IS NULL OR t !~ '^\s*\{' THEN RETURN t; END IF;
  BEGIN
    RETURN coalesce(t::jsonb->>'summary', t);
  EXCEPTION WHEN others THEN
    RETURN coalesce(replace(replace(substring(t FROM '"summary"\s*:\s*"((?:[^"\\]|\\.)*)'), '\"', '"'), '\n', ' '), t);
  END;
END $$;

-- The operator picked one of the answers a handback offered: investigate again with that decision.
CREATE OR REPLACE FUNCTION lab_dispatch_answer(did int, choice text, who text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; answer text; result jsonb;
BEGIN
  SELECT * INTO d FROM lab_dispatch WHERE id = did FOR UPDATE;
  IF NOT FOUND OR d.status <> 'done' OR jsonb_typeof(d.report->'question'->'answers') IS DISTINCT FROM 'array' THEN
    RETURN '{"ok":false,"error":"This investigation asks no question"}';
  END IF;
  SELECT v INTO answer FROM jsonb_array_elements_text(d.report->'question'->'answers') v WHERE v = choice;
  IF answer IS NULL OR nullif(btrim(who), '') IS NULL THEN RETURN '{"ok":false,"error":"Choose one of the offered answers"}'; END IF;
  IF d.report ? 'answered' OR EXISTS (SELECT 1 FROM lab_dispatch x WHERE x.source_slug = d.source_slug AND x.ref = d.ref AND x.id > did) THEN
    RETURN '{"ok":false,"error":"This question was already answered or investigated again"}';
  END IF;
  IF d.source_slug = 'health' AND NOT EXISTS (SELECT 1 FROM lab_health_incident h WHERE h.id::text = d.ref AND h.resolved_at IS NULL) THEN
    RETURN '{"ok":false,"error":"The incident is already resolved"}';
  END IF;
  result := lab_dispatch_create(d.source_slug, d.ref, format('The operator answered your question "%s" with: %s',
    lab_left(d.report->'question'->>'text', 300), answer));
  IF result->'ok' = 'true'::jsonb THEN
    UPDATE lab_dispatch SET report = report || jsonb_build_object('answered',
      jsonb_build_object('answer', answer, 'by', lab_left(who, 120), 'at', now())) WHERE id = did;
  END IF;
  RETURN result;
END $$;

CREATE OR REPLACE FUNCTION lab_dispatch_state(src text, r text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('id', d.id, 'status', d.status, 'exec_id', d.exec_id, 'summary', lab_dispatch_summary(d.report), 'fix_status', d.report->>'fix_status', 'at', d.created_at,
    'needs_action', CASE WHEN jsonb_typeof(d.report->'needs_action') = 'array' THEN d.report->'needs_action' END,
    'repair_draft', d.report->'repair_draft',
    'question', CASE WHEN d.status = 'done' AND NOT d.report ? 'answered' THEN d.report->'question' END,
    'recheck_at', CASE WHEN d.report ? 'held' THEN d.report->'held'->>'at' END,
    -- monitoring proposals of a finished investigation: tested and applied by lab_check_fix_step or left to the operator (dispatch_monitoring_apply)
    'monitoring', CASE WHEN d.status = 'done' THEN lab_dispatch_monitoring_options(d) END,
    'started_at', d.started_at, 'investigation_started_at', d.investigation_started_at,
    'evidence_ready_at', d.evidence_ready_at, 'decision_at', d.decision_at,
    'replay', d.exec_id IS NOT NULL AND (d.status = 'running' OR lab_replay_ok('dispatcher', d.exec_id::text)),
    'position', (SELECT (q->>'position')::int FROM jsonb_array_elements(lab_fix_queue()) q WHERE q->>'kind' = 'dispatch' AND (q->>'id')::int = d.id),
    'blocker', (SELECT q->>'blocker' FROM jsonb_array_elements(lab_fix_queue()) q WHERE q->>'kind' = 'dispatch' AND (q->>'id')::int = d.id))
  FROM lab_dispatch d WHERE d.source_slug = src AND d.ref = r ORDER BY d.id DESC LIMIT 1;
$$;

-- Attention items across all agents, each tagged with its agent slug and with what is needed to decide
-- Wazuh findings that share a bundle key (wazuh_bundle_key: CVE package / rule) come as one 'wazuh_bundle' row
-- carrying the member ids; each member row names its bundle so the clients fold it under the bundle card.
-- Resolve Scout inventory helpers at call time because that schema loads later.
CREATE OR REPLACE FUNCTION lab_attention() RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN (WITH wp AS (   -- a finding with a saved plan ready to approve stands on its own, never inside a bundle
    SELECT g.*, wazuh_saved_plan(g.id) saved_plan FROM wazuh_inbox_open() g),
  wz AS (
    SELECT g.*, CASE WHEN g.saved_plan IS NULL THEN wazuh_bundle_key(g.description, g.rule_id) ELSE 'plan:' || g.id END bkey,
           count(*) OVER (PARTITION BY CASE WHEN g.saved_plan IS NULL THEN wazuh_bundle_key(g.description, g.rule_id) ELSE 'plan:' || g.id END) bn,
           substring(g.description FROM '^(CVE-[0-9]+-[0-9]+) affects ') cve, substring(g.description FROM '^CVE-[0-9]+-[0-9]+ affects (.+)$') pkg,
           g.analysis->>'host_reachable' = 'false' unreachable
    FROM wp g)
  SELECT coalesce(jsonb_agg(x ORDER BY x->>'at' DESC), '[]') FROM (
    SELECT jsonb_build_object('slug', c.agent, 'ref', c.id::text, 'at', c.requested_at, 'kind', 'approval',
      'title', (CASE WHEN c.class = 'repair_plan' THEN 'Review repair plan for ' ELSE 'Approve command on ' END)
        || coalesce(c.host, '?') || ' (' || coalesce(c.service, '?') || ')', 'detail', c.command, 'host', c.host) x
    FROM kuma_command c WHERE c.status = 'pending'
    UNION ALL
    SELECT jsonb_build_object('slug', 'wazuh', 'ref', g.id::text, 'exec_id', g.exec_id, 'replay', lab_replay_ok('wazuh', g.exec_id::text), 'at', coalesce(g.analyzed_at, g.first_seen), 'title', coalesce(g.display_description, g.description),
      'detail', coalesce(g.summary, ''), 'severity', g.severity, 'host', g.agent, 'kind', g.status, 'count', g.count,
      'can_prepare_repair', wazuh_can_prepare_repair(g.id), 'recommendation', g.recommendations->0, 'root_cause', lab_left(g.root_cause, 600),
      'fixing', EXISTS (SELECT 1 FROM wazuh_remediation m WHERE m.group_id = g.id AND m.status = 'running'),
      'bundle', CASE WHEN g.bn > 1 THEN g.bkey END, 'unreachable', g.unreachable, 'saved_plan', g.saved_plan,
      'patch_available', CASE g.analysis->>'patch_available' WHEN 'true' THEN true WHEN 'false' THEN false END,
      'triage', g.analysis->>'triage', 'local_exposure', g.analysis->>'local_exposure',
      'evidence_freshness', g.analysis->>'evidence_freshness',
      'plan_decided', g.analysis->>'plan_decided' = 'true',
      -- the newest repair/mitigation plan outcome, so the Inbox can say what ran and why it did not close the finding
      'analysis_summary', lab_left(g.analysis->>'summary', 600), 'mitigation_applied_at', g.mitigation_applied_at,
      'last_plan', (SELECT jsonb_build_object('at', a.ts, 'verified', coalesce((a.data->>'verified')::boolean, false),
                      'change', g.analysis->>'cve_change', 'text', lab_left(a.text, 1500))
                    FROM wazuh_group_activity a WHERE a.group_id = g.id AND a.data->>'repair_plan' = 'true'
                    ORDER BY a.ts DESC LIMIT 1)) x
    FROM wz g
    UNION ALL
    SELECT jsonb_build_object('slug', 'wazuh', 'kind', 'wazuh_bundle', 'ref', b.bkey, 'at', max(coalesce(b.analyzed_at, b.first_seen)),
      'title', CASE WHEN max(b.pkg) IS NOT NULL THEN count(DISTINCT b.cve) || ' CVE' || CASE WHEN count(DISTINCT b.cve) = 1 THEN '' ELSE 's' END || ' in ' || max(b.pkg)
                    ELSE count(*) || ' × ' || coalesce(CASE WHEN count(DISTINCT coalesce(b.display_description, b.description)) = 1
                         THEN max(coalesce(b.display_description, b.description)) END, max(b.description)) END
               || CASE WHEN count(DISTINCT b.agent) = 1 THEN ' on ' || max(b.agent) ELSE ' on ' || count(DISTINCT b.agent) || ' hosts' END,
      'count', count(*), 'ids', jsonb_agg(b.id ORDER BY b.id), 'package', max(b.pkg),
      'hosts', jsonb_agg(DISTINCT b.agent), 'host', CASE WHEN count(DISTINCT b.agent) = 1 THEN max(b.agent) END,
      'cves', coalesce(jsonb_agg(DISTINCT b.cve) FILTER (WHERE b.cve IS NOT NULL), '[]'),
      'severity', (array_agg(b.severity ORDER BY wazuh_sev_rank(b.severity) DESC))[1],
      'errors', count(*) FILTER (WHERE b.status = 'error'),
      'plan_decided', count(*) FILTER (WHERE b.analysis->>'plan_decided' = 'true'),
      'unreachable', count(*) FILTER (WHERE b.unreachable),
      'no_patch', count(*) FILTER (WHERE b.analysis->>'patch_available' = 'false'),
      'detail', mode() WITHIN GROUP (ORDER BY b.recommendations->0->>'action')) x
    FROM wz b WHERE b.bn > 1 GROUP BY b.bkey
    UNION ALL
    SELECT jsonb_build_object('slug', 'kuma', 'ref', r.exec_id::text, 'at', r.received_at,
      'title', CASE WHEN r.alert_status = 0 THEN lab_kuma_alert_title(r) ELSE coalesce(r.title, r.monitor) END, 'report_title', r.title,
      'detail', coalesce(r.alert_msg, ''), 'host', r.monitor, 'monitor', r.monitor, 'kind', r.outcome,
      'agent_status', r.agent_status, 'verified', r.verified, 'next_steps', lab_left(r.next_steps, 600), 'error', lab_left(r.error, 300),
      'dispatch', lab_dispatch_state('kuma', r.exec_id::text), 'replay', lab_replay_ok('kuma', r.exec_id::text),
      'now_up', kuma_monitor_up(r.monitor))
    FROM kuma_agent_run r WHERE r.attention AND r.ack_at IS NULL
    UNION ALL
    SELECT jsonb_build_object('slug', a.slug, 'ref', a.exec_id::text, 'at', a.started_at,
      -- a crashed execution (n8n restart / out of memory) has no failing node and no error: say so instead of "failed in ?"
      'title', CASE WHEN a.error_node IS NOT NULL THEN 'Run failed in ' || a.error_node
                    WHEN a.status = 'crashed' THEN 'Run crashed'
                    WHEN nullif(btrim(a.error), '') IS NOT NULL THEN 'Run failed' ELSE 'Run stopped without an error' END
               || coalesce(': ' || lab_left(w.title, 80), ''),
      'detail', coalesce(lab_left(a.trigger, 300), w.title, ''), 'kind', 'error', 'run_status', a.status, 'working_on', w.title,
      'error', lab_left(a.error, 400), 'error_node', a.error_node, 'dispatch', lab_dispatch_state(a.slug, a.exec_id::text), 'replay', true,
      'later_ok', false)
    FROM lab_activity a JOIN lab_agent g USING (slug)
      LEFT JOIN LATERAL (SELECT d.title FROM lab_dispatch d WHERE a.slug = 'dispatcher' AND d.exec_id = a.exec_id LIMIT 1) w ON true
    WHERE g.kind = 'generic' AND a.status IN ('error', 'crashed') AND a.ack_at IS NULL AND NOT lab_run_recovered(a)
    UNION ALL
    SELECT jsonb_build_object('slug', 'scout', 'ref', f.id::text, 'at', f.created_at, 'kind', 'scout_' || f.kind,
      'title', coalesce(d.info->>'identity_title', f.title), 'detail', coalesce(d.info->>'text', ''), 'host', f.subject, 'scout', d.info,
      'dispatch', CASE WHEN f.kind = 'changed' THEN lab_dispatch_state('scout', f.id::text) END)
    FROM lab_scout_finding f
    CROSS JOIN LATERAL (SELECT CASE WHEN f.kind = 'new' THEN lab_scout_new_context(f.subject, f.detail, f.created_at)
                               ELSE f.detail END AS info) d
    WHERE f.status = 'open' AND f.kind IN ('new', 'missing', 'removal', 'changed')
  UNION ALL   -- native health incidents awaiting acknowledgment, newly escalated, or handed back since (lab_health_handback_at)
    SELECT jsonb_build_object('slug', 'health', 'ref', i.id::text, 'at', i.opened_at, 'kind', 'health_down',
      'title', lab_health_alert_title(i),
      'detail', i.last_detail, 'summary', lab_health_detail_text(i.entity, i.last_detail), 'hint', lab_health_hint(i.last_detail), 'host', split_part(i.entity, ':', 2), 'entity', i.entity, 'ticket', 'INC-H-' || i.id,
      'check', i.check_name, 'check_kind', i.kind, 'fails', i.fails, 'escalated_at', i.escalated_at,
      'carried', (SELECT count(*) FROM lab_health_incident c WHERE c.suppressed_by = i.id AND c.resolved_at IS NULL),
      'parent', 'INC-H-' || i.suppressed_by,
      'repairs', CASE WHEN i.kind = 'storm' THEN (
        SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.target), '[]') FROM (
          SELECT DISTINCT ON (d.context->>'repair_target')
            d.context->>'repair_target' AS target, d.id, d.exec_id,
            CASE WHEN EXISTS (SELECT 1 FROM kuma_command p WHERE p.exec_id = d.exec_id AND p.agent = 'dispatcher'
                AND (p.status = 'pending' OR (kuma_saved_plan_current(p) AND p.late_status IS NULL)))
              THEN 'approval' ELSE d.status END AS status,
            lab_left(lab_dispatch_summary(d.report), 330) AS summary,
            d.report->>'fix_status' AS fix_status, d.report->'needs_action' AS needs_action, d.report->'repair_draft' AS repair_draft,
            CASE WHEN d.status = 'done' THEN lab_dispatch_monitoring_options(d) END AS monitoring,
            d.exec_id IS NOT NULL AND (d.status = 'running' OR lab_replay_ok('dispatcher', d.exec_id::text)) AS replay
          FROM lab_dispatch d WHERE d.context->>'repair_storm' = i.id::text
          ORDER BY d.context->>'repair_target', d.id DESC
        ) r) END,
      'dispatch', lab_dispatch_state('health', i.id::text))
    FROM lab_health_incident i WHERE i.resolved_at IS NULL
      AND (i.snoozed_until IS NULL OR i.snoozed_until <= now())
      AND (i.suppressed_by IS NULL AND (i.ack_at IS NULL OR i.ack_at < i.escalated_at)
        OR lab_health_handback_at(i.id) > coalesce(i.ack_at, '-infinity')
           AND NOT EXISTS (SELECT 1 FROM lab_health_incident p WHERE p.id = i.suppressed_by AND p.snoozed_until > now()))
  ) s);
END
$$;

-- ---- notices: the words of a phone notification. title = what and where (about 45 characters), body = one line.
-- Clients that get no notice (an older hub) build the text themselves.
CREATE OR REPLACE FUNCTION lab_notice_text(t text, n int) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN length(x) <= n THEN x
              ELSE coalesce(nullif(regexp_replace(lab_left(x, n), '[\s,;:(]+[^\s]*$', ''), ''), lab_left(x, n)) || '…' END
  FROM (SELECT btrim(regexp_replace(coalesce(t, ''), '\s+', ' ', 'g')) AS x) q;
$$;

CREATE OR REPLACE FUNCTION lab_notice_sentence(t text, n int) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT nullif(lab_notice_text(coalesce(substring(btrim(t) FROM '^(?:[^.!?]|[.!?](?!\s|$))*[.!?]'), t), n), '');
$$;

-- A CI as people call it: a route by its app ('immich-router-secure' is immich), anything else by its CMDB name.
CREATE OR REPLACE FUNCTION lab_notice_name(entity text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN entity LIKE 'group:route:%'
    THEN coalesce(nullif(regexp_replace(split_part(entity, ':', 4), '(-router)?(-secure)?$', ''), ''), entity)
    ELSE coalesce(lab_cmdb_node(entity)->>'name', nullif(split_part(entity, ':', 3), ''), nullif(split_part(entity, ':', 2), ''), entity) END;
$$;

-- Agent prose for a phone: hosts by name instead of address, first letter in capitals.
CREATE OR REPLACE FUNCTION lab_notice_prose(t text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE ip text; name text;
BEGIN
  t := btrim(regexp_replace(replace(coalesce(t, ''), '`', ''), '([[:alnum:]]) \((?:[0-9]{1,3}\.){3}[0-9]{1,3}\)', '\1', 'g'));
  FOR ip IN SELECT DISTINCT m[1] FROM regexp_matches(t, '\m((?:[0-9]{1,3}\.){3}[0-9]{1,3})\M', 'g') m LOOP
    name := lab_cmdb_node('server:' || ip)->>'name';
    IF name <> ip THEN t := regexp_replace(t, '\m' || replace(ip, '.', '\.') || '\M', name, 'g'); END IF;
  END LOOP;
  -- a plain word, not the name of a service (web-1)
  RETURN CASE WHEN t ~ '^[a-z]+(\s|,)' THEN upper(left(t, 1)) || substr(t, 2) ELSE t END;
END $$;

-- What a finished Dispatcher report adds: the cause, and the next step when it names a real one.
CREATE OR REPLACE FUNCTION lab_report_notice(rep jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'cause', coalesce(nullif(lab_notice_text(lab_notice_prose(rep->>'headline'), 90), ''), lab_notice_sentence(lab_notice_prose(lab_dispatch_summary(rep)), 160)),
    'next', coalesce(nullif(lab_notice_text(lab_notice_prose(rep->>'next_step'), 120), ''), (
      SELECT lab_notice_sentence(lab_notice_prose(regexp_replace(v, '^Operator: ', '')), 160)
      FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(rep->'needs_action') = 'array' THEN rep->'needs_action' ELSE '[]' END) WITH ORDINALITY u(v, o)
      WHERE v !~* '^(operator: )?(no|nothing) .*(action|repair|change|needed|required|warranted)'
        AND v !~ '^For .* before choosing a repair\.$' AND v !~ '^Review the proposed change, preconditions'
      ORDER BY o LIMIT 1)));
$$;

-- True while a new outage is not worth a notification: most recover on their own first, and the news is better with the
-- Dispatcher's result in it. Until health_notify_minutes (lab_settings, default 10; 0 = notify at once) have passed, or
-- for up to 30 minutes while the Dispatcher expects a recovery. A question to the operator ends it at once. Never for a
-- critical or escalated incident. The Inbox shows the incident from the start.
CREATE OR REPLACE FUNCTION lab_health_notice_hold(i lab_health_incident, critical boolean) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT i.resolved_at IS NULL AND NOT critical AND w.minutes > 0 AND NOT coalesce(d.report ? 'question', false)
    AND (now() < i.opened_at + make_interval(mins => w.minutes)
      OR (coalesce(d.report->>'fix_status', '') = 'watching' AND now() < least((d.report#>>'{held,at}')::timestamptz, i.opened_at + interval '30 minutes')))
  FROM (SELECT coalesce((SELECT CASE WHEN value ~ '^[0-9]{1,3}$' THEN value::int END FROM lab_settings
                          WHERE key = 'health_notify_minutes'), 10) AS minutes) w
  LEFT JOIN LATERAL (SELECT x.report FROM lab_dispatch x WHERE x.source_slug = 'health' AND x.ref = i.id::text AND x.status = 'done'
                     ORDER BY x.id DESC LIMIT 1) d ON true;
$$;

CREATE OR REPLACE FUNCTION lab_health_notice(i lab_health_incident) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE
  one_left lab_health_incident;
  d text := CASE WHEN i.resolved_at IS NULL THEN coalesce(i.last_detail, i.first_detail) ELSE i.first_detail END;
  who text := lab_notice_name(i.entity);
  what text; body text; m text[]; items text[]; names text[]; n int; class text; rep jsonb; critical boolean;
BEGIN
  IF i.kind = 'storm' THEN
    SELECT array_agg(DISTINCT x.name ORDER BY x.name), mode() WITHIN GROUP (ORDER BY x.class) INTO names, class FROM (
      SELECT lab_notice_name(c.entity) AS name, CASE
          WHEN t.d ~ 'HTTP 50[234]' THEN 'the app behind the proxy is not answering'
          WHEN t.d ~* 'nothing is listening|connection refused' THEN 'the service is not running'
          WHEN t.d ~* 'unreachable|timed out|timeout' THEN 'no answer from the host'
          WHEN t.d ~* 'container|crashed|restart' THEN 'containers stopped or crashing'
          WHEN t.d ~* 'is not running|failed|inactive' THEN 'services stopped' ELSE 'checks fail' END AS class
      FROM lab_health_incident c
      CROSS JOIN LATERAL (SELECT CASE WHEN c.resolved_at IS NULL THEN c.last_detail ELSE c.first_detail END AS d) t
      WHERE c.kind <> 'storm' AND (i.resolved_at IS NOT NULL OR c.resolved_at IS NULL)
        AND (c.suppressed_by = i.id OR c.suppressed_by IN (SELECT s.id FROM lab_health_incident s WHERE s.suppressed_by = i.id AND s.kind = 'storm'))) x;
    n := coalesce(cardinality(names), 0);
    IF n = 1 AND i.check_name NOT IN ('node event', 'lab-wide') THEN   -- one service left: its own fault says more than a count
      SELECT c.* INTO one_left FROM lab_health_incident c
      WHERE c.kind <> 'storm' AND c.suppressed_by = i.id AND (i.resolved_at IS NOT NULL OR c.resolved_at IS NULL) ORDER BY c.id LIMIT 1;
    END IF;
    what := CASE
      WHEN i.check_name = 'node event' AND d ~ 'rebooted' THEN who || ' rebooted'
      WHEN i.check_name = 'node event' AND d ~ 'guests stopped' THEN who || ': guests stopped'
      WHEN i.check_name = 'node event' AND n = 0 THEN who || ': node problem'
      WHEN i.check_name = 'lab-wide' THEN 'Outage on several hosts'
      WHEN n = 0 THEN who || ': services down'
      ELSE who || ': ' || n || ' service' || CASE WHEN n = 1 THEN '' ELSE 's' END || ' down' END;
    body := CASE WHEN n = 0 THEN 'Several checks failed together.'
      ELSE array_to_string(names[1:4], ', ') || CASE WHEN n > 4 THEN ' and ' || (n - 4) || ' more' ELSE '' END || ': ' || class || '.' END;
    IF one_left.id IS NOT NULL THEN
      what := lab_health_notice(one_left)->>'title';
      body := lab_health_notice(one_left)->>'body';
    END IF;
  ELSE
    items := lab_health_alert_items(d);
    IF items IS NOT NULL THEN
      what := CASE WHEN items[1] LIKE 'FilesystemCapacity %' AND lab_health_alert_reading(d, items[1]) IS NOT NULL
          THEN 'disk ' || CASE WHEN items[1] = 'FilesystemCapacity /' THEN '' ELSE split_part(items[1], ' ', 2) || ' ' END || lab_health_alert_reading(d, items[1]) || ' full'
          ELSE lab_health_alert_phrase(i.entity, items[1]) || coalesce(' (' || lab_health_alert_reading(d, items[1]) || ')', '') END
        || CASE WHEN cardinality(items) > 1 THEN ' and ' || (cardinality(items) - 1) || ' more' ELSE '' END;
      body := 'Alert limit is ' || substring(d FROM 'trigger ([0-9.]+)') || CASE WHEN items[1] ~ 'Temperature' THEN ' °C.' ELSE '%.' END;
    ELSIF d ~ '^HTTP 50[234], expected' THEN
      what := CASE substr(d, 6, 3) WHEN '502' THEN 'app not answering' WHEN '503' THEN 'not ready' ELSE 'app too slow' END || ' (' || substr(d, 6, 3) || ')';
    ELSIF d ~ '^no HTTP answer: ' THEN what := 'not answering';
    ELSIF d ~ '^HTTP [0-9]{3} but keyword ' THEN
      what := 'page content changed';
      m := regexp_match(d, 'but keyword ''(.*)'' not in the page$');
      body := 'The page loads, but without the text “' || lab_notice_text(regexp_replace(m[1], '<[^>]*>', '', 'g'), 60) || '”.';
    ELSIF d ~ '^HTTP [0-9]{3}, \S+ = .*, expected ' THEN
      what := 'reports a problem';
      body := lab_health_detail_text(i.entity, d) || '.';
    ELSE what := CASE WHEN i.kind = 'tls' AND d ~ 'expires .* \(-[0-9]+ days?\)' THEN 'certificate expired' ELSE lab_health_headline(i.entity, d) END;
    END IF;
    what := who || ': ' || what;
    n := (SELECT count(*) FROM lab_health_incident c WHERE c.suppressed_by = i.id AND (i.resolved_at IS NOT NULL OR c.resolved_at IS NULL));
    body := coalesce(body, lab_health_hint(d), lab_health_detail_text(i.entity, d))
      || CASE WHEN n > 0 THEN ' Also affects ' || n || ' other check' || CASE WHEN n = 1 THEN '' ELSE 's' END || '.' ELSE '' END;
  END IF;
  SELECT x.report INTO rep FROM lab_dispatch x WHERE x.source_slug = 'health' AND x.ref = i.id::text AND x.status = 'done' ORDER BY x.id DESC LIMIT 1;
  IF rep IS NULL AND i.resolved_at IS NULL AND EXISTS (
    SELECT 1 FROM lab_dispatch x WHERE x.source_slug = 'health' AND x.ref = i.id::text AND x.status IN ('queued', 'running')) THEN
    body := body || ' An agent is looking into it.';
  END IF;
  critical := i.escalated_at IS NOT NULL OR EXISTS (
    SELECT 1 FROM lab_health_incident x JOIN lab_health_check c ON c.id = x.check_id
    WHERE (x.id = i.id OR x.suppressed_by = i.id AND x.resolved_at IS NULL) AND c.spec->'critical' = 'true'::jsonb);
  RETURN jsonb_build_object('title', lab_notice_text(what, 60), 'body', body, 'level', 'alert', 'ticket', 'INC-H-' || i.id,
    'critical', critical, 'hold', lab_health_notice_hold(i, critical))
    || CASE WHEN rep IS NULL THEN '{}' ELSE jsonb_strip_nulls(lab_report_notice(rep)) END;
END $$;

-- level: 'alert' may sound, 'routine' never does (network housekeeping, CVEs without a patch).
CREATE OR REPLACE FUNCTION lab_attention_notice(x jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE i lab_health_incident; s jsonb; host text; pkg text; cve text; no_patch boolean;
BEGIN
  IF x->>'slug' = 'health' THEN
    SELECT * INTO i FROM lab_health_incident WHERE id = (x->>'ref')::bigint;
    RETURN CASE WHEN FOUND THEN lab_health_notice(i) END;
  ELSIF x->>'slug' = 'scout' AND x->>'kind' LIKE 'scout\_%' THEN
    s := coalesce(x->'scout', '{}');
    host := coalesce(nullif(s->>'name', ''), x->>'host');
    RETURN jsonb_build_object('level', 'routine') || CASE
      WHEN x->>'kind' IN ('scout_missing', 'scout_removal') THEN jsonb_build_object(
        'title', lab_notice_text(CASE WHEN x->>'kind' = 'scout_removal' THEN 'Remove ' || host || ' from the CMDB?' ELSE host || ' went quiet' END, 60),
        'body', coalesce('No answer for ' || (s->>'missed') || ' nights', 'No answer')
          || coalesce(', last seen ' || to_char((s->>'last_seen')::timestamptz AT TIME ZONE 'Europe/Copenhagen', 'FMDD Mon'), '') || '.')
      WHEN x->>'kind' = 'scout_changed' AND s->>'what' = 'mac' THEN jsonb_build_object(
        'title', 'Different device at ' || coalesce(s->>'addr', host),
        'body', 'Was ' || coalesce(nullif(s->>'old_vendor', ''), 'unknown') || ', now ' || coalesce(nullif(s->>'vendor', ''), 'unknown') || '.')
      ELSE jsonb_build_object('title', lab_notice_text(x->>'title', 60), 'body', lab_notice_sentence(x->>'detail', 160)) END;
  ELSIF x->>'slug' = 'wazuh' THEN
    host := CASE WHEN x->>'host' IS NULL THEN coalesce(jsonb_array_length(x->'hosts'), 0) || ' hosts'
                 ELSE coalesce(lab_cmdb_node('server:' || (x->>'host'))->>'name', x->>'host') END;
    IF x->>'kind' = 'wazuh_bundle' THEN
      no_patch := (x->>'no_patch')::int = (x->>'count')::int;
      RETURN jsonb_build_object('level', CASE WHEN no_patch THEN 'routine' ELSE 'alert' END,
        'title', lab_notice_text(regexp_replace(x->>'title', ' on .*$', '') || ' on ' || host, 60),
        'body', 'Highest severity: ' || coalesce(x->>'severity', 'unknown') || CASE WHEN no_patch THEN ' · no patch yet' ELSE '' END);
    END IF;
    cve := substring(x->>'title' FROM '^(CVE-[0-9]+-[0-9]+) affects ');
    pkg := substring(x->>'title' FROM '^CVE-[0-9]+-[0-9]+ affects (.+)$');
    no_patch := x->>'patch_available' = 'false';
    RETURN CASE
      WHEN jsonb_typeof(x->'saved_plan') = 'object' THEN jsonb_build_object('level', 'alert', 'title', lab_notice_text('Repair plan ready for ' || host, 60),
        'body', lab_notice_text(coalesce(cve || ' in ' || pkg, x->>'title'), 120))
      WHEN x->>'kind' = 'error' THEN jsonb_build_object('level', 'alert', 'title', lab_notice_text('Security check failed on ' || host, 60),
        'body', lab_notice_text(coalesce(cve || ' in ' || pkg, x->>'title') || ' was not investigated', 160))
      WHEN cve IS NOT NULL THEN jsonb_build_object('level', CASE WHEN no_patch THEN 'routine' ELSE 'alert' END,
        'title', lab_notice_text(pkg || ' vulnerable on ' || host, 60),
        'body', cve || coalesce(' · ' || (x->>'severity'), '') || CASE WHEN no_patch THEN ' · no patch yet' WHEN x->>'patch_available' = 'true' THEN ' · patch available' ELSE '' END)
      ELSE jsonb_build_object('level', 'alert', 'title', lab_notice_text(host || ': ' || (x->>'title'), 60),
        'body', coalesce(lab_notice_sentence(x->>'detail', 160), 'Severity: ' || coalesce(x->>'severity', 'unknown'))) END;
  END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION lab_dispatch_notice(d lab_dispatch, i lab_health_incident) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_strip_nulls(jsonb_build_object(
    'title', CASE WHEN i.id IS NOT NULL THEN lab_health_notice(i)->>'title' ELSE lab_notice_text(d.title, 60) END,
    'body', coalesce(r->>'next', r->>'cause')) || r)
  FROM (SELECT lab_report_notice(d.report) AS r) q WHERE d.status IN ('done', 'failed');
$$;

CREATE OR REPLACE FUNCTION lab_overview(tok text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE out jsonb;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM kuma_sweep();
  PERFORM lab_fix_sweep();
  SELECT jsonb_build_object(
    'generated', now(),
    'monitoring_pause', lab_health_monitoring_pause_state(),
    'agents', (SELECT jsonb_agg(jsonb_build_object(
        'slug', g.slug, 'name', g.name, 'kind', g.kind, 'description', g.description, 'color', g.color, 'icon', g.icon,
        'workflow_id', g.workflow_id, 'last_sync', g.last_sync,
        'meta', lab_agent_duty_meta(g.slug,g.meta),
        'runs_24h', (SELECT count(*) FROM lab_activity a WHERE a.slug = g.slug AND a.started_at > now() - interval '24 hours'),
        'runs_7d', (SELECT count(*) FROM lab_activity a WHERE a.slug = g.slug AND a.started_at > now() - interval '7 days'),
        'errors_7d', (SELECT count(*) FROM lab_activity a WHERE a.slug = g.slug AND a.status IN ('error', 'crashed') AND a.started_at > now() - interval '7 days'),
        'tools_7d', (SELECT coalesce(sum(tool_count), 0) FROM lab_activity a WHERE a.slug = g.slug AND a.started_at > now() - interval '7 days'),
        'fallback_7d', (SELECT count(*) FROM lab_activity a WHERE a.slug = g.slug AND a.fallback AND a.started_at > now() - interval '7 days'),
        'last_run', (SELECT max(started_at) FROM lab_activity a WHERE a.slug = g.slug),
        'headline', CASE g.kind
          WHEN 'wazuh' THEN (SELECT jsonb_build_object(
              'Alert groups', count(*), 'Needs action', count(*) FILTER (WHERE status IN ('needs_action', 'error') AND snoozed_until IS NULL AND recheck_requested_at IS NULL),
              'Not an issue', count(*) FILTER (WHERE status = 'false_positive'),
              'Alerts 24h', (SELECT count(*) FROM wazuh_alert_event WHERE received_at > now() - interval '24 hours')) FROM wazuh_alert_group)
          WHEN 'kuma' THEN (SELECT jsonb_build_object(
              'Alerts', count(*), 'Agent runs', count(*) FILTER (WHERE outcome IN ('agent_report', 'agent_error', 'no_outcome')),
              'Verified fixed', count(*) FILTER (WHERE outcome = 'agent_report' AND verified = 'up'),
              'Down now', (SELECT count(*) FROM (SELECT DISTINCT ON (monitor) kuma_up_event(alert_status, outcome, verified) AS up FROM kuma_agent_run
                            WHERE alert_status IN (0, 1) ORDER BY monitor, received_at DESC) l WHERE NOT up)) FROM kuma_agent_run)
          ELSE (SELECT jsonb_build_object('Requests', count(*) FILTER (WHERE agent_ran OR status IN ('error', 'crashed')), 'Tool calls', coalesce(sum(tool_count), 0),
              'SSH commands', coalesce(sum((SELECT count(*) FROM jsonb_array_elements(tools) t WHERE t->>'tool' ILIKE '%ssh%')), 0),
              -- History's "open" filter: failures nobody has acknowledged (acknowledged ones stay in History as failed)
              'Open failures', count(*) FILTER (WHERE status IN ('error', 'crashed') AND ack_at IS NULL)) FROM lab_activity a WHERE a.slug = g.slug)
          END
      ) ORDER BY g.sort) FROM lab_agent g WHERE g.enabled),
    'outcomes_7d', (SELECT coalesce(jsonb_object_agg(outcome, n), '{}') FROM (
      SELECT lab_run_outcome(a) AS outcome, count(*) AS n FROM lab_activity a
      WHERE a.started_at > now() - interval '7 days' GROUP BY 1
    ) counts),
    'routine_status_hour', (SELECT count(*) FROM lab_activity
      WHERE slug = 'status' AND status = 'success' AND NOT agent_ran
        AND started_at > now() - interval '1 hour' AND trim(output) = 'No wording needed.'),
    'recent_decisions', (SELECT coalesce(jsonb_agg(jsonb_build_object(
        'id', exec_id::text, 'slug', 'dispatcher', 'at', started_at, 'title', trigger,
        'outcome', outcome, 'summary', lab_left(summary, 240)) ORDER BY started_at DESC), '[]')
      FROM (
        SELECT DISTINCT ON (outcome) exec_id, started_at, trigger, outcome, summary FROM (
          SELECT a.exec_id, a.started_at, a.trigger, lab_run_outcome(a) AS outcome,
            lab_dispatch_summary(d.report) AS summary
          FROM (SELECT * FROM lab_activity WHERE slug = 'dispatcher' AND status = 'success'
            AND started_at > now() - interval '7 days' ORDER BY started_at DESC LIMIT 100) a
          JOIN lab_dispatch d ON d.exec_id = a.exec_id
          WHERE a.tool_count > 0 AND lab_replay_ok('dispatcher', a.exec_id::text)
        ) candidates
        WHERE outcome IN ('verified', 'recovered', 'reported') AND nullif(trim(summary), '') IS NOT NULL
        ORDER BY outcome, started_at DESC, exec_id DESC
      ) selected),
    'attention', (SELECT coalesce(jsonb_agg(CASE WHEN x->>'bundle' IS NULL THEN x || jsonb_build_object('notice', lab_attention_notice(x)) ELSE x END ORDER BY o), '[]')
      FROM jsonb_array_elements(lab_attention()) WITH ORDINALITY a(x, o)),
    -- lets a phone turn "down" into "recovered" for an incident it announced
    'health_closed', (SELECT coalesce(jsonb_agg(jsonb_build_object('ref', i.id::text, 'resolution', i.resolution, 'at', i.resolved_at,
        'minutes', greatest(1, round(extract(epoch FROM i.resolved_at - i.opened_at) / 60)), 'notice', lab_health_notice(i)) ORDER BY i.resolved_at DESC), '[]')
      FROM (SELECT * FROM lab_health_incident WHERE resolved_at > now() - interval '2 hours' AND suppressed_by IS NULL ORDER BY resolved_at DESC LIMIT 30) i),
    'pending', kuma_pending_plans(),
    'approval_timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'),
    'late_plans', kuma_late_plans(),
    'auto_actions', kuma_auto_actions(),
    -- the phone's watchdog alerts when this stops moving (health worker or its feed stopped)
    'health_last_check', (SELECT max(checked_at) FROM lab_health_state),
    'critical_recovery', (SELECT jsonb_build_object(
      'open', count(*) FILTER (WHERE i.resolved_at IS NULL),
      'recovered', count(*) FILTER (WHERE i.resolution = 'recovered' AND i.resolved_at >= now() - interval '7 days'),
      'without_approval', count(*) FILTER (WHERE i.resolution = 'recovered'
        AND i.resolved_at >= now() - interval '7 days' AND NOT EXISTS (
          SELECT 1 FROM lab_dispatch d JOIN kuma_command k ON k.exec_id = d.exec_id AND k.agent = 'dispatcher'
          WHERE d.source_slug = 'health' AND d.ref = i.id::text AND k.status = 'approved' AND k.decided_at <= i.resolved_at)),
      'median_minutes', round((percentile_cont(0.5) WITHIN GROUP (
        ORDER BY extract(epoch FROM (i.resolved_at - i.opened_at)) / 60
      ) FILTER (WHERE i.resolution = 'recovered' AND i.resolved_at >= now() - interval '7 days'))::numeric, 1)
    ) FROM lab_health_incident i JOIN lab_health_check c ON c.id = i.check_id
      WHERE (c.spec->'critical' = 'true'::jsonb OR i.escalated_at IS NOT NULL) AND i.suppressed_by IS NULL),
    'daily', (WITH days AS (
        SELECT (now() AT TIME ZONE 'UTC')::date AS today
      ), by_day AS (
        SELECT (started_at AT TIME ZONE 'UTC')::date AS day, slug, count(*) AS n
        FROM lab_activity CROSS JOIN days
        WHERE started_at >= ((today - 29)::timestamp AT TIME ZONE 'UTC')
          AND started_at < ((today + 1)::timestamp AT TIME ZONE 'UTC')
          AND (agent_ran OR slug = 'kuma')
        GROUP BY 1, 2
      ), buckets AS (
        SELECT day, jsonb_object_agg(slug, n) AS agents FROM by_day GROUP BY day
      )
      SELECT jsonb_agg(jsonb_build_object('day', (today - 29 + offset_days)::text,
        'agents', coalesce(b.agents, '{}')) ORDER BY offset_days)
      FROM days CROSS JOIN generate_series(0, 29) AS day_series(offset_days)
      LEFT JOIN buckets b ON b.day = today - 29 + offset_days),
    'status', (SELECT coalesce(jsonb_object_agg(status, n), '{}') FROM (SELECT status, count(*) n FROM lab_activity
               WHERE started_at > now() - interval '30 days' GROUP BY 1) q),
    'tools', (SELECT coalesce(jsonb_agg(jsonb_build_object('tool', tool, 'n', n) ORDER BY n DESC), '[]') FROM (
        SELECT t->>'tool' tool, count(*) n FROM lab_activity a, jsonb_array_elements(a.tools) t
        WHERE a.started_at > now() - interval '30 days' GROUP BY 1 ORDER BY 2 DESC LIMIT 12) q),
    'tokens', (SELECT jsonb_build_object('in', coalesce(sum(tokens_in), 0), 'out', coalesce(sum(tokens_out), 0),
        'model_secs', round(coalesce(sum(model_ms), 0) / 1000.0), 'calls', coalesce(sum(llm_calls), 0))
        FROM lab_activity WHERE started_at > now() - interval '30 days'),
    'acknowledged_health', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', i.id, 'title', lab_health_alert_title(i))
      ORDER BY i.updated_at DESC), '[]') FROM lab_health_incident i WHERE i.ack_at IS NOT NULL
      AND i.resolved_at IS NULL AND i.suppressed_by IS NULL),
    'fix_queue', lab_fix_queue(),
    'dispatches', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'slug', d.source_slug, 'ref', d.ref,
        'title', CASE WHEN i.id IS NOT NULL THEN lab_health_alert_title(i)
                      WHEN k.alert_status = 0 THEN lab_kuma_alert_title(k) ELSE d.title END, 'status', d.status,
        'exec_id', d.exec_id, 'summary', lab_dispatch_summary(d.report), 'notice', lab_dispatch_notice(d, i),
        'fix_status', d.report->>'fix_status', 'at', d.created_at,
        'started_at', d.started_at, 'investigation_started_at', d.investigation_started_at,
        'evidence_ready_at', d.evidence_ready_at, 'decision_at', d.decision_at,
        'health_state', CASE WHEN i.id IS NOT NULL THEN CASE WHEN i.resolved_at IS NULL THEN 'open'
                             ELSE coalesce(i.resolution, 'closed') END END,
        'replay', d.exec_id IS NOT NULL AND (d.status = 'running' OR lab_replay_ok('dispatcher', d.exec_id::text)),
        -- no "dispatch finished" notification when the plan waits in Approvals (plan_saved) or a late-plan
        -- follow-up found the problem gone, or when an automatic investigation ended with its outage already over
        'plan_decided', coalesce((d.report->>'plan_decided')::boolean, false) OR coalesce((d.report->>'plan_saved')::boolean, false)
          OR (d.instructions LIKE 'Auto: late plan follow-up.%' AND d.report->>'fix_status' = 'not_needed')
          OR (d.instructions LIKE 'Auto:%' AND i.resolved_at IS NOT NULL)) ORDER BY d.id DESC), '[]')
        FROM (SELECT * FROM lab_dispatch ORDER BY id DESC LIMIT 10) d
        LEFT JOIN lab_health_incident i ON d.source_slug = 'health' AND d.ref = i.id::text
        LEFT JOIN kuma_agent_run k ON d.source_slug = 'kuma' AND d.ref = k.exec_id::text),
    'tools_by_agent', (SELECT coalesce(jsonb_object_agg(slug, n), '{}') FROM (
        SELECT slug, sum(tool_count) n FROM lab_activity WHERE started_at > now() - interval '30 days' GROUP BY 1) q),
    -- model use per agent (Agents page "Model use"), and the 10 heaviest runs of the last 7 days
    'model_use', (SELECT coalesce(jsonb_agg(jsonb_build_object('slug', slug, 'runs', runs, 'tokens_in', tin, 'tokens_out', tout,
        'model_secs', secs, 'tokens_7d', t7) ORDER BY tin + tout DESC), '[]') FROM (
        SELECT slug, count(*) FILTER (WHERE llm_calls > 0) runs, sum(tokens_in) tin, sum(tokens_out) tout,
               round(sum(model_ms) / 1000.0) secs, sum(tokens_in + tokens_out) FILTER (WHERE started_at > now() - interval '7 days') t7
          FROM lab_activity WHERE started_at > now() - interval '30 days' GROUP BY 1 HAVING sum(tokens_in + tokens_out) > 0) q),
    'top_runs', (SELECT coalesce(jsonb_agg(jsonb_build_object('slug', slug, 'id', exec_id, 'at', started_at, 'tokens', tokens_in + tokens_out,
        'llm_calls', llm_calls, 'tool_count', tool_count, 'secs', extract(epoch FROM stopped_at - started_at)::int,
        'trigger', lab_left(coalesce(trigger, ''), 120), 'status', status, 'replay', path IS NOT NULL) ORDER BY tokens_in + tokens_out DESC), '[]')
        FROM (SELECT * FROM lab_activity WHERE started_at > now() - interval '7 days' AND tokens_in + tokens_out > 0
              ORDER BY tokens_in + tokens_out DESC LIMIT 10) q),
    'recent', (SELECT coalesce(jsonb_agg(lab_run_row(a) ORDER BY a.started_at DESC), '[]') FROM (
        SELECT * FROM lab_activity WHERE runtime = 'native' OR agent_ran OR status IN ('error', 'crashed', 'canceled') OR slug = 'kuma'
        ORDER BY started_at DESC LIMIT 60) a)
  ) INTO out;
  RETURN out;
END $$;

-- Shared header data, kept read-only for page loads and polling.
CREATE OR REPLACE FUNCTION lab_header() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'monitoring_pause', lab_health_monitoring_pause_state(),
    'agents', (SELECT coalesce(jsonb_agg(jsonb_build_object(
        'slug', g.slug, 'name', g.name, 'color', g.color, 'icon', g.icon,
        'workflow_id', g.workflow_id, 'meta', jsonb_build_object('running',lab_agent_duty_meta(g.slug,g.meta)->'running')
      ) ORDER BY g.sort), '[]') FROM lab_agent g WHERE g.enabled),
    'attention_by_slug', (SELECT coalesce(jsonb_object_agg(slug, n), '{}') FROM (
      SELECT coalesce(item->>'slug', 'null') AS slug, count(*) AS n
      FROM jsonb_array_elements(lab_attention()) item
      WHERE item->>'kind' IS DISTINCT FROM 'wazuh_bundle' GROUP BY 1
    ) counts),
    'pending', (SELECT coalesce(jsonb_agg(jsonb_build_object(
        'agent', c.agent, 'requested_at', c.requested_at, 'command', c.command
      ) ORDER BY c.id), '[]') FROM kuma_command c WHERE c.status = 'pending'),
    'fix_queue', lab_fix_queue(),
    'dispatches', (SELECT coalesce(jsonb_agg(jsonb_build_object(
        'title', CASE WHEN i.id IS NOT NULL THEN lab_health_alert_title(i)
                      WHEN k.alert_status = 0 THEN lab_kuma_alert_title(k) ELSE d.title END,
        'status', d.status, 'exec_id', d.exec_id, 'at', d.created_at,
        'id', d.id, 'source', d.source_slug, 'ref', d.ref, 'fix_status', d.report->>'fix_status',
        'summary', lab_left(lab_dispatch_summary(d.report), 240)
      ) ORDER BY d.id DESC), '[]')
      FROM (SELECT * FROM lab_dispatch ORDER BY id DESC LIMIT 10) d
      LEFT JOIN lab_health_incident i ON d.source_slug = 'health' AND d.ref = i.id::text
      LEFT JOIN kuma_agent_run k ON d.source_slug = 'kuma' AND d.ref = k.exec_id::text)
  );
$$;

-- Generic agent page (any slug); kuma also gets kuma_stats via its own call
CREATE OR REPLACE FUNCTION lab_agent_view(tok text, s text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE out jsonb;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  SELECT jsonb_build_object(
    'generated', now(),
    'agent', (SELECT to_jsonb(g) - 'last_exec_id' || jsonb_build_object('meta',lab_agent_duty_meta(s,g.meta))
      FROM lab_agent g WHERE g.slug = s),
    'kpi', (SELECT jsonb_build_object('runs', count(*) FILTER (WHERE runtime = 'native' OR agent_ran OR status IN ('error', 'crashed') OR s = 'kuma'), 'runs_24h', count(*) FILTER (WHERE (runtime = 'native' OR agent_ran OR status IN ('error', 'crashed') OR s = 'kuma') AND started_at > now() - interval '24 hours'),
        'tool_calls', coalesce(sum(tool_count), 0), 'tool_errors', coalesce(sum(tool_errors), 0),
        'failed', count(*) FILTER (WHERE status IN ('error', 'crashed')), 'failed_open', count(*) FILTER (WHERE status IN ('error', 'crashed') AND ack_at IS NULL),
        'tokens_in', coalesce(sum(tokens_in), 0), 'tokens_out', coalesce(sum(tokens_out), 0), 'model_secs', round(coalesce(sum(model_ms), 0) / 1000.0),
        'fallback', count(*) FILTER (WHERE fallback), 'median_secs', (percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM stopped_at - started_at)) FILTER (WHERE agent_ran))::int,
        'first', min(started_at)) FROM lab_activity WHERE slug = s),
    'daily', (SELECT coalesce(jsonb_agg(x ORDER BY x->>'day'), '[]') FROM (
        SELECT jsonb_build_object('day', d::date::text,
          'ok', (SELECT count(*) FROM lab_activity WHERE slug = s AND (runtime = 'native' OR agent_ran) AND status = 'success' AND (started_at AT TIME ZONE 'UTC')::date = d::date),
          'failed', (SELECT count(*) FROM lab_activity WHERE slug = s AND status IN ('error', 'crashed') AND (started_at AT TIME ZONE 'UTC')::date = d::date),
          'tools', (SELECT coalesce(sum(tool_count), 0) FROM lab_activity WHERE slug = s AND (started_at AT TIME ZONE 'UTC')::date = d::date)) x
        FROM generate_series((now() AT TIME ZONE 'UTC')::date - 29, (now() AT TIME ZONE 'UTC')::date, interval '1 day') d) q),
    'tools', (SELECT coalesce(jsonb_agg(jsonb_build_object('tool', tool, 'n', n, 'err', e) ORDER BY n DESC), '[]') FROM (
        SELECT t->>'tool' tool, count(*) n, count(*) FILTER (WHERE t->>'ok' = 'false') e FROM lab_activity a, jsonb_array_elements(a.tools) t
        WHERE a.slug = s GROUP BY 1) q),
    'hosts', (SELECT coalesce(jsonb_agg(jsonb_build_object('host', h, 'n', n) ORDER BY n DESC), '[]') FROM (
        SELECT coalesce(nullif(lab_tool_args(t->'input')->>'host', ''), '(default)') h, count(*) n FROM lab_activity a, jsonb_array_elements(a.tools) t
        WHERE a.slug = s AND lab_tool_args(t->'input') ? 'command' GROUP BY 1 ORDER BY 2 DESC LIMIT 10) q),
    'runs', (SELECT coalesce(jsonb_agg(lab_run_row(a) ORDER BY a.started_at DESC), '[]') FROM (
        SELECT * FROM lab_activity WHERE slug = s AND (runtime = 'native' OR agent_ran OR status IN ('error', 'crashed', 'canceled') OR s = 'kuma')
        ORDER BY started_at DESC LIMIT 300) a)
  ) INTO out;
  RETURN out;
END $$;

-- Close an Overseer (INC-O-<n>) or stand-alone Dispatcher (INC-D-<n>) case by hand.
-- Their status comes from the agent's fix_status (lab_case_status, sql/incidents.sql) and the incident view selects
-- NULL for snoozed_until on both sources, so a case the agent handed back as needs_human has no exit at all: it stays
-- needs_action forever. This records the operator's verdict beside the agent report instead of replacing it, and the
-- incident view then shows the case as resolved.
CREATE OR REPLACE FUNCTION lab_case_close(p_ticket text, p_verdict text, p_note text, p_who text DEFAULT 'operator')
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE m text[]; k text; cid bigint; n int;
        ev jsonb := jsonb_build_object('at', now(), 'by', p_who, 'verdict', p_verdict,
                                       'note', left(coalesce(p_note, ''), 2000));
BEGIN
  m := regexp_match(btrim(upper(coalesce(p_ticket, ''))), '^INC-([OD])-([0-9]{1,18})$');
  IF m IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'ticket must look like INC-O-123 or INC-D-123'); END IF;
  IF p_verdict NOT IN ('fixed', 'not_needed', 'resolved') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'verdict is fixed, not_needed or resolved');
  END IF;
  IF length(btrim(coalesce(p_note, ''))) < 20 THEN
    RETURN jsonb_build_object('ok', false, 'error', 'note required: say what you checked and what you saw');
  END IF;
  k := m[1]; cid := m[2]::bigint;
  IF k = 'O' THEN
    UPDATE lab_overseer SET status = 'done', finished_at = coalesce(finished_at, now()),
           report = coalesce(report, '{}') || jsonb_build_object('fix_status', p_verdict, 'operator_close', ev)
     WHERE id = cid AND status <> 'running';
  ELSE
    UPDATE lab_dispatch SET status = 'done', finished_at = coalesce(finished_at, now()),
           report = coalesce(report, '{}') || jsonb_build_object('fix_status', p_verdict, 'operator_close', ev)
     WHERE id = cid AND status <> 'running';
  END IF;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n = 0 THEN RETURN jsonb_build_object('ok', false, 'error', 'no such case, or it is still running'); END IF;
  IF k = 'O' THEN
    UPDATE kuma_command SET status = 'denied', decided_at = now(), note = 'Case closed by operator'
    WHERE agent = 'overseer' AND class = 'cmdb_change' AND status = 'pending'
      AND id = (SELECT native_approval_id FROM lab_overseer WHERE id = cid);
  END IF;
  RETURN jsonb_build_object('ok', true, 'ticket', 'INC-' || k || '-' || cid);
END $$;

CREATE OR REPLACE FUNCTION lab_action(tok text, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE act text := a->>'action'; s text := a->>'slug'; e bigint := CASE WHEN a->>'id' ~ '^[0-9]{1,18}$' THEN (a->>'id')::bigint END; n int; r lab_activity;   -- health_* ids are text (<entity>#<name>)
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('ok', false, 'error', 'unauthorized'); END IF;
  IF left(act, 5) = 'cmdb_' THEN RETURN lab_cmdb_operation(a);
  ELSIF left(act, 7) = 'health_' THEN RETURN lab_health_action(a);   -- sql/health.sql
  ELSIF left(act, 6) = 'patch_' THEN RETURN lab_patch_action(a);     -- sql/patching.sql
  ELSIF left(act, 5) = 'wiki_' THEN RETURN lab_wiki_action(a);       -- sql/wiki.sql
  ELSIF act = 'case_close' THEN
    RETURN lab_case_close(a->>'ticket', coalesce(a->>'verdict', 'resolved'), a->>'note',
                          coalesce(a->>'who', a->>'by', 'operator'));
  ELSIF act = 'host_protection' THEN RETURN lab_host_protection_list();     -- sql/repair_native.sql
  ELSIF act = 'host_protection_set' THEN RETURN lab_host_protection_set(a);
  ELSIF act = 'history' THEN
    RETURN lab_history(a);
  ELSIF act = 'native_overseer_enqueue' THEN
    RETURN lab_overseer_report(tok, a->'event', NULL);
  ELSIF act = 'native_dispatch_claim' THEN
    RETURN lab_fix_next_owned('native', a->>'recurring_claim_hash');
  ELSIF act = 'native_dispatch_watchdog' THEN
    RETURN jsonb_build_object('expired', lab_dispatch_watchdog());
  ELSIF act = 'native_node_observe' THEN   -- Proxmox node boots and stopped guests from the resource probes (sql/health.sql)
    RETURN lab_health_node_observe(a);
  ELSIF act = 'native_wazuh_ingest' THEN
    RETURN wazuh_native_ingest(a->'alert', a->>'token');
  ELSIF act IN ('native_matrix_ingest','native_matrix_claim','native_matrix_stage','native_matrix_propose',
                'native_matrix_write','native_matrix_retry','native_matrix_finish','native_matrix_fail')
        OR (act = 'native_cancel' AND s = 'matrix') THEN
    RETURN lab_matrix_native_action(act, e, a);
  ELSIF act = 'native_wazuh_claim' THEN
    RETURN wazuh_native_claim(coalesce(a->>'batch' = 'true', false));
  ELSIF act IN ('native_wazuh_digest_claim','native_wazuh_digest_finish','native_wazuh_digest_retry') THEN
    RETURN wazuh_native_digest_action(act,a);
  ELSIF act = 'native_wazuh_check_claim' THEN
    RETURN wazuh_native_check_claim();
  ELSIF act = 'native_wazuh_restart_recover' THEN
    RETURN wazuh_native_restart_recover();
  ELSIF act = 'native_wazuh_mitigation_claim' THEN
    RETURN wazuh_mitigation_research_claim();
  ELSIF act = 'native_wazuh_vendor_sweep_claim' THEN
    RETURN wazuh_vendor_sweep_claim(coalesce(a->>'force' = 'true', false));
  ELSIF act = 'native_wazuh_vendor_sweep_store' THEN
    RETURN wazuh_vendor_sweep_store(a);
  ELSIF act = 'native_wazuh_kernel_sweep_claim' THEN
    RETURN wazuh_kernel_sweep_claim(coalesce((a->>'force')::boolean, false));
  ELSIF act IN ('native_wazuh_check', 'native_wazuh_step', 'native_wazuh_heartbeat', 'native_wazuh_propose',
                'native_wazuh_finish', 'native_cancel')
        AND e IS NOT NULL AND coalesce(s, 'wazuh') = 'wazuh'
        AND EXISTS (SELECT FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e AND status = 'running'
                     AND trigger = 'Wazuh kernel mitigation sweep') THEN
    RETURN wazuh_kernel_sweep_action(act, e, a);
  ELSIF act IN ('native_wazuh_cve_intel_get', 'native_wazuh_cve_intel_save') THEN
    RETURN wazuh_native_cve_intel_action(act, a);
  ELSIF act IN ('native_wazuh_check', 'native_wazuh_step', 'native_wazuh_heartbeat', 'native_wazuh_propose', 'native_wazuh_finish')
        AND e IS NOT NULL
        AND EXISTS (SELECT FROM wazuh_mitigation_research WHERE exec_id = e::text AND state = 'running') THEN
    RETURN wazuh_mitigation_research_action(act, e, a);
  ELSIF act = 'native_cancel' AND s = 'wazuh' AND e IS NOT NULL
        AND EXISTS (SELECT FROM wazuh_mitigation_research WHERE exec_id = e::text AND state = 'running') THEN
    RETURN wazuh_mitigation_research_action('native_cancel', e, a);
  ELSIF act IN ('native_wazuh_check', 'native_wazuh_heartbeat', 'native_wazuh_cve_context', 'native_wazuh_cve_save', 'native_wazuh_step',
                'native_wazuh_propose', 'native_wazuh_finish', 'native_wazuh_answer') OR (act = 'native_cancel' AND s = 'wazuh') THEN
    IF e IS NULL THEN RETURN '{"ok":false,"error":"Invalid Wazuh run"}'::jsonb; END IF;
    IF EXISTS (SELECT FROM wazuh_native_check WHERE exec_id = e) THEN RETURN wazuh_native_check_action(act, e, a); END IF;
    RETURN wazuh_native_action(act, e, a);
  ELSIF act = 'native_dispatch_pending' THEN
    RETURN coalesce((
      SELECT jsonb_build_object('id', d.exec_id::text)
      FROM lab_dispatch d JOIN lab_activity active_run ON active_run.slug = 'dispatcher' AND active_run.exec_id = d.exec_id
      WHERE d.status = 'running' AND active_run.status = 'running' AND active_run.runtime = 'native'
        AND d.report ? 'repair_request' AND coalesce(d.started_at, d.created_at) > now() - interval '90 minutes'
      ORDER BY EXISTS (SELECT FROM kuma_command c WHERE c.exec_id = d.exec_id AND c.class = 'repair_native'
        AND c.status IN ('pending', 'approved', 'running')), d.started_at, d.id LIMIT 1
    ), '{}');
  ELSIF act IN ('native_dispatch_check', 'native_dispatch_step', 'native_dispatch_context', 'native_dispatch_finish',
                'native_dispatch_propose', 'native_dispatch_reconcile')
      OR (act = 'native_cancel' AND s = 'dispatcher') THEN
    RETURN lab_dispatch_native_action(act, e, a);
  ELSIF act = 'native_cancel' AND s = 'scout' THEN
    RETURN lab_scout_native_cancel(e);
  ELSIF act = 'native_scout_shadow_plan' THEN
    IF lab_scout_runtime() IS DISTINCT FROM 'n8n' THEN
      RETURN '{"error":"Scout shadow requires legacy ownership"}'::jsonb;
    END IF;
    RETURN jsonb_build_object('networks', (SELECT string_agg(host(scope.network) || '/' || masklen(scope.network), ' ')
      FROM unnest(lab_scout_nets()) AS scope(network)));
  ELSIF act = 'native_scout_claim' THEN
    PERFORM pg_advisory_xact_lock(hashtext('lab-scout'));
    IF lab_scout_runtime() = 'n8n' THEN
      RETURN '{"runtime":"n8n","start":false}'::jsonb;
    ELSIF a->'ready' IS DISTINCT FROM 'true'::jsonb THEN
      RETURN '{"runtime":"native","start":false,"error":"Native Scout worker is unavailable"}'::jsonb;
    END IF;
    RETURN lab_scout_native_start(tok, a->'manual' IS NOT DISTINCT FROM 'true'::jsonb) || '{"runtime":"native"}'::jsonb;
  ELSIF act = 'native_scout_record' THEN
    RETURN lab_scout_native_record(tok, e, a->'obs', a->>'failure');
  ELSIF act = 'native_scout_active' THEN
    RETURN jsonb_build_object('ok', EXISTS (SELECT FROM lab_scout_run
      WHERE exec_id = e AND runtime = 'native' AND status = 'running'));
  ELSIF act = 'native_scout_polish' THEN
    RETURN lab_scout_native_polish(tok, e, a->'ops', a->>'summary', a->>'failure');
  ELSIF act IN ('native_wiki_shadow_begin', 'native_wiki_shadow_finish', 'native_wiki_shadow_report') THEN
    RETURN lab_wiki_shadow_action(act, a);
  ELSIF act IN ('native_wiki_claim', 'native_wiki_begin_page', 'native_wiki_check', 'native_wiki_apply', 'native_wiki_finish')
    OR (act = 'native_cancel' AND s = 'wiki') THEN
    RETURN lab_wiki_native_action(act, a);
  ELSIF act = 'native_assistant_wiki_apply' THEN
    RETURN lab_assistant_wiki_apply(a);
  ELSIF act = 'native_assistant_approval' THEN
    RETURN lab_assistant_approval(a);
  ELSIF act = 'native_assistant_repair' THEN
    RETURN lab_assistant_native_repair(a);
  ELSIF left(act, 17) = 'native_assistant_' OR (act = 'native_cancel' AND s = 'assistant') THEN
    RETURN lab_assistant_native_action(act, a);
  ELSIF act = 'native_repair_shadow_request' THEN
    RETURN kuma_repair_shadow_request(a);
  ELSIF act = 'native_repair_shadow_cancel' THEN
    IF e IS NULL OR e NOT BETWEEN 1 AND 999999999 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Invalid repair dry run ID');
    END IF;
    RETURN kuma_repair_shadow_decide(e::int, 'cancel', 'Dry run canceled by operator');
  ELSIF act IN ('native_repair_submit', 'native_repair_authorize', 'native_repair_claim',
                'native_repair_finish', 'native_repair_status', 'native_repair_cancel', 'native_repair_close',
                'native_repair_verify_claim', 'native_repair_verify') THEN
    RETURN kuma_repair_native_action(a);
  ELSIF act = 'native_repair_settle' THEN   -- close repairs the hub no longer reports on (sql/repair_native.sql)
    RETURN jsonb_build_object('ok', true, 'settled', kuma_native_repair_settle());
  ELSIF act IN ('native_recurring_authorize', 'native_recurring_skip') THEN
    RETURN lab_recurring_action(a);
  ELSIF act = 'recurring_repair_set' THEN
    RETURN lab_recurring_set(e, a);
  ELSIF act = 'recurring_repair_rules' THEN
    RETURN lab_recurring_rules();
  ELSIF left(act, 7) = 'native_' THEN
    RETURN lab_native_action(act, s, e, a);
  ELSIF act = 'run' THEN
    SELECT * INTO r FROM lab_activity WHERE slug = s AND exec_id = e;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'not found'); END IF;
    RETURN jsonb_build_object('ok', true, 'live', r.status = 'running', 'run', lab_run_row(r) || jsonb_build_object('trigger', r.trigger, 'output', r.output,
      'tools', r.tools, 'error', r.error, 'stopped', r.stopped_at, 'path', r.path, 'models', r.models, 'trace', r.native_trace,
      'recurring_repair', CASE WHEN s = 'dispatcher' THEN lab_recurring_option(e) END,
      'automatic_repair', CASE WHEN s = 'dispatcher' THEN (
        SELECT jsonb_build_object('command_id', c.id, 'host', c.host, 'template', c.service,
          'status', CASE WHEN c.status = 'running' THEN 'indeterminate' ELSE c.status END)
        FROM lab_dispatch d JOIN kuma_command c ON c.id::text = d.context->>'recurring_repair'
        WHERE d.exec_id = e ORDER BY d.id DESC LIMIT 1
      ) END,
      -- Replay labels hosts by their CMDB name
      'hosts', (SELECT jsonb_object_agg(x.h, ent.details->>'name') FROM (
          SELECT DISTINCT h FROM (SELECT t->'input'->>'host' FROM jsonb_array_elements(r.tools) t
                                  UNION SELECT p->'in'->>'host' FROM jsonb_array_elements(coalesce(r.path, '[]')) p) y(h)
          WHERE h IS NOT NULL) x
        JOIN lab_cmdb_entity ent ON ent.entity = 'server:' || x.h WHERE ent.details->>'name' <> '')),
      'graph', CASE WHEN r.runtime = 'native' THEN coalesce(r.native_graph, lab_native_graph(s))
                    ELSE (SELECT meta->'graph' FROM lab_agent WHERE slug = s) END,
      'workflow_id', (SELECT workflow_id FROM lab_agent WHERE slug = s));
  ELSIF act = 'dispatch' THEN
    RETURN lab_dispatch_create(s, a->>'ref', a->>'instructions');
  ELSIF act = 'dispatch_answer' THEN
    RETURN lab_dispatch_answer(e::int, a->>'answer', a->>'by');
  ELSIF act = 'dispatch_monitoring_apply' THEN
    RETURN lab_dispatch_apply_monitoring(e::int, a->>'check_id', a->>'expected_change', a->>'by');
  ELSIF act = 'ack' THEN
    UPDATE lab_activity SET ack_at = now() WHERE slug = s AND exec_id = e AND ack_at IS NULL; GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'unack' THEN
    UPDATE lab_activity SET ack_at = NULL WHERE slug = s AND exec_id = e; GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'scout_decide' THEN RETURN lab_scout_decide(a);        -- sql/scout.sql
  ELSIF act = 'scout_restore' THEN RETURN lab_scout_restore(a);
  ELSIF act = 'settings_set' THEN RETURN lab_settings_set(a);
  ELSIF act IN ('command_review', 'command_allow', 'command_unallow', 'command_seen') THEN RETURN kuma_command_review(a);
  ELSIF act = 'kuma_stats' THEN
    RETURN kuma_stats((SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token'));
  ELSIF act LIKE 'kuma_%' THEN
    RETURN kuma_action((SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token'), a || jsonb_build_object('action', substr(act, 6)));
  ELSE
    RETURN jsonb_build_object('ok', false, 'error', 'unknown action');
  END IF;
  RETURN jsonb_build_object('ok', true, 'changed', n);
END $$;

-- lab_view (the one GET endpoint for the hub) lives in sql/agent_api.sql, applied last.


-- Build the context the Dispatcher gets for one attention item
CREATE OR REPLACE FUNCTION lab_dispatch_create(src text, ref text, instr text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE ctx jsonb; ttl text; k kuma_agent_run; a lab_activity; i int; sf lab_scout_finding; hi lab_health_incident;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  PERFORM lab_fix_sweep();
  IF EXISTS (SELECT 1 FROM lab_dispatch WHERE source_slug = src AND lab_dispatch.ref = lab_dispatch_create.ref AND status IN ('queued', 'running')) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'an agent is already working on this');
  END IF;
  SELECT * INTO a FROM lab_activity WHERE slug = src AND exec_id::text = ref;
  IF src = 'kuma' THEN
    SELECT * INTO k FROM kuma_agent_run WHERE exec_id::text = ref;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'alert not found'); END IF;
    ttl := CASE WHEN k.alert_status = 0 THEN lab_kuma_alert_title(k) ELSE coalesce(k.title, k.monitor) END;
    ctx := jsonb_build_object('source', 'Uptime Kuma troubleshooter (monitors homelab services)',
      'monitor', k.monitor, 'monitor_type', k.monitor_type, 'target', k.target, 'kuma_message', k.alert_msg,
      'alert_time', k.received_at, 'outcome', kuma_outcome_group(k.outcome), 'previous_agent_status', k.agent_status,
      'independent_probe_after_previous_agent', k.verified, 'previous_report', lab_left(k.message, 4000),
      'previous_root_cause', k.root_cause, 'open_next_steps', k.next_steps, 'error', k.error,
      'monitor_is_up_now', kuma_monitor_up(k.monitor),
      'notes_from_robin', (SELECT coalesce(jsonb_agg(body ORDER BY created_at DESC), '[]') FROM kuma_agent_note WHERE monitor = k.monitor),
      'recent_history', (SELECT coalesce(jsonb_agg(jsonb_build_object('at', received_at, 'what', coalesce(title, alert_msg)) ORDER BY received_at DESC), '[]')
                         FROM (SELECT * FROM kuma_agent_run WHERE monitor = k.monitor ORDER BY received_at DESC LIMIT 8) h));
  ELSIF src = 'health' THEN   -- a native health check incident INC-H-<n> (sql/health.sql)
    SELECT * INTO hi FROM lab_health_incident WHERE id::text = ref;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'incident not found'); END IF;
    IF hi.kind = 'storm' AND EXISTS (SELECT 1 FROM lab_dispatch d WHERE d.context->>'repair_storm' = hi.id::text
                                    AND d.status IN ('queued', 'running')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The remaining repairs are already queued.');
    END IF;
    -- Older Inbox clients used this instruction as a batch action. Treat it as a normal parent dispatch.
    IF hi.kind = 'storm' AND btrim(instr) = 'Repair remaining checks.' THEN
      instr := NULL;
    END IF;
    ttl := lab_health_alert_title(hi);
    ctx := jsonb_build_object('source', 'Syndex native health check (health/checks in the agents repo)', 'ticket', 'INC-H-' || hi.id,
      'ci', hi.entity, 'check', (SELECT spec FROM lab_health_check WHERE id = hi.check_id), 'opened_at', hi.opened_at,
      'first_result', hi.first_detail, 'latest_result', hi.last_detail, 'consecutive_failures', hi.fails,
      'resolved_at', hi.resolved_at, 'other_checks_of_this_ci', lab_health_view('health_ci', hi.entity)->'checks',
      'carried_incidents', (SELECT coalesce(jsonb_agg(jsonb_build_object('ci', entity, 'check', check_name, 'detail', last_detail)), '[]')
                            FROM lab_health_incident WHERE suppressed_by = hi.id AND resolved_at IS NULL));
    IF hi.kind = 'storm' THEN   -- correlated host incident: many checks on one host failed together
      ctx := ctx || jsonb_build_object(
        'correlated', CASE hi.check_name
          WHEN 'node event' THEN 'These checks failed on guests of the Proxmox node ' || hi.entity || ' because it rebooted '
            || 'around that time or because their guest is stopped (see latest_result). Treat them as ONE event: confirm the node '
            || 'is up and which guests are running (pct/qm status, uptime), and report only what did not come back. '
            || 'A stopped guest may be stopped on purpose: do not start it, report it for the owner. Do not repair services one by one.'
          WHEN 'lab-wide' THEN 'These failures opened on many hosts at once. Treat them as ONE problem: find the shared cause '
            || '(a Proxmox node reboot, DNS, the router, the jumphost, the Syndex hub or its metrics store, the network) before '
            || 'looking at any single host, and report which groups are still failing.'
          ELSE 'These checks all failed on ' || hi.entity || ' within a short window. Treat them as ONE problem: '
          || 'find the single common cause on that host (Docker daemon or its logs, a shared mount or compose root, '
          || 'an update/auto-update tool, GPU driver/runtime, disk, a reboot) before looking at any one service, '
          || 'and propose one plan that fixes the cause if it is still active. Account for all still-failing checks in this run, group them by verified cause, and report any independent work separately.' END,
        'signature', lab_health_storm_signature(hi.id));
    END IF;
    IF hi.kind = 'inventory' THEN   -- fleet-wide sweep: the CI is only where the sweep runs, the problems are elsewhere
      ctx := ctx || jsonb_build_object(
        'fleet_wide', 'This check covers every host the discovery sweep reaches; ' || hi.entity
          || ' is only where the sweep runs. Investigate each item on the host it names, not on ' || hi.entity || '.',
        'failing_items', (SELECT coalesce(jsonb_agg(jsonb_build_object('host', p.host, 'host_name', p.host_name, 'kind', p.kind,
                                 'name', p.name, 'state', p.state, 'observed_at', p.observed_at) ORDER BY p.host, p.name), '[]')
                            FROM lab_inventory_problems() p WHERE NOT p.excepted AND NOT p.stale));
    END IF;
  ELSIF src = 'ci' THEN   -- "Send agent" on a degraded/down CMDB item with no open INC-H (lab_health_action 'health_dispatch')
    IF lab_cmdb_node(ref) IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'CMDB item not found'); END IF;
    -- lab_cmdb_health.detail is '<check>: <raw detail>'
    ttl := coalesce(lab_cmdb_node(ref)->>'name', ref) || ' is ' || coalesce((SELECT status FROM lab_cmdb_health WHERE entity = ref), 'unhealthy')
      || coalesce(': ' || (SELECT lab_health_headline(ref, s.detail) FROM lab_health_state s JOIN lab_health_check c ON c.id = s.check_id
                              WHERE c.entity = ref AND s.status <> 'up' ORDER BY s.since LIMIT 1),
                  ': ' || lab_left((SELECT detail FROM lab_cmdb_health WHERE entity = ref), 90), '');
    ctx := jsonb_build_object('source', 'Syndex CMDB health (the owner pressed Send agent on this item)', 'ci', ref,
      'ci_node', lab_cmdb_node(ref), 'health', (SELECT to_jsonb(h) FROM lab_cmdb_health h WHERE h.entity = ref),
      'checks', lab_health_view('health_ci', ref)->'checks',
      'recent_incidents', (SELECT coalesce(jsonb_agg(jsonb_build_object('ticket', 'INC-H-' || id, 'check', check_name, 'opened_at', opened_at,
                             'resolved_at', resolved_at, 'detail', last_detail) ORDER BY opened_at DESC), '[]')
                           FROM (SELECT * FROM lab_health_incident WHERE entity = ref ORDER BY opened_at DESC LIMIT 5) x));
  ELSIF src = 'scout' THEN   -- a Scout "changed" case: look at the device (sql/scout_inventory.sql)
    SELECT * INTO sf FROM lab_scout_finding WHERE id::text = ref;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'finding not found'); END IF;
    ttl := sf.title;
    ctx := jsonb_build_object('source', 'Syndex Scout (network inventory): a known device changed', 'finding', sf.title,
      'detail', sf.detail, 'device', CASE WHEN sf.detail ? 'device_id' THEN lab_scout_devices(sf.detail->>'device_id') END);
  ELSE
    IF a.exec_id IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'run not found'); END IF;
    ttl := CASE WHEN a.error_node IS NOT NULL THEN 'Run failed in ' || a.error_node
                WHEN a.status = 'crashed' THEN 'Run crashed'
                WHEN nullif(btrim(a.error), '') IS NOT NULL THEN 'Run failed' ELSE 'Run stopped without an error' END;
    ctx := jsonb_build_object('source', (SELECT name || ': ' || coalesce(description, '') FROM lab_agent WHERE slug = src),
      'request', a.trigger, 'answer', lab_left(a.output, 3000), 'error', a.error, 'failed_node', a.error_node, 'when', a.started_at);
  END IF;
  IF a.exec_id IS NOT NULL THEN
    ctx := ctx || jsonb_build_object('previous_tool_calls', (SELECT coalesce(jsonb_agg(jsonb_build_object('tool', t->>'tool', 'input', t->'input',
      'output', lab_left(t->>'output', 600))), '[]') FROM (SELECT t FROM jsonb_array_elements(a.tools) t LIMIT 20) q));
  END IF;
  INSERT INTO lab_dispatch (source_slug, ref, title, context, instructions)
  VALUES (src, ref, ttl, ctx, nullif(lab_left(trim(coalesce(instr, '')), 2000), '')) RETURNING id INTO i;
  -- one fix agent at a time: wait behind a running Dispatcher / Wazuh fix and anything queued earlier
  IF lab_dispatch_runtime() = 'native' OR lab_fix_busy() OR jsonb_array_length(lab_fix_queue()) > 1 THEN
    RETURN jsonb_build_object('ok', true, 'run', 'queued', 'dispatch_id', i,
      'position', (SELECT (q->>'position')::int FROM jsonb_array_elements(lab_fix_queue()) q WHERE q->>'kind' = 'dispatch' AND (q->>'id')::int = i));
  END IF;
  UPDATE lab_dispatch SET status = 'running', started_at = now() WHERE id = i;
  RETURN jsonb_build_object('ok', true, 'run', 'dispatch', 'dispatch_id', i);
END $$;

-- Resolve related evidence from the CI once. Linked route backends are selected from verified relationships.
CREATE OR REPLACE FUNCTION lab_dispatch_linked_wiki(entity_key text) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  WITH targets AS (
    SELECT entity_key AS ci
    UNION
    SELECT r.parent FROM lab_cmdb_relation r
    WHERE r.child = entity_key AND r.kind = 'exposed_by' AND r.state = 'current'
      AND r.confidence = 'verified' AND r.parent LIKE 'service:%'
  )
  SELECT coalesce(jsonb_agg(to_jsonb(page_excerpt)), '[]') FROM (
    SELECT p.slug, p.rev, p.title, lab_left(p.body, 750) AS excerpt
    FROM lab_wiki_page p
    WHERE p.deleted_at IS NULL AND EXISTS (SELECT FROM lab_wiki_link l JOIN targets t ON l.target = 'ci:' || t.ci
      WHERE l.from_slug = p.slug)
    ORDER BY p.updated_at DESC, p.slug LIMIT 3
  ) page_excerpt;
$$;

-- Fetch current, exact-key evidence at the start of investigation. The original trigger context remains in the dispatch row.
CREATE OR REPLACE FUNCTION lab_dispatch_health_evidence(incident_ref text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'incident', i.id, 'ci', i.entity, 'check_id', i.check_id, 'kind', i.kind,
    'resolved_at', i.resolved_at, 'resolution', i.resolution, 'suppressed_by', i.suppressed_by,
    'check', c.spec, 'enabled', c.enabled, 'interval_s', c.interval_s,
    'recent_outages', (SELECT count(*) FROM lab_health_incident j WHERE j.entity = i.entity
      AND j.check_id = i.check_id AND j.opened_at > now() - interval '30 minutes'),
    'current', jsonb_build_object('status', s.status, 'detail', lab_left(s.detail, 700),
      'at', coalesce(s.observed_at, s.checked_at), 'since', s.since, 'fails', s.fails),
    'other_open', (SELECT count(*) FROM lab_health_incident j WHERE j.resolved_at IS NULL
      AND j.id <> i.id AND (j.entity = i.entity OR j.suppressed_by = i.id)),
    'other_unhealthy', (SELECT count(*) FROM lab_health_check sibling JOIN lab_health_state sample ON sample.check_id = sibling.id
      WHERE sibling.entity = i.entity AND sibling.id <> i.check_id AND sibling.enabled
        AND sample.status IN ('down','degraded','error')),
    'dependencies', (SELECT coalesce(jsonb_agg(to_jsonb(dep)), '[]') FROM (
      SELECT r.kind, r.parent AS ci, r.confidence, h.status, h.checked_at
      FROM lab_cmdb_relation r LEFT JOIN lab_cmdb_health h ON h.entity = r.parent
      WHERE r.child = i.entity AND r.state = 'current'
        AND r.kind IN ('hosted_on','runs_on','depends_on','uses_storage','resolves_to','reachable_via')
      ORDER BY (h.status IS NOT NULL AND h.status <> 'up') DESC, r.kind, r.parent LIMIT 9
    ) dep),
    -- where it runs, two levels up (service -> server -> guest/node, compose project): saves the agent a howto call
    'placement', (SELECT coalesce(jsonb_agg(jsonb_build_object('kind', x.kind, 'ci', x.parent, 'via', x.via,
                    'name', lab_cmdb_node(x.parent)->>'name', 'address', lab_cmdb_node(x.parent)->>'address',
                    'subtitle', lab_cmdb_node(x.parent)->>'subtitle')), '[]') FROM (
      SELECT r.kind, r.parent, NULL::text AS via FROM lab_cmdb_relation r
       WHERE r.child = i.entity AND r.state = 'current' AND r.kind IN ('runs_on','hosted_on','member_of','exposed_by')
      UNION
      SELECT r2.kind, r2.parent, r.parent FROM lab_cmdb_relation r JOIN lab_cmdb_relation r2 ON r2.child = r.parent AND r2.state = 'current'
       WHERE r.child = i.entity AND r.state = 'current' AND r.kind IN ('runs_on','hosted_on','exposed_by')
         AND r2.kind IN ('hosted_on','runs_on')
      LIMIT 8) x),
    'wiki', lab_dispatch_linked_wiki(i.entity),
    'backend_checks', (SELECT coalesce(jsonb_agg(to_jsonb(backend)), '[]') FROM (
      SELECT c.id, r.parent AS ci, c.kind, s.status, coalesce(s.observed_at, s.checked_at) AS observed_at,
        lab_left(s.detail, 250) AS detail
      FROM lab_cmdb_relation r JOIN lab_health_check c ON c.entity = r.parent
      LEFT JOIN lab_health_state s ON s.check_id = c.id
      WHERE r.child = i.entity AND r.kind = 'exposed_by' AND r.state = 'current' AND r.confidence = 'verified'
        AND r.parent LIKE 'service:%' AND c.enabled
      ORDER BY c.id LIMIT 6
    ) backend),
    'history', (SELECT coalesce(jsonb_agg(to_jsonb(previous) ORDER BY previous.opened_at DESC), '[]') FROM (
      SELECT j.id, j.opened_at, j.resolution, lab_left(j.last_detail, 250) AS detail,
        (SELECT lab_left(d.report->>'summary', 500) FROM lab_dispatch d
          WHERE d.source_slug = 'health' AND d.ref = j.id::text AND d.report IS NOT NULL
          ORDER BY d.id DESC LIMIT 1) AS previous_report
      FROM lab_health_incident j WHERE j.entity = i.entity AND j.check_id = i.check_id AND j.id <> i.id
      ORDER BY j.opened_at DESC LIMIT 3
    ) previous))
  FROM lab_health_incident i LEFT JOIN lab_health_check c ON c.id = i.check_id AND c.entity = i.entity
  LEFT JOIN lab_health_state s ON s.check_id = c.id
  WHERE i.id = CASE WHEN incident_ref ~ '^[0-9]{1,18}$' THEN incident_ref::bigint END;
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_verification(entity_key text) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN count(*) BETWEEN 1 AND 12 THEN jsonb_agg(jsonb_build_object(
    'check_id', c.id, 'ci', c.entity, 'kind', c.kind, 'check', c.spec, 'interval_s', c.interval_s, 'enabled', c.enabled,
    'current', jsonb_build_object('status', s.status, 'at', coalesce(s.observed_at, s.checked_at), 'detail', lab_left(s.detail, 700)),
    'recent_outages', (SELECT count(*) FROM lab_health_incident i WHERE i.entity = c.entity AND i.check_id = c.id
      AND i.opened_at > now() - interval '30 minutes'),
    'other_open', (SELECT count(*) FROM lab_health_incident i WHERE i.entity = c.entity AND i.resolved_at IS NULL)
    ) ORDER BY c.id) ELSE '[]'::jsonb END
  FROM lab_health_check c LEFT JOIN lab_health_state s ON s.check_id = c.id
  WHERE c.entity = entity_key AND c.enabled;
$$;

-- Dispatcher workflow: bind the job to its execution once, then assemble current evidence.
CREATE OR REPLACE FUNCTION lab_dispatch_start(did int, exec text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; evidence jsonb; fast_mode text; remaining jsonb; verification jsonb; checkpoint jsonb; recurring jsonb;
BEGIN
  UPDATE lab_dispatch SET started_at = coalesce(started_at, now()), exec_id = nullif(exec, '')::bigint,
    investigation_started_at = coalesce(investigation_started_at, clock_timestamp())
  WHERE id = did AND status = 'running' AND (exec_id IS NULL OR exec_id = nullif(exec, '')::bigint)
  RETURNING * INTO d;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF d.context ? 'repair_storm' THEN
    SELECT jsonb_agg(to_jsonb(c) || jsonb_build_object('hash', h.hash, 'container', h.spec->>'container',
      'url', h.spec->>'url', 'keyword', h.spec->>'keyword') ORDER BY c.id) INTO remaining
    FROM lab_storm_repair_checks((d.context->>'repair_storm')::bigint) c JOIN lab_health_check h ON h.id = c.check_id
    WHERE c.target = d.context->>'repair_target';
    IF remaining IS NULL THEN
      UPDATE lab_dispatch SET status = 'skipped', finished_at = now(),
        report = jsonb_build_object('summary', 'No active checks remain for this repair target.') WHERE id = did;
      RETURN NULL;
    END IF;
    d.context := d.context || jsonb_build_object('remaining_checks', remaining);
    IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(remaining) c WHERE c->>'id' = d.ref) THEN
      SELECT c->>'id' INTO d.ref FROM jsonb_array_elements(remaining) c
      ORDER BY (c->>'entity' = d.context->>'repair_target') DESC, (c->>'kind' IN ('container', 'systemd')) DESC, (c->>'id')::bigint
      LIMIT 1;
    END IF;
  END IF;
  IF d.source_slug = 'health' THEN
    evidence := lab_dispatch_health_evidence(d.ref);
    SELECT value INTO fast_mode FROM lab_settings WHERE key = 'dispatcher_health_fast_path';
    IF d.context ? 'recurring_repair' THEN
      SELECT jsonb_build_object('host', c.host, 'template', c.service, 'command_id', c.id,
        'status', CASE WHEN c.status = 'running' THEN 'indeterminate' ELSE c.status END, 'automatic', true,
        'health', lab_dispatch_health_evidence(d.context->>'recurring_incident') - 'history' - 'wiki'
          - 'dependencies' - 'placement' - 'backend_checks')
      INTO recurring FROM kuma_command c WHERE c.id::text = d.context->>'recurring_repair';
      d.instructions := format('Validate the outcome of recurring repair #%s against fresh health evidence. Gather read-only evidence and report any remaining failure. Do not retry the same repair.',
        d.context->>'recurring_repair');
    END IF;
  ELSIF d.source_slug = 'ci' AND d.exec_id >= 8000000000000000 THEN
    verification := lab_dispatch_verification(d.ref);
  END IF;
  IF d.previous_exec_id IS NOT NULL THEN
    SELECT jsonb_agg(jsonb_build_object('tool', f.t->>'tool', 'input', f.t->'input', 'ok', f.t->'ok',
      'output', lab_left(f.t->>'output', 600), 'at', f.t->'at') ORDER BY f.ordinal) INTO checkpoint
    FROM (
      SELECT t, ordinal FROM lab_activity a, jsonb_array_elements(a.tools) WITH ORDINALITY AS item(t, ordinal)
      WHERE a.slug = 'dispatcher' AND a.exec_id = d.previous_exec_id
        AND (t->>'at')::bigint >= extract(epoch FROM clock_timestamp() - interval '2 minutes') * 1000
      ORDER BY ordinal DESC LIMIT 6
    ) f;
  END IF;
  UPDATE lab_dispatch SET evidence_ready_at = coalesce(evidence_ready_at, clock_timestamp()), context = d.context, ref = d.ref WHERE id = d.id;
  RETURN jsonb_build_object('id', d.id, 'title', d.title, 'source', d.source_slug, 'ref', d.ref,
    'context', d.context, 'instructions', d.instructions, 'evidence', evidence, 'fast_mode', fast_mode,
    'verification', verification, 'recorded_reads', checkpoint, 'previous_exec_id', d.previous_exec_id::text,
    'previous_repair', recurring);
END $$;

-- A report can propose a monitoring correction. On a workload repair (repair_storm) that is a new container name
-- or HTTP path for a check of the repair target. On an ordinary health dispatch the Dispatcher names the incident's
-- own check (for a grouped incident: the check of an incident it carries) and one of: container / path /
-- replace_keyword / drop_keyword (the check no longer describes the workload), park (the
-- workload was switched off on purpose for good) or except (the failure is intended and belongs on the check's
-- expected-failure list). Each is checked against the current check here and again when it is applied.
CREATE OR REPLACE FUNCTION lab_dispatch_monitoring_options(d lab_dispatch) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(CASE WHEN fix.status IS NULL THEN x ELSE x || jsonb_build_object('auto',
      CASE fix.status WHEN 'testing' THEN 'Syndex is testing this now and applies it when two trials pass.'
                      WHEN 'refused' THEN 'Not applied automatically: ' || fix.detail END) END
    ORDER BY x->>'check_id', x->>'action'), '[]') FROM (
    (SELECT DISTINCT ON (h.id) jsonb_build_object('check_id', h.id, 'hash', h.hash,
      'action', CASE WHEN h.kind = 'http' AND h.spec ? 'keyword' AND f->'drop_keyword' = 'true'::jsonb THEN 'drop_keyword'
                     WHEN h.kind = 'container' THEN 'container' ELSE 'path' END,
      'from', CASE h.kind WHEN 'container' THEN h.spec->>'container' ELSE h.spec->>'url' END,
      'to', CASE h.kind WHEN 'container' THEN f->>'container' ELSE
        substring(h.spec->>'url' FROM '^https?://[A-Za-z0-9.:-]+') || (f->>'path') END,
      'drop_keyword', h.kind = 'http' AND h.spec ? 'keyword' AND f->'drop_keyword' = 'true'::jsonb,
      'evidence', lab_left(f->>'evidence', 280)) AS x
    FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d.report->'monitoring_fixes') = 'array'
      THEN d.report->'monitoring_fixes' ELSE '[]' END) f
    JOIN jsonb_array_elements(d.context->'remaining_checks') w ON w->>'check_id' = f->>'check_id'
    JOIN lab_health_check h ON h.id = w->>'check_id' AND h.hash = w->>'hash' AND h.enabled
    JOIN lab_storm_repair_checks((d.context->>'repair_storm')::bigint) c ON c.check_id = h.id
    WHERE d.status = 'done' AND d.context ? 'repair_storm' AND h.entity = d.context->>'repair_target'
      AND coalesce(f->>'evidence', '') <> ''
      AND ((h.kind = 'container' AND f->>'container' ~ '^[A-Za-z0-9][a-zA-Z0-9_.-]{0,127}$'
            AND f->>'container' IS DISTINCT FROM h.spec->>'container')
        OR (h.kind = 'http' AND coalesce(h.spec->>'method', 'GET') = 'GET'
            AND h.spec->>'url' ~ '^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/%-]*)?$'
            AND f->>'path' ~ '^/([A-Za-z0-9_.~-]+(/|$))*$' AND length(f->>'path') <= 180
            AND substring(h.spec->>'url' FROM '^https?://[A-Za-z0-9.:-]+') || (f->>'path') <> h.spec->>'url'))
    ORDER BY h.id, f::text)
    UNION ALL
    (SELECT DISTINCT ON (check_id, action) CASE action
      WHEN 'park' THEN jsonb_build_object('check_id', check_id, 'hash', hash, 'action', 'park', 'entity', incident_entity,
                                          'from', incident_entity, 'to', 'park:' || incident_entity,
                                          'drop_keyword', false, 'evidence', evidence)
      WHEN 'except' THEN jsonb_build_object('check_id', check_id, 'hash', hash, 'action', 'except', 'host', item_host,
                                            'name', new_value, 'from', '', 'to', 'except:' || item_host || ':' || new_value,
                                            'drop_keyword', false, 'evidence', evidence)
      ELSE jsonb_build_object('check_id', check_id, 'hash', hash, 'action', action,
        'from', CASE WHEN action = 'replace_keyword' THEN 'text ' || (spec->>'keyword')
                     WHEN kind = 'container' THEN spec->>'container' ELSE spec->>'url' END,
        'to', CASE WHEN action = 'replace_keyword' THEN 'text ' || new_value
                   WHEN kind = 'container' THEN new_value
                   WHEN new_value = '' THEN spec->>'url'
                   ELSE substring(spec->>'url' FROM '^https?://[A-Za-z0-9.:-]+') || new_value END,
        'drop_keyword', action = 'drop_keyword', 'evidence', evidence)
        || CASE WHEN action = 'replace_keyword' THEN jsonb_build_object('keyword', new_value) ELSE '{}' END END AS x
    FROM (
      SELECT h.id AS check_id, h.hash, h.kind, h.spec, i.entity AS incident_entity,
             f->>'action' AS action, coalesce(f->>'value', '') AS new_value, coalesce(f->>'host', '') AS item_host,
             lab_left(f->>'reason', 280) AS evidence
      FROM jsonb_array_elements(CASE WHEN jsonb_typeof(d.report->'monitoring_fixes') = 'array'
                                     THEN d.report->'monitoring_fixes' ELSE '[]'::jsonb END) f
      JOIN lab_health_incident root ON d.source_slug = 'health' AND root.id::text = d.ref
      JOIN lab_health_incident i ON i.id = root.id
        OR (i.suppressed_by = root.id AND i.resolved_at IS NULL AND i.check_id = f->>'check_id')
      JOIN lab_health_check h ON h.id = i.check_id AND h.enabled
    ) s
    WHERE d.status = 'done' AND NOT (d.context ? 'repair_storm') AND coalesce(evidence, '') <> ''
      AND ((action = 'container' AND kind = 'container' AND new_value ~ '^[A-Za-z0-9][a-zA-Z0-9_.-]{0,127}$'
            AND new_value IS DISTINCT FROM spec->>'container')
        OR (action = 'path' AND kind = 'http' AND coalesce(spec->>'method', 'GET') = 'GET'
            AND spec->>'url' ~ '^https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/%-]*)?$'
            AND new_value ~ '^/([A-Za-z0-9_.~-]+(/|$))*$' AND length(new_value) <= 180
            AND substring(spec->>'url' FROM '^https?://[A-Za-z0-9.:-]+') || new_value <> spec->>'url')
        OR (action = 'replace_keyword' AND kind = 'http' AND spec ? 'keyword'
            AND length(new_value) BETWEEN 3 AND 200 AND new_value !~ '[[:cntrl:]]'
            AND new_value IS DISTINCT FROM spec->>'keyword')
        OR (action = 'drop_keyword' AND kind = 'http' AND spec ? 'keyword' AND coalesce(spec->>'method', 'GET') = 'GET')
        OR (action = 'park' AND incident_entity LIKE 'service:%' AND NOT lab_cmdb_is_parked(incident_entity)
            AND EXISTS (SELECT 1 FROM lab_cmdb_entity ent WHERE ent.entity = incident_entity))
        OR (action = 'except' AND kind = 'inventory'
            AND item_host ~ '^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$' AND new_value ~ '^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$'
            AND NOT lab_inventory_excepted(item_host, new_value)))
    ORDER BY check_id, action, evidence)
  ) q LEFT JOIN lab_check_fix fix ON fix.dispatch_id = d.id AND fix.check_id = x->>'check_id' AND fix.change_to = x->>'to'
      AND fix.status IN ('testing', 'refused');
$$;

-- Applying a monitoring proposal is an operator action, or lab_check_fix_result (sql/health.sql) after two passing
-- trials of a container, path or replace_keyword correction. The proposal is derived again, so a check that
-- changed since, a different expected change, or a newer finished investigation of the same incident makes it stale.
CREATE OR REPLACE FUNCTION lab_dispatch_apply_monitoring(did int, check_key text, expected_change text, p_by text DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; c lab_health_check; p jsonb; spec jsonb;
BEGIN
  SELECT * INTO d FROM lab_dispatch WHERE id = did;
  SELECT x INTO p FROM jsonb_array_elements(lab_dispatch_monitoring_options(d)) x
   WHERE (x->>'action' = 'park' AND expected_change = 'park:' || (x->>'entity'))
      OR (x->>'action' <> 'park' AND x->>'check_id' = check_key AND x->>'to' = expected_change);
  IF p IS NULL OR (p->>'action' <> 'park' AND p->>'to' IS DISTINCT FROM expected_change) OR EXISTS (
    SELECT 1 FROM lab_dispatch newer WHERE newer.id > d.id AND (
        (d.context ? 'repair_storm' AND newer.context->>'repair_storm' = d.context->>'repair_storm'
                                       AND newer.context->>'repair_target' = d.context->>'repair_target')
     OR (NOT (d.context ? 'repair_storm') AND newer.source_slug = d.source_slug AND newer.ref = d.ref
                                       AND newer.status = 'done')))
  THEN RETURN jsonb_build_object('ok', false, 'error', 'This monitoring proposal is stale. Refresh and investigate again.'); END IF;
  IF p->>'action' = 'park' THEN
    RETURN lab_cmdb_operation(jsonb_build_object('action', 'cmdb_park', 'entity', p->>'entity',
      'by', p_by, 'reason', p->>'evidence'));
  END IF;
  SELECT * INTO c FROM lab_health_check WHERE id = check_key FOR UPDATE;
  IF NOT FOUND OR c.hash <> p->>'hash' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'This monitoring proposal is stale. Refresh and investigate again.');
  END IF;
  IF p->>'action' = 'except' THEN   -- {host, name, reason}: unit names are stored without their .service suffix
    spec := c.spec || jsonb_build_object('except', coalesce(c.spec->'except', '[]'::jsonb) || jsonb_build_array(
      jsonb_build_object('host', p->>'host', 'name', regexp_replace(p->>'name', '\.service$', ''), 'reason', p->>'evidence')));
  ELSE
    spec := lab_monitoring_spec(c.spec, c.kind, p);
  END IF;
  RETURN lab_health_action(jsonb_build_object('action', 'health_edit', 'id', c.id, 'spec', spec,
    'actor', coalesce(p_by, 'monitoring proposal')));   -- who edited the check
END $$;
-- The three-argument form this replaced: left in place it makes three-argument calls ambiguous after an upgrade.
DROP FUNCTION IF EXISTS lab_dispatch_apply_monitoring(int, text, text);

-- Publish the first decision before waiting for a repair approval. Repeated publication keeps the original timing.
CREATE OR REPLACE FUNCTION lab_dispatch_publish(did int, exec bigint, decision jsonb) RETURNS boolean LANGUAGE sql AS $$
  WITH published AS (
    UPDATE lab_dispatch SET decision_at = clock_timestamp(), report = decision
    WHERE id = did AND exec_id = exec AND status = 'running' AND decision_at IS NULL
    RETURNING 1
  ) SELECT EXISTS (SELECT FROM published);
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_record_fast(did int, exec bigint, assessment jsonb) RETURNS boolean LANGUAGE sql AS $$
  WITH recorded AS (
    UPDATE lab_dispatch SET fast_assessment = assessment || jsonb_build_object('at', clock_timestamp())
    WHERE id = did AND exec_id = exec AND status = 'running' AND fast_assessment IS NULL
    RETURNING 1
  ) SELECT EXISTS (SELECT FROM recorded);
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_route_recovery(entity_key text, detail text, spec jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT entity_key NOT LIKE 'group:route:%' OR (
    detail ~ '(^|[^[:alnum:]])HTTP 2[0-9][0-9]([^[:digit:]]|$)'
    AND (nullif(spec->>'keyword', '') IS NOT NULL OR spec->>'url' ~ '^https?://[^/]+/[^/?#]')
  );
$$;

-- Dispatcher workflow: store the report; a verified fix closes the item it was sent for
CREATE OR REPLACE FUNCTION lab_dispatch_probe(dispatch_id int, execution_id bigint, after_sample timestamptz) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN d.context ? 'repair_storm' THEN (
    SELECT jsonb_build_object('status', CASE WHEN count(*) > 0 AND count(*) FILTER (WHERE coalesce(sample.status, '') <> 'up'
          OR coalesce(sample.observed_at, sample.checked_at, '-infinity') < after_sample
          OR NOT coalesce(lab_dispatch_route_recovery(probe.entity, sample.detail, probe.spec), false)) = 0
      THEN 'up' ELSE 'pending' END, 'detail', count(*) || ' checks to verify for this workload')
    FROM jsonb_array_elements(d.context->'remaining_checks') AS w
    LEFT JOIN lab_health_check probe ON probe.id = w->>'check_id'
    LEFT JOIN lab_health_state sample ON sample.check_id = probe.id
  ) ELSE jsonb_build_object('status', s.status, 'checked_at', s.checked_at, 'detail', s.detail, 'check_hash', c.hash) END
  FROM lab_dispatch d LEFT JOIN lab_health_incident i ON d.source_slug = 'health' AND i.id::text = d.ref
  LEFT JOIN lab_health_check c ON c.id = coalesce(d.context->>'route_check_id', i.check_id) AND c.enabled
  LEFT JOIN lab_health_state s ON s.check_id = c.id
  WHERE d.id = dispatch_id AND d.exec_id = execution_id
    AND (d.status = 'running' OR (d.status = 'done' AND d.report->>'fix_status' = 'watching'))
    AND (i.id IS NOT NULL OR d.context ? 'route_check_id')
    AND (d.context ? 'repair_storm' OR (
      lab_dispatch_route_recovery(c.entity, s.detail, c.spec)
      AND coalesce(s.observed_at, s.checked_at) >= after_sample
      AND coalesce(s.observed_at, s.checked_at) >= now() - make_interval(secs => greatest(c.interval_s * 2, 120))))
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_finish_owned(did int, rep jsonb, failed boolean, native_exec bigint)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; fixed boolean := NOT failed AND lower(coalesce(rep->>'fix_status', '')) IN ('fixed', 'not_needed');
BEGIN
  UPDATE lab_dispatch SET status = CASE WHEN failed THEN 'failed' ELSE 'done' END, report = rep, finished_at = now(),
    decision_at = coalesce(decision_at, clock_timestamp())
  WHERE id = did AND CASE WHEN native_exec IS NULL THEN coalesce(exec_id, 0) < 8000000000000000
    ELSE exec_id = native_exec AND status = 'running' END RETURNING * INTO d;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Dispatcher job is no longer active'); END IF;
  IF fixed AND d.source_slug = 'kuma' THEN
    UPDATE kuma_agent_run SET ack_at = now(), ack_note = 'resolved by dispatcher #' || did WHERE exec_id::text = d.ref AND ack_at IS NULL;
  ELSIF fixed AND d.source_slug = 'health' THEN
    UPDATE lab_health_incident SET ack_at = now(),
      ack_note = CASE WHEN lower(rep->>'fix_status') = 'fixed' THEN 'fixed by dispatcher #'
                      ELSE 'verified by dispatcher #' END || did
    WHERE id::text = d.ref AND ack_at IS NULL AND (kind <> 'storm' OR resolved_at IS NOT NULL);
  ELSIF fixed THEN
    UPDATE lab_activity SET ack_at = now() WHERE slug = d.source_slug AND exec_id::text = d.ref AND ack_at IS NULL;
  END IF;
  RETURN jsonb_build_object('id', did, 'title', d.title, 'fixed', fixed,
    'gotify_title', CASE WHEN failed THEN '⚠ Dispatcher failed · ' ELSE CASE WHEN fixed THEN '✅ Dispatcher fixed · ' ELSE '🧭 Dispatcher report · ' END END || lab_left(coalesce(d.title, ''), 80),
    'gotify_message', lab_left(coalesce(rep->>'summary', rep->>'error', '(no summary)'), 2000) || E'\n\n' || coalesce(lab_site_text('site.hub_url'), '') || '/agent.html?slug=dispatcher#run' || coalesce(d.exec_id::text, ''));
END $$;

CREATE OR REPLACE FUNCTION lab_dispatch_done(did int, rep jsonb, failed boolean) RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_dispatch_finish_owned(did, rep, failed, NULL)
$$;

CREATE OR REPLACE FUNCTION lab_dispatch_native_action(act text, e bigint, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d lab_dispatch; t timestamptz := clock_timestamp(); result jsonb; terminal text; summary_text text;
        proposal_id int; proposal_fingerprint text; repair_status text; repair_end timestamptz;
        probe jsonb; final_report jsonb; retry_waiting boolean; first_host text; first_template text; recheck int;
BEGIN
  SELECT * INTO d FROM lab_dispatch WHERE exec_id = e AND status = 'running'
    AND coalesce(started_at, created_at) > t - interval '90 minutes'
    AND EXISTS (SELECT FROM lab_activity WHERE slug = 'dispatcher' AND exec_id = e AND runtime = 'native' AND status = 'running')
    FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native Dispatcher run is no longer active'); END IF;
  retry_waiting := coalesce(d.report ? 'retry_started_at' AND NOT d.report ? 'retry_repair_request', false);
  -- A second attempt after a failed repair, or a workload the operator parked, is the operator's decision: whatever
  -- the hub offered for the automatic repair policy is dropped here, so the proposal waits for review.
  IF retry_waiting OR (act = 'native_dispatch_propose' AND d.source_slug = 'health' AND EXISTS (
      SELECT 1 FROM lab_health_incident h WHERE h.id::text = d.ref AND lab_cmdb_is_parked(h.entity))) THEN
    a := a - 'auto_claim_hash';
  END IF;
  IF act = 'native_dispatch_check' THEN
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_dispatch_step' THEN   -- Replay: model turns and read-only tool calls of the investigation
    IF d.evidence_ready_at IS NULL OR coalesce(a->'step'->>'n', '') NOT IN ('Investigate', 'Read Syndex data', 'Check host')
       OR coalesce(a->'step'->>'s', '') NOT IN ('running', 'success', 'error') THEN
      RETURN '{"ok":false,"error":"Invalid Dispatcher step"}'::jsonb;
    END IF;
    UPDATE lab_dispatch SET investigation_progress_at = t WHERE id = d.id;
    PERFORM lab_native_trace('dispatcher', e, a->'step', a->'step'->>'n' = 'Investigate');
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_dispatch_context' THEN
    IF d.evidence_ready_at IS NOT NULL THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Dispatcher evidence was already collected');
    END IF;
    result := lab_dispatch_start(d.id, e::text);
    IF result IS NOT NULL THEN
      UPDATE lab_activity SET path = lab_native_terminal_path(path, 'success', t) ||
        jsonb_build_array(jsonb_build_object('n', 'Investigate', 'type', 'lmChatOpenAi',
          't', round(extract(epoch FROM t) * 1000), 's', 'running'))
        WHERE slug = 'dispatcher' AND exec_id = e;
      RETURN jsonb_build_object('ok', true, 'evidence', result);
    END IF;
    terminal := 'success';
    SELECT report->>'summary' INTO summary_text FROM lab_dispatch WHERE id = d.id;
  ELSIF act = 'native_dispatch_propose' THEN
    IF d.context ? 'recurring_repair' AND EXISTS (SELECT FROM kuma_command c
      WHERE c.id::text = d.context->>'recurring_repair' AND c.host = a->>'host' AND c.service = a->>'template') THEN
      RETURN '{"ok":false,"error":"This repair was already attempted automatically for the incident"}';
    END IF;
    IF NOT retry_waiting AND d.started_at <= t - interval '4 minutes' THEN
      RETURN '{"ok":false,"error":"Investigation deadline reached"}'::jsonb;
    END IF;
    IF d.evidence_ready_at IS NULL THEN
      RETURN '{"ok":false,"error":"Dispatcher evidence was not collected"}'::jsonb;
    END IF;
    SELECT c.id, r.fingerprint, c.host, r.template INTO proposal_id, proposal_fingerprint, first_host, first_template
      FROM kuma_command c JOIN kuma_repair_native r ON r.command_id = c.id
      WHERE c.exec_id = e AND c.class = 'repair_native' ORDER BY c.id DESC LIMIT 1;
    IF proposal_id IS NOT NULL AND NOT retry_waiting THEN
      IF proposal_fingerprint = a->>'preview_sha256' THEN
        RETURN jsonb_build_object('ok', true, 'id', proposal_id, 'already_queued', true);
      END IF;
      RETURN '{"ok":false,"error":"Dispatcher already proposed a different repair"}'::jsonb;
    END IF;
    IF (d.decision_at IS NOT NULL AND NOT retry_waiting) OR a->'report'->>'fix_status' IS DISTINCT FROM 'needs_fix' THEN
      RETURN '{"ok":false,"error":"Dispatcher is not awaiting a repair proposal"}'::jsonb;
    END IF;
    IF retry_waiting AND (t >= (d.report->>'retry_started_at')::timestamptz + interval '15 minutes'
      OR a->>'host' IS DISTINCT FROM first_host OR a->>'template' IS NOT DISTINCT FROM first_template) THEN
      RETURN '{"ok":false,"error":"A Dispatcher retry needs a different template on the same host within its lease"}'::jsonb;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-dispatch-proposal'), hashtext(coalesce(a->>'host', '')));
    IF EXISTS (SELECT FROM kuma_command request JOIN kuma_repair_native repair ON repair.command_id = request.id
        WHERE request.class = 'repair_native' AND request.host = a->>'host'
          AND repair.template = a->>'template' AND request.exec_id IS DISTINCT FROM e
          AND (request.status = 'running'
            OR (request.status = 'approved' AND request.decided_at > t - interval '90 seconds')
            OR (request.status = 'pending' AND request.requested_at + make_interval(mins => coalesce(
              (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) > t))) THEN
      RETURN '{"ok":false,"error":"A repair for this workload is already awaiting review or running"}'::jsonb;
    END IF;
    result := kuma_repair_native_action(a || jsonb_build_object('action', 'native_repair_submit', 'exec', e));
    IF result->>'ok' = 'true' THEN
      final_report := ((a->'report') - 'proposed_fix'::text) || jsonb_build_object('repair_request', result->'id');
      IF retry_waiting THEN
        UPDATE lab_dispatch SET report = d.report || final_report ||
          jsonb_build_object('first_repair_request', proposal_id, 'retry_repair_request', result->'id') WHERE id = d.id;
        ELSE
          PERFORM lab_dispatch_publish(d.id, e, final_report);
        END IF;
        UPDATE lab_activity SET path = lab_native_terminal_path(path, 'success', t) ||
          jsonb_build_array(jsonb_build_object('n', CASE WHEN result->>'auto' IS NULL THEN 'Await repair review'
                                                         ELSE 'Run automatic repair' END,
            'type', CASE WHEN result->>'auto' IS NULL THEN 'postgres' ELSE 'ssh' END,
            't', round(extract(epoch FROM t) * 1000), 's', 'running'))
        WHERE slug = 'dispatcher' AND exec_id = e;
    END IF;
    RETURN result;
  ELSIF act = 'native_dispatch_reconcile' THEN
    SELECT c.id INTO proposal_id FROM kuma_command c
      WHERE c.exec_id = e AND c.class = 'repair_native' ORDER BY c.id DESC LIMIT 1;
    IF NOT FOUND THEN
      RETURN '{"ok":false,"error":"Dispatcher has no queued repair"}'::jsonb;
    END IF;
    result := kuma_repair_native_action(jsonb_build_object('action', 'native_repair_status', 'id', proposal_id));
    IF result->>'ok' IS DISTINCT FROM 'true' THEN RETURN result; END IF;
    repair_status := result->>'status';
    IF repair_status IN ('pending', 'approved', 'running') THEN
      RETURN jsonb_build_object('ok', true, 'waiting', true, 'repair_status', repair_status);
    END IF;
    IF repair_status = 'failed' AND NOT d.report ? 'retry_started_at'
      AND EXISTS (SELECT FROM kuma_command WHERE id = proposal_id AND claimed_at IS NOT NULL) THEN
      UPDATE lab_dispatch SET report = d.report || jsonb_build_object('retry_started_at', t) WHERE id = d.id;
      UPDATE lab_activity SET path = lab_native_terminal_path(path, 'error', t) ||
        jsonb_build_array(jsonb_build_object('n', 'Investigate retry', 'type', 'lmChatOpenAi',
          't', round(extract(epoch FROM t) * 1000), 's', 'running'))
        WHERE slug = 'dispatcher' AND exec_id = e;
      RETURN jsonb_build_object('ok', true, 'retry', jsonb_build_object(
        'source', d.source_slug, 'title', d.title, 'context', d.context, 'instructions', d.instructions,
        'evidence', CASE WHEN d.source_slug = 'health' THEN lab_dispatch_health_evidence(d.ref) END,
        'previous_repair', jsonb_strip_nulls(jsonb_build_object('host', result->'host', 'template', result->'template',
          'status', repair_status, 'undo', result->'undo'))));
    ELSIF retry_waiting AND t < (d.report->>'retry_started_at')::timestamptz + interval '15 minutes' THEN
      RETURN '{"ok":true,"waiting":true,"repair_status":"investigating_retry"}'::jsonb;
    END IF;
    IF repair_status = 'verified' THEN
      SELECT finished_at INTO repair_end FROM kuma_repair_native WHERE command_id = proposal_id;
      IF repair_end IS NOT NULL AND (d.source_slug = 'health' OR d.context ? 'route_check_id') THEN
        probe := lab_dispatch_probe(d.id, e, repair_end);
        IF probe->>'status' IS DISTINCT FROM 'up' AND t < repair_end + interval '5 minutes' THEN
          RETURN '{"ok":true,"waiting":true,"repair_status":"awaiting_health"}'::jsonb;
        END IF;
      END IF;
    END IF;
    summary_text := CASE WHEN probe->>'status' = 'up'
      THEN 'The repair completed and the independent health check passed.'
      WHEN repair_status = 'verified' THEN 'The repair completed, but independent recovery could not be verified.'
      ELSE format('Repair request ended as %s%s. Review the workload before any further changes.', repair_status,
        kuma_undo_words(result->>'undo')) END;
    final_report := coalesce(d.report, '{}') || jsonb_build_object(
      'summary', lab_left(concat_ws(' ', d.report->>'summary', summary_text), 2000),
      'fix_status', CASE WHEN probe->>'status' = 'up' THEN 'fixed' ELSE 'needs_human' END,
      'repair_status', repair_status, 'repair_request', proposal_id, 'verification', probe);
    result := lab_dispatch_finish_owned(d.id, final_report, false, e);
    summary_text := final_report->>'summary';
    terminal := 'success';
  ELSIF act = 'native_cancel' THEN
    terminal := 'canceled';
    summary_text := 'Canceled by an operator';
    SELECT id INTO proposal_id FROM kuma_command WHERE exec_id = e AND class = 'repair_native'
      AND status IN ('pending', 'approved');
    IF FOUND THEN
      PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_cancel', 'id', proposal_id));
    END IF;
    UPDATE lab_dispatch SET status = 'skipped', finished_at = t,
      report = jsonb_build_object('summary', summary_text) WHERE id = d.id;
  ELSIF act = 'native_dispatch_finish' THEN
    IF EXISTS (SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native'
      AND status IN ('pending', 'approved', 'running')) THEN
      RETURN '{"ok":false,"error":"Dispatcher repair review or execution is still active"}'::jsonb;
    END IF;
    IF d.evidence_ready_at IS NULL AND NOT (a ? 'error') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Dispatcher evidence was not collected');
    END IF;
    IF a ? 'error' AND a->'retryable' = 'true'::jsonb AND
      lab_dispatch_requeue(e, t, lab_left(a->>'error', 1700)) THEN
      RETURN jsonb_build_object('ok', true, 'status', 'retry_queued');
    END IF;
    terminal := CASE WHEN a ? 'error' THEN 'error' ELSE 'success' END;
    summary_text := lab_left(coalesce(a->>'error', a->'report'->>'summary'), 2000);
    final_report := CASE WHEN terminal = 'error' THEN jsonb_build_object('summary', summary_text) ELSE a->'report' END;
    -- The Dispatcher expects this failure to clear on its own (expect_recovery). Hold its handback and look again
    -- before the operator hears about it (lab_dispatch_recheck): automatic health dispatches only, nothing critical
    -- or escalated, no draft to review, and the check is still down right now.
    IF terminal = 'success' AND jsonb_typeof(final_report) = 'object'
       AND final_report->>'fix_status' = 'needs_human' AND final_report->>'expect_recovery' = 'true'
       AND NOT (final_report ? 'repair_draft') AND NOT (final_report ? 'question') AND NOT (final_report ? 'repair_request')
       AND coalesce(final_report->>'partial', 'false') <> 'true'
       AND d.source_slug = 'health' AND d.instructions LIKE 'Auto:%'
       AND EXISTS (SELECT 1 FROM lab_health_incident h JOIN lab_health_check c ON c.id = h.check_id AND c.enabled
                      JOIN lab_health_state s ON s.check_id = c.id
                    WHERE h.id::text = d.ref AND h.resolved_at IS NULL AND h.suppressed_by IS NULL
                      AND h.escalated_at IS NULL AND h.kind <> 'storm' AND s.status = 'down'
                      AND coalesce(c.spec->'critical', 'false'::jsonb) <> 'true'::jsonb) THEN
      recheck := coalesce(nullif((SELECT value FROM lab_settings WHERE key = 'dispatcher_recheck_minutes'), '')::int, 20);
    END IF;
    IF recheck IS NOT NULL AND recheck > 0 THEN
      UPDATE lab_dispatch SET status = 'done', finished_at = t, decision_at = coalesce(decision_at, t),
        report = (final_report - 'needs_action' - 'expect_recovery') || jsonb_build_object('fix_status', 'watching',
          'held', jsonb_build_object('fix_status', 'needs_human',
            'needs_action', coalesce(final_report->'needs_action', '[]'::jsonb),
            'since', t, 'at', t + make_interval(mins => recheck)))
        WHERE id = d.id;
      UPDATE lab_activity SET status = 'success', stopped_at = t,
        output = 'The Dispatcher expects this check to recover on its own and looks again at '
                 || to_char((t + make_interval(mins => recheck)) AT TIME ZONE 'UTC', 'HH24:MI') || ' UTC.',
        path = lab_native_terminal_path(path, 'success', t)
        WHERE slug = 'dispatcher' AND exec_id = e;
      RETURN jsonb_build_object('ok', true, 'status', 'success', 'watching', true);
    END IF;
    IF terminal = 'error' AND a->'retryable' = 'true'::jsonb AND d.evidence_ready_at IS NOT NULL THEN
      terminal := 'success';
      summary_text := summary_text || '. Review the available evidence in Replay.';
      final_report := jsonb_build_object('summary', summary_text, 'fix_status', 'needs_human',
        'partial', true, 'partial_reason', 'model_unavailable');
    END IF;
    IF final_report->>'fix_status' = 'not_needed' AND final_report ? 'verified_checks' AND EXISTS (
      SELECT FROM jsonb_each_text(final_report->'verified_checks') observation(check_id, observed_at)
      LEFT JOIN lab_health_check c ON c.id = observation.check_id
      LEFT JOIN lab_health_state sample ON sample.check_id = c.id
      WHERE NOT coalesce(c.enabled AND sample.status = 'up'
        AND coalesce(sample.observed_at, sample.checked_at) = observation.observed_at::timestamptz
        AND coalesce(sample.observed_at, sample.checked_at) >= t - make_interval(secs => greatest(c.interval_s * 2, 120)), false)
    ) THEN
      summary_text := 'Check evidence changed during the investigation. Verify the latest observations.';
      final_report := final_report || jsonb_build_object('summary', summary_text, 'fix_status', 'needs_human',
        'recovery', 'unverified');
    END IF;
    IF retry_waiting THEN
      final_report := d.report || final_report || jsonb_build_object('fix_status', 'needs_human');
    END IF;
    result := lab_dispatch_finish_owned(d.id, final_report, terminal = 'error', e);
  ELSE
    RETURN jsonb_build_object('ok', false, 'error', 'Unsupported Dispatcher action');
  END IF;
  UPDATE lab_activity SET status = terminal, stopped_at = t,
    path = CASE WHEN final_report->'fast_path' = 'true'::jsonb THEN
      coalesce((SELECT jsonb_agg(entry ORDER BY ordinal)
        FROM jsonb_array_elements(path) WITH ORDINALITY AS steps(entry, ordinal)
        WHERE entry->>'n' <> 'Investigate'), '[]') ||
      jsonb_build_array(jsonb_build_object('n', 'Verify checks', 'type', 'postgres',
        't', round(extract(epoch FROM t) * 1000), 's', 'success'))
      ELSE lab_native_terminal_path(path, terminal, t) END,
    output = CASE WHEN terminal = 'success' THEN summary_text END,
    error = CASE WHEN terminal = 'error' THEN summary_text END
    WHERE slug = 'dispatcher' AND exec_id = e;
  RETURN coalesce(result, '{}') || jsonb_build_object('ok', true, 'status', terminal);
END $$;


-- History: every agent run across all agents, filterable (agent, period, status, search), newest first
CREATE OR REPLACE FUNCTION lab_history(a jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH p AS (SELECT nullif(a->>'slug', '') slug, coalesce(nullif(a->>'period', ''), '7d') period, coalesce(nullif(a->>'f', ''), 'all') f,
                    lower(nullif(a->>'q', '')) q, least(coalesce((a->>'limit')::int, 200), 1000) lim,
                    -- cursor paging ("Load more"): runs older than this run (started_at, exec_id), no cap on how far back
                    nullif(a->>'before_at', '')::timestamptz before_at, coalesce(nullif(a->>'before_id', '')::bigint, 0) before_id),
  base AS (
    SELECT x AS run, x.* FROM lab_activity x, p
    WHERE (p.slug IS NULL OR x.slug = p.slug)
      AND x.started_at > now() - CASE p.period WHEN '24h' THEN interval '24 hours' WHEN '7d' THEN interval '7 days' WHEN '30d' THEN interval '30 days' ELSE interval '100 years' END
      AND (p.q IS NULL OR lower(coalesce(x.trigger, '') || ' ' || coalesce(x.output, '') || ' ' || coalesce(x.error, '') || ' ' || x.tools::text) LIKE '%' || p.q || '%')),
  diagnostics AS (
    SELECT b.run,
      EXISTS (SELECT 1 FROM jsonb_array_elements(b.tools) t WHERE t->>'output' ~* '^BLOCKED:') AS guard_denied,
      EXISTS (SELECT 1 FROM jsonb_array_elements(b.tools) t WHERE t->>'output' ~* 'TOOL BUDGET USED') AS budget_used,
      coalesce(b.output ~* 'did not pass its verification|verification failed|plan verifier failed', false) AS verification_failed
    FROM base b),
  f AS (
    SELECT (b.run).* FROM diagnostics b, p WHERE CASE p.f WHEN 'guard' THEN guard_denied
      WHEN 'verified' THEN lab_run_outcome(b.run) = p.f WHEN 'approval' THEN lab_run_outcome(b.run) = p.f
      WHEN 'incomplete' THEN lab_run_outcome(b.run) = p.f
      WHEN 'partial' THEN lab_run_outcome(b.run) = p.f
      WHEN 'budget' THEN budget_used WHEN 'verification' THEN verification_failed WHEN 'failed' THEN (b.run).status IN ('error', 'crashed') WHEN 'tools' THEN (b.run).tool_count > 0
      WHEN 'ssh' THEN (b.run).tools::text ILIKE '%ssh%' WHEN 'fallback' THEN (b.run).fallback WHEN 'llm' THEN (b.run).llm_calls > 0 OR (b.run).tool_count > 0 WHEN 'open' THEN (b.run).status IN ('error', 'crashed') AND (b.run).ack_at IS NULL ELSE true END)
  SELECT jsonb_build_object('ok', true,
    'total', (SELECT count(*) FROM f),
    'wazuh_quality', CASE WHEN (SELECT slug FROM p) = 'wazuh' THEN (
      SELECT jsonb_build_object('finished', count(*),
        'reported', count(*) FILTER (WHERE lab_run_outcome(b.run) = 'reported'),
        'p50_s', round(percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM b.stopped_at - b.started_at))::numeric),
        'p95_s', round(percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM b.stopped_at - b.started_at))::numeric))
      FROM base b WHERE b.runtime = 'native' AND b.stopped_at IS NOT NULL AND b.status <> 'canceled') END,
    'counts', jsonb_build_object('all', (SELECT count(*) FROM base),
       'guard', (SELECT count(*) FROM diagnostics WHERE guard_denied), 'budget', (SELECT count(*) FROM diagnostics WHERE budget_used),
       'partial', (SELECT count(*) FROM base b WHERE b.status = 'partial' OR (b.slug = 'dispatcher' AND lab_run_outcome(b.run) = 'partial')),
       'verification', (SELECT count(*) FROM diagnostics WHERE verification_failed), 'failed', (SELECT count(*) FROM base WHERE status IN ('error', 'crashed')),
       'tools', (SELECT count(*) FROM base WHERE tool_count > 0), 'ssh', (SELECT count(*) FROM base WHERE tools::text ILIKE '%ssh%'),
       'fallback', (SELECT count(*) FROM base WHERE fallback), 'llm', (SELECT count(*) FROM base WHERE llm_calls > 0 OR tool_count > 0), 'open', (SELECT count(*) FROM base WHERE status IN ('error', 'crashed') AND ack_at IS NULL)),
    'by_agent', (SELECT coalesce(jsonb_object_agg(slug, n), '{}') FROM (SELECT slug, count(*) n FROM f GROUP BY slug) s),
    'tokens', (SELECT coalesce(sum(tokens_in + tokens_out), 0) FROM f),
    'tool_calls', (SELECT coalesce(sum(tool_count), 0) FROM f),
    'daily', (SELECT coalesce(jsonb_agg(jsonb_build_object('day', d, 'agents', ag) ORDER BY d), '[]') FROM (
        SELECT started_at::date::text d, jsonb_object_agg(slug, n) ag FROM (SELECT started_at::date AS started_at, slug, count(*) n FROM f GROUP BY 1, 2) z GROUP BY 1) y),
    'runs', (SELECT coalesce(jsonb_agg(lab_run_row(r) ORDER BY r.started_at DESC, r.exec_id DESC), '[]') FROM (
        SELECT f.* FROM f, p WHERE p.before_at IS NULL OR (f.started_at, f.exec_id) < (p.before_at, p.before_id)
        ORDER BY f.started_at DESC, f.exec_id DESC LIMIT (SELECT lim FROM p)) r))
$$;
