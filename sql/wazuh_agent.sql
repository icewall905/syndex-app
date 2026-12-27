-- Wazuh alert agent: schema + logic. Idempotent. Applied to syndex on 192.0.2.150.
BEGIN;

CREATE TABLE IF NOT EXISTS wazuh_agent_settings (
  key text PRIMARY KEY,
  value text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO wazuh_agent_settings (key, value) VALUES
  ('auto_remediate', 'false'),
  ('max_analyses_per_hour', '12'),
  ('max_concurrent', '2'),
  ('reanalyze_after_hours', '24'),
  ('notify_min_severity', 'high'),
  ('notify_cooldown_minutes', '60'),
  ('max_notifications_per_hour', '6'),
  ('dashboard_url', coalesce(lab_site_text('wazuh.dashboard_url'), '')),   -- syndex.toml wazuh.dashboard_url
  ('webhook_token', md5(random()::text || clock_timestamp()::text) || md5(random()::text))
ON CONFLICT (key) DO NOTHING;

UPDATE wazuh_agent_settings SET value = 'false' WHERE key = 'auto_remediate';

CREATE TABLE IF NOT EXISTS wazuh_alert_group (
  id bigserial PRIMARY KEY,
  fingerprint text NOT NULL UNIQUE,
  agent text NOT NULL,
  rule_id text NOT NULL,
  rule_level int NOT NULL,
  max_level int NOT NULL,
  description text,
  display_description text,
  srcip text NOT NULL DEFAULT '',
  rule_groups text[],
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  count int NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'new',
  verdict text,
  severity text,
  confidence numeric,
  summary text,
  root_cause text,
  recommendations jsonb,
  analysis jsonb,
  analysis_started_at timestamptz,
  analyzed_at timestamptz,
  analyzed_level int,
  notified_at timestamptz,
  resolved_at timestamptz,
  exec_id text,
  fp_rule_id bigint
);
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS snoozed_until timestamptz;
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS display_description text;
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS mitigation_applied_at timestamptz;
-- Re-investigate from the Incidents page: queued here, drained by wazuh_claim_snoozed within the hourly budget.
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS recheck_requested_at timestamptz;
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS recheck_note text;
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS maintenance_deferred_at timestamptz;
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS batch_pending_at timestamptz;
CREATE INDEX IF NOT EXISTS wazuh_alert_group_batch_pending_idx ON wazuh_alert_group (batch_pending_at)
  WHERE batch_pending_at IS NOT NULL;
-- A temporary CVE mitigation in place: what it changed and the script that removes it after patching.
-- Kept apart from analysis, which every new analysis replaces.
ALTER TABLE wazuh_alert_group ADD COLUMN IF NOT EXISTS mitigation jsonb;
CREATE INDEX IF NOT EXISTS wazuh_alert_group_snoozed_idx ON wazuh_alert_group (snoozed_until)
  WHERE snoozed_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS wazuh_alert_group_status_idx ON wazuh_alert_group (status, last_seen DESC);
CREATE INDEX IF NOT EXISTS wazuh_alert_group_active_exec_idx ON wazuh_alert_group (exec_id) WHERE status = 'analyzing';

CREATE TABLE IF NOT EXISTS wazuh_alert_event (
  id bigserial PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now(),
  alert_ts timestamptz,
  group_id bigint REFERENCES wazuh_alert_group(id) ON DELETE CASCADE,
  agent text,
  rule_id text,
  level int,
  description text,
  srcip text,
  disposition text NOT NULL,
  raw jsonb
);
CREATE INDEX IF NOT EXISTS wazuh_alert_event_received_idx ON wazuh_alert_event (received_at DESC);
CREATE INDEX IF NOT EXISTS wazuh_alert_event_group_idx ON wazuh_alert_event (group_id, received_at DESC);

CREATE TABLE IF NOT EXISTS wazuh_false_positive (
  id bigserial PRIMARY KEY,
  rule_id text NOT NULL,
  agent text,            -- NULL = any agent
  srcip text,            -- NULL = any source
  match_pattern text,    -- optional case-insensitive regex on full_log
  reason text,
  created_by text NOT NULL DEFAULT 'agent',
  source_group_id bigint,
  created_at timestamptz NOT NULL DEFAULT now(),
  hits int NOT NULL DEFAULT 0,
  last_hit timestamptz,
  active boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS wazuh_false_positive_rule_idx ON wazuh_false_positive (rule_id) WHERE active;

INSERT INTO wazuh_agent_settings (key, value) VALUES ('max_tool_calls', '40') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS wazuh_tool_calls (exec_id text PRIMARY KEY, n int NOT NULL DEFAULT 0, last_at timestamptz NOT NULL DEFAULT now());
CREATE OR REPLACE FUNCTION wazuh_tool_tick(p_exec text) RETURNS int LANGUAGE sql AS $$
  INSERT INTO wazuh_tool_calls (exec_id, n) VALUES (coalesce(nullif(p_exec,''),'unknown'), 1)
  ON CONFLICT (exec_id) DO UPDATE SET n = wazuh_tool_calls.n + 1, last_at = now()
  RETURNING n $$;
-- BLOCKED replies per execution: after wazuh.max_blocked_calls (default 5) the guard tells the agent to write its
-- report instead of trying variants of a refused command (n8n/wazuh_guard.js).
ALTER TABLE wazuh_tool_calls ADD COLUMN IF NOT EXISTS blocked int NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION wazuh_tool_block(p_exec text) RETURNS int LANGUAGE sql AS $$
  INSERT INTO wazuh_tool_calls (exec_id, n, blocked) VALUES (coalesce(nullif(p_exec,''),'unknown'), 0, 1)
  ON CONFLICT (exec_id) DO UPDATE SET blocked = wazuh_tool_calls.blocked + 1, last_at = now()
  RETURNING blocked $$;
INSERT INTO wazuh_agent_settings (key, value) VALUES ('max_blocked_calls', '5') ON CONFLICT DO NOTHING;
-- Wall time per execution, from its first command: after wazuh.max_run_minutes (default 20; 0 = off) every further
-- read-only call tells the agent to write its report (n8n/wazuh_guard.js). Approved fix runs are not limited.
ALTER TABLE wazuh_tool_calls ADD COLUMN IF NOT EXISTS first_at timestamptz NOT NULL DEFAULT now();
INSERT INTO wazuh_agent_settings (key, value) VALUES ('max_run_minutes', '20') ON CONFLICT DO NOTHING;

INSERT INTO wazuh_agent_settings (key, value) VALUES ('max_fix_tool_calls', '20') ON CONFLICT DO NOTHING;
-- One row per "Take action" request. A running row whose exec_id matches the calling n8n
-- execution is what lets wazuh-ssh-guard pass write commands for that one fix run.
CREATE TABLE IF NOT EXISTS wazuh_remediation (
  id bigserial PRIMARY KEY,
  group_id bigint NOT NULL REFERENCES wazuh_alert_group(id) ON DELETE CASCADE,
  exec_id text,
  note text,
  status text NOT NULL DEFAULT 'running',   -- planning | awaiting_approval | rejected | expired | queued | running | fixed | partially_fixed | not_fixed | not_needed | failed
  requested_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  summary text,
  result jsonb
);
CREATE INDEX IF NOT EXISTS wazuh_remediation_group_idx ON wazuh_remediation (group_id, requested_at DESC);
-- Plan-then-execute: "Take action" first runs the fix agent read-only (status planning) to write a plan,
-- Robin approves it once (awaiting_approval -> queued/running), then the execute run works on its own.
ALTER TABLE wazuh_remediation ADD COLUMN IF NOT EXISTS plan jsonb;
ALTER TABLE wazuh_remediation ADD COLUMN IF NOT EXISTS approved_at timestamptz;

-- dashboard_url left empty (first install before the site settings were loaded) falls back to wazuh.dashboard_url
CREATE OR REPLACE FUNCTION wazuh_setting(k text) RETURNS text
LANGUAGE sql STABLE AS $$ SELECT coalesce(nullif((SELECT value FROM wazuh_agent_settings WHERE key = k), ''),
  CASE WHEN k = 'dashboard_url' THEN lab_site_text('wazuh.dashboard_url') END,
  (SELECT value FROM wazuh_agent_settings WHERE key = k)) $$;

CREATE OR REPLACE FUNCTION wazuh_sev_rank(s text) RETURNS int
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE lower(coalesce(s,'')) WHEN 'critical' THEN 4 WHEN 'high' THEN 3
         WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END $$;

CREATE OR REPLACE FUNCTION wazuh_token_ok(tok text) RETURNS boolean
LANGUAGE sql STABLE AS $$ SELECT coalesce(tok,'') <> '' AND tok = wazuh_setting('webhook_token') $$;

-- Inbox bundles: CVE findings bundle by affected package (any host), other findings by rule.
CREATE OR REPLACE FUNCTION wazuh_bundle_key(p_desc text, p_rule text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce('pkg:' || substring(p_desc FROM '^CVE-[0-9]+-[0-9]+ affects (.+)$'), 'rule:' || coalesce(p_rule, '?')) $$;

-- Evidence-gated, additive labels. Raw Wazuh text and fingerprints remain
-- canonical for provenance and CVE/package grouping.
CREATE OR REPLACE FUNCTION wazuh_display_description(p_rule text, p_raw jsonb)
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN p_rule = '40101'
      AND p_raw->>'full_log' ~* ' bazarr su\[[0-9]+\]: .*session opened for user nobody\(uid=65534\) by \(uid=0\)'
      THEN 'Bazarr switched from root to nobody via su'
    WHEN p_rule = '87702' AND p_raw->>'location' LIKE '%opnsense_syslog.log'
      AND p_raw->>'full_log' ~ 'filterlog\[[0-9]+\]: .*[,](block|reject),'
      THEN CASE WHEN p_raw#>>'{data,dstip}' = lab_site_text('wazuh.manager') AND p_raw#>>'{data,dstport}' = '1514'
                THEN 'OPNsense blocked Wazuh agent traffic from ' || coalesce(nullif(p_raw#>>'{data,srcip}', ''), 'an unknown source')
                ELSE 'OPNsense blocked traffic from ' || coalesce(nullif(p_raw#>>'{data,srcip}', ''), 'an unknown source') END
    ELSE NULL
  END $$;

-- ---------------------------------------------------------------- ingest
-- Human context: per host (agent name) and a per-group timeline of notes, checks, analyses, fixes.
CREATE TABLE IF NOT EXISTS wazuh_host_context (
  agent text PRIMARY KEY,
  context text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS wazuh_group_activity (
  id bigserial PRIMARY KEY,
  group_id bigint NOT NULL REFERENCES wazuh_alert_group(id) ON DELETE CASCADE,
  ts timestamptz NOT NULL DEFAULT now(),
  kind text NOT NULL,          -- note | investigation | analysis | fix | status
  actor text NOT NULL,         -- human | agent
  text text,
  status text,                 -- investigations: running | done | failed
  exec_id text,
  data jsonb
);
CREATE INDEX IF NOT EXISTS wazuh_group_activity_group_idx ON wazuh_group_activity (group_id, ts DESC);
CREATE INDEX IF NOT EXISTS wazuh_group_activity_recheck_idx ON wazuh_group_activity (ts)
  WHERE kind = 'snooze_recheck';
INSERT INTO wazuh_agent_settings (key, value) VALUES ('max_concurrent_checks', '2') ON CONFLICT DO NOTHING;

-- Everything the agents should know beyond the alert: host context, Robin's notes, recent checks and fixes.
CREATE OR REPLACE FUNCTION wazuh_group_context(p_gid bigint) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'host_context', (SELECT c.context FROM wazuh_host_context c JOIN wazuh_alert_group g ON g.agent = c.agent WHERE g.id = p_gid),
    'notes', (SELECT coalesce(jsonb_agg(jsonb_build_object('ts', ts, 'text', text) ORDER BY ts), '[]')
                FROM wazuh_group_activity WHERE group_id = p_gid AND kind IN ('note','status') AND actor = 'human' AND coalesce(text,'') <> ''),
    'checks', (SELECT coalesce(jsonb_agg(jsonb_build_object('ts', ts, 'question', text, 'answer', lab_left(data->>'answer', 1500)) ORDER BY ts), '[]')
                FROM (SELECT * FROM wazuh_group_activity WHERE group_id = p_gid AND kind = 'investigation' AND status = 'done' ORDER BY ts DESC LIMIT 4) x),
    'fixes', (SELECT coalesce(jsonb_agg(jsonb_build_object('ts', requested_at, 'status', status, 'note', note, 'summary', summary) ORDER BY requested_at), '[]')
                FROM (SELECT * FROM wazuh_remediation WHERE group_id = p_gid ORDER BY requested_at DESC LIMIT 3) x)) $$;

-- The triage prompt payload (shared by alert ingest and the dashboard's Re-analyse).
-- A legacy group can contain multiple CVEs. Rechecks of a CVE-specific group
-- must use the matching event even if its historical events include other CVEs.
CREATE OR REPLACE FUNCTION wazuh_latest_group_alert(p_gid bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT e.raw FROM wazuh_alert_event e JOIN wazuh_alert_group g ON g.id = e.group_id
   WHERE g.id = p_gid AND (
     g.fingerprint NOT LIKE '%|CVE-%' OR g.fingerprint LIKE '%|' || upper(e.raw#>>'{data,vulnerability,cve}'))
   ORDER BY e.received_at DESC, e.id DESC LIMIT 1;
$$;

-- A saved, unanswered repair plan can be approved
-- and run from the Inbox: the saved verdict rebuilds the same script, which re-checks its preconditions.
CREATE OR REPLACE FUNCTION wazuh_saved_plan(p_gid bigint) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('command_id', c.id, 'at', c.requested_at, 'host', c.host, 'plan', lab_left(c.reason, 3000), 'command', c.command)
  FROM wazuh_alert_group g
  CROSS JOIN LATERAL (SELECT * FROM kuma_command k WHERE k.agent = 'wazuh' AND k.class = 'repair_plan' AND k.status <> 'preapproved'
                        AND k.service ~ ('Wazuh group #' || g.id || '$') ORDER BY k.id DESC LIMIT 1) c
  WHERE g.id = p_gid AND g.status = 'needs_action' AND g.analysis->>'guarded_plan_ready' = 'true'
    AND c.status = 'expired' AND (g.snoozed_until IS NULL OR g.snoozed_until <= now())
    AND NOT EXISTS (SELECT 1 FROM wazuh_group_activity a WHERE a.group_id = g.id
                    AND a.data->>'approved_saved_plan' = c.id::text);
$$;

CREATE OR REPLACE FUNCTION wazuh_can_prepare_repair(p_gid bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT wazuh_saved_plan(p_gid) IS NOT NULL OR coalesce((
    SELECT g.status = 'needs_action' AND g.snoozed_until IS NULL AND g.analysis->>'verdict' = 'needs_action'
      AND g.agent = ANY (lab_site_list('wazuh.oom_repair_hosts')) AND e.raw->>'full_log' ~ 'Memory cgroup out of memory: Killed process [0-9]+'
    FROM wazuh_alert_group g
    CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS raw) e
    WHERE g.id = p_gid
  ), false);
$$;

CREATE OR REPLACE FUNCTION wazuh_group_payload(p_gid bigint, p jsonb, p_prev_status text, p_prev_summary text) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'group_id', g.id, 'fingerprint', g.fingerprint, 'agent', g.agent, 'rule_id', g.rule_id,
    'level', coalesce((p->'rule'->>'level')::int, g.max_level), 'description', g.description,
    'display_description', g.display_description, 'srcip', g.srcip,
    'group_count', g.count, 'first_seen', g.first_seen,
    'previous_status', p_prev_status, 'previous_summary', p_prev_summary,
    'previous_package_evidence', CASE WHEN g.analysis#>>'{package_evidence,observed_at}' IS NOT NULL
      THEN g.analysis->'package_evidence' ELSE g.analysis->'last_verified_package' END,
    'mitigation_applied_at', g.mitigation_applied_at,
    'mitigation', g.mitigation,
    'events_24h', (SELECT count(*) FROM wazuh_alert_event WHERE group_id = g.id AND received_at > now() - interval '24 hours'),
    'same_rule_other_agents_24h', (SELECT coalesce(jsonb_agg(DISTINCT agent), '[]') FROM wazuh_alert_event
                                    WHERE rule_id = g.rule_id AND agent <> g.agent AND received_at > now() - interval '24 hours'),
    'fp_rules_for_rule', (SELECT coalesce(jsonb_agg(jsonb_build_object('id',id,'agent',agent,'srcip',srcip,'pattern',match_pattern,'reason',reason)), '[]')
                            FROM (SELECT * FROM wazuh_false_positive WHERE rule_id = g.rule_id ORDER BY created_at DESC LIMIT 5) x),
    'auto_remediate', wazuh_setting('auto_remediate'),
    'context', wazuh_group_context(g.id),
    'alert', p)
  FROM wazuh_alert_group g WHERE g.id = p_gid $$;

CREATE OR REPLACE FUNCTION wazuh_analyses_last_hour() RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT (SELECT count(*) FROM wazuh_alert_event
          WHERE disposition = 'analyzed' AND received_at > now() - interval '1 hour')
       + (SELECT count(DISTINCT exec_id) + count(*) FILTER (WHERE exec_id IS NULL) FROM wazuh_group_activity
          WHERE kind = 'snooze_recheck' AND ts > now() - interval '1 hour');
$$;

-- A failed analysis gets one automatic retry before it asks Robin (wazuh_claim_snoozed). One whose worker died
-- (lease expired twice, so the investigation never finished) is the hub's fault, not the finding's: it keeps
-- being retried every 6 h, at most 3 times in 7 days, before it asks.
CREATE OR REPLACE FUNCTION wazuh_retry_pending(p_gid bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT g.status = 'error' AND g.snoozed_until IS NULL AND g.recheck_requested_at IS NULL
      AND (g.analyzed_at > now() - interval '2 days'
           AND NOT EXISTS (SELECT 1 FROM wazuh_group_activity a WHERE a.group_id = g.id AND a.kind = 'snooze_recheck'
                             AND a.data->>'auto_retry' = 'true' AND a.ts > now() - interval '2 days')
        OR g.summary = 'Investigation did not finish. Manual attention is needed.'
           AND (SELECT count(*) FROM wazuh_group_activity a WHERE a.group_id = g.id AND a.kind = 'snooze_recheck'
                  AND a.data->>'auto_retry' = 'true' AND a.ts > now() - interval '7 days') < 3
           AND NOT EXISTS (SELECT 1 FROM wazuh_group_activity a WHERE a.group_id = g.id AND a.kind = 'snooze_recheck'
                             AND a.data->>'auto_retry' = 'true' AND a.ts > now() - interval '6 hours'))
    FROM wazuh_alert_group g WHERE g.id = p_gid), false) $$;

-- What the Inbox shows for Wazuh: unresolved, not snoozed, not queued for a re-investigation,
-- plan not already answered, not waiting for its auto-retry.
CREATE OR REPLACE FUNCTION wazuh_inbox_open() RETURNS SETOF wazuh_alert_group LANGUAGE sql STABLE AS $$
  SELECT g.* FROM wazuh_alert_group g
   -- a finding whose repair plan was answered but is still open (repair failed or denied) stays here:
   -- the agent will not ask again, so Robin has to close it (Inbox shows it as plan_decided)
   WHERE g.status IN ('needs_action', 'error') AND g.snoozed_until IS NULL AND g.recheck_requested_at IS NULL
     AND NOT wazuh_retry_pending(g.id) $$;

-- The scheduler claims one due finding per execution. Alert ingest and manual
-- re-analysis use the same lock and analysis state.
-- Owned body: the caller holds the lock and owns Wazuh (n8n's wazuh_claim_snoozed or wazuh_native_claim).
CREATE OR REPLACE FUNCTION wazuh_cve_batch_key(p_agent text, p_alert jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p_alert#>>'{agent,id}' ~ '^[0-9]+$' AND p_alert#>>'{agent,id}' <> '000'
    AND upper(p_alert#>>'{data,vulnerability,cve}') ~ '^CVE-[0-9]{4}-[0-9]{4,}$'
    AND lower(coalesce(p_alert#>>'{data,vulnerability,package,type}', '')) IN ('', 'deb')
    AND p_alert#>>'{data,vulnerability,package,name}' ~ '^[a-z0-9][a-z0-9+.-]{1,127}(:[a-z0-9][a-z0-9-]{0,31})?$'
    AND p_alert#>>'{data,vulnerability,package,version}' ~ '^[0-9][a-zA-Z0-9.+:~-]{0,127}$'
    THEN jsonb_build_array(p_alert#>>'{agent,id}', p_agent, nullif(p_alert#>>'{agent,ip}', 'any'),
      p_alert#>>'{data,vulnerability,package,name}', p_alert#>>'{data,vulnerability,package,version}') END;
$$;

-- Is the CVE's intel row (sql/cve_intel.sql, applied after this file) due for a refresh?
-- Never fails when cve_intel.sql is not applied yet: the table and its functions are probed at
-- runtime and the row lookup runs as dynamic SQL, so this file also applies to an empty database
-- before cve_intel.sql exists.
CREATE OR REPLACE FUNCTION wazuh_intel_refresh_due(p_cve text) RETURNS boolean
LANGUAGE plpgsql STABLE AS $$
DECLARE v_due boolean := false;
BEGIN
  IF coalesce(p_cve, '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$' THEN RETURN false; END IF;
  IF to_regclass('cve_intel') IS NULL OR to_regprocedure('cve_intel_get(text)') IS NULL
     OR to_regprocedure('cve_intel_save(text, jsonb)') IS NULL THEN
    RETURN false;
  END IF;
  EXECUTE 'SELECT NOT EXISTS (SELECT 1 FROM cve_intel WHERE cve = $1 AND (refresh_after IS NULL OR refresh_after > now()))'
    INTO v_due USING upper(p_cve);
  RETURN coalesce(v_due, false);
END $$;

CREATE OR REPLACE FUNCTION wazuh_claim_snoozed_owned(p_exec text, p_batch boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE g wazuh_alert_group; v_alert jsonb; v_retry boolean; maintenance boolean; v_intel boolean;
BEGIN
  IF wazuh_analyses_last_hour() >= wazuh_setting('max_analyses_per_hour')::int
     OR (SELECT count(DISTINCT exec_id) FROM wazuh_alert_group WHERE status = 'analyzing'
         AND analysis_started_at > now() - interval '30 minutes') >= wazuh_setting('max_concurrent')::int THEN
    RETURN NULL;
  END IF;
  maintenance := lab_maintenance_active();
  SELECT * INTO g FROM wazuh_alert_group
   WHERE (recheck_requested_at IS NOT NULL AND status NOT IN ('analyzing', 'remediating')
          AND (snoozed_until IS NULL OR snoozed_until <= now()))
      OR (NOT maintenance AND (
            (snoozed_until <= now() AND status IN ('needs_action', 'error') AND analysis->>'policy' IS DISTINCT FROM 'vendor_cve')
         OR (wazuh_runtime() = 'native' AND status = 'needs_action' AND snoozed_until IS NULL
             AND analysis->>'patch_available' = 'false' AND fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
             AND analyzed_at <= now() - interval '7 days')
         -- scheduled recheck of an unpatched high/critical CVE whose patch state is unknown or
         -- available but was not acted on: requeue after 72 h (the patch_available=false weekly
         -- check above covers the known-unpatched case)
         OR (wazuh_runtime() = 'native' AND status = 'needs_action' AND snoozed_until IS NULL
             AND fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
             AND mitigation_applied_at IS NULL
             AND wazuh_sev_rank(severity) >= wazuh_sev_rank('high')
             AND analysis->>'policy' IS DISTINCT FROM 'vendor_cve'   -- wazuh_vendor_sweep_store closes these
             AND coalesce(analysis->>'patch_available', '') IN ('', 'true')
             AND coalesce(analyzed_at, last_seen) <= now() - interval '72 hours')
         OR (status = 'error' AND analyzed_at < now() - interval '30 minutes' AND wazuh_retry_pending(id))
         OR (p_batch AND batch_pending_at <= clock_timestamp() - interval '15 seconds'
             AND status = 'suppressed' AND snoozed_until IS NULL)
         OR (maintenance_deferred_at IS NOT NULL AND snoozed_until IS NULL
             AND status NOT IN ('analyzing', 'remediating', 'known')
             AND (resolved_at IS NULL OR resolved_at < maintenance_deferred_at))))
   -- a re-check of an open finding (Inbox / bulk re-investigate) goes before re-checks of closed ones and snooze expiries
   ORDER BY (recheck_requested_at IS NOT NULL AND status IN ('needs_action', 'error')) DESC,
            coalesce(recheck_requested_at, snoozed_until, maintenance_deferred_at, batch_pending_at,
              analyzed_at + CASE WHEN status = 'error' THEN interval '30 minutes' ELSE interval '7 days' END), id LIMIT 1 FOR UPDATE;
  IF NOT FOUND THEN RETURN NULL; END IF;
  v_retry := g.status = 'error' AND g.recheck_requested_at IS NULL AND g.snoozed_until IS NULL AND g.maintenance_deferred_at IS NULL;

  v_alert := wazuh_latest_group_alert(g.id);
  IF v_alert IS NULL THEN
    UPDATE wazuh_alert_group SET snoozed_until = NULL, recheck_requested_at = NULL, recheck_note = NULL, maintenance_deferred_at = NULL, status = 'error', analyzed_at = now(), exec_id = p_exec,
      summary = 'Scheduled recheck could not start because the original alert is unavailable.'
    WHERE id = g.id;
    RETURN NULL;
  END IF;
  UPDATE wazuh_alert_group SET snoozed_until = NULL, recheck_requested_at = NULL, recheck_note = NULL, status = 'analyzing',
    maintenance_deferred_at = NULL, resolved_at = CASE WHEN g.maintenance_deferred_at IS NOT NULL THEN NULL ELSE resolved_at END,
    batch_pending_at = NULL, analysis_started_at = now(), exec_id = p_exec, notified_at = NULL WHERE id = g.id;
  IF g.recheck_requested_at IS NOT NULL THEN
    -- the note goes in as a human status line so wazuh_group_context hands it to the analyst
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (g.id, 'status', 'human', g.recheck_note, '{"to":"re-analyse"}');
  END IF;
  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
  VALUES (g.id, 'snooze_recheck', 'agent',
    CASE WHEN g.recheck_requested_at IS NOT NULL THEN 'Re-investigation requested from Incidents started.'
         WHEN g.maintenance_deferred_at IS NOT NULL AND g.snoozed_until IS NULL THEN 'Investigation deferred by the maintenance window started.'
         WHEN g.batch_pending_at IS NOT NULL THEN 'Investigation queued during an alert burst started.'
     WHEN v_retry THEN 'The last investigation failed (' || lab_left(coalesce(g.summary, '?'), 120) || '). Automatic retry started.'
         WHEN g.analysis->>'triage' = 'awaiting_host' THEN 'Host evidence recheck started.'
         WHEN g.analysis->>'batch_followup' = 'evidence' THEN 'Automatic package evidence recheck started.'
         WHEN g.analysis->>'patch_available' = 'false' THEN 'Scheduled patch recheck started.'
         WHEN g.snoozed_until IS NULL AND g.status = 'needs_action' AND g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
              AND g.mitigation_applied_at IS NULL AND wazuh_sev_rank(g.severity) >= wazuh_sev_rank('high')
              AND coalesce(g.analysis->>'patch_available', '') IN ('', 'true')
              AND coalesce(g.analyzed_at, g.last_seen) <= now() - interval '72 hours'
           THEN 'Scheduled recheck of an unmitigated high/critical CVE started (72 h).'
         ELSE 'Snooze expired. Scheduled recheck started.' END, p_exec,
    CASE WHEN v_retry THEN '{"auto_retry":true}'::jsonb END);
  -- A patch-variant recheck (known unpatched, or mitigated) also asks for an intel refresh when the
  -- CVE's intel row is due: new vendor mitigations surface on the weekly check. The hub collects
  -- (cve_intel_save requeues research on a sha change); the SQL only marks the claim.
  v_intel := g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
             AND (g.analysis->>'patch_available' = 'false' OR g.mitigation_applied_at IS NOT NULL)
             AND wazuh_intel_refresh_due(substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$'));
  RETURN wazuh_group_payload(g.id, v_alert, g.status, g.summary)
    || CASE WHEN g.recheck_requested_at IS NULL AND g.analysis->>'batch_followup' IN ('evidence', 'host', 'vendor')
            THEN '{"batch_seed":true,"batch_followup":true}'::jsonb
            WHEN g.recheck_requested_at IS NULL AND (g.maintenance_deferred_at IS NOT NULL OR g.batch_pending_at IS NOT NULL)
            THEN '{"batch_seed":true}'::jsonb ELSE '{}'::jsonb END
    || CASE WHEN v_intel THEN '{"needs_intel_refresh":true}'::jsonb ELSE '{}'::jsonb END;
END $$;

CREATE OR REPLACE FUNCTION wazuh_claim_snoozed_owned(p_exec text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT wazuh_claim_snoozed_owned(p_exec, false);
$$;

CREATE OR REPLACE FUNCTION wazuh_claim_snoozed(p_exec text) RETURNS TABLE (r jsonb) LANGUAGE plpgsql AS $$
DECLARE v jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() = 'native' THEN RETURN; END IF;
  v := wazuh_claim_snoozed_owned(p_exec);
  IF v IS NOT NULL THEN RETURN QUERY SELECT v; END IF;
END $$;

-- ---------------------------------------------------------------- vulnerability shortcuts (no LLM run)
-- Three patterns that made up most Wazuh agent spend (gap review 2026-11-29) are decided here, before the
-- analyst is called. Each writes a normal verdict with analysis.policy so the UI and the brief show why.
-- 1 kernel_in_container: an LXC guest never boots its installed kernel packages. Use explicit CMDB
--   virtualization evidence where present, or the existing Proxmox kernel heuristic.
-- 2 covered_by: another CVE in the same package version on the same host already has an open finding
--   (needs_action) whose CVE Wazuh rates at least as severe - it joins that finding as 'known' until the version changes.
-- 3 same_cve_version: the same CVE in the same package version was judged a false positive (LLM verdict,
--   confidence >= 0.8, patch_available not false) on another host in the last 30 days. Kernel packages
--   qualify only when this host is running that kernel ABI.
-- p_static_only: after a package version change only the version-independent policies apply
-- (personal device, kernel in a container); covered_by / same_cve_version need a fresh analysis of the new version.
DROP FUNCTION IF EXISTS wazuh_vuln_shortcut(bigint, jsonb);
CREATE OR REPLACE FUNCTION wazuh_vuln_shortcut(p_group bigint, p jsonb, p_static_only boolean DEFAULT false) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  g wazuh_alert_group;
  o wazuh_alert_group;
  v_cve text := upper(p#>>'{data,vulnerability,cve}');
  v_pkg text := p#>>'{data,vulnerability,package,name}';
  v_ver text := p#>>'{data,vulnerability,package,version}';
  v_sev text := lower(coalesce(p#>>'{data,vulnerability,severity}', ''));
  v_kernel text;
  v_lxc boolean;
  v_kpkg boolean;
  v_level int := coalesce((p->'rule'->>'level')::int, 0);
  v_policy text; v_summary text; v_status text; v_conf numeric := 1;
BEGIN
  IF coalesce(p->'rule'->>'id', '') NOT IN ('23503', '23504', '23505', '23506', '23507')
     OR coalesce(v_cve, '') !~ '^CVE-[0-9]{4}-[0-9]+$' OR coalesce(v_pkg, '') = '' OR coalesce(v_ver, '') = '' THEN
    RETURN NULL;
  END IF;
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND OR g.mitigation_applied_at IS NOT NULL OR g.recheck_requested_at IS NOT NULL THEN RETURN NULL; END IF;
  SELECT substring(e.details->>'description' FROM 'kernel Linux ([^ ,)]+)'),
         (e.details->>'description') ~ '(^|[ ,(])virt lxc([ ,)]|$)'
    INTO v_kernel, v_lxc
    FROM lab_cmdb_entity e
   WHERE e.entity IN ('server:' || g.agent, 'server:' || coalesce(p->'agent'->>'ip', ''))
   ORDER BY ((e.details->>'description') ~ '(^|[ ,(])virt lxc([ ,)]|$)') DESC NULLS LAST,
            (e.entity = 'server:' || coalesce(p->'agent'->>'ip', '')) DESC
   LIMIT 1;
  v_kpkg := v_pkg ~ '^linux-(image|headers|modules)(-|$)';

  IF lab_personal_device(g.agent, p->'agent'->>'ip') THEN
    v_policy := 'personal_device'; v_status := 'known';
    v_summary := format('%s on %s %s: personal device (setting wazuh.personal_devices), updated by its owner. Syndex does not investigate, SSH into or patch it.',
                        v_cve, v_pkg, v_ver);
  END IF;

  IF v_policy IS NULL AND v_kpkg AND (v_lxc OR (v_kernel ~ '-pve$' AND v_pkg !~ 'pve')) THEN
    v_policy := 'kernel_in_container'; v_status := 'false_positive';
    v_summary := format('%s %s is not applicable to %s in this container: it uses the host kernel%s and never boots this package. Track kernel CVEs on the host.',
                        v_pkg, v_ver, v_cve, coalesce(' (' || v_kernel || ')', ''));
  END IF;

  IF v_policy IS NULL AND NOT p_static_only THEN
    -- like for like: Wazuh's own severity of the open finding's CVE must be at least this CVE's
    SELECT og.* INTO o FROM wazuh_alert_group og
      JOIN LATERAL (SELECT e.raw#>>'{data,vulnerability,package,version}' ver, lower(e.raw#>>'{data,vulnerability,severity}') sev
                      FROM wazuh_alert_event e WHERE e.group_id = og.id ORDER BY e.id DESC LIMIT 1) le ON true
     WHERE og.id <> g.id AND og.agent = g.agent AND og.rule_id LIKE '235%' AND og.status = 'needs_action'
       AND og.description LIKE '% affects ' || v_pkg AND og.analyzed_at > now() - interval '30 days'
       AND og.analysis->>'policy' IS NULL AND le.ver = v_ver
       AND wazuh_sev_rank(le.sev) >= greatest(wazuh_sev_rank(v_sev), 1)
     ORDER BY wazuh_sev_rank(le.sev) DESC, og.analyzed_at DESC LIMIT 1;
    IF FOUND THEN
      v_policy := 'covered_by'; v_status := 'known'; v_conf := o.confidence;
      v_summary := format('Covered by finding #%s: %s %s on this host is already open there (%s). %s is another CVE in the same build and is fixed by the same update; it is re-analysed if the package version changes.',
                          o.id, v_pkg, v_ver, coalesce(o.severity, '?'), v_cve);
    END IF;
  END IF;

  IF v_policy IS NULL AND NOT p_static_only AND (NOT v_kpkg OR (v_kernel IS NOT NULL AND position(v_kernel IN v_pkg) > 0)) THEN
    SELECT og.* INTO o FROM wazuh_alert_group og
     WHERE og.id <> g.id AND og.agent <> g.agent AND og.status = 'false_positive' AND og.verdict = 'false_positive'
       AND (og.fingerprint LIKE '%|' || v_cve OR og.description LIKE v_cve || ' affects %')
       AND og.analyzed_at > now() - interval '30 days' AND og.analysis->>'policy' IS NULL
       AND coalesce(og.confidence, 0) >= 0.8 AND coalesce(og.analysis->>'patch_available', '') <> 'false'
       AND (SELECT e.raw#>>'{data,vulnerability,package,name}' || ' ' || (e.raw#>>'{data,vulnerability,package,version}')
              FROM wazuh_alert_event e WHERE e.group_id = og.id ORDER BY e.id DESC LIMIT 1) = v_pkg || ' ' || v_ver
     ORDER BY og.confidence DESC, og.analyzed_at DESC LIMIT 1;
    IF FOUND THEN
      v_policy := 'same_cve_version'; v_status := 'false_positive'; v_conf := o.confidence;
      v_summary := format('Same build as %s (finding #%s), where %s was judged not applicable: %s', o.agent, o.id, v_cve, lab_left(o.summary, 600));
    END IF;
  END IF;

  IF v_policy IS NULL THEN RETURN NULL; END IF;
  UPDATE wazuh_alert_group SET status = v_status, verdict = CASE WHEN v_status = 'known' THEN 'needs_action' ELSE 'false_positive' END,
         severity = CASE WHEN v_policy = 'personal_device' THEN 'low' WHEN v_status = 'known' THEN coalesce(o.severity, 'medium') ELSE 'low' END,
         confidence = v_conf, summary = v_summary, root_cause = v_summary,
         analysis = jsonb_build_object('policy', v_policy, 'summary', v_summary, 'package', v_pkg, 'version', v_ver,
                      'running_kernel', v_kernel, 'covered_by', CASE WHEN v_policy = 'covered_by' THEN o.id END,
                      'reused_from', CASE WHEN v_policy = 'same_cve_version' THEN o.id END),
         analyzed_at = now(), analyzed_level = greatest(coalesce(analyzed_level, 0), v_level),
         snoozed_until = NULL, maintenance_deferred_at = NULL, resolved_at = NULL
   WHERE id = g.id;
  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
  VALUES (g.id, 'analysis', 'agent', 'Decided without an LLM run (' || v_policy || '): ' || v_summary,
          jsonb_build_object('policy', v_policy, 'ref', o.id));
  RETURN jsonb_build_object('policy', v_policy, 'status', v_status, 'reason', v_policy || coalesce(' #' || o.id, ''));
END $$;

CREATE OR REPLACE FUNCTION wazuh_runtime() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM lab_settings WHERE key = 'wazuh.runtime') = 'native'
              THEN 'native' ELSE 'n8n' END
$$;

CREATE TABLE IF NOT EXISTS wazuh_native_analysis (
  exec_id bigint PRIMARY KEY,
  group_id bigint NOT NULL REFERENCES wazuh_alert_group(id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  queued_at timestamptz NOT NULL DEFAULT now(),
  claimed_at timestamptz
);
ALTER TABLE wazuh_native_analysis ADD COLUMN IF NOT EXISTS lease_until timestamptz;
ALTER TABLE wazuh_native_analysis ADD COLUMN IF NOT EXISTS recovery_attempt integer NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS wazuh_native_digest (
  hour timestamptz PRIMARY KEY,
  counts jsonb NOT NULL,
  available_at timestamptz NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  lease text UNIQUE,
  lease_until timestamptz,
  delivered_at timestamptz
);

CREATE OR REPLACE FUNCTION wazuh_ingest_owned(p jsonb, p_exec text, p_token text) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  v_agent text := coalesce(nullif(p->'agent'->>'name',''), nullif(p->'agent'->>'ip',''), 'unknown');
  v_rule  text := coalesce(p->'rule'->>'id', 'unknown');
  v_level int  := coalesce((p->'rule'->>'level')::int, 0);
  v_desc  text := coalesce(p->'rule'->>'description', '');
  v_src   text := coalesce(p->'data'->>'srcip', p->'data'->>'src_ip', p->'data'->'win'->'eventdata'->>'ipAddress', '');
  v_log   text := coalesce(p->>'full_log', '');
  v_ts    timestamptz;
  v_fp    text;
  v_cve   text := upper(p#>>'{data,vulnerability,cve}');
  g       wazuh_alert_group;
  f       wazuh_false_positive;
  v_disp  text;
  v_reason text;
  v_analyzed_hour int;
  v_running int;
  v_eligible boolean;
  v_package_changed boolean;
  v_host_recheck boolean := false;
  v_fim_path text := p#>>'{syscheck,path}';
  v_short jsonb;
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN
    RETURN jsonb_build_object('analyze','no','rejected',true,'reason','bad token');
  END IF;
  IF p IS NULL OR p->'rule' IS NULL THEN
    RETURN jsonb_build_object('analyze','no','rejected',true,'reason','no rule in payload');
  END IF;
  BEGIN v_ts := (p->>'timestamp')::timestamptz; EXCEPTION WHEN others THEN v_ts := now(); END;
  v_fp := v_agent || '|' || v_rule || '|' || v_src;
  IF v_cve ~ '^CVE-[0-9]{4}-[0-9]+$' THEN v_fp := v_fp || '|' || v_cve; END IF;

  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));

  INSERT INTO wazuh_alert_group AS t (fingerprint, agent, rule_id, rule_level, max_level, description, display_description, srcip, rule_groups, count)
  VALUES (v_fp, v_agent, v_rule, v_level, v_level, v_desc, wazuh_display_description(v_rule, p), v_src,
          ARRAY(SELECT jsonb_array_elements_text(coalesce(p->'rule'->'groups','[]'::jsonb))), 1)
  ON CONFLICT (fingerprint) DO UPDATE
    SET count = t.count + 1, last_seen = now(), rule_level = EXCLUDED.rule_level,
        max_level = greatest(t.max_level, EXCLUDED.rule_level), description = EXCLUDED.description,
        display_description = coalesce(EXCLUDED.display_description, t.display_description)
  RETURNING * INTO g;

  v_package_changed := wazuh_runtime() = 'native' AND g.status IN ('needs_action','benign','false_positive','known')
    AND v_ts >= g.analyzed_at AND nullif(p#>>'{data,vulnerability,package,version}', '') IS NOT NULL
    AND p#>>'{data,vulnerability,package,version}' IS DISTINCT FROM
        wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,version}'
    AND p#>>'{data,vulnerability,package,name}' = wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,name}';

  -- A fresh event from the same enrolled agent is a reason to try an offline host again.
  IF wazuh_runtime() = 'native' AND coalesce(p#>>'{agent,id}', '') ~ '^[0-9]+$'
     AND p#>>'{agent,id}' <> '000' AND v_ts BETWEEN now() - interval '5 minutes' AND now() + interval '1 minute' THEN
    UPDATE wazuh_alert_group SET snoozed_until = now()
     WHERE agent = v_agent AND status = 'needs_action' AND analysis->>'triage' = 'awaiting_host'
       AND analyzed_at < v_ts - interval '2 minutes' AND snoozed_until > now()
       AND snoozed_until <= analyzed_at + interval '6 hours 1 minute'
       AND wazuh_latest_group_alert(id)#>>'{agent,id}' = p#>>'{agent,id}';
    v_host_recheck := FOUND;
    -- For open package findings, a matching configuration event invalidates the old exposure assessment.
    IF p#>>'{syscheck,event}' IN ('added', 'modified', 'deleted') AND starts_with(v_fim_path, '/etc/') THEN
      WITH packages AS (
        SELECT id, split_part(analysis#>>'{package_evidence,package}', ':', 1) pkg
        FROM wazuh_alert_group
        WHERE agent = v_agent AND status = 'needs_action' AND snoozed_until IS NULL
          AND analyzed_at < v_ts - interval '2 minutes' AND fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
          AND wazuh_latest_group_alert(id)#>>'{agent,id}' = p#>>'{agent,id}'
      )
      UPDATE wazuh_alert_group c SET snoozed_until = now(),
        analysis = c.analysis || '{"evidence_freshness":"unverified","local_exposure":"unknown"}'::jsonb
       FROM packages x WHERE x.id = c.id AND nullif(x.pkg, '') IS NOT NULL AND (
         v_fim_path IN ('/etc/' || x.pkg || '.conf', '/etc/systemd/system/' || x.pkg || '.service')
         OR starts_with(v_fim_path, '/etc/' || x.pkg || '/')
         OR starts_with(v_fim_path, '/etc/systemd/system/' || x.pkg || '.service.d/'));
      v_host_recheck := v_host_recheck OR FOUND;
    END IF;
  END IF;

  -- 1. known false positive?
  SELECT * INTO f FROM wazuh_false_positive
   WHERE active AND rule_id = v_rule
     -- A broad rule-level FP must never suppress a CVE. CVE-specific rules
     -- carry a pattern generated from the CVE id and remain eligible.
     AND (v_cve IS NULL OR v_cve !~ '^CVE-[0-9]{4}-[0-9]+$'
          OR match_pattern = '(^|[^[:alnum:]-])' || v_cve || '$')
     AND (agent IS NULL OR agent = v_agent)
     AND (srcip IS NULL OR srcip = v_src)
     AND (match_pattern IS NULL OR concat_ws(E'\n', v_log, v_cve) ~* match_pattern)
   ORDER BY (agent IS NOT NULL)::int + (srcip IS NOT NULL)::int + (match_pattern IS NOT NULL)::int DESC
   LIMIT 1;
  IF FOUND THEN
    UPDATE wazuh_false_positive SET hits = hits + 1, last_hit = now() WHERE id = f.id;
    UPDATE wazuh_alert_group SET status = 'false_positive', fp_rule_id = f.id, snoozed_until = NULL,
      maintenance_deferred_at = NULL, batch_pending_at = NULL
     WHERE id = g.id AND status NOT IN ('analyzing');
    v_disp := 'false_positive'; v_reason := 'matches false-positive rule #' || f.id;
  ELSE
    v_eligible := CASE
      WHEN v_package_changed THEN true
      WHEN g.snoozed_until IS NOT NULL THEN false
      WHEN g.status = 'known' AND g.analysis->>'policy' = 'covered_by' THEN true
      WHEN g.status IN ('remediating','known') THEN false
      WHEN g.status = 'analyzing' AND g.analysis_started_at > now() - interval '30 minutes' THEN false
      WHEN g.status IN ('new','suppressed','analyzing') THEN true
      WHEN g.status = 'resolved' THEN coalesce(v_ts, now()) > coalesce(g.resolved_at, '-infinity'::timestamptz)
      WHEN v_level > coalesce(g.analyzed_level, 0) THEN true
      WHEN g.analyzed_at < now() - make_interval(hours => wazuh_setting('reanalyze_after_hours')::int)
           AND g.status IN ('benign','false_positive') THEN true
      ELSE false END;
    IF v_eligible THEN v_short := wazuh_vuln_shortcut(g.id, p, coalesce(v_package_changed, false)); END IF;
    IF NOT v_eligible THEN
      v_disp := 'deduped'; v_reason := 'group ' || g.id || ' already ' || g.status;
    ELSIF v_short IS NOT NULL THEN
      v_disp := CASE WHEN v_short->>'status' = 'known' THEN 'deduped' ELSE 'false_positive' END;
      v_reason := 'policy ' || (v_short->>'reason');
    ELSIF lab_maintenance_active() THEN
      v_disp := 'suppressed'; v_reason := 'maintenance window';
      UPDATE wazuh_alert_group SET maintenance_deferred_at = coalesce(maintenance_deferred_at, now()) WHERE id = g.id;
    ELSE
      SELECT wazuh_analyses_last_hour() INTO v_analyzed_hour;
      SELECT count(DISTINCT exec_id) INTO v_running FROM wazuh_alert_group
       WHERE status = 'analyzing' AND analysis_started_at > now() - interval '30 minutes';
      IF v_analyzed_hour >= wazuh_setting('max_analyses_per_hour')::int THEN
        v_disp := 'suppressed'; v_reason := 'hourly analysis budget used';
      ELSIF v_running >= wazuh_setting('max_concurrent')::int THEN
        v_disp := 'suppressed'; v_reason := 'agent busy';
      ELSE
        v_disp := 'analyzed';
      END IF;
      IF v_disp = 'suppressed' THEN
        UPDATE wazuh_alert_group SET status = 'suppressed',
          batch_pending_at = CASE WHEN wazuh_runtime() = 'native' AND wazuh_cve_batch_key(v_agent, p) IS NOT NULL
                                  THEN coalesce(batch_pending_at, clock_timestamp()) END
         WHERE id = g.id AND status IN ('new','error','resolved','suppressed');
      ELSE
        UPDATE wazuh_alert_group SET status = 'analyzing', analysis_started_at = now(), exec_id = p_exec,
               resolved_at = NULL, maintenance_deferred_at = NULL, batch_pending_at = NULL,
               snoozed_until = CASE WHEN v_package_changed THEN NULL ELSE snoozed_until END
         WHERE id = g.id;
      END IF;
    END IF;
  END IF;

  INSERT INTO wazuh_alert_event (alert_ts, group_id, agent, rule_id, level, description, srcip, disposition, raw)
  VALUES (v_ts, g.id, v_agent, v_rule, v_level, v_desc, v_src, v_disp, p);

  RETURN jsonb_build_object(
    'analyze', CASE WHEN v_disp = 'analyzed' THEN 'yes' ELSE 'no' END,
    'host_recheck', v_host_recheck,
    'batch_pending', v_disp = 'suppressed' AND v_reason IN ('agent busy', 'hourly analysis budget used')
      AND wazuh_cve_batch_key(v_agent, p) IS NOT NULL,
    'disposition', v_disp, 'reason', v_reason) || wazuh_group_payload(g.id, p, g.status, g.summary);
END $$;

-- Durably enqueue the exact analysis input in the same transaction as the alert and group.
CREATE OR REPLACE FUNCTION wazuh_native_ingest(p jsonb, p_token text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE e bigint; result jsonb;
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN
    RETURN '{"runtime":"native","rejected":true,"reason":"bad token"}'::jsonb;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' THEN
    RETURN '{"runtime":"n8n"}'::jsonb;
  END IF;
  e := nextval('lab_native_run_seq');
  result := wazuh_ingest_owned(p, e::text, p_token);
  IF result->>'analyze' = 'yes' THEN
    INSERT INTO wazuh_native_analysis (exec_id, group_id, payload)
      VALUES (e, (result->>'group_id')::bigint, result
        || CASE WHEN wazuh_cve_batch_key(result->>'agent', p) IS NOT NULL THEN '{"batch_intake":true}'::jsonb ELSE '{}'::jsonb END);
  END IF;
  RETURN jsonb_strip_nulls(jsonb_build_object('runtime', 'native', 'queued', result->>'analyze' = 'yes',
    'host_recheck', result->'host_recheck',
    'batch_pending', result->'batch_pending',
    'rejected', coalesce(result->'rejected', 'false'), 'disposition', result->'disposition'));
END $$;

-- A forwarded request that arrives during takeover still gets ingested once.
CREATE OR REPLACE FUNCTION wazuh_ingest(p jsonb, p_exec text, p_token text) RETURNS jsonb
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() = 'native' THEN
    RETURN wazuh_native_ingest(p, p_token) || '{"analyze":"no"}'::jsonb;
  END IF;
  RETURN wazuh_ingest_owned(p, p_exec, p_token);
END $$;

-- Called under the Wazuh advisory lock. Move matching automatic jobs into the
-- leader's queue row so that the History entry, lease and cancel share one owner.
CREATE OR REPLACE FUNCTION wazuh_native_collect_batch(q wazuh_native_analysis, t timestamptz)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE k jsonb := wazuh_cve_batch_key(q.payload->>'agent', q.payload->'alert');
        member record; items jsonb := jsonb_build_array(q.payload);
BEGIN
  IF k IS NULL OR q.payload ? 'batch' OR q.recovery_attempt > 0
     OR NOT (q.payload ? 'batch_seed' OR q.payload ? 'batch_intake') THEN
    RETURN q.payload;
  END IF;
  FOR member IN
    WITH pending AS (
      SELECT g.id, g.status, g.summary, w.exec_id, w.payload, w.queued_at AS since, NULL::jsonb AS alert
      FROM wazuh_native_analysis w JOIN wazuh_alert_group g ON g.id = w.group_id
      WHERE w.claimed_at IS NULL AND w.exec_id <> q.exec_id AND w.recovery_attempt = 0
        AND w.payload ? 'batch_intake' AND g.status = 'analyzing' AND g.exec_id = w.exec_id::text
        AND wazuh_cve_batch_key(w.payload->>'agent', w.payload->'alert') = k
      UNION ALL
      SELECT g.id, g.status, g.summary, NULL, NULL, coalesce(g.maintenance_deferred_at, g.batch_pending_at, g.snoozed_until), latest.alert
      FROM wazuh_alert_group g CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS alert) latest
      WHERE NOT lab_maintenance_active() AND g.agent = k->>1 AND g.id <> q.group_id
        AND g.recheck_requested_at IS NULL
        AND ((g.snoozed_until IS NULL AND g.status NOT IN ('analyzing', 'remediating', 'known')
              AND ((g.maintenance_deferred_at IS NOT NULL AND
              (g.resolved_at IS NULL OR g.resolved_at < g.maintenance_deferred_at))
                   OR (g.status = 'suppressed' AND g.batch_pending_at IS NOT NULL)))
             OR (g.status = 'needs_action' AND g.snoozed_until <= t
                 AND g.analysis->>'batch_followup' IN ('evidence', 'host', 'vendor')))
        AND wazuh_cve_batch_key(g.agent, latest.alert) = k
    )
    SELECT * FROM pending ORDER BY since, id LIMIT 39
  LOOP
    items := items || jsonb_build_array(coalesce(member.payload,
      wazuh_group_payload(member.id, member.alert, member.status, member.summary)));
    DELETE FROM wazuh_native_analysis WHERE exec_id = member.exec_id;
    UPDATE wazuh_alert_group SET status = 'analyzing', exec_id = q.exec_id::text, analysis_started_at = t,
      maintenance_deferred_at = NULL, batch_pending_at = NULL, snoozed_until = NULL, resolved_at = NULL, notified_at = NULL
    WHERE id = member.id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id)
    VALUES (member.id, 'batch_claim', 'agent', 'Joined a package investigation.', q.exec_id::text);
  END LOOP;
  RETURN CASE WHEN jsonb_array_length(items) > 1 THEN q.payload || jsonb_build_object('batch', items)
              ELSE q.payload END;
END $$;

-- Open CVE findings on personal devices (setting wazuh.personal_devices) become known without an investigation,
-- also those that were open before the device was listed. Runs from the claim; at most p_limit per call.
CREATE OR REPLACE FUNCTION wazuh_personal_sweep(p_limit int DEFAULT 200) RETURNS int LANGUAGE plpgsql AS $$
DECLARE g wazuh_alert_group; n int := 0;
BEGIN
  IF coalesce(jsonb_array_length(lab_setting_json('wazuh.personal_devices')), 0) = 0 THEN RETURN 0; END IF;
  FOR g IN SELECT * FROM wazuh_alert_group
            WHERE rule_id IN ('23503', '23504', '23505', '23506', '23507')
              AND status IN ('new', 'needs_action', 'error', 'suppressed')
              AND mitigation_applied_at IS NULL AND recheck_requested_at IS NULL
              AND lab_personal_device(agent, NULL)
            ORDER BY id LIMIT p_limit LOOP
    IF wazuh_vuln_shortcut(g.id, wazuh_latest_group_alert(g.id)) IS NOT NULL THEN n := n + 1; END IF;
  END LOOP;
  RETURN n;
END $$;

-- Native analysis worker (hub/wazuh_native.py). Expired claims are fenced by execution ID.
CREATE OR REPLACE FUNCTION wazuh_native_claim(p_batch boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q wazuh_native_analysis; t timestamptz := clock_timestamp(); e bigint; p jsonb; g wazuh_alert_group; rr jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' THEN RETURN '{"ok":true,"claimed":false,"runtime":"n8n"}'::jsonb; END IF;
  PERFORM wazuh_personal_sweep();
  -- Record repair outcome: a native repair request that reached its end closes the group's guarded plan
  FOR g IN SELECT f.* FROM wazuh_alert_group f
    WHERE f.analysis->>'guarded_plan_ready' = 'true'
      AND f.analysis->>'native_repair_request' ~ '^[1-9][0-9]{0,8}$'
      AND (f.status = 'remediating' OR (f.status = 'needs_action' AND f.mitigation_applied_at IS NULL
        AND f.analysis->>'cve_change' = 'mitigate' AND EXISTS (
          SELECT FROM kuma_command c JOIN kuma_repair_native r ON r.command_id=c.id
          WHERE c.id::text=f.analysis->>'native_repair_request' AND c.status='verified'
            AND r.template=f.analysis#>>'{mitigation,template}'
        ))) LOOP
    rr := kuma_repair_native_action(jsonb_build_object('action', 'native_repair_status', 'id', g.analysis->>'native_repair_request'));
    CONTINUE WHEN rr->>'ok' IS DISTINCT FROM 'true' AND rr->>'handled' IS DISTINCT FROM 'false';
    CONTINUE WHEN rr->>'status' IN ('pending', 'approved', 'running');
    PERFORM wazuh_finish_guarded_plan(g.id, g.exec_id, rr->>'status' = 'verified',
      CASE rr->>'status'
        WHEN 'verified' THEN CASE WHEN g.analysis->>'cve_change' = 'mitigate'
          THEN 'Mitigation verified on the affected host.'
          ELSE 'Repair verified on the affected host. Application health and recurrence need follow-up.' END
        WHEN 'denied' THEN 'Repair denied.'
        WHEN 'expired' THEN 'Repair request expired without a decision.'
        WHEN 'stale' THEN 'Repair skipped: the container was no longer stopped.'
        ELSE format('Repair ended as %s. Verify the target before making changes.', coalesce(rr->>'status', 'unavailable')) END,
      coalesce(rr->>'status' IN ('verified', 'denied', 'failed', 'stale', 'indeterminate'), false));
  END LOOP;
  -- work whose group moved on (canceled, re-analysed, swept as stuck) is dropped
  DELETE FROM wazuh_native_analysis w USING wazuh_alert_group ag
   WHERE ag.id = w.group_id AND (ag.status <> 'analyzing' OR ag.exec_id IS DISTINCT FROM w.exec_id::text)
     AND (NOT w.payload ? 'batch' OR NOT EXISTS (
       SELECT FROM wazuh_alert_group active WHERE active.exec_id = w.exec_id::text AND active.status = 'analyzing'))
     AND NOT EXISTS (SELECT FROM lab_activity x WHERE x.slug = 'wazuh' AND x.exec_id = w.exec_id AND x.status = 'running');
  FOR q IN SELECT * FROM wazuh_native_analysis
           WHERE coalesce(lease_until, claimed_at + interval '30 minutes') <= t LOOP
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = 'Worker lease expired',
      path = lab_native_terminal_path(path, 'crashed', t),
      native_trace = lab_native_terminal_trace(native_trace, 'crashed', 'Worker lease expired')
     WHERE slug = 'wazuh' AND exec_id = q.exec_id AND status = 'running';
    DELETE FROM wazuh_native_analysis WHERE exec_id = q.exec_id;
    -- A pending proposal may already be visible. Cancel it before giving another attempt ownership.
    PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_cancel', 'id', c.id))
      FROM kuma_command c WHERE c.exec_id = q.exec_id AND c.class = 'repair_native' AND c.status = 'pending';
    IF q.recovery_attempt = 0 AND q.lease_until IS NOT NULL AND NOT EXISTS (
      SELECT FROM kuma_command WHERE exec_id = q.exec_id AND class = 'repair_native'
        AND status <> 'canceled'
    ) THEN
      e := nextval('lab_native_run_seq');
      UPDATE wazuh_alert_group SET exec_id = e::text, analysis_started_at = t
       WHERE status = 'analyzing' AND exec_id = q.exec_id::text;
      IF FOUND THEN
        INSERT INTO wazuh_native_analysis (exec_id, group_id, payload, queued_at, recovery_attempt)
        SELECT e, active.id, q.payload || jsonb_build_object('previous_run_id', q.exec_id::text), t, 1
        FROM wazuh_alert_group active WHERE active.exec_id = e::text ORDER BY (active.id = q.group_id) DESC, active.id LIMIT 1;
        INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
        SELECT active.id, 'snooze_recheck', 'agent', 'Worker lease expired. One automatic retry was queued.',
               e::text, '{"auto_retry":true,"lease_recovery":true}'
        FROM wazuh_alert_group active WHERE active.exec_id = e::text;
        CONTINUE;
      END IF;
    END IF;
    UPDATE wazuh_alert_group SET status = 'error', summary = 'Investigation did not finish. Manual attention is needed.',
      analyzed_at = now(), analyzed_level = max_level
     WHERE status = 'analyzing' AND exec_id = q.exec_id::text;
  END LOOP;
  PERFORM wazuh_native_hourly(t);
  -- n8n's Check Snoozes: one due snooze, patch check, requested re-check or failed-run retry per call
  IF NOT EXISTS (SELECT FROM wazuh_native_analysis WHERE claimed_at IS NULL) THEN
    e := nextval('lab_native_run_seq');
    p := wazuh_claim_snoozed_owned(e::text, p_batch);
    IF p IS NOT NULL THEN
      INSERT INTO wazuh_native_analysis (exec_id, group_id, payload) VALUES (e, (p->>'group_id')::bigint, p);
    END IF;
  END IF;
  SELECT * INTO q FROM wazuh_native_analysis
   WHERE claimed_at IS NULL AND (p_batch OR NOT payload ? 'batch')
     AND (NOT p_batch OR NOT payload ? 'batch_intake' OR recovery_attempt > 0 OR queued_at <= t - interval '15 seconds')
   ORDER BY queued_at, exec_id LIMIT 1;
  IF NOT FOUND THEN
    RETURN jsonb_strip_nulls(jsonb_build_object('ok', true, 'claimed', false, 'retry_in',
      CASE WHEN p_batch THEN (SELECT greatest(0.1, extract(epoch FROM min(queued_at) + interval '15 seconds' - t))
        FROM wazuh_native_analysis WHERE claimed_at IS NULL AND payload ? 'batch_intake'
          AND queued_at > t - interval '15 seconds' HAVING count(*) > 0) END));
  END IF;
  IF p_batch THEN q.payload := wazuh_native_collect_batch(q, t); END IF;
  UPDATE wazuh_native_analysis SET payload = q.payload, claimed_at = t, lease_until = t + interval '3 minutes'
   WHERE exec_id = q.exec_id;
  -- the 30-minute stuck limit counts from the claim, not from the time the alert waited in the queue
  UPDATE wazuh_alert_group SET analysis_started_at = t WHERE exec_id = q.exec_id::text AND status = 'analyzing';
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_trace, native_graph)
  VALUES ('wazuh', q.exec_id, t, 'running', 'native',
          lab_left(CASE WHEN q.payload ? 'batch' THEN format('Wazuh package investigation: %s on %s (%s findings)',
            q.payload#>>'{alert,data,vulnerability,package,name}', q.payload->>'agent', jsonb_array_length(q.payload->'batch'))
            ELSE format('Wazuh alert group #%s: %s', q.group_id, q.payload->>'description') END, 300),
          '[]', jsonb_build_object('timing', jsonb_strip_nulls(jsonb_build_object(
            'queue_s', greatest(0, extract(epoch FROM t - q.queued_at)),
            'previous_run_id', q.payload->>'previous_run_id'))), lab_native_graph('wazuh'))
  ON CONFLICT (slug, exec_id) DO NOTHING;
  RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', q.exec_id::text, 'payload', q.payload,
    'ssh_budget', coalesce(wazuh_setting('max_tool_calls')::int, 40));
END $$;

CREATE OR REPLACE FUNCTION wazuh_native_claim() RETURNS jsonb LANGUAGE sql AS $$
  SELECT wazuh_native_claim(false);
$$;

-- One recorded step of a native Wazuh run (analysis or check) on its History row.
-- plpgsql: lab_activity comes from sql/lab_agent.sql, applied after this file
CREATE OR REPLACE FUNCTION wazuh_native_trace(e bigint, step jsonb, model boolean) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM lab_native_trace('wazuh', e, step, model);
END $$;

CREATE OR REPLACE FUNCTION wazuh_native_action(act text, e bigint, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q wazuh_native_analysis; run lab_activity; t timestamptz := clock_timestamp(); step jsonb; result jsonb;
        terminal text; why text; member jsonb; verdict jsonb; stored jsonb; output_text text;
        accepted int := 0; incomplete int := 0;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO q FROM wazuh_native_analysis WHERE exec_id = e AND claimed_at IS NOT NULL;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e AND runtime = 'native' FOR UPDATE;
  IF q.exec_id IS NULL OR run.status IS DISTINCT FROM 'running' OR
     (act <> 'native_cancel' AND coalesce(q.lease_until, q.claimed_at + interval '30 minutes') <= t) THEN
    RETURN '{"ok":false,"error":"Native Wazuh run is no longer active"}'::jsonb;
  END IF;
  IF act = 'native_wazuh_heartbeat' THEN
    UPDATE wazuh_native_analysis SET lease_until = least(t + interval '3 minutes', claimed_at + interval '27 minutes')
     WHERE exec_id = e;
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_check' THEN
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_cve_context' THEN
    RETURN jsonb_build_object('ok', true, 'context', wazuh_cve_context(a->>'cve', q.group_id));
  ELSIF act = 'native_wazuh_cve_save' THEN
    RETURN jsonb_build_object('ok', true) || wazuh_cve_research_save(a->>'cve', a->>'variant', a->'entries');
  ELSIF act = 'native_wazuh_step' THEN
    step := a->'step';
    IF coalesce(step->>'n', '') NOT IN ('Build prompt', 'CVE research', 'Analyze alert', 'Check host', 'Search web',
                                        'Read page', 'Read Syndex data', 'Queue repair proposal')
       OR coalesce(step->>'s', '') NOT IN ('running', 'success', 'error') THEN
      RETURN '{"ok":false,"error":"Invalid Wazuh step"}'::jsonb;
    END IF;
    PERFORM wazuh_native_trace(e, step, step->>'n' = 'Analyze alert');
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_propose' THEN   -- one enrolled standard repair per analysis, manual approval
    IF q.payload ? 'batch' THEN RETURN '{"ok":false,"error":"Batch investigations are read-only"}'::jsonb; END IF;
    IF EXISTS (SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native') THEN
      RETURN '{"ok":false,"error":"This analysis already queued a repair"}'::jsonb;
    END IF;
    RETURN kuma_repair_native_action(a || jsonb_build_object('action', 'native_repair_submit', 'exec', e));
  ELSIF act NOT IN ('native_wazuh_finish', 'native_cancel') THEN
    RETURN '{"ok":false,"error":"Unsupported Wazuh action"}'::jsonb;
  END IF;
  -- a plan is ready only when this run's own request is still waiting for its decision
  IF a->'result'->>'guarded_plan_ready' = 'true' AND (act <> 'native_wazuh_finish' OR a ? 'error' OR NOT EXISTS (
       SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native' AND status = 'pending'
         AND id::text = a->'result'->>'native_repair_request')) THEN
    a := jsonb_set(a, '{result,guarded_plan_ready}', 'false');
  END IF;
  IF act = 'native_cancel' OR a ? 'error' THEN
    PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_cancel', 'id', c.id))
       FROM kuma_command c WHERE c.exec_id = e AND c.class = 'repair_native' AND c.status IN ('pending', 'approved');
  END IF;
  terminal := CASE WHEN act = 'native_cancel' THEN 'canceled' WHEN a ? 'error' THEN 'error' ELSE 'success' END;
  IF terminal = 'success' THEN
    IF q.payload ? 'batch' THEN
      IF jsonb_typeof(a->'results') IS DISTINCT FROM 'object' THEN RETURN '{"ok":false,"error":"Missing batch verdicts"}'::jsonb; END IF;
      result := '{}'::jsonb;
      FOR member IN SELECT value FROM jsonb_array_elements(q.payload->'batch') LOOP
        verdict := a->'results'->(member->>'group_id');
        IF coalesce(verdict->>'verdict', '') NOT IN ('needs_action','benign','false_positive')
           OR nullif(btrim(verdict->>'summary'), '') IS NULL THEN
          verdict := '{"verdict":"needs_action","severity":"medium","triage":"partial",
            "summary":"Investigation incomplete. The batch reported no assessment for this finding."}'::jsonb;
        END IF;
        stored := wazuh_store_verdict((member->>'group_id')::bigint, e::text,
          verdict - ARRAY['guarded_plan_ready','fix_plan','proposed_fix','false_positive_rule']::text[]
            || '{"fix_status":"not_attempted","actions_taken":[],"batch_investigation":true}'::jsonb);
        result := result || jsonb_build_object(member->>'group_id', jsonb_build_object(
          'accepted', stored->'accepted', 'verdict', stored->'verdict', 'triage', verdict->'triage', 'summary', verdict->'summary'));
        IF stored->>'accepted' = 'true' THEN
          accepted := accepted + 1;
          IF verdict->>'triage' IN ('partial', 'awaiting_host') THEN incomplete := incomplete + 1; END IF;
        END IF;
      END LOOP;
      IF accepted = 0 THEN
        terminal := 'error'; why := 'The findings changed during the analysis';
      ELSIF incomplete > 0 OR accepted < jsonb_array_length(q.payload->'batch') THEN
        terminal := 'partial';
      END IF;
      output_text := format('%s findings assessed, %s incomplete, %s changed during analysis',
        accepted, incomplete, jsonb_array_length(q.payload->'batch') - accepted);
    ELSE
      IF jsonb_typeof(a->'result') IS DISTINCT FROM 'object' THEN RETURN '{"ok":false,"error":"Missing verdict"}'::jsonb; END IF;
      result := wazuh_store_verdict(q.group_id, e::text,
        a->'result' || CASE WHEN q.payload->>'batch_followup' = 'true'
                            THEN '{"batch_investigation":true}'::jsonb ELSE '{}'::jsonb END);
      IF result->>'accepted' IS DISTINCT FROM 'true' THEN
        terminal := 'error'; why := 'The verdict was not accepted: the group changed during the analysis';
      ELSIF a->'result'->>'triage' IN ('partial', 'awaiting_host') THEN
        terminal := 'partial';
      END IF;
      output_text := concat_ws(': ', result->>'verdict', a->'result'->>'summary');
    END IF;
  ELSIF terminal = 'error' THEN
    why := lab_left(a->>'error', 300);
    UPDATE wazuh_alert_group SET status = 'error', analyzed_at = now(), analyzed_level = max_level,
      summary = lab_left('Investigation failed: ' || coalesce(why, 'unknown error') || '. Manual attention is needed.', 2000)
     WHERE status = 'analyzing' AND exec_id = e::text;
  ELSE
    why := 'Canceled by an operator';
    UPDATE wazuh_alert_group SET status = 'needs_action', analyzed_at = now(),
      summary = lab_left('Execution canceled by an operator. ' || coalesce(summary, ''), 2000)
     WHERE status = 'analyzing' AND exec_id = e::text;
  END IF;
  DELETE FROM wazuh_native_analysis WHERE exec_id = e;
  UPDATE lab_activity SET status = terminal, stopped_at = t,
    path = CASE WHEN terminal IN ('success', 'partial') THEN lab_native_terminal_path(path, 'success', t) || jsonb_build_array(jsonb_build_object('n', 'Store verdict',
             'type', 'postgres', 't', round(extract(epoch FROM t) * 1000),
             'ms', round(extract(epoch FROM clock_timestamp() - t) * 1000), 's', 'success'))
           ELSE lab_native_terminal_path(path, terminal, t) END,
    output = CASE WHEN terminal IN ('success', 'partial') THEN lab_left(output_text, 2000) END,
    error = CASE WHEN terminal = 'error' THEN why END,
    error_node = CASE WHEN terminal = 'error' THEN coalesce(a->>'stage', 'Store verdict') END,
    native_trace = coalesce(native_trace, '{}') || jsonb_strip_nulls(jsonb_build_object(
      'verdict', result, 'end', why, 'timing', coalesce(native_trace->'timing', '{}') || jsonb_build_object(
        'finalize_s', greatest(0, extract(epoch FROM clock_timestamp() - t)))))
   WHERE slug = 'wazuh' AND exec_id = e;
  RETURN jsonb_build_object('ok', true, 'status', terminal)
    || CASE WHEN q.payload ? 'batch' THEN jsonb_build_object('results', result) ELSE coalesce(result - 'ok', '{}') END;
END $$;

-- ---------------------------------------------------------------- native follow-up actions
-- Under wazuh.runtime = native the hub sends the LLM actions here instead of n8n's wazuh-agent-action:
-- a re-analysis is queued for the analysis worker, a question for the check worker (wazuh_native_check).
-- Agent-written plans stay manual-only (decision 2026-12-05): approve_saved_plan does not run them.
CREATE TABLE IF NOT EXISTS wazuh_native_check (
  exec_id bigint PRIMARY KEY,
  activity_id bigint NOT NULL REFERENCES wazuh_group_activity(id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  queued_at timestamptz NOT NULL DEFAULT now(),
  claimed_at timestamptz
);

CREATE OR REPLACE FUNCTION wazuh_native_request(p_token text, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE e bigint; r jsonb;
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN RETURN jsonb_build_object('ok',false,'error','unauthorized'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' THEN RETURN '{"runtime":"n8n"}'::jsonb; END IF;
  IF a->>'action' = 'approve_saved_plan' THEN
    RETURN '{"ok":false,"error":"Saved agent plans are manual-only: run the steps yourself or re-analyse."}'::jsonb;
  END IF;
  e := nextval('lab_native_run_seq');
  r := wazuh_action(p_token, a, e::text);
  IF r->>'run' = 'analyze' THEN
    INSERT INTO wazuh_native_analysis (exec_id, group_id, payload) VALUES (e, (r->'r'->>'group_id')::bigint, r->'r');
  ELSIF r->>'run' = 'investigate' THEN
    INSERT INTO wazuh_native_check (exec_id, activity_id, payload) VALUES (e, (r->>'activity_id')::bigint, r - 'ok' - 'run');
  END IF;
  RETURN CASE WHEN r ? 'run' THEN jsonb_build_object('ok', r->'ok', 'run', r->'run', 'runtime', 'native') ELSE r END;
END $$;

-- Check worker (hub/wazuh_native.py run_wazuh_check): one question per claim, read-only ssh_check only.
CREATE OR REPLACE FUNCTION wazuh_native_check_claim() RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q wazuh_native_check; t timestamptz := clock_timestamp();
BEGIN
  IF wazuh_runtime() <> 'native' THEN RETURN '{"ok":true,"claimed":false,"runtime":"n8n"}'::jsonb; END IF;
  FOR q IN SELECT * FROM wazuh_native_check WHERE claimed_at < t - interval '30 minutes' FOR UPDATE SKIP LOCKED LOOP
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = 'Worker lease expired',
      path = lab_native_terminal_path(path, 'crashed', t)
     WHERE slug = 'wazuh' AND exec_id = q.exec_id AND status = 'running';
    PERFORM wazuh_store_investigation(q.activity_id, 'Check did not finish.', true);
    DELETE FROM wazuh_native_check WHERE exec_id = q.exec_id;
  END LOOP;
  -- a question whose activity already ended (operator stop, hourly sweep) is dropped
  DELETE FROM wazuh_native_check c USING wazuh_group_activity x
   WHERE x.id = c.activity_id AND x.status <> 'running' AND c.claimed_at IS NULL;
  SELECT * INTO q FROM wazuh_native_check WHERE claimed_at IS NULL ORDER BY queued_at, exec_id
    LIMIT 1 FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN '{"ok":true,"claimed":false}'::jsonb; END IF;
  UPDATE wazuh_native_check SET claimed_at = t WHERE exec_id = q.exec_id;
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_trace, native_graph)
  VALUES ('wazuh', q.exec_id, t, 'running', 'native',
          lab_left(format('Wazuh check on group #%s: %s', q.payload->'group'->>'id', q.payload->>'question'), 300),
          '[]', '{}', lab_native_graph('wazuh-check'))
  ON CONFLICT (slug, exec_id) DO NOTHING;
  RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', q.exec_id::text, 'payload', q.payload);
END $$;

CREATE OR REPLACE FUNCTION wazuh_native_check_action(act text, e bigint, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q wazuh_native_check; run lab_activity; t timestamptz := clock_timestamp(); terminal text; answer text;
BEGIN
  SELECT * INTO q FROM wazuh_native_check WHERE exec_id = e AND claimed_at IS NOT NULL FOR UPDATE;
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e AND runtime = 'native' FOR UPDATE;
  IF q.exec_id IS NULL OR run.status IS DISTINCT FROM 'running'
     OR NOT EXISTS (SELECT FROM wazuh_group_activity WHERE id = q.activity_id AND status = 'running') THEN
    RETURN '{"ok":false,"error":"Native Wazuh check is no longer active"}'::jsonb;
  END IF;
  IF act = 'native_wazuh_check' THEN
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_step' THEN
    IF coalesce(a->'step'->>'n', '') NOT IN ('Build check prompt', 'Investigate', 'Check host')
       OR coalesce(a->'step'->>'s', '') NOT IN ('running', 'success', 'error') THEN
      RETURN '{"ok":false,"error":"Invalid Wazuh step"}'::jsonb;
    END IF;
    PERFORM wazuh_native_trace(e, a->'step', a->'step'->>'n' = 'Investigate');
    RETURN '{"ok":true}'::jsonb;
  ELSIF act NOT IN ('native_wazuh_answer', 'native_cancel') THEN
    RETURN '{"ok":false,"error":"Unsupported Wazuh action"}'::jsonb;
  END IF;
  answer := CASE WHEN act = 'native_cancel' THEN 'Execution canceled by an operator.'
                 ELSE coalesce(nullif(btrim(a->>'answer'), ''), 'Check produced no answer.') END;
  terminal := CASE WHEN act = 'native_cancel' THEN 'canceled'
                   WHEN (a->>'failed')::boolean IS TRUE THEN 'error' ELSE 'success' END;
  PERFORM wazuh_store_investigation(q.activity_id, answer, terminal <> 'success');
  DELETE FROM wazuh_native_check WHERE exec_id = e;
  UPDATE lab_activity SET status = terminal, stopped_at = t,
    path = CASE WHEN terminal = 'success' THEN path || jsonb_build_array(jsonb_build_object('n', 'Store check',
             'type', 'postgres', 't', round(extract(epoch FROM t) * 1000), 'ms', 0, 's', 'success'))
           ELSE lab_native_terminal_path(path, terminal, t) END,
    output = CASE WHEN terminal = 'success' THEN lab_left(answer, 2000) END,
    error = CASE WHEN terminal = 'error' THEN lab_left(answer, 300) END,
    error_node = CASE WHEN terminal = 'error' THEN 'Investigate' END
   WHERE slug = 'wazuh' AND exec_id = e;
  RETURN jsonb_build_object('ok', true, 'status', terminal);
END $$;

-- ---------------------------------------------------------------- verdict
CREATE OR REPLACE FUNCTION wazuh_store_verdict(p_group bigint, p_exec text, r jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  g wazuh_alert_group;
  v_verdict text := lower(coalesce(r->>'verdict',''));
  v_sev text := lower(coalesce(r->>'severity','medium'));
  v_conf numeric;
  v_fp jsonb := r->'false_positive_rule';
  v_fp_id bigint;
  v_pat text;
  v_notify boolean := false;
  v_sent_hour int;
  v_top text;
  v_plan jsonb := r->'fix_plan';
  v_rem bigint;
  v_approval boolean := coalesce(r->>'guarded_plan_ready' = 'true', false);
  v_cve_unpatched_evidence boolean := false;
  v_fixed boolean := lower(coalesce(r->>'fix_status','')) = 'fixed'
                     AND jsonb_typeof(r->'actions_taken') = 'array' AND jsonb_array_length(r->'actions_taken') > 0;
  v_waiting boolean := false;  -- real CVE, no fix for this host yet, nothing for Robin to decide
  v_batch_followup text;
BEGIN
  BEGIN v_conf := (r->>'confidence')::numeric; EXCEPTION WHEN others THEN v_conf := NULL; END;
  IF v_verdict NOT IN ('false_positive','benign','needs_action') THEN v_verdict := 'error'; END IF;
  IF v_sev NOT IN ('low','medium','high','critical') THEN v_sev := 'medium'; END IF;

  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND THEN RETURN jsonb_build_object('notify','no','error','no group'); END IF;

  IF g.status <> 'analyzing' OR g.exec_id IS DISTINCT FROM p_exec THEN
    RETURN jsonb_build_object('notify','no','accepted',false);
  END IF;

  -- A CVE whose analysis says patch_available=false is affected with no fixed
  -- build: never a false positive. Exposure limits belong in the summary; the
  -- finding stays needs_action on the weekly patch check (v_waiting below).
  v_cve_unpatched_evidence := g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
    AND lower(coalesce(r->>'patch_available', '')) = 'false';
  IF v_verdict = 'false_positive' AND v_cve_unpatched_evidence THEN
    v_verdict := 'needs_action';
    v_fp := NULL;
    r := (r - 'false_positive_rule') || jsonb_build_object('verdict', v_verdict,
      'cve_false_positive_blocked', true,
      'cve_false_positive_block_reason', 'patch_available is false: affected package, no fixed build');
  END IF;

  IF v_verdict = 'false_positive' AND coalesce(v_conf,0) >= 0.8 AND jsonb_typeof(v_fp) = 'object' THEN
    v_pat := CASE WHEN g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
      THEN '(^|[^[:alnum:]-])' || substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$') || '$'
      ELSE nullif(v_fp->>'pattern','') END;
    IF v_pat IS NOT NULL THEN
      BEGIN PERFORM '' ~* v_pat; EXCEPTION WHEN others THEN v_pat := NULL; END;
    END IF;
    SELECT id INTO v_fp_id FROM wazuh_false_positive
     WHERE active AND rule_id = g.rule_id
       AND agent IS NOT DISTINCT FROM (CASE WHEN v_fp->>'agent_scope' = 'any' THEN NULL ELSE g.agent END)
       AND srcip IS NOT DISTINCT FROM (CASE WHEN v_fp->>'srcip_scope' = 'this' AND g.srcip <> '' THEN g.srcip ELSE NULL END)
       AND match_pattern IS NOT DISTINCT FROM v_pat;
    IF v_fp_id IS NULL THEN
      INSERT INTO wazuh_false_positive (rule_id, agent, srcip, match_pattern, reason, created_by, source_group_id)
      VALUES (g.rule_id,
              CASE WHEN v_fp->>'agent_scope' = 'any' THEN NULL ELSE g.agent END,
              CASE WHEN v_fp->>'srcip_scope' = 'this' AND g.srcip <> '' THEN g.srcip ELSE NULL END,
              v_pat, coalesce(v_fp->>'reason', r->>'summary'), 'agent', g.id)
      RETURNING id INTO v_fp_id;
    END IF;
  END IF;

  -- auto-fix ON: triage (read-only) proposed a plan -> waits for Robin's single approval
  IF v_verdict = 'needs_action' AND wazuh_setting('auto_remediate') = 'true' AND jsonb_typeof(v_plan) = 'object'
     AND jsonb_typeof(v_plan->'steps') = 'array' AND jsonb_array_length(v_plan->'steps') > 0
     AND NOT EXISTS (SELECT 1 FROM wazuh_remediation WHERE group_id = g.id AND status IN ('planning','queued','running')) THEN
    UPDATE wazuh_remediation SET status = 'rejected', finished_at = now(), summary = coalesce(summary, 'replaced by a new plan')
     WHERE group_id = g.id AND status = 'awaiting_approval';
    v_plan := v_plan || jsonb_build_object('summary', coalesce(nullif(v_plan->>'summary',''), r->>'summary'), 'from', 'triage');
    INSERT INTO wazuh_remediation (group_id, exec_id, note, status, plan, summary)
    VALUES (g.id, p_exec, NULL, 'awaiting_approval', v_plan, lab_left(v_plan->>'summary', 2000)) RETURNING id INTO v_rem;
  END IF;

  v_waiting := v_verdict = 'needs_action' AND NOT v_approval AND v_rem IS NULL AND NOT v_fixed
    AND g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$' AND g.mitigation_applied_at IS NULL
    AND lower(coalesce(r->>'patch_available', '')) = 'false' AND wazuh_sev_rank(v_sev) < wazuh_sev_rank('high');
  IF v_waiting THEN r := r || '{"awaiting_patch":true}'; END IF;

  IF r->>'batch_investigation' = 'true' AND v_verdict = 'needs_action' AND NOT v_approval
     AND v_rem IS NULL AND NOT v_fixed AND g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$' THEN
    v_batch_followup := CASE
      WHEN r->>'triage' = 'awaiting_host' THEN 'host'
      WHEN r->>'triage' = 'partial' THEN 'evidence'
      WHEN (r->>'patch_available' = 'false' OR r#>>'{advisory,no_published_fix}' = 'true')
           AND r->>'local_exposure' IS DISTINCT FROM 'exposed' THEN 'vendor'
    END;
    IF v_batch_followup IS NOT NULL THEN
      r := r || jsonb_build_object('batch_followup', v_batch_followup);
      IF v_batch_followup = 'evidence' THEN
        r := r || '{"recommendations":[{"action":"Syndex will retry the missing package evidence automatically."}]}'::jsonb;
      END IF;
    END IF;
  END IF;

  IF v_approval THEN
    v_notify := false; -- the shared approval queue is the only prompt for this run
  ELSIF v_waiting OR v_batch_followup IS NOT NULL THEN
    v_notify := false; -- no patch yet: checked again in 7 days, nothing to decide
  ELSIF g.mitigation_applied_at IS NOT NULL THEN
    v_notify := false; -- mitigated, no patch yet: expected; the next patch check is in 7 days
  ELSIF v_rem IS NOT NULL THEN
    -- a plan to approve: always tell Robin (hourly cap still applies), no cooldown / severity floor
    SELECT count(*) INTO v_sent_hour FROM wazuh_alert_group WHERE notified_at > now() - interval '1 hour';
    v_notify := v_sent_hour < wazuh_setting('max_notifications_per_hour')::int;
  ELSIF v_verdict = 'needs_action' AND v_fixed THEN
    -- fixed autonomously: tell Robin what changed (hourly cap still applies), no cooldown
    SELECT count(*) INTO v_sent_hour FROM wazuh_alert_group WHERE notified_at > now() - interval '1 hour';
    v_notify := v_sent_hour < wazuh_setting('max_notifications_per_hour')::int;
  ELSIF v_verdict = 'needs_action'
     AND wazuh_sev_rank(v_sev) >= wazuh_sev_rank(wazuh_setting('notify_min_severity'))
     AND (g.notified_at IS NULL OR g.notified_at < now() - make_interval(mins => wazuh_setting('notify_cooldown_minutes')::int)) THEN
    SELECT count(*) INTO v_sent_hour FROM wazuh_alert_group WHERE notified_at > now() - interval '1 hour';
    v_notify := v_sent_hour < wazuh_setting('max_notifications_per_hour')::int;
  END IF;

  UPDATE wazuh_alert_group SET
    status = CASE WHEN v_approval THEN 'remediating' WHEN v_fixed AND v_verdict = 'needs_action' THEN 'resolved' ELSE v_verdict END, verdict = v_verdict,
    resolved_at = CASE WHEN v_fixed AND v_verdict = 'needs_action' THEN now() ELSE resolved_at END, severity = v_sev, confidence = v_conf,
    summary = lab_left(r->>'summary', 2000), root_cause = lab_left(r->>'root_cause', 4000),
    recommendations = CASE WHEN jsonb_typeof(r->'recommendations') = 'array' THEN r->'recommendations' ELSE '[]' END,
    analysis = r, analyzed_at = now(), analyzed_level = g.max_level, exec_id = p_exec,
    fp_rule_id = CASE WHEN r->>'cve_false_positive_blocked' = 'true' THEN NULL ELSE coalesce(v_fp_id, fp_rule_id) END,
    notified_at = CASE WHEN v_notify THEN now() ELSE notified_at END,
    snoozed_until = CASE WHEN r->>'triage' = 'awaiting_host' AND NOT v_approval THEN
                           now() + CASE WHEN g.analysis->>'triage' = 'awaiting_host' THEN interval '6 hours' ELSE interval '30 minutes' END
                         WHEN v_batch_followup = 'evidence' THEN now() + CASE WHEN g.analysis->>'batch_followup' = 'evidence'
                           THEN interval '24 hours' ELSE interval '1 hour' END
                         WHEN (g.mitigation_applied_at IS NOT NULL OR v_waiting OR v_batch_followup = 'vendor') AND NOT v_approval
                         THEN now() + interval '7 days' ELSE snoozed_until END
  WHERE id = g.id;

  -- An unpatched, unmitigated CVE finding queues a fleet-wide mitigation research run, once per (CVE, package
  -- version). wazuh_queue_mitigation_research applies the severity/KEV/research-status predicate per group.
  IF g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$' AND v_verdict = 'needs_action' AND g.mitigation_applied_at IS NULL
     AND lower(coalesce(r->>'patch_available', '')) <> 'true' THEN
    PERFORM wazuh_queue_mitigation_research(substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$'));
  END IF;

  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
  VALUES (g.id, 'analysis', 'agent', lab_left(concat_ws(E'\n',
          CASE WHEN g.analysis->>'patch_available' = 'false' AND r->>'patch_available' = 'true'
                 THEN 'Change: a patch is now available.'
               WHEN g.analysis->>'patch_available' = 'true' AND r->>'patch_available' = 'false'
                 THEN 'Change: a patch could no longer be confirmed.' END,
          r->>'summary'), 2000), p_exec,
          jsonb_build_object('verdict', v_verdict, 'severity', v_sev, 'confidence', v_conf, 'fixed', v_fixed,
                             'patch_available', r->'patch_available',
                             'previous_patch_available', g.analysis->'patch_available',
                             'actions_taken', r->'actions_taken'));

  SELECT coalesce(e->>'action','') || CASE WHEN e->>'command' IS NOT NULL THEN E'\n$ ' || (e->>'command') ELSE '' END
    INTO v_top FROM jsonb_array_elements(CASE WHEN jsonb_typeof(r->'recommendations')='array' THEN r->'recommendations' ELSE '[]' END) e LIMIT 1;

  RETURN jsonb_build_object(
    'notify', CASE WHEN v_notify THEN 'yes' ELSE 'no' END,
    'accepted', true, 'verdict', v_verdict, 'fp_rule_id', v_fp_id,
    'title', CASE WHEN v_rem IS NOT NULL THEN '📋 Fix plan ready' WHEN v_fixed AND v_verdict = 'needs_action' THEN '✅ auto-fixed' ELSE '🛡️' END || ' ' || upper(v_sev) || ' · ' || g.agent || ' · ' || lab_left(coalesce(g.display_description, g.description, ''), 80),
    'message', coalesce(r->>'summary','(no summary)')
               || CASE WHEN v_fixed THEN E'\n\nFixed by the agent:\n- ' || (SELECT string_agg(CASE WHEN jsonb_typeof(x) = 'string' THEN x #>> '{}' ELSE x::text END, E'\n- ') FROM jsonb_array_elements(r->'actions_taken') x) ELSE '' END
               || CASE WHEN v_rem IS NOT NULL THEN E'\n\nFix plan (approve once, it runs on its own):\n'
                         || (SELECT string_agg(n || '. ' || coalesce(st->>'action', st::text) || coalesce(' [' || (st->>'risk') || ']', ''), E'\n')
                               FROM jsonb_array_elements(v_plan->'steps') WITH ORDINALITY x(st, n))
                         || CASE WHEN v_plan->>'allows_power' = 'true' THEN E'\n⚠ includes a reboot/shutdown' ELSE '' END
                       WHEN v_top IS NOT NULL THEN E'\n\nRecommended: ' || v_top ELSE '' END
               || E'\n\nRule ' || g.rule_id || ' (level ' || g.max_level || '), seen ' || g.count || '×'
               || E'\n' || wazuh_setting('dashboard_url') || '/#g' || g.id,
    'priority', CASE v_sev WHEN 'critical' THEN 9 WHEN 'high' THEN 7 ELSE 5 END);
END $$;

-- Finalize only the run that opened this guarded repair. p_decided: Robin answered the plan,
-- so a failed or denied repair stays on the Wazuh page without a second inbox notification.
DROP FUNCTION IF EXISTS wazuh_finish_guarded_plan(bigint, text, boolean, text);
CREATE OR REPLACE FUNCTION wazuh_finish_guarded_plan(p_group bigint, p_exec text, p_verified boolean, p_result text,
                                                     p_decided boolean DEFAULT false)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE v_mit jsonb; v_template text; v_cid bigint;
BEGIN
  UPDATE wazuh_alert_group
     SET status = CASE WHEN p_verified AND analysis->>'cve_change' IS DISTINCT FROM 'mitigate'
                       THEN 'resolved' ELSE 'needs_action' END,
         -- a verified mitigation stays open with a patch recheck in 7 days; a verified patch
         -- (which also removed the mitigation) clears it
         mitigation_applied_at = CASE
           WHEN p_verified AND analysis->>'cve_change' = 'mitigate' THEN now()
           WHEN p_verified AND analysis->>'cve_change' = 'patch' THEN NULL
           ELSE mitigation_applied_at END,
         mitigation = CASE
           WHEN p_verified AND analysis->>'cve_change' = 'mitigate' THEN analysis->'mitigation'
           WHEN p_verified AND analysis->>'cve_change' = 'patch' THEN NULL
           ELSE mitigation END,
         snoozed_until = CASE WHEN p_verified AND analysis->>'cve_change' = 'mitigate'
                              THEN now() + interval '7 days'
                              -- patch denied/failed while mitigated: keep the weekly patch check
                              WHEN NOT p_verified AND mitigation_applied_at IS NOT NULL
                              THEN now() + interval '7 days' ELSE NULL END,
         resolved_at = CASE WHEN p_verified AND analysis->>'cve_change' IS DISTINCT FROM 'mitigate' THEN now() END,
         summary = lab_left(p_result || E'\n\n' || coalesce(summary, ''), 2000),
         analysis = analysis || jsonb_build_object('plan_decided', p_decided)
   WHERE id = p_group AND exec_id = p_exec
     AND analysis->>'guarded_plan_ready' = 'true'
     AND (status = 'remediating' OR (status = 'needs_action' AND p_verified
       AND mitigation_applied_at IS NULL AND analysis->>'cve_change'='mitigate' AND EXISTS (
         SELECT FROM kuma_command c JOIN kuma_repair_native r ON r.command_id=c.id
         WHERE c.id::text=wazuh_alert_group.analysis->>'native_repair_request' AND c.status='verified'
           AND r.template=wazuh_alert_group.analysis#>>'{mitigation,template}'
       )));
  IF NOT FOUND THEN RETURN false; END IF;

  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
  VALUES (p_group, 'status', 'agent', p_result, p_exec,
          jsonb_build_object('repair_plan', true, 'verified', p_verified, 'decided', p_decided));

  -- A verified CVE mitigation template (cve_module_block / cve_sysctl / cve_pkg_remove /
  -- cve_unit_mask / cve_sshd_option / cve_setuid_strip) mitigates every group listed in the
  -- plan's covers array, not just this one: one module block covers many CVEs on the host.
  SELECT g2.analysis->'mitigation', g2.analysis->'mitigation'->>'template'
    INTO v_mit, v_template FROM wazuh_alert_group g2 WHERE g2.id = p_group;
  IF p_verified AND v_mit IS NOT NULL
     AND coalesce(v_template, '') ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):'
     AND jsonb_typeof(v_mit->'covers') = 'array' THEN
    FOR v_cid IN SELECT DISTINCT (x)::bigint FROM jsonb_array_elements_text(v_mit->'covers') AS x LOOP
      UPDATE wazuh_alert_group
         SET mitigation_applied_at = now(), mitigation = v_mit,
             snoozed_until = now() + interval '7 days',
             status = CASE WHEN status = 'remediating' AND exec_id = p_exec THEN 'needs_action' ELSE status END
       WHERE id = v_cid AND id <> p_group
         AND status IN ('needs_action', 'analyzing', 'remediating', 'error');
      IF FOUND THEN
        INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
        VALUES (v_cid, 'status', 'agent',
                'Mitigated by the verified plan for group #' || p_group || ' (' || v_template || ').',
                p_exec, jsonb_build_object('covered_by', p_group, 'template', v_template, 'verified', true));
      END IF;
    END LOOP;
  END IF;
  RETURN true;
END $$;

-- ---------------------------------------------------------------- mitigation state
-- A compensating control that already exists on the host and whose verify command PASSED in this
-- run is recorded as the group's mitigation: mitigation_applied_at + mitigation (kept apart from
-- analysis, which every new analysis replaces) plus a weekly snooze. The weekly patch check
-- re-runs verify first; when it fails, wazuh_control_drift clears the mitigation and raises the
-- severity (drift alert).
CREATE OR REPLACE FUNCTION wazuh_record_existing_control(p_group bigint, p_exec text, p_control jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE g wazuh_alert_group; v_mit jsonb;
BEGIN
  IF jsonb_typeof(p_control) IS DISTINCT FROM 'object' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'p_control must be a jsonb object');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'no group'); END IF;
  IF g.status IN ('resolved', 'false_positive', 'benign') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'group is ' || g.status);
  END IF;
  v_mit := p_control || jsonb_build_object('kind', 'existing_control', 'verify', p_control->'verify');
  UPDATE wazuh_alert_group SET mitigation_applied_at = now(), mitigation = v_mit,
         snoozed_until = now() + interval '7 days'
   WHERE id = p_group;
  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
  VALUES (p_group, 'status', 'agent',
          'Existing control verified on the host and recorded as the mitigation: '
            || lab_left(coalesce(p_control->>'description', p_control->>'summary', v_mit::text), 300),
          p_exec, jsonb_build_object('kind', 'existing_control', 'verify', p_control->'verify', 'recorded_at', now()));
  RETURN jsonb_build_object('ok', true, 'group', p_group, 'kind', 'existing_control', 'mitigation_applied_at', now());
END $$;

-- Drift alert: the weekly patch check re-ran the mitigation's verify command and it FAILED.
-- The mitigation is cleared and the severity raised one rank, so the finding returns to the Inbox.
CREATE OR REPLACE FUNCTION wazuh_control_drift(p_group bigint, p_exec text, p_detail text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE g wazuh_alert_group;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'no group'); END IF;
  IF g.mitigation_applied_at IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'no mitigation in place');
  END IF;
  UPDATE wazuh_alert_group SET mitigation_applied_at = NULL, mitigation = NULL,
         severity = CASE WHEN wazuh_sev_rank(severity) >= 3 THEN 'critical'
                         WHEN wazuh_sev_rank(severity) = 2 THEN 'high' ELSE 'medium' END,
         snoozed_until = NULL, notified_at = NULL,
         analysis = coalesce(analysis, '{}'::jsonb) || jsonb_build_object('control_drift',
           jsonb_build_object('at', now(), 'exec', p_exec, 'detail', lab_left(coalesce(p_detail, ''), 500)))
   WHERE id = p_group;
  INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
  VALUES (p_group, 'status', 'agent',
          'Mitigation drift detected: the verify command failed, the mitigation was cleared and the severity raised.',
          p_exec, jsonb_build_object('control_drift', true, 'detail', lab_left(coalesce(p_detail, ''), 500),
                                     'previous_mitigation', g.mitigation));
  RETURN jsonb_build_object('ok', true, 'group', p_group, 'drift', true,
                            'severity', (SELECT severity FROM wazuh_alert_group WHERE id = p_group));
END $$;

-- Native replacement for n8n's "Build repair plan": when a CVE mitigation template is queued for
-- approval, write the plan onto every covered group so the existing finish path
-- (wazuh_finish_guarded_plan) can mark them all mitigated once the plan is verified.
--   p_group    the CVE group whose analysis queued the proposal
--   p_exec     the wazuh run execution id (fencing: an analyzing group must be owned by it)
--   p_template e.g. 'cve_module_block:sctp' (only the enrolled CVE template kinds are accepted)
--   p_covers   every wazuh_alert_group id the plan mitigates; p_group is always included
--   p_plan     optional {change, verify, undo} from repair_templates' template_plan()
CREATE OR REPLACE FUNCTION wazuh_propose_cve_mitigation(p_group bigint, p_exec text, p_template text, p_covers bigint[],
                                                        p_plan jsonb DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE g wazuh_alert_group; v_ids bigint[]; v_mit jsonb; v_changed int := 0; v_id bigint;
BEGIN
  IF coalesce(p_template, '') !~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):[^\s:]{1,127}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'not an enrolled CVE mitigation template');
  END IF;
  IF p_plan IS NOT NULL AND jsonb_typeof(p_plan) IS DISTINCT FROM 'object' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'p_plan must be a jsonb object');
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND OR g.fingerprint !~ '\|CVE-[0-9]{4}-[0-9]+$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'group is not a CVE finding');
  END IF;
  IF g.status = 'analyzing' AND g.exec_id IS DISTINCT FROM p_exec THEN
    RETURN jsonb_build_object('ok', false, 'error', 'group is owned by another run');
  END IF;
  IF g.status IN ('resolved', 'false_positive', 'benign') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'group is ' || g.status);
  END IF;
  SELECT array_agg(DISTINCT x) INTO v_ids FROM (SELECT unnest(coalesce(p_covers, '{}'::bigint[]) || p_group) AS x) t;
  v_mit := coalesce(p_plan, '{}'::jsonb) || jsonb_build_object(
    'change', coalesce(nullif(p_plan->>'change', ''), p_template),
    'template', p_template, 'covers', to_jsonb(v_ids));
  FOR v_id IN SELECT unnest(v_ids) LOOP
    UPDATE wazuh_alert_group SET
        analysis = coalesce(analysis, '{}'::jsonb) || jsonb_build_object(
          'cve_change', 'mitigate', 'mitigation', v_mit, 'guarded_plan_ready', 'true'),
        status = 'remediating', exec_id = p_exec, snoozed_until = NULL
     WHERE id = v_id AND fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
       AND status NOT IN ('resolved', 'false_positive', 'benign', 'known');
    IF FOUND THEN
      v_changed := v_changed + 1;
      INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
      VALUES (v_id, 'status', 'agent',
              'CVE mitigation queued for approval (' || p_template || '), covering ' || cardinality(v_ids) || ' finding(s).',
              p_exec, jsonb_build_object('template', p_template, 'covers', to_jsonb(v_ids), 'proposed', true));
    END IF;
  END LOOP;
  RETURN jsonb_build_object('ok', true, 'group', p_group, 'template', p_template,
                            'covers', to_jsonb(v_ids), 'changed', v_changed);
END $$;

-- ---------------------------------------------------------------- mitigation research queue
-- One research run per (CVE, package version) across the whole fleet, not per host. Queued when an open group
-- with the CVE is high/critical (or KEV-listed), has no patch available, no mitigation applied and an open
-- research status; re-queued when cve_intel.intel_sha changes (sql/cve_intel.sql cve_intel_save calls
-- wazuh_queue_mitigation_research, guarded by to_regprocedure until this definition is applied).
CREATE TABLE IF NOT EXISTS wazuh_mitigation_research (
  cve text NOT NULL,
  package text NOT NULL,
  version text NOT NULL,
  state text NOT NULL DEFAULT 'queued',   -- queued | running | done | backoff
  attempts int NOT NULL DEFAULT 0,         -- claims so far; 3 tries then a 48 h backoff
  queued_at timestamptz NOT NULL DEFAULT now(),
  claimed_at timestamptz,
  finished_at timestamptz,
  backoff_until timestamptz,
  intel_sha text,                          -- intel_sha the row was queued with; a change re-triggers
  exec_id text,                            -- the running claim's execution id
  result jsonb,
  PRIMARY KEY (cve, package, version)
);
CREATE INDEX IF NOT EXISTS wazuh_mitigation_research_due_idx ON wazuh_mitigation_research (queued_at)
  WHERE state = 'queued';

-- Queue (or re-queue) mitigation research for one CVE. Every open group with this CVE that meets the trigger
-- predicate contributes its (package, version); each pair yields at most one queue row. Idempotent: rows that
-- are running, backing off, or already researched against the same intel_sha are left alone (a done row whose
-- intel_sha changed is re-queued with its attempts reset).
CREATE OR REPLACE FUNCTION wazuh_queue_mitigation_research(p_cve text) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  v_cve text := upper(coalesce(p_cve, ''));
  v_kev boolean := false;
  v_sha text;
  t timestamptz := clock_timestamp();
  q wazuh_mitigation_research;
  r record;
  v_queued int := 0;
BEGIN
  IF v_cve !~ '^CVE-[0-9]{4}-[0-9]{4,}$' THEN RETURN jsonb_build_object('queued', 0, 'cve', v_cve); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  -- KEV and the current intel_sha live in cve_intel (sql/cve_intel.sql, applied after this file): probe at
  -- runtime so this function also works before that file exists.
  IF to_regclass('cve_intel') IS NOT NULL THEN
    EXECUTE 'SELECT coalesce(intel_sha, ''''), coalesce(intel->>''kev'', ''false'') = ''true''
               FROM cve_intel WHERE cve = $1' INTO v_sha, v_kev USING v_cve;
  END IF;
  FOR r IN
    SELECT DISTINCT e.raw#>>'{data,vulnerability,package,name}' AS pkg,
           e.raw#>>'{data,vulnerability,package,version}' AS ver
    FROM wazuh_alert_group g
    CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS raw) e
    WHERE (g.fingerprint LIKE '%|' || v_cve OR g.description LIKE v_cve || ' affects %')
      AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')
      AND g.mitigation_applied_at IS NULL
      AND coalesce(g.analysis->>'patch_available', '') <> 'true'
      AND (wazuh_sev_rank(g.severity) >= wazuh_sev_rank('high') OR v_kev)
      AND coalesce(g.analysis#>>'{mitigation_research,status}', '')
            IN ('', 'research_incomplete', 'no_verified_option', 'manual_review')
      AND coalesce(e.raw#>>'{data,vulnerability,package,name}', '') <> ''
      AND coalesce(e.raw#>>'{data,vulnerability,package,version}', '') <> ''
      -- kernel packages: hub/wazuh_native.py run_kernel_mitigation_sweep (deterministic, no LLM)
      AND e.raw#>>'{data,vulnerability,package,name}' !~ '^linux-(image|headers|modules)'
  LOOP
    SELECT * INTO q FROM wazuh_mitigation_research
     WHERE cve = v_cve AND package = r.pkg AND version = r.ver FOR UPDATE;
    IF FOUND THEN
      IF q.state = 'running'
         OR (q.state = 'backoff' AND q.backoff_until IS NOT NULL AND q.backoff_until > t)
         OR (q.state = 'done' AND q.intel_sha IS NOT DISTINCT FROM v_sha) THEN
        CONTINUE;
      END IF;
      UPDATE wazuh_mitigation_research
         SET state = 'queued', queued_at = CASE WHEN q.state = 'queued' THEN q.queued_at ELSE t END,
             intel_sha = v_sha, exec_id = NULL, claimed_at = NULL,
             attempts = CASE WHEN q.state = 'done' THEN 0 ELSE q.attempts END
       WHERE cve = v_cve AND package = r.pkg AND version = r.ver;
    ELSE
      INSERT INTO wazuh_mitigation_research (cve, package, version, intel_sha, queued_at)
      VALUES (v_cve, r.pkg, r.ver, v_sha, t);
    END IF;
    v_queued := v_queued + 1;
  END LOOP;
  RETURN jsonb_build_object('queued', v_queued, 'cve', v_cve);
END $$;

-- Backfill: CVE groups analysed before the research queue existed (or whose trigger never fired) get queued,
-- at most p_limit CVEs per call and at most once an hour (wazuh_agent_settings mitigation_backfill_at).
-- Kernel packages are left to the kernel sweep (wazuh_queue_mitigation_research filters them).
CREATE OR REPLACE FUNCTION wazuh_mitigation_backfill(p_limit int DEFAULT 50) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE v_cve text; v_n int := 0; v_last timestamptz;
BEGIN
  v_last := nullif(wazuh_setting('mitigation_backfill_at'), '')::timestamptz;
  IF v_last IS NOT NULL AND v_last > now() - interval '1 hour' THEN
    RETURN jsonb_build_object('queued', 0, 'skipped', 'throttled');
  END IF;
  INSERT INTO wazuh_agent_settings (key, value) VALUES ('mitigation_backfill_at', now()::text)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
  FOR v_cve IN
    SELECT c.cve FROM (
      SELECT DISTINCT upper(substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$')) AS cve,
             wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,name}' AS pkg
        FROM wazuh_alert_group g
       WHERE g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
         AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')
         AND g.mitigation_applied_at IS NULL
         AND coalesce(g.analysis->>'patch_available', '') <> 'true'
         AND wazuh_sev_rank(g.severity) >= wazuh_sev_rank('high')
         AND coalesce(g.analysis#>>'{mitigation_research,status}', '')
               IN ('', 'research_incomplete', 'no_verified_option', 'manual_review')) c
     WHERE coalesce(c.pkg, '') <> '' AND c.pkg !~ '^linux-(image|headers|modules)'
       AND NOT EXISTS (SELECT FROM wazuh_mitigation_research r WHERE r.cve = c.cve AND r.package = c.pkg)
     GROUP BY c.cve ORDER BY c.cve LIMIT greatest(coalesce(p_limit, 50), 0)
  LOOP
    v_n := v_n + coalesce((wazuh_queue_mitigation_research(v_cve)->>'queued')::int, 0);
  END LOOP;
  RETURN jsonb_build_object('queued', v_n);
END $$;

-- Claim one due mitigation research run (hub/wazuh_native.py run_mitigation_research), following the
-- wazuh_native_check_claim pattern: expired claims are recovered first, then the oldest queued row is claimed.
CREATE OR REPLACE FUNCTION wazuh_mitigation_research_claim() RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE q wazuh_mitigation_research; t timestamptz := clock_timestamp(); e bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' THEN RETURN '{"ok":true,"claimed":false,"runtime":"n8n"}'::jsonb; END IF;
  -- a claim whose worker died goes back to the queue (or to backoff past the try limit)
  FOR q IN SELECT * FROM wazuh_mitigation_research
            WHERE state = 'running' AND claimed_at < t - interval '30 minutes' FOR UPDATE LOOP
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = 'Worker lease expired',
      path = lab_native_terminal_path(path, 'crashed', t),
      native_trace = lab_native_terminal_trace(native_trace, 'crashed', 'Worker lease expired')
     WHERE slug = 'wazuh' AND q.exec_id ~ '^[0-9]+$' AND exec_id = q.exec_id::bigint AND status = 'running';
    IF q.attempts >= 3 THEN
      UPDATE wazuh_mitigation_research SET state = 'backoff', backoff_until = t + interval '48 hours',
             exec_id = NULL, claimed_at = NULL
       WHERE cve = q.cve AND package = q.package AND version = q.version;
    ELSE
      UPDATE wazuh_mitigation_research SET state = 'queued', exec_id = NULL, claimed_at = NULL
       WHERE cve = q.cve AND package = q.package AND version = q.version;
    END IF;
  END LOOP;
  IF NOT EXISTS (SELECT FROM wazuh_mitigation_research WHERE state = 'queued') THEN
    PERFORM wazuh_mitigation_backfill(50);
  END IF;
  -- kernel packages queued before the kernel sweep existed are retired, not researched by the LLM
  UPDATE wazuh_mitigation_research SET state = 'done', finished_at = t, exec_id = NULL, claimed_at = NULL,
         result = jsonb_build_object('handled_by', 'kernel mitigation sweep', 'at', t)
   WHERE state = 'queued' AND package ~ '^linux-(image|headers|modules)';
  SELECT * INTO q FROM wazuh_mitigation_research
   WHERE state = 'queued' AND (backoff_until IS NULL OR backoff_until <= t)
   ORDER BY queued_at LIMIT 1 FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', true, 'claimed', false); END IF;
  IF q.attempts >= 3 THEN   -- never claim past the try limit: 48 h backoff
    UPDATE wazuh_mitigation_research SET state = 'backoff', backoff_until = t + interval '48 hours'
     WHERE cve = q.cve AND package = q.package AND version = q.version;
    RETURN jsonb_build_object('ok', true, 'claimed', false);
  END IF;
  e := nextval('lab_native_run_seq');
  UPDATE wazuh_mitigation_research SET state = 'running', claimed_at = t, exec_id = e::text, attempts = q.attempts + 1
   WHERE cve = q.cve AND package = q.package AND version = q.version;
  -- one run per package version: the other queued CVEs of the same package version ride along as siblings
  -- (exec_id '<e>:s'); a package-level result settles them too, otherwise they go back to the queue
  UPDATE wazuh_mitigation_research SET state = 'running', claimed_at = t, exec_id = e::text || ':s'
   WHERE package = q.package AND version = q.version AND cve <> q.cve AND state = 'queued'
     AND (backoff_until IS NULL OR backoff_until <= t);
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_trace, native_graph)
  VALUES ('wazuh', e, t, 'running', 'native',
          lab_left(format('Wazuh mitigation research: %s %s %s', q.cve, q.package, q.version), 300),
          '[]', jsonb_build_object('timing', jsonb_strip_nulls(jsonb_build_object(
            'queue_s', greatest(0, extract(epoch FROM t - q.queued_at))))), lab_native_graph('wazuh'))
  ON CONFLICT (slug, exec_id) DO NOTHING;
  RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', e::text,
    'ssh_budget', coalesce(wazuh_setting('max_tool_calls')::int, 40),
    'payload', jsonb_build_object('cve', q.cve, 'package', q.package, 'version', q.version,
      'intel_sha', q.intel_sha, 'attempts', q.attempts + 1,
      'sibling_cves', coalesce((SELECT jsonb_agg(cve ORDER BY cve) FROM wazuh_mitigation_research
                                 WHERE exec_id = e::text || ':s'), '[]'::jsonb),
      'groups', coalesce((SELECT jsonb_agg(jsonb_build_object(
          'id', g.id, 'agent', g.agent, 'host', coalesce(nullif(ev.raw#>>'{agent,ip}', ''), g.agent),
          'status', g.status, 'severity', g.severity, 'patch_available', g.analysis->>'patch_available',
          'research_status', g.analysis#>>'{mitigation_research,status}')
        ORDER BY wazuh_sev_rank(g.severity) DESC, g.id)
        FROM wazuh_alert_group g
        CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS raw) ev
        WHERE (g.fingerprint LIKE '%|' || q.cve OR g.description LIKE q.cve || ' affects %')
          AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')
          AND coalesce(ev.raw#>>'{data,vulnerability,package,name}', '') = q.package
          AND coalesce(ev.raw#>>'{data,vulnerability,package,version}', '') = q.version), '[]'::jsonb)));
END $$;

-- Mitigation research run actions (hub/wazuh_native.py run_mitigation_research): steps, heartbeat, one template
-- proposal per host (native_wazuh_propose -> wazuh_propose_cve_mitigation), and the finish that stores the
-- research result on every open group with the same CVE + package version (fleet memory) and settles the queue
-- row (done, requeued, or backed off after 3 tries).
CREATE OR REPLACE FUNCTION wazuh_mitigation_research_action(act text, e bigint, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE q wazuh_mitigation_research; run lab_activity; t timestamptz := clock_timestamp(); step jsonb;
        terminal text; why text; v_status text; v_groups bigint[]; v_group bigint;
        submitted jsonb; marked jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  SELECT * INTO q FROM wazuh_mitigation_research WHERE exec_id = e::text AND state = 'running';
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e AND runtime = 'native' FOR UPDATE;
  IF q.cve IS NULL OR run.status IS DISTINCT FROM 'running'
     OR (act <> 'native_cancel' AND coalesce(q.claimed_at, t) <= t - interval '30 minutes') THEN
    RETURN '{"ok":false,"error":"Mitigation research run is no longer active"}'::jsonb;
  END IF;
  IF act IN ('native_wazuh_heartbeat', 'native_wazuh_check') THEN   -- check = still claimed (before every tool)
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_step' THEN
    step := a->'step';
    IF coalesce(step->>'n', '') NOT IN ('Build prompt', 'CVE research', 'Research mitigation', 'Check host',
                                        'Search web', 'Read page', 'Read Syndex data', 'Queue repair proposal',
                                        'Store research')
       OR coalesce(step->>'s', '') NOT IN ('running', 'success', 'error') THEN
      RETURN '{"ok":false,"error":"Invalid Wazuh step"}'::jsonb;
    END IF;
    PERFORM wazuh_native_trace(e, step, step->>'n' = 'Research mitigation');
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_propose' THEN
    -- one enrolled CVE mitigation template proposal per host for this run; the covered groups are the open
    -- findings of this CVE + package version on that host
    IF coalesce(a->>'template', '') !~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):[^\s:]{1,127}$' THEN
      RETURN '{"ok":false,"error":"Only enrolled CVE mitigation templates can be proposed here"}'::jsonb;
    END IF;
    IF EXISTS (SELECT FROM kuma_command WHERE exec_id = e AND class = 'repair_native' AND host = a->>'host') THEN
      RETURN '{"ok":false,"error":"This run already queued a proposal for this host"}'::jsonb;
    END IF;
    SELECT array_agg(g.id ORDER BY g.id), min(g.id) INTO v_groups, v_group
      FROM wazuh_alert_group g
      CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS raw) ev
     WHERE (g.fingerprint LIKE '%|' || q.cve OR g.description LIKE q.cve || ' affects %')
       AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known', 'analyzing', 'remediating')
       AND coalesce(ev.raw#>>'{data,vulnerability,package,name}', '') = q.package
       AND coalesce(ev.raw#>>'{data,vulnerability,package,version}', '') = q.version
       AND (coalesce(nullif(ev.raw#>>'{agent,ip}', ''), g.agent) = a->>'host' OR g.agent = a->>'host');
    IF v_groups IS NULL THEN
      RETURN '{"ok":false,"error":"No open finding for this CVE and package version on that host"}'::jsonb;
    END IF;
    submitted := kuma_repair_native_action(a || jsonb_build_object('action', 'native_repair_submit', 'exec', e));
    IF submitted->>'ok' IS DISTINCT FROM 'true' THEN RETURN submitted; END IF;
    -- the native "Build repair plan": cve_change='mitigate' + guarded_plan_ready on every covered group
    marked := wazuh_propose_cve_mitigation(v_group, e::text, a->>'template', v_groups, a->'plan');
    IF marked->>'ok' = 'true' AND submitted->>'id' IS NOT NULL THEN
      UPDATE wazuh_alert_group
         SET analysis = coalesce(analysis, '{}'::jsonb) || jsonb_build_object('native_repair_request', submitted->>'id')
       WHERE id = ANY (v_groups);
    END IF;
    RETURN submitted || jsonb_build_object('propose', marked, 'covers', to_jsonb(v_groups));
  ELSIF act NOT IN ('native_wazuh_finish', 'native_cancel') THEN
    RETURN '{"ok":false,"error":"Unsupported mitigation research action"}'::jsonb;
  END IF;
  -- finish or cancel
  IF act = 'native_cancel' OR a ? 'error' THEN
    PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_cancel', 'id', c.id))
      FROM kuma_command c WHERE c.exec_id = e AND c.class = 'repair_native' AND c.status IN ('pending', 'approved');
    terminal := CASE WHEN act = 'native_cancel' THEN 'canceled' ELSE 'error' END;
    why := coalesce(lab_left(a->>'error', 300), 'Canceled by an operator');
    IF q.attempts >= 3 THEN
      UPDATE wazuh_mitigation_research SET state = 'backoff', backoff_until = t + interval '48 hours',
             exec_id = NULL, claimed_at = NULL, result = coalesce(a->'research', q.result)
       WHERE cve = q.cve AND package = q.package AND version = q.version;
    ELSE
      UPDATE wazuh_mitigation_research SET state = 'queued', exec_id = NULL, claimed_at = NULL
       WHERE cve = q.cve AND package = q.package AND version = q.version;
    END IF;
    UPDATE wazuh_mitigation_research SET state = 'queued', exec_id = NULL, claimed_at = NULL
     WHERE exec_id = e::text || ':s';
  ELSE
    v_status := coalesce(a#>>'{research,status}', 'research_incomplete');
    IF v_status NOT IN ('documented_workaround', 'compensating_control', 'manual_review', 'no_verified_option',
                        'research_incomplete') THEN
      v_status := 'research_incomplete';
    END IF;
    -- fleet memory: the research result goes onto every open group with the same CVE + package version
    UPDATE wazuh_alert_group
       SET analysis = coalesce(analysis, '{}'::jsonb) || jsonb_build_object(
             'mitigation_research', a->'research', 'mitigation_checklist', a->'checklist',
             'mitigation_options', a->'options')
     WHERE (fingerprint LIKE '%|' || q.cve OR description LIKE q.cve || ' affects %')
       AND status NOT IN ('resolved', 'false_positive', 'benign', 'known')
       AND coalesce(wazuh_latest_group_alert(wazuh_alert_group.id)#>>'{data,vulnerability,package,name}', '') = q.package
       AND coalesce(wazuh_latest_group_alert(wazuh_alert_group.id)#>>'{data,vulnerability,package,version}', '') = q.version;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
    SELECT g.id, 'analysis', 'agent',
           'Mitigation research for ' || q.cve || ' (' || q.package || ' ' || q.version || '): ' || v_status || '.',
           e::text, jsonb_build_object('mitigation_research', true, 'cve', q.cve, 'status', v_status,
                                        'checklist', a->'checklist', 'options', a->'options')
      FROM wazuh_alert_group g
     WHERE (g.fingerprint LIKE '%|' || q.cve OR g.description LIKE q.cve || ' affects %')
       AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')
       AND coalesce(wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,name}', '') = q.package
       AND coalesce(wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,version}', '') = q.version;
    IF v_status = 'research_incomplete' THEN
      -- requeue, but after 3 tries back off for 48 h
      IF q.attempts >= 3 THEN
        UPDATE wazuh_mitigation_research SET state = 'backoff', backoff_until = t + interval '48 hours',
               exec_id = NULL, claimed_at = NULL,
               result = jsonb_build_object('research', a->'research', 'checklist', a->'checklist',
                                           'options', a->'options', 'at', t)
         WHERE cve = q.cve AND package = q.package AND version = q.version;
      ELSE
        UPDATE wazuh_mitigation_research SET state = 'queued', exec_id = NULL, claimed_at = NULL,
               result = jsonb_build_object('research', a->'research', 'checklist', a->'checklist',
                                           'options', a->'options', 'at', t)
         WHERE cve = q.cve AND package = q.package AND version = q.version;
      END IF;
    ELSE
      UPDATE wazuh_mitigation_research SET state = 'done', finished_at = t, exec_id = NULL, claimed_at = NULL,
             result = jsonb_build_object('research', a->'research', 'checklist', a->'checklist', 'options', a->'options',
                                         'proposals', a->'proposals', 'at', t)
       WHERE cve = q.cve AND package = q.package AND version = q.version;
    END IF;
    -- siblings (same package version): a package-level option (remove the package, mask its unit) covers
    -- them too; otherwise each keeps its own research run
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(a->'options') = 'array' THEN a->'options'
                                                       ELSE '[]'::jsonb END) o
                WHERE o->>'template' ~ '^cve_(pkg_remove|unit_mask):')
       OR EXISTS (SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(a->'proposals') = 'array' THEN a->'proposals'
                                                          ELSE '[]'::jsonb END) o
                   WHERE o->>'template' ~ '^cve_(pkg_remove|unit_mask):') THEN
      UPDATE wazuh_alert_group g
         SET analysis = coalesce(g.analysis, '{}'::jsonb) || jsonb_build_object(
               'mitigation_research', a->'research', 'mitigation_checklist', a->'checklist',
               'mitigation_options', a->'options', 'mitigation_shared_from', q.cve)
        FROM wazuh_mitigation_research s
       WHERE s.exec_id = e::text || ':s'
         AND (g.fingerprint LIKE '%|' || s.cve OR g.description LIKE s.cve || ' affects %')
         AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')
         AND coalesce(wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,name}', '') = q.package
         AND coalesce(wazuh_latest_group_alert(g.id)#>>'{data,vulnerability,package,version}', '') = q.version;
      UPDATE wazuh_mitigation_research SET state = 'done', finished_at = t, exec_id = NULL, claimed_at = NULL,
             result = jsonb_build_object('shared_from', q.cve, 'research', a->'research', 'options', a->'options',
                                         'proposals', a->'proposals', 'at', t)
       WHERE exec_id = e::text || ':s';
    ELSE
      UPDATE wazuh_mitigation_research SET state = 'queued', exec_id = NULL, claimed_at = NULL
       WHERE exec_id = e::text || ':s';
    END IF;
    terminal := 'success';
    why := v_status;
  END IF;
  UPDATE lab_activity SET status = terminal, stopped_at = t,
    path = CASE WHEN terminal = 'success' THEN lab_native_terminal_path(path, 'success', t) || jsonb_build_array(
             jsonb_build_object('n', 'Store research', 'type', 'postgres', 't', round(extract(epoch FROM t) * 1000),
                                'ms', 0, 's', 'success'))
           ELSE lab_native_terminal_path(path, terminal, t) END,
    output = CASE WHEN terminal = 'success' THEN
                lab_left(q.cve || ' ' || q.package || ' ' || q.version || ': ' || why, 2000) END,
    error = CASE WHEN terminal = 'error' THEN why END,
    error_node = CASE WHEN terminal = 'error' THEN coalesce(a->>'stage', 'Store research') END,
    native_trace = coalesce(native_trace, '{}') || jsonb_strip_nulls(jsonb_build_object(
      'verdict', jsonb_strip_nulls(jsonb_build_object('mitigation_research', a->'research',
                                                        'checklist', a->'checklist', 'options', a->'options')),
      'end', why, 'timing', coalesce(native_trace->'timing', '{}') || jsonb_build_object(
        'finalize_s', greatest(0, extract(epoch FROM clock_timestamp() - t)))))
   WHERE slug = 'wazuh' AND exec_id = e;
  RETURN jsonb_build_object('ok', true, 'status', terminal, 'research_status', coalesce(v_status, why));
END $$;

-- ---------------------------------------------------------------- kernel mitigation sweep
-- Deterministic (no LLM) kernel CVE mitigation: hub/wazuh_native.py run_kernel_mitigation_sweep claims a sweep
-- at most every 6 h, gets the open kernel CVE groups per host enrolled for cve_module_block
-- (ssh.cve_mitigation_hosts), maps each CVE's fix-commit paths to loadable modules, probes the host once and
-- proposes one cve_module_block:<module> per (host, module) covering every CVE the block mitigates.
CREATE OR REPLACE FUNCTION wazuh_kernel_groups(p_host text) RETURNS TABLE (id bigint, cve text, package text)
LANGUAGE sql STABLE AS $$
  SELECT g.id, upper(substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$')),
         e.raw#>>'{data,vulnerability,package,name}'
    FROM wazuh_alert_group g
    CROSS JOIN LATERAL (SELECT wazuh_latest_group_alert(g.id) AS raw) e
   WHERE g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
     AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known', 'analyzing', 'remediating')
     AND g.mitigation_applied_at IS NULL
     AND coalesce(g.analysis->>'patch_available', '') <> 'true'
     AND NOT (coalesce(g.analysis->>'cve_change', '') = 'mitigate' AND coalesce(g.analysis->>'guarded_plan_ready', '') = 'true'
              AND coalesce(g.analysis->>'plan_decided', '') <> 'true')
     AND e.raw#>>'{data,vulnerability,package,name}' ~ '^linux-(image|modules)'
     AND coalesce(nullif(e.raw#>>'{agent,ip}', ''), g.agent) = p_host
   ORDER BY g.id;
$$;

CREATE OR REPLACE FUNCTION wazuh_kernel_sweep_claim(p_force boolean DEFAULT false) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE v_last timestamptz; t timestamptz := clock_timestamp(); e bigint; v_hosts jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-kernel-sweep'));
  IF wazuh_runtime() <> 'native' THEN RETURN '{"ok":true,"claimed":false,"runtime":"n8n"}'::jsonb; END IF;
  v_last := nullif(wazuh_setting('kernel_sweep_at'), '')::timestamptz;
  IF NOT p_force AND v_last IS NOT NULL AND v_last > t - interval '6 hours' THEN
    RETURN jsonb_build_object('ok', true, 'claimed', false, 'next_at', v_last + interval '6 hours');
  END IF;
  -- a sweep still running (or one whose worker died within the last hour) blocks a new one
  IF EXISTS (SELECT FROM lab_activity WHERE slug = 'wazuh' AND status = 'running'
              AND trigger = 'Wazuh kernel mitigation sweep' AND started_at > t - interval '1 hour') THEN
    RETURN jsonb_build_object('ok', true, 'claimed', false, 'busy', true);
  END IF;
  UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = 'Worker lease expired',
         path = lab_native_terminal_path(path, 'crashed', t)
   WHERE slug = 'wazuh' AND status = 'running' AND trigger = 'Wazuh kernel mitigation sweep';
  SELECT coalesce(jsonb_agg(jsonb_build_object('host', h.host, 'groups', h.groups) ORDER BY h.host), '[]'::jsonb)
    INTO v_hosts
    FROM (SELECT k.key AS host,
                 (SELECT coalesce(jsonb_agg(jsonb_build_object('id', x.id, 'cve', x.cve, 'package', x.package)), '[]'::jsonb)
                    FROM wazuh_kernel_groups(k.key) x) AS groups
            FROM jsonb_each(CASE WHEN jsonb_typeof(lab_site('ssh.cve_mitigation_hosts')) = 'object'
                                 THEN lab_site('ssh.cve_mitigation_hosts') ELSE '{}'::jsonb END) k
           WHERE jsonb_typeof(k.value) = 'array' AND k.value ? 'cve_module_block') h
   WHERE jsonb_array_length(h.groups) > 0;
  INSERT INTO wazuh_agent_settings (key, value) VALUES ('kernel_sweep_at', t::text)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
  IF jsonb_array_length(v_hosts) = 0 THEN
    RETURN jsonb_build_object('ok', true, 'claimed', false, 'hosts', 0);
  END IF;
  e := nextval('lab_native_run_seq');
  INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_trace, native_graph)
  VALUES ('wazuh', e, t, 'running', 'native', 'Wazuh kernel mitigation sweep', '[]', '{}'::jsonb, lab_native_graph('wazuh'))
  ON CONFLICT (slug, exec_id) DO NOTHING;
  RETURN jsonb_build_object('ok', true, 'claimed', true, 'id', e::text, 'hosts', v_hosts);
END $$;

CREATE OR REPLACE FUNCTION wazuh_kernel_sweep_action(act text, e bigint, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE run lab_activity; t timestamptz := clock_timestamp(); step jsonb; v_groups bigint[]; v_group bigint;
        submitted jsonb; marked jsonb; v_covers text[];
BEGIN
  SELECT * INTO run FROM lab_activity WHERE slug = 'wazuh' AND exec_id = e AND runtime = 'native'
     AND trigger = 'Wazuh kernel mitigation sweep' FOR UPDATE;
  IF run.status IS DISTINCT FROM 'running' OR run.started_at < t - interval '1 hour' THEN
    RETURN '{"ok":false,"error":"Kernel sweep is no longer active"}'::jsonb;
  END IF;
  IF act IN ('native_wazuh_check', 'native_wazuh_heartbeat') THEN
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_step' THEN
    step := a->'step';
    IF coalesce(step->>'n', '') NOT IN ('Build prompt', 'CVE research', 'Check host', 'Queue repair proposal')
       OR coalesce(step->>'s', '') NOT IN ('running', 'success', 'error') THEN
      RETURN '{"ok":false,"error":"Invalid Wazuh step"}'::jsonb;
    END IF;
    PERFORM wazuh_native_trace(e, step, false);
    RETURN '{"ok":true}'::jsonb;
  ELSIF act = 'native_wazuh_propose' THEN
    IF coalesce(a->>'template', '') !~ '^cve_module_block:[^\s:]{1,127}$' THEN
      RETURN '{"ok":false,"error":"The kernel sweep only proposes cve_module_block templates"}'::jsonb;
    END IF;
    SELECT array_agg(upper(x)) INTO v_covers
      FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(a->'covers') = 'array' THEN a->'covers' ELSE '[]'::jsonb END) x
     WHERE x ~* '^CVE-[0-9]{4}-[0-9]{4,}$';
    SELECT array_agg(k.id ORDER BY k.id), min(k.id) INTO v_groups, v_group
      FROM wazuh_kernel_groups(a->>'host') k WHERE k.cve = ANY (coalesce(v_covers, '{}'));
    IF v_groups IS NULL THEN
      RETURN '{"ok":false,"error":"No open kernel finding on that host for the covered CVEs"}'::jsonb;
    END IF;
    IF EXISTS (SELECT FROM kuma_command c WHERE c.class = 'repair_native' AND c.host = a->>'host'
                AND c.service = a->>'template' AND c.status IN ('pending', 'approved')) THEN
      RETURN '{"ok":false,"error":"This module block is already waiting for approval on that host"}'::jsonb;
    END IF;
    submitted := kuma_repair_native_action(a || jsonb_build_object('action', 'native_repair_submit', 'exec', e));
    IF submitted->>'ok' IS DISTINCT FROM 'true' THEN RETURN submitted; END IF;
    marked := wazuh_propose_cve_mitigation(v_group, e::text, a->>'template', v_groups, a->'plan');
    IF marked->>'ok' = 'true' AND submitted->>'id' IS NOT NULL THEN
      UPDATE wazuh_alert_group
         SET analysis = coalesce(analysis, '{}'::jsonb) || jsonb_build_object('native_repair_request', submitted->>'id')
       WHERE id = ANY (v_groups);
    END IF;
    RETURN submitted || jsonb_build_object('propose', marked, 'covers', to_jsonb(v_groups));
  ELSIF act IN ('native_wazuh_finish', 'native_cancel') THEN
    UPDATE lab_activity SET status = CASE WHEN act = 'native_cancel' THEN 'canceled'
                                          WHEN a ? 'error' THEN 'error' ELSE 'success' END,
           stopped_at = t,
           path = lab_native_terminal_path(path, CASE WHEN act = 'native_cancel' THEN 'canceled'
                                                      WHEN a ? 'error' THEN 'error' ELSE 'success' END, t),
           output = lab_left(a->>'summary', 2000), error = lab_left(a->>'error', 300),
           native_trace = coalesce(native_trace, '{}') || jsonb_strip_nulls(jsonb_build_object(
             'verdict', a->'report', 'end', lab_left(coalesce(a->>'summary', a->>'error'), 300)))
     WHERE slug = 'wazuh' AND exec_id = e;
    RETURN '{"ok":true}'::jsonb;
  END IF;
  RETURN '{"ok":false,"error":"Unsupported kernel sweep action"}'::jsonb;
END $$;

-- ---------------------------------------------------------------- vendor CVE sweep
-- Wazuh matches Debian packages against Debian's tracker, which marks Proxmox packages NOT-FOR-US, so their CVEs
-- never raise an alert. hub/cve_intel.py run_vendor_cve_sweep compares the installed Proxmox packages (lab_host_patch.
-- vendor_packages, daily) with the affected ranges of the published CVE records. No LLM: a finding is a version
-- comparison, opened here as an ordinary Wazuh group and resolved here once the host has a fixed version.
-- The raw event keeps location 'syndex-vendor-cve' and the affected ranges, so a finding outlives the CVE search window.
CREATE OR REPLACE FUNCTION wazuh_vendor_open() RETURNS TABLE (id bigint, host text, package text, affected jsonb, seen_at timestamptz)
LANGUAGE sql STABLE AS $$
  SELECT g.id, g.agent, e.raw#>>'{data,vulnerability,package,name}', e.raw#>'{data,vulnerability,affected}',
         (e.raw->>'timestamp')::timestamptz
    FROM wazuh_alert_group g
    JOIN LATERAL (SELECT x.raw FROM wazuh_alert_event x WHERE x.group_id = g.id AND x.raw->>'location' = 'syndex-vendor-cve'
                   ORDER BY x.id DESC LIMIT 1) e ON true
   WHERE g.rule_id IN ('23503', '23504', '23505', '23506') AND g.status IN ('needs_action', 'error', 'known') $$;

CREATE OR REPLACE FUNCTION wazuh_vendor_sweep_claim(p_force boolean DEFAULT false) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_last timestamptz;
BEGIN
  IF wazuh_runtime() <> 'native' THEN RETURN '{"ok":true,"claimed":false,"runtime":"n8n"}'::jsonb; END IF;
  -- an expired snooze returns to the Inbox as it was; there is nothing for an analyst to add
  UPDATE wazuh_alert_group SET snoozed_until = NULL
   WHERE snoozed_until <= now() AND status = 'needs_action' AND analysis->>'policy' = 'vendor_cve';
  v_last := nullif(wazuh_setting('vendor_sweep_at'), '')::timestamptz;
  IF NOT p_force AND v_last > now() - interval '6 hours' THEN
    RETURN jsonb_build_object('ok', true, 'claimed', false, 'next_at', v_last + interval '6 hours');
  END IF;
  RETURN jsonb_build_object('ok', true, 'claimed', true, 'last_at', v_last,
    'hosts', (SELECT coalesce(jsonb_agg(jsonb_build_object('host', p.host, 'packages', p.vendor_packages) ORDER BY p.host), '[]')
                FROM lab_host_patch p WHERE p.vendor_packages <> '{}' AND p.observed_at > now() - interval '3 days'
                 AND NOT lab_personal_device(p.host, p.host)),
    'open', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', o.id, 'host', o.host, 'package', o.package, 'affected', o.affected)), '[]')
               FROM wazuh_vendor_open() o));
END $$;

CREATE OR REPLACE FUNCTION wazuh_vendor_sweep_store(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE f jsonb; g wazuh_alert_group; h lab_host_patch; v_open int := 0; v_closed int := 0; v_sev text; v_rule text;
        v_level int; v_desc text; v_sum text; v_ver text; v_raw jsonb; v_analysis jsonb; v_recs jsonb; v_id bigint;
BEGIN
  IF jsonb_typeof(a->'findings') IS DISTINCT FROM 'array' OR jsonb_typeof(a->'fixed') IS DISTINCT FROM 'array' THEN
    RETURN '{"ok":false,"error":"findings and fixed must be arrays"}'::jsonb;
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  FOR f IN SELECT * FROM jsonb_array_elements(a->'findings') LOOP
    SELECT * INTO h FROM lab_host_patch WHERE host = f->>'host';
    v_ver := h.vendor_packages->>(f->>'package');
    -- the hub compared this version: skip a row whose inventory moved on meanwhile
    CONTINUE WHEN v_ver IS NULL OR v_ver IS DISTINCT FROM f->>'installed'
      OR coalesce(f->>'cve', '') !~ '^CVE-[0-9]{4}-[0-9]{4,}$' OR jsonb_typeof(f->'affected') IS DISTINCT FROM 'array';
    SELECT * INTO g FROM wazuh_alert_group WHERE agent = h.host AND rule_id LIKE '235%'
       AND fingerprint LIKE '%|' || (f->>'cve') ORDER BY id DESC LIMIT 1;
    -- open, snoozed or judged by the operator: leave it. Resolved: reopen only on inventory newer than the closing.
    CONTINUE WHEN g.id IS NOT NULL AND (g.status <> 'resolved' OR h.observed_at <= coalesce(g.resolved_at, '-infinity'));
    v_sev := CASE WHEN f->>'severity' IN ('critical', 'high', 'medium', 'low') THEN f->>'severity' ELSE 'medium' END;
    v_rule := CASE v_sev WHEN 'critical' THEN '23506' WHEN 'high' THEN '23505' WHEN 'medium' THEN '23504' ELSE '23503' END;
    v_level := CASE v_sev WHEN 'critical' THEN 13 WHEN 'high' THEN 10 WHEN 'medium' THEN 7 ELSE 5 END;
    v_desc := (f->>'cve') || ' affects ' || (f->>'package');
    v_sum := format('%s %s on %s is affected by %s%s. %s', f->>'package', v_ver, h.host, f->>'cve',
      coalesce(' (CVSS ' || (f->>'score') || ')', ''),
      CASE WHEN f->>'fixed' IS NOT NULL THEN 'Fixed in ' || (f->>'fixed') || '.' ELSE 'The CVE record names no fixed version.' END);
    v_recs := CASE WHEN f->>'fixed' IS NOT NULL THEN jsonb_build_array(jsonb_build_object(
        'action', format('Update %s to %s or later on %s. The finding closes itself after the next daily package sweep.', f->>'package', f->>'fixed', h.host),
        'command', 'apt-get update && apt-get install --only-upgrade ' || (f->>'package'))) ELSE '[]'::jsonb END;
    v_raw := jsonb_build_object('timestamp', h.observed_at, 'location', 'syndex-vendor-cve',
      'rule', jsonb_build_object('id', v_rule, 'level', v_level, 'description', v_desc, 'groups', '["vulnerability-detector"]'::jsonb),
      'agent', coalesce((SELECT e.raw->'agent' FROM wazuh_alert_event e WHERE e.agent = h.host AND e.raw#>>'{agent,id}' ~ '^[0-9]+$'
                          ORDER BY e.id DESC LIMIT 1), jsonb_build_object('name', h.host, 'ip', h.host)),
      'data', jsonb_build_object('vulnerability', jsonb_build_object('cve', f->>'cve', 'severity', initcap(v_sev),
        'title', lab_left(f->>'description', 1000), 'affected', f->'affected', 'reference', 'https://nvd.nist.gov/vuln/detail/' || (f->>'cve'),
        'package', jsonb_build_object('name', f->>'package', 'version', v_ver, 'condition', 'Package less than ' || (f->>'fixed')))));
    v_analysis := jsonb_build_object('policy', 'vendor_cve', 'verdict', 'needs_action', 'severity', v_sev, 'summary', v_sum,
      'root_cause', lab_left(f->>'description', 1000), 'package', f->>'package', 'version', v_ver, 'fixed_version', f->>'fixed',
      'patch_available', f->>'fixed' IS NOT NULL, 'recommendations', v_recs);
    INSERT INTO wazuh_alert_group AS t (fingerprint, agent, rule_id, rule_level, max_level, description, rule_groups, count)
    VALUES (coalesce(g.fingerprint, h.host || '|' || v_rule || '||' || (f->>'cve')), h.host, v_rule, v_level, v_level, v_desc,
            ARRAY['vulnerability-detector'], 1)
    ON CONFLICT (fingerprint) DO UPDATE SET count = t.count + 1, last_seen = now(), description = EXCLUDED.description
    RETURNING t.id INTO v_id;
    UPDATE wazuh_alert_group SET status = 'needs_action', verdict = 'needs_action', severity = v_sev, confidence = 1, summary = v_sum,
           root_cause = lab_left(f->>'description', 1000), recommendations = v_recs, analysis = v_analysis, analyzed_at = now(),
           analyzed_level = v_level, resolved_at = NULL, notified_at = NULL, snoozed_until = NULL
     WHERE id = v_id;
    INSERT INTO wazuh_alert_event (alert_ts, group_id, agent, rule_id, level, description, srcip, disposition, raw)
    VALUES (h.observed_at, v_id, h.host, v_rule, v_level, v_desc, '', 'vendor_cve', v_raw);
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (v_id, 'analysis', 'agent', 'Decided without an LLM run (vendor_cve): ' || v_sum, '{"policy":"vendor_cve"}');
    v_open := v_open + 1;
  END LOOP;

  -- fixed: [{id, version|null}] the hub found outside the affected ranges, or no longer installed
  FOR f IN SELECT * FROM jsonb_array_elements(a->'fixed') LOOP
    SELECT o.id, p.vendor_packages->>o.package INTO v_id, v_ver FROM wazuh_vendor_open() o
      JOIN lab_host_patch p ON p.host = o.host AND p.observed_at > o.seen_at
     WHERE o.id = (f->>'id')::bigint AND p.vendor_packages->>o.package IS NOT DISTINCT FROM f->>'version';
    CONTINUE WHEN NOT FOUND;
    v_sum := CASE WHEN v_ver IS NULL THEN 'The package is no longer installed.' ELSE 'Fixed: the host now has version ' || v_ver || '.' END;
    UPDATE wazuh_alert_group SET status = 'resolved', resolved_at = now(), snoozed_until = NULL, recheck_requested_at = NULL,
           summary = v_sum || ' ' || coalesce(summary, '') WHERE id = v_id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (v_id, 'status', 'agent', v_sum || ' Closed by the vendor CVE sweep.', '{"to":"resolved","policy":"vendor_cve"}');
    v_closed := v_closed + 1;
  END LOOP;

  INSERT INTO wazuh_agent_settings (key, value) VALUES ('vendor_sweep_at', now()::text)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
  RETURN jsonb_build_object('ok', true, 'opened', v_open, 'resolved', v_closed);
END $$;

-- The CVE intel cache read/write for native runs (hub/wazuh_native.py cve_intel_load):
-- native_wazuh_cve_intel_get returns the cached row (intel, fetched_at, refresh_after, intel_sha),
-- native_wazuh_cve_intel_save stores a fresh collect through cve_intel_save (which sets intel_sha and requeues
-- mitigation research on a change). No run id is needed: both are idempotent cache operations, so they work
-- from analysis runs and mitigation research runs alike. Fails soft while sql/cve_intel.sql is not applied.
CREATE OR REPLACE FUNCTION wazuh_native_cve_intel_action(act text, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE v_cve text := upper(coalesce(a->>'cve', ''));
BEGIN
  IF v_cve !~ '^CVE-[0-9]{4}-[0-9]{4,}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'bad cve id');
  END IF;
  IF to_regclass('cve_intel') IS NULL OR to_regprocedure('cve_intel_get(text)') IS NULL
     OR to_regprocedure('cve_intel_save(text, jsonb)') IS NULL THEN
    RETURN jsonb_build_object('ok', true);   -- cve_intel.sql not applied yet
  END IF;
  IF act = 'native_wazuh_cve_intel_get' THEN
    RETURN jsonb_build_object('ok', true, 'intel', cve_intel_get(v_cve),
      'fetched_at', (SELECT fetched_at FROM cve_intel WHERE cve = v_cve),
      'refresh_after', (SELECT refresh_after FROM cve_intel WHERE cve = v_cve),
      'intel_sha', (SELECT intel_sha FROM cve_intel WHERE cve = v_cve));
  ELSIF act = 'native_wazuh_cve_intel_save' THEN
    IF jsonb_typeof(a->'intel') IS DISTINCT FROM 'object' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'intel must be a jsonb object');
    END IF;
    RETURN coalesce(cve_intel_save(v_cve, a->'intel'), '{}'::jsonb) || jsonb_build_object('ok', true);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'unsupported action');
END $$;

-- ---------------------------------------------------------------- hourly digest + housekeeping
CREATE OR REPLACE FUNCTION wazuh_hourly() RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() = 'native' THEN RETURN '{"send":"no","runtime":"native"}'::jsonb; END IF;
  RETURN wazuh_hourly_owned();
END $$;

CREATE OR REPLACE FUNCTION wazuh_hourly_owned() RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  v_stuck int; v_pending int; v_supp int; v_fp int; v_events int; v_lines text;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  UPDATE wazuh_alert_group SET status = 'error', summary = 'Investigation did not finish. Manual attention is needed.',
         analyzed_at = now(), analyzed_level = max_level
   WHERE status = 'analyzing' AND analysis_started_at < now() - interval '30 minutes'
     AND NOT EXISTS (SELECT FROM wazuh_native_analysis q WHERE q.exec_id::text = wazuh_alert_group.exec_id);
  GET DIAGNOSTICS v_stuck = ROW_COUNT;
  PERFORM wazuh_finish_guarded_plan(id, exec_id, false, 'Repair outcome unavailable. Verify the target before making changes.')
    FROM wazuh_alert_group
   WHERE status = 'remediating' AND analysis->>'guarded_plan_ready' = 'true'
     AND coalesce(analysis->>'native_repair_request', '') !~ '^[1-9][0-9]{0,8}$'
     AND analyzed_at < now() - interval '60 minutes';
  UPDATE wazuh_group_activity SET status = 'failed', data = coalesce(data,'{}') || '{"answer":"check did not finish"}'
   WHERE kind = 'investigation' AND status = 'running' AND ts < now() - interval '30 minutes';
  WITH dead AS (
    UPDATE wazuh_remediation SET status = 'failed', finished_at = now(), summary = coalesce(summary, 'fix run did not finish')
     WHERE status IN ('running','planning') AND requested_at < now() - interval '60 minutes' RETURNING group_id)
  UPDATE wazuh_alert_group SET status = 'needs_action' WHERE id IN (SELECT group_id FROM dead) AND status = 'remediating';

  UPDATE wazuh_remediation SET status = 'expired', finished_at = now(), summary = coalesce(summary, '') || ' (plan never approved)'
   WHERE status = 'awaiting_approval' AND requested_at < now() - interval '24 hours';

  SELECT coalesce(max(total),0), string_agg('• ' || upper(coalesce(severity,'?')) || ' ' || agent || ': ' || lab_left(coalesce(summary, description), 120), E'\n')
    INTO v_pending, v_lines
    FROM (SELECT *,count(*) OVER () AS total FROM wazuh_alert_group
          WHERE status = 'needs_action' AND notified_at IS NULL AND snoozed_until IS NULL
          ORDER BY wazuh_sev_rank(severity) DESC, last_seen DESC LIMIT 8) x;
  UPDATE wazuh_alert_group SET notified_at = now() WHERE status = 'needs_action' AND notified_at IS NULL AND snoozed_until IS NULL;

  SELECT count(*) FILTER (WHERE disposition = 'suppressed'),
         count(*) FILTER (WHERE disposition = 'false_positive'), count(*)
    INTO v_supp, v_fp, v_events
    FROM wazuh_alert_event WHERE received_at > now() - interval '1 hour';

  DELETE FROM wazuh_alert_event WHERE received_at < now() - interval '90 days';
  DELETE FROM wazuh_tool_calls WHERE last_at < now() - interval '1 day';

  RETURN jsonb_build_object(
    'send', CASE WHEN v_pending > 0 OR v_supp >= 25 THEN 'yes' ELSE 'no' END,
    'counts', jsonb_build_object('needs_action',v_pending,'events',v_events,'suppressed',v_supp,
      'false_positive',v_fp,'stuck',v_stuck),
    'title', '🛡️ Wazuh digest: ' || v_pending || ' need action',
    'message', coalesce(v_lines || E'\n\n', '') || 'Last hour: ' || v_events || ' alerts, '
               || v_supp || ' suppressed (budget), ' || v_fp || ' known false positives, '
               || v_stuck || ' stuck analyses reset.' || E'\n' || wazuh_setting('dashboard_url'),
    'priority', 5);
END $$;

-- Schedule once under the Wazuh ownership lock. The hourly marker and outbox commit together.
CREATE OR REPLACE FUNCTION wazuh_native_hourly(t timestamptz) RETURNS void LANGUAGE plpgsql AS $$
DECLARE h timestamptz := date_trunc('hour', t); digest jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' OR t < h + interval '5 minutes' OR
     coalesce((SELECT value::timestamptz FROM lab_settings WHERE key='wazuh.native_hourly_at'),'-infinity')
       >= h + interval '5 minutes' THEN
    RETURN;
  END IF;
  digest := wazuh_hourly_owned();
  IF digest->>'send' = 'yes' THEN
    INSERT INTO wazuh_native_digest(hour,counts,available_at) VALUES (h,digest->'counts',t)
      ON CONFLICT (hour) DO NOTHING;
  END IF;
  INSERT INTO lab_settings(key,value) VALUES ('wazuh.native_hourly_at',t::text)
    ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value;
  DELETE FROM wazuh_native_digest WHERE hour < h - interval '7 days';
END $$;

CREATE OR REPLACE FUNCTION wazuh_native_digest_action(act text, a jsonb, t timestamptz DEFAULT clock_timestamp())
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE row wazuh_native_digest; lease_key text := a->>'lease';
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF wazuh_runtime() <> 'native' OR coalesce(lease_key,'') !~ '^[0-9a-f]{32}$' THEN
    RETURN '{"ok":false,"claimed":false}'::jsonb;
  END IF;
  IF act = 'native_wazuh_digest_claim' THEN
    PERFORM wazuh_native_hourly(t);
    IF a->'ready' IS DISTINCT FROM 'true'::jsonb THEN
      RETURN '{"ok":true,"claimed":false}'::jsonb;
    END IF;
    UPDATE wazuh_native_digest SET lease=lease_key,lease_until=t+interval '2 minutes',attempts=attempts+1
      WHERE hour=date_trunc('hour',t) AND delivered_at IS NULL AND available_at<=t
        AND (lease_until IS NULL OR lease_until<=t) AND attempts<4 RETURNING * INTO row;
    IF NOT FOUND THEN RETURN '{"ok":true,"claimed":false}'::jsonb; END IF;
    RETURN jsonb_build_object('ok',true,'claimed',true,'counts',row.counts);
  ELSIF act IN ('native_wazuh_digest_finish','native_wazuh_digest_retry') THEN
    UPDATE wazuh_native_digest SET
      delivered_at=CASE WHEN act='native_wazuh_digest_finish' THEN t END,
      available_at=t+interval '60 seconds',lease=NULL,lease_until=NULL
      WHERE lease=lease_key AND lease_until>t AND delivered_at IS NULL;
    RETURN jsonb_build_object('ok',FOUND);
  END IF;
  RETURN '{"ok":false}'::jsonb;
END $$;

-- ---------------------------------------------------------------- mitigation KPI predicate
-- ONE shared predicate for the Wazuh page's mitigation KPI tiles and their #f= list filters:
-- wazuh_mitigation_stats counts with it, and every group in the wazuh_stats payload carries
-- mit_class from the same function, so a tile number and its filtered list can never disagree.
-- Scope: an open CVE finding (the fingerprint carries the CVE) with severity high/critical or a
-- KEV-listed CVE, and no patch available yet. Classes, in precedence order:
--   mitigated    mitigation_applied_at set (verified on the host: existing control or applied template)
--   ready        guarded_plan_ready + cve_change='mitigate', still pending approval
--   manual       a research option with manual_steps and no template
--   no_option    research finished with status no_verified_option
--   researching  in scope, none of the above yet (queued/running/incomplete)
-- NULL = not in scope (closed, patch available, not high/crit and not KEV, or not a CVE finding).
CREATE OR REPLACE FUNCTION wazuh_mitigation_class(p_group bigint) RETURNS text
LANGUAGE plpgsql STABLE AS $$
DECLARE
  g wazuh_alert_group;
  v_cve text;
  v_kev boolean := false;
BEGIN
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF g.status IN ('resolved', 'false_positive', 'benign', 'known') THEN RETURN NULL; END IF;
  v_cve := upper(coalesce(substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$'), ''));
  IF v_cve = '' THEN RETURN NULL; END IF;   -- only CVE findings have a patch/mitigation concept
  IF coalesce(g.analysis->>'patch_available', '') = 'true' THEN RETURN NULL; END IF;
  IF wazuh_sev_rank(g.severity) < wazuh_sev_rank('high') THEN
    -- KEV-listed CVEs count at any severity (cve_intel is applied after this file: probe at runtime)
    IF to_regclass('cve_intel') IS NOT NULL THEN
      EXECUTE 'SELECT coalesce(intel->>''kev'', ''false'') = ''true'' FROM cve_intel WHERE cve = $1'
        INTO v_kev USING v_cve;
    END IF;
    IF NOT coalesce(v_kev, false) THEN RETURN NULL; END IF;
  END IF;
  IF g.mitigation_applied_at IS NOT NULL THEN RETURN 'mitigated'; END IF;
  IF g.analysis->>'guarded_plan_ready' = 'true' AND g.analysis->>'cve_change' = 'mitigate'
     AND coalesce(g.analysis->>'plan_decided', '') <> 'true' THEN RETURN 'ready'; END IF;
  IF jsonb_typeof(g.analysis->'mitigation_options') = 'array' AND EXISTS (
       SELECT 1 FROM jsonb_array_elements(g.analysis->'mitigation_options') o
        WHERE coalesce(o->>'manual_steps', '') <> '' AND coalesce(o->>'template', '') = '') THEN
    RETURN 'manual';
  END IF;
  IF g.analysis#>>'{mitigation_research,status}' = 'no_verified_option' THEN RETURN 'no_option'; END IF;
  RETURN 'researching';
END $$;

-- KPI numbers for the mitigation tile row, counted with the same wazuh_mitigation_class predicate
-- the list filters use (mit_class on each group in wazuh_stats / wazuh_action 'detail').
CREATE OR REPLACE FUNCTION wazuh_mitigation_stats() RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'cve_open', (SELECT count(*) FROM wazuh_alert_group g
                  WHERE g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
                    AND g.status NOT IN ('resolved', 'false_positive', 'benign', 'known')),
    'total', count(*) FILTER (WHERE x.c IS NOT NULL),
    'mitigated', count(*) FILTER (WHERE x.c = 'mitigated'),
    'mitigated_existing_control', count(*) FILTER (WHERE x.c = 'mitigated' AND x.mit_kind = 'existing_control'),
    'mitigated_applied', count(*) FILTER (WHERE x.c = 'mitigated' AND coalesce(x.mit_kind, '') <> 'existing_control'),
    'ready', count(*) FILTER (WHERE x.c = 'ready'),
    'manual', count(*) FILTER (WHERE x.c = 'manual'),
    'no_option', count(*) FILTER (WHERE x.c = 'no_option'),
    'researching', count(*) FILTER (WHERE x.c = 'researching'))
  FROM (SELECT wazuh_mitigation_class(g.id) AS c, g.mitigation->>'kind' AS mit_kind
          FROM wazuh_alert_group g) x;
$$;

-- ---------------------------------------------------------------- dashboard API
CREATE OR REPLACE FUNCTION wazuh_stats(p_token text) RETURNS jsonb
LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN RETURN jsonb_build_object('error','unauthorized'); END IF;
  RETURN jsonb_build_object(
    'generated_at', now(),
    'mitigation', wazuh_mitigation_stats(),
    'kpi', (SELECT jsonb_build_object(
        'events_total', (SELECT count(*) FROM wazuh_alert_event),
        'events_24h', (SELECT count(*) FROM wazuh_alert_event WHERE received_at > now() - interval '24 hours'),
        'analyzed_24h', (SELECT count(*) FROM wazuh_alert_event WHERE disposition='analyzed' AND received_at > now() - interval '24 hours'),
        'suppressed_24h', (SELECT count(*) FROM wazuh_alert_event WHERE disposition='suppressed' AND received_at > now() - interval '24 hours'),
        'fp_events_24h', (SELECT count(*) FROM wazuh_alert_event WHERE disposition='false_positive' AND received_at > now() - interval '24 hours'),
        'groups_total', (SELECT count(*) FROM wazuh_alert_group),
        'needs_action', (SELECT count(*) FROM wazuh_alert_group WHERE status='needs_action' AND snoozed_until IS NULL AND recheck_requested_at IS NULL),
        'recheck_queued', (SELECT count(*) FROM wazuh_alert_group WHERE recheck_requested_at IS NOT NULL AND status IN ('needs_action', 'error') AND snoozed_until IS NULL),
        'remediating', (SELECT count(*) FROM wazuh_alert_group WHERE status='remediating'),
        'known', (SELECT count(*) FROM wazuh_alert_group WHERE status='known'),
        'checks_running', (SELECT count(*) FROM wazuh_group_activity WHERE kind='investigation' AND status='running'),
        'fixes_7d', (SELECT count(*) FROM wazuh_remediation WHERE status='fixed' AND requested_at > now() - interval '7 days'),
        'false_positive_groups', (SELECT count(*) FROM wazuh_alert_group WHERE status='false_positive'),
        'fp_rules', (SELECT count(*) FROM wazuh_false_positive WHERE active))),
    'daily', (SELECT coalesce(jsonb_agg(d ORDER BY d->>'day'), '[]') FROM (
        SELECT jsonb_build_object('day', day::date::text,
          'analyzed', count(*) FILTER (WHERE disposition='analyzed'),
          'deduped', count(*) FILTER (WHERE disposition='deduped'),
          'false_positive', count(*) FILTER (WHERE disposition='false_positive'),
          'suppressed', count(*) FILTER (WHERE disposition='suppressed')) d
        FROM generate_series(current_date - 13, current_date, interval '1 day') day
        LEFT JOIN wazuh_alert_event e ON e.received_at >= day AND e.received_at < day + interval '1 day'
        GROUP BY day) x),
    'status', (SELECT coalesce(jsonb_object_agg(status, n), '{}') FROM (SELECT CASE WHEN snoozed_until IS NOT NULL THEN 'snoozed' WHEN recheck_requested_at IS NOT NULL AND status IN ('needs_action', 'error') THEN 'recheck' ELSE status END status, count(*) n FROM wazuh_alert_group GROUP BY 1) x),
    'severity', (SELECT coalesce(jsonb_object_agg(coalesce(severity,'unrated'), n), '{}') FROM (SELECT severity, count(*) n FROM wazuh_alert_group WHERE status='needs_action' AND snoozed_until IS NULL GROUP BY 1) x),
    'top_agents', (SELECT coalesce(jsonb_agg(jsonb_build_object('agent',agent,'n',n) ORDER BY n DESC), '[]') FROM
        (SELECT agent, count(*) n FROM wazuh_alert_event WHERE received_at > now() - interval '14 days' GROUP BY 1 ORDER BY 2 DESC LIMIT 8) x),
    'top_rules', (SELECT coalesce(jsonb_agg(jsonb_build_object('rule_id',rule_id,'description',description,'n',n) ORDER BY n DESC), '[]') FROM
        (SELECT rule_id, max(description) description, count(*) n FROM wazuh_alert_event WHERE received_at > now() - interval '14 days' GROUP BY 1 ORDER BY 3 DESC LIMIT 10) x),
    'groups', (SELECT coalesce(jsonb_agg((to_jsonb(x) - 'analysis')
                 || jsonb_build_object('replay', x.exec_id IS NOT NULL AND (x.status = 'analyzing' OR lab_replay_ok('wazuh', x.exec_id)), 'evidence', x.analysis->'evidence', 'actions_taken', x.analysis->'actions_taken',
                      'mit_class', wazuh_mitigation_class(x.id),
                      'remediation', (SELECT to_jsonb(r) FROM wazuh_remediation r WHERE r.group_id = x.id ORDER BY requested_at DESC LIMIT 1),
                      'patch_change', (SELECT a.data FROM wazuh_group_activity a
                        WHERE a.group_id = x.id AND a.kind = 'analysis' AND a.ts > now() - interval '7 days'
                          AND a.data->>'patch_available' IN ('true','false')
                          AND a.data->>'previous_patch_available' IN ('true','false')
                          AND a.data->>'patch_available' <> a.data->>'previous_patch_available'
                        ORDER BY a.ts DESC, a.id DESC LIMIT 1),
                      'notes_count', (SELECT count(*) FROM wazuh_group_activity a WHERE a.group_id = x.id AND a.kind = 'note'),
                      'check_running', EXISTS (SELECT 1 FROM wazuh_group_activity a WHERE a.group_id = x.id AND a.kind = 'investigation' AND a.status = 'running')) ORDER BY wazuh_sev_rank(x.severity) DESC, x.last_seen DESC), '[]') FROM
        (SELECT * FROM wazuh_alert_group ORDER BY (status IN ('needs_action','remediating')) DESC, last_seen DESC LIMIT 150) x),
    'fp_rules', (SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.created_at DESC), '[]') FROM
        (SELECT f.*, (SELECT description FROM wazuh_alert_group WHERE rule_id = f.rule_id LIMIT 1) rule_description
           FROM wazuh_false_positive f WHERE active) x),
    'host_context', (SELECT coalesce(jsonb_object_agg(agent, context), '{}') FROM wazuh_host_context),
    'settings', (SELECT jsonb_object_agg(key, value) FROM wazuh_agent_settings WHERE key <> 'webhook_token'));
END $$;

DROP FUNCTION IF EXISTS wazuh_action(text, jsonb);
CREATE OR REPLACE FUNCTION wazuh_action(p_token text, a jsonb, p_exec text) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  g wazuh_alert_group; v_id bigint; v_key text; v_val text; v_gid bigint; v_txt text; v_raw jsonb; v_result jsonb;
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN RETURN jsonb_build_object('ok',false,'error','unauthorized'); END IF;
  v_gid := nullif(a->>'group_id','')::bigint;
  v_txt := lab_left(nullif(btrim(coalesce(a->>'note', a->>'reason', a->>'text', '')), ''), 4000);
  IF v_gid IS NOT NULL THEN
    SELECT * INTO g FROM wazuh_alert_group WHERE id = v_gid;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok',false,'error','no group'); END IF;
  END IF;

  CASE a->>'action'
  -- ------------------------------------------------ read
  WHEN 'detail' THEN
    RETURN jsonb_build_object('ok', true,
      'group', to_jsonb(g) || jsonb_build_object('can_prepare_repair', wazuh_can_prepare_repair(g.id), 'replay', g.exec_id IS NOT NULL AND (g.status = 'analyzing' OR lab_replay_ok('wazuh', g.exec_id)), 'mit_class', wazuh_mitigation_class(g.id)),
      'host_context', (SELECT context FROM wazuh_host_context WHERE agent = g.agent),
      -- every finding a template plan on this group covers (analysis.mitigation.covers / mitigation.covers)
      'mitigation_covered', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', c.id, 'agent', c.agent, 'severity', c.severity,
                            'status', c.status, 'summary', c.summary, 'display_description', c.display_description,
                            'mit_class', wazuh_mitigation_class(c.id)) ORDER BY c.id), '[]')
        FROM wazuh_alert_group c
        WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(
                        CASE WHEN jsonb_typeof(coalesce(g.mitigation, g.analysis->'mitigation')->'covers') = 'array'
                             THEN coalesce(g.mitigation, g.analysis->'mitigation')->'covers' ELSE '[]'::jsonb END) x
                      WHERE x#>>'{}' = c.id::text)),
      'timeline', (SELECT coalesce(jsonb_agg(t ORDER BY t->>'ts' DESC), '[]') FROM (
          SELECT jsonb_build_object('id', id, 'ts', ts, 'kind', kind, 'actor', actor, 'text', text, 'status', status, 'exec_id', exec_id, 'replay', exec_id IS NOT NULL AND (status = 'running' OR lab_replay_ok('wazuh', exec_id)), 'data', data) t
            FROM wazuh_group_activity WHERE group_id = g.id
          UNION ALL
          SELECT jsonb_build_object('id', id, 'ts', requested_at, 'kind', 'fix', 'actor', 'agent', 'text', coalesce(summary, note), 'status', status,
                                    'exec_id', exec_id, 'replay', exec_id IS NOT NULL AND (status = 'running' OR lab_replay_ok('wazuh', exec_id)), 'data', jsonb_build_object('note', note, 'result', result, 'finished_at', finished_at, 'plan', plan, 'approved_at', approved_at))
            FROM wazuh_remediation WHERE group_id = g.id) x),
      'events', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'received_at', received_at, 'level', level, 'disposition', disposition,
                          'srcip', srcip, 'full_log', lab_left(raw->>'full_log', 1500), 'location', raw->>'location') ORDER BY received_at DESC), '[]')
                   FROM (SELECT * FROM wazuh_alert_event WHERE group_id = g.id ORDER BY received_at DESC LIMIT 25) e),
      'latest_alert', (SELECT raw FROM wazuh_alert_event WHERE group_id = g.id ORDER BY received_at DESC LIMIT 1),
      'fp_rule', (SELECT to_jsonb(f) FROM wazuh_false_positive f WHERE f.id = g.fp_rule_id));

  -- ------------------------------------------------ status changes (each logged on the timeline)
  WHEN 'snooze' THEN
    IF coalesce(a->>'days', '') NOT IN ('1', '7') THEN
      RETURN jsonb_build_object('ok',false,'error','choose one day or one week');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
    UPDATE wazuh_alert_group
       SET snoozed_until = now() + make_interval(hours => 24 * (a->>'days')::int)
     WHERE id = g.id AND status IN ('needs_action', 'error')
    RETURNING * INTO g;
    IF NOT FOUND THEN
      RETURN jsonb_build_object('ok',false,'error','only unresolved findings can be snoozed');
    END IF;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (g.id, 'status', 'human', 'Snoozed until the next scheduled recheck.',
            jsonb_build_object('snoozed_until', g.snoozed_until));
    RETURN jsonb_build_object('ok',true,'snoozed_until',g.snoozed_until);
  WHEN 'resolve' THEN
    UPDATE wazuh_alert_group SET status='resolved', resolved_at=now(), snoozed_until=NULL, maintenance_deferred_at=NULL WHERE id=g.id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) VALUES (g.id, 'status', 'human', v_txt, '{"to":"resolved"}');
  WHEN 'reopen' THEN
    UPDATE wazuh_alert_group SET status='needs_action', resolved_at=NULL, snoozed_until=NULL WHERE id=g.id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) VALUES (g.id, 'status', 'human', v_txt, '{"to":"needs_action"}');
  WHEN 'mark_known' THEN
    UPDATE wazuh_alert_group SET status='known', resolved_at=NULL, snoozed_until=NULL, maintenance_deferred_at=NULL WHERE id=g.id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) VALUES (g.id, 'status', 'human', v_txt, '{"to":"known"}');
  WHEN 'mark_fp' THEN
    INSERT INTO wazuh_false_positive (rule_id, agent, srcip, match_pattern, reason, created_by, source_group_id)
    VALUES (g.rule_id, CASE WHEN a->>'scope'='any' THEN NULL ELSE g.agent END, NULL,
            CASE WHEN g.fingerprint ~ '\|CVE-[0-9]{4}-[0-9]+$'
              THEN '(^|[^[:alnum:]-])' || substring(g.fingerprint FROM 'CVE-[0-9]{4}-[0-9]+$') || '$' END,
            coalesce(v_txt, 'marked from dashboard'), 'human', g.id)
    RETURNING id INTO v_id;
    UPDATE wazuh_alert_group SET status='false_positive', verdict='false_positive', fp_rule_id=v_id, snoozed_until=NULL, maintenance_deferred_at=NULL
     WHERE rule_id=g.rule_id AND (a->>'scope'='any' OR agent=g.agent) AND status NOT IN ('analyzing','remediating')
       AND substring(fingerprint FROM '\|(CVE-[0-9]{4}-[0-9]+)$')
           IS NOT DISTINCT FROM substring(g.fingerprint FROM '\|(CVE-[0-9]{4}-[0-9]+)$');
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (g.id, 'status', 'human', v_txt, jsonb_build_object('to','false_positive','scope',coalesce(a->>'scope','agent'),'fp_rule_id',v_id));
  WHEN 'unfp' THEN
    UPDATE wazuh_false_positive SET active=false WHERE id=(a->>'fp_id')::bigint;
    UPDATE wazuh_alert_group SET status='new' WHERE fp_rule_id=(a->>'fp_id')::bigint AND status='false_positive';

  -- ------------------------------------------------ context
  WHEN 'add_note' THEN
    IF v_txt IS NULL THEN RETURN jsonb_build_object('ok',false,'error','empty note'); END IF;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text) VALUES (g.id, 'note', 'human', v_txt);
  WHEN 'delete_note' THEN
    DELETE FROM wazuh_group_activity WHERE id=(a->>'activity_id')::bigint AND kind='note' AND actor='human';
  WHEN 'set_host_context' THEN
    IF coalesce(a->>'agent','') = '' THEN RETURN jsonb_build_object('ok',false,'error','no agent'); END IF;
    IF v_txt IS NULL THEN
      DELETE FROM wazuh_host_context WHERE agent = a->>'agent';
    ELSE
      INSERT INTO wazuh_host_context (agent, context) VALUES (a->>'agent', v_txt)
      ON CONFLICT (agent) DO UPDATE SET context = EXCLUDED.context, updated_at = now();
    END IF;

  -- ------------------------------------------------ agent runs (n8n continues on r.run)
  WHEN 'investigate' THEN
    IF v_txt IS NULL THEN RETURN jsonb_build_object('ok',false,'error','ask a question'); END IF;
    IF (SELECT count(*) FROM wazuh_group_activity WHERE kind='investigation' AND status='running' AND ts > now() - interval '30 minutes')
       >= wazuh_setting('max_concurrent_checks')::int THEN
      RETURN jsonb_build_object('ok',false,'error','too many checks running - wait a minute');
    END IF;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, status, exec_id)
    VALUES (g.id, 'investigation', 'human', v_txt, 'running', p_exec) RETURNING id INTO v_id;
    SELECT raw INTO v_raw FROM wazuh_alert_event WHERE group_id = g.id ORDER BY received_at DESC LIMIT 1;
    RETURN jsonb_build_object('ok',true,'run','investigate','activity_id',v_id,'question',v_txt,
      'group', to_jsonb(g), 'context', wazuh_group_context(g.id), 'alert', v_raw);
  WHEN 'approve_saved_plan' THEN   -- Inbox "Approve and run": pre-approve the expired script, rebuild it from the saved verdict
    PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
    v_raw := wazuh_saved_plan(g.id);
    IF v_raw IS NULL THEN RETURN jsonb_build_object('ok',false,'error','no expired plan to approve - re-investigate instead'); END IF;
    IF g.status IN ('analyzing','remediating') THEN RETURN jsonb_build_object('ok',false,'error','group is ' || g.status || ' - wait for it to finish'); END IF;
    IF EXISTS (SELECT 1 FROM kuma_command WHERE agent = 'wazuh' AND status = 'preapproved' AND service ~ ('Wazuh group #' || g.id || '$')
                 AND requested_at > now() - interval '30 minutes') THEN
      RETURN jsonb_build_object('ok',false,'error','already approved - it is starting');
    END IF;
    v_result := wazuh_action(p_token, a || '{"action":"prepare_repair"}', p_exec);
    IF v_result->>'run' IS DISTINCT FROM 'analyze' THEN RETURN v_result; END IF;
    INSERT INTO kuma_command (agent, service, host, command, class, reason, status, note)
    SELECT agent, service, host, command, class, reason, 'preapproved', 'approved from the Inbox after plan #' || id || ' expired'
      FROM kuma_command WHERE id = (v_raw->>'command_id')::int;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (g.id, 'status', 'human', 'Approved the saved repair plan from the Inbox; it runs once its own checks pass.',
            jsonb_build_object('approved_saved_plan', v_raw->>'command_id'));
    RETURN v_result;
  WHEN 'reanalyze', 'take_action', 'prepare_repair' THEN
    PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
    SELECT * INTO g FROM wazuh_alert_group WHERE id = v_gid;
    IF g.status IN ('analyzing','remediating') THEN
      RETURN jsonb_build_object('ok',false,'error','group is ' || g.status || ' - wait for it to finish');
    END IF;
    -- MCP callers (agents) ask with cooldown=true: a finished analysis less than 30 min old is not redone
    IF a->>'action' = 'reanalyze' AND (a->>'cooldown')::boolean IS TRUE AND g.analyzed_at > now() - interval '30 minutes' THEN
      RETURN jsonb_build_object('ok',false,'error','analysed ' || greatest(1, extract(epoch FROM now() - g.analyzed_at)::int / 60)
        || ' min ago; read that verdict (incident_get) or pass force=true to analyse again');
    END IF;
    IF a->>'action' = 'prepare_repair' AND NOT wazuh_can_prepare_repair(g.id) THEN
      RETURN jsonb_build_object('ok',false,'error','no supported repair can be prepared for this finding');
    END IF;
    v_raw := wazuh_latest_group_alert(g.id);
    IF v_raw IS NULL THEN RETURN jsonb_build_object('ok',false,'error','no alert stored for this group'); END IF;
    UPDATE wazuh_alert_group SET status='analyzing', analysis_started_at=now(), exec_id=p_exec, notified_at=NULL, snoozed_until=NULL,
      recheck_requested_at=NULL, recheck_note=NULL WHERE id=g.id;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
    VALUES (g.id, 'status', 'human', v_txt,
      jsonb_build_object('to', CASE WHEN a->>'action' = 'prepare_repair' THEN 'prepare repair' ELSE 're-analyse' END));
    RETURN jsonb_build_object('ok',true,'run','analyze','r', jsonb_build_object('analyze','yes')
      || wazuh_group_payload(g.id, v_raw, g.status, g.summary)
      || CASE WHEN a->>'action' = 'prepare_repair' THEN jsonb_build_object('repair_verdict', g.analysis) ELSE '{}'::jsonb END);
  -- ------------------------------------------------ Inbox bundles: one decision for many findings
  -- op: watch (snooze 7 days) | snooze (days 1|7) | unsnooze (undo) | known | reanalyze (queued, one at a time) | fp
  WHEN 'bulk' THEN
    RETURN wazuh_bulk(p_token, a, p_exec);
  -- ------------------------------------------------ bulk re-investigate (Incidents page; sql/incidents.sql)
  WHEN 'queue_recheck' THEN
    RETURN lab_incident_reinvestigate(coalesce(a->'filters', '{}'::jsonb), v_txt);
  WHEN 'cancel_recheck' THEN
    UPDATE wazuh_alert_group SET recheck_requested_at = NULL, recheck_note = NULL
     WHERE recheck_requested_at IS NOT NULL
       AND id IN (SELECT value::bigint FROM jsonb_array_elements_text(coalesce(a->'ids', '[]'::jsonb)));
    GET DIAGNOSTICS v_id = ROW_COUNT;
    RETURN jsonb_build_object('ok', true, 'cancelled', v_id);
  WHEN 'approve_plan' THEN
    RETURN jsonb_build_object('ok',false,'error','This legacy plan cannot be executed. Re-investigate to request a new repair plan.');
  WHEN 'reject_plan' THEN
    IF g.analysis->>'native_repair_request' ~ '^[1-9][0-9]{0,8}$' THEN
      RETURN kuma_repair_native_action(jsonb_build_object('action', 'native_repair_reject',
        'id', g.analysis->>'native_repair_request', 'note', v_txt));
    END IF;
    UPDATE wazuh_remediation SET status = 'rejected', finished_at = now(), summary = coalesce('Rejected: ' || v_txt, 'Plan rejected')
     WHERE group_id = g.id AND status = 'awaiting_approval' RETURNING id INTO v_id;
    IF v_id IS NULL THEN RETURN jsonb_build_object('ok',false,'error','no plan waiting for approval'); END IF;
    INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) VALUES (g.id, 'status', 'human', v_txt, '{"to":"plan rejected"}');

  WHEN 'events' THEN   -- raw alert list behind the numbers (Alerts 24h, per host, per rule, per group)
    RETURN jsonb_build_object('ok', true, 'events', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', e.id, 'at', e.received_at, 'agent', e.agent, 'rule_id', e.rule_id,
        'level', e.level, 'description', e.description, 'srcip', e.srcip, 'disposition', e.disposition, 'group_id', e.group_id, 'group_status', g2.status,
        'full_log', lab_left(e.raw->>'full_log', 600)) ORDER BY e.received_at DESC), '[]')
      FROM (SELECT * FROM wazuh_alert_event e
            WHERE e.received_at > now() - make_interval(hours => coalesce(nullif(a->>'hours', '')::int, 24))
              AND (nullif(a->>'agent', '') IS NULL OR e.agent = a->>'agent') AND (nullif(a->>'rule_id', '') IS NULL OR e.rule_id = a->>'rule_id')
              AND (nullif(a->>'disposition', '') IS NULL OR e.disposition = a->>'disposition') AND (v_gid IS NULL OR e.group_id = v_gid)
            ORDER BY e.received_at DESC LIMIT 500) e LEFT JOIN wazuh_alert_group g2 ON g2.id = e.group_id));
  WHEN 'start_queued' THEN
    WITH retired AS (
      UPDATE wazuh_remediation SET status='failed', finished_at=now(),
          summary='Legacy queued repair retired. Re-investigate to request plan approval.'
      WHERE id=(a->>'remediation_id')::bigint AND status='running'
      RETURNING group_id
    )
    UPDATE wazuh_alert_group SET status='needs_action'
    WHERE id IN (SELECT group_id FROM retired) AND status='remediating';
    RETURN jsonb_build_object('ok',true,'run','retired');

  -- ------------------------------------------------ settings
  WHEN 'set_setting' THEN
    v_key := a->>'key'; v_val := a->>'value';
    IF v_key NOT IN ('auto_remediate','max_analyses_per_hour','notify_min_severity','max_notifications_per_hour','notify_cooldown_minutes','reanalyze_after_hours') THEN
      RETURN jsonb_build_object('ok',false,'error','setting not editable');
    END IF;
    IF v_key = 'auto_remediate' AND v_val IS DISTINCT FROM 'false' THEN RETURN jsonb_build_object('ok',false,'error','repairs require plan approval'); END IF;
    UPDATE wazuh_agent_settings SET value=v_val, updated_at=now() WHERE key=v_key;
  ELSE
    RETURN jsonb_build_object('ok',false,'error','unknown action');
  END CASE;
  RETURN jsonb_build_object('ok',true);
END $$;

COMMIT;

CREATE OR REPLACE FUNCTION wazuh_bulk(p_token text, a jsonb, p_exec text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_op text := a->>'op'; v_ids bigint[]; v_done bigint[] := '{}'; v_skip int := 0; v_id bigint; v_r jsonb;
  v_txt text := lab_left(nullif(btrim(coalesce(a->>'note', a->>'reason', '')), ''), 4000);
BEGIN
  IF NOT wazuh_token_ok(p_token) THEN RETURN jsonb_build_object('ok',false,'error','unauthorized'); END IF;
  SELECT array_agg(DISTINCT value::bigint) INTO v_ids FROM jsonb_array_elements_text(coalesce(a->'group_ids', '[]'::jsonb));
  IF v_ids IS NULL THEN RETURN jsonb_build_object('ok',false,'error','no findings selected'); END IF;
  IF cardinality(v_ids) > 200 THEN RETURN jsonb_build_object('ok',false,'error','at most 200 at a time'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  IF v_op IN ('watch', 'snooze') THEN
    IF v_op = 'snooze' AND coalesce(a->>'days', '') NOT IN ('1', '7') THEN RETURN jsonb_build_object('ok',false,'error','choose one day or one week'); END IF;
    WITH u AS (UPDATE wazuh_alert_group SET snoozed_until = now() + make_interval(days => CASE WHEN v_op = 'watch' THEN 7 ELSE (a->>'days')::int END)
                WHERE id = ANY(v_ids) AND status IN ('needs_action', 'error') AND snoozed_until IS NULL RETURNING id, snoozed_until)
    , l AS (INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data)
            SELECT id, 'status', 'human', coalesce(v_txt, CASE WHEN v_op = 'watch' THEN 'Watching for a patch: checked again weekly.' ELSE 'Snoozed until the next scheduled recheck.' END),
                   jsonb_build_object('snoozed_until', snoozed_until, 'bulk', true) FROM u RETURNING group_id)
    SELECT coalesce(array_agg(group_id), '{}') INTO v_done FROM l;
  ELSIF v_op = 'unsnooze' THEN
    WITH u AS (UPDATE wazuh_alert_group SET snoozed_until = NULL WHERE id = ANY(v_ids) AND snoozed_until IS NOT NULL
                 AND status IN ('needs_action', 'error') RETURNING id)
    , l AS (INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) SELECT id, 'status', 'human', 'Snooze undone.', '{"bulk":true}' FROM u RETURNING group_id)
    SELECT coalesce(array_agg(group_id), '{}') INTO v_done FROM l;
  ELSIF v_op = 'known' THEN
    WITH u AS (UPDATE wazuh_alert_group SET status = 'known', resolved_at = NULL, snoozed_until = NULL, maintenance_deferred_at = NULL
                WHERE id = ANY(v_ids) AND status IN ('needs_action', 'error') RETURNING id)
    , l AS (INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) SELECT id, 'status', 'human', v_txt, '{"to":"known","bulk":true}' FROM u RETURNING group_id)
    SELECT coalesce(array_agg(group_id), '{}') INTO v_done FROM l;
  ELSIF v_op = 'reopen' THEN   -- undo of known
    WITH u AS (UPDATE wazuh_alert_group SET status = 'needs_action' WHERE id = ANY(v_ids) AND status = 'known' RETURNING id)
    , l AS (INSERT INTO wazuh_group_activity (group_id, kind, actor, text, data) SELECT id, 'status', 'human', NULL, '{"to":"needs_action","bulk":true}' FROM u RETURNING group_id)
    SELECT coalesce(array_agg(group_id), '{}') INTO v_done FROM l;
  ELSIF v_op = 'reanalyze' THEN   -- queued like Incidents' bulk re-investigate; wazuh_claim_snoozed drains it
    UPDATE wazuh_alert_group SET recheck_requested_at = clock_timestamp(), recheck_note = v_txt, snoozed_until = NULL
     WHERE id = ANY(v_ids) AND recheck_requested_at IS NULL AND status NOT IN ('analyzing', 'remediating');
    SELECT coalesce(array_agg(id), '{}') INTO v_done FROM wazuh_alert_group WHERE id = ANY(v_ids) AND recheck_requested_at IS NOT NULL;
  ELSIF v_op = 'fp' THEN   -- one host-scoped rule per finding, same as the single button
    IF v_txt IS NULL THEN RETURN jsonb_build_object('ok',false,'error','say why it is harmless'); END IF;
    FOREACH v_id IN ARRAY v_ids LOOP
      v_r := wazuh_action(p_token, jsonb_build_object('action', 'mark_fp', 'group_id', v_id, 'scope', 'agent', 'reason', v_txt), p_exec);
      IF (v_r->>'ok')::boolean THEN v_done := v_done || v_id; END IF;
    END LOOP;
  ELSE
    RETURN jsonb_build_object('ok',false,'error','unknown bulk op');
  END IF;
  v_skip := cardinality(v_ids) - cardinality(v_done);
  RETURN jsonb_build_object('ok', true, 'op', v_op, 'changed', cardinality(v_done), 'ids', to_jsonb(v_done), 'skipped', v_skip,
    'queue_total', CASE WHEN v_op = 'reanalyze' THEN (SELECT count(*) FROM wazuh_alert_group WHERE recheck_requested_at IS NOT NULL) END);
END $$;

-- ---------------------------------------------------------------- fix-run result (outside the main txn block is fine: idempotent)
CREATE OR REPLACE FUNCTION wazuh_store_remediation(p_rem bigint, r jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  rem wazuh_remediation; g wazuh_alert_group;
  v_out text := lower(coalesce(r->>'outcome',''));
  v_plan boolean;
BEGIN
  SELECT * INTO rem FROM wazuh_remediation WHERE id = p_rem;
  IF NOT FOUND THEN RETURN jsonb_build_object('error','no remediation'); END IF;
  v_plan := rem.status = 'planning';
  -- plan run: a plan with steps waits for Robin's single approval
  IF v_plan AND v_out = 'plan' AND jsonb_typeof(r->'steps') = 'array' AND jsonb_array_length(r->'steps') > 0 THEN
    UPDATE wazuh_remediation SET status = 'awaiting_approval', plan = r, summary = lab_left(r->>'summary', 2000) WHERE id = p_rem;
    UPDATE wazuh_alert_group SET status = 'needs_action' WHERE id = rem.group_id RETURNING * INTO g;
    RETURN jsonb_build_object(
      'title', '📋 Fix plan ready · ' || g.agent || ' · ' || lab_left(coalesce(g.description,''), 60),
      'message', coalesce(r->>'summary','') || E'\n\n'
                 || (SELECT string_agg(n || '. ' || coalesce(st->>'action', st::text) || coalesce(' [' || (st->>'risk') || ']', ''), E'\n')
                       FROM jsonb_array_elements(r->'steps') WITH ORDINALITY x(st, n))
                 || CASE WHEN r->>'allows_power' = 'true' THEN E'\n⚠ includes a reboot/shutdown' ELSE '' END
                 || E'\n\nApprove once and it runs on its own: ' || wazuh_setting('dashboard_url') || '/#g' || g.id,
      'priority', 7);
  END IF;
  IF v_out NOT IN ('fixed','partially_fixed','not_fixed','not_needed') THEN v_out := 'failed'; END IF;
  UPDATE wazuh_remediation SET status = v_out, finished_at = now(), summary = lab_left(r->>'summary', 2000),
         result = CASE WHEN v_plan THEN result ELSE r END, plan = CASE WHEN v_plan THEN r ELSE plan END
   WHERE id = p_rem;
  UPDATE wazuh_alert_group SET
    status = CASE WHEN v_out IN ('fixed','not_needed') THEN 'resolved' ELSE 'needs_action' END,
    resolved_at = CASE WHEN v_out IN ('fixed','not_needed') THEN now() ELSE NULL END
   WHERE id = rem.group_id
  RETURNING * INTO g;
  RETURN jsonb_build_object(
    'title', CASE WHEN v_plan AND v_out <> 'not_needed' THEN '❌ No fix plan'
                  ELSE CASE v_out WHEN 'fixed' THEN '✅ Fixed' WHEN 'not_needed' THEN '✅ Already OK' WHEN 'partially_fixed' THEN '⚠️ Partly fixed'
                        ELSE '❌ Not fixed' END END || ' · ' || g.agent || ' · ' || lab_left(coalesce(g.description,''), 70),
    'message', coalesce(r->>'summary','(no summary)')
               || CASE WHEN r->>'follow_up' IS NOT NULL AND r->>'follow_up' <> '' THEN E'\n\nFollow-up: ' || (r->>'follow_up') ELSE '' END
               || E'\n' || wazuh_setting('dashboard_url') || '/#g' || g.id,
    'priority', CASE WHEN v_out IN ('fixed','not_needed') THEN 5 ELSE 7 END);
END $$;


CREATE OR REPLACE FUNCTION wazuh_store_investigation(p_act bigint, p_answer text, p_failed boolean) RETURNS jsonb
LANGUAGE sql AS $$
  UPDATE wazuh_group_activity SET status = CASE WHEN p_failed THEN 'failed' ELSE 'done' END,
         data = coalesce(data, '{}') || jsonb_build_object('answer', lab_left(p_answer, 20000), 'finished_at', now())
   WHERE id = p_act AND kind = 'investigation'
  RETURNING jsonb_build_object('ok', true, 'id', id) $$;

-- ---------------------------------------------------------------- CVE research cache + earlier analyses
-- The CVE research bundle (MITRE record + SearXNG lookups) is fetched once per CVE and reused for 7 days, so
-- the same CVE on twenty hosts costs one round of web lookups. Only useful bundles are cached (a published
-- record or search results); a rate-limited or empty round is fetched again next time.
CREATE TABLE IF NOT EXISTS wazuh_cve_research (
  cve        text PRIMARY KEY,
  variant    text NOT NULL,            -- full (patch + workaround lookups) | patch (patch lookup only)
  entries    jsonb NOT NULL,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  hits       int NOT NULL DEFAULT 0
);

CREATE OR REPLACE FUNCTION wazuh_cve_research_save(p_cve text, p_variant text, p_entries jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE v_useful boolean;
BEGIN
  IF p_cve !~ '^CVE-[0-9]{4}-[0-9]+$' OR jsonb_typeof(p_entries) <> 'array' THEN
    RETURN jsonb_build_object('saved', false, 'reason', 'bad input');
  END IF;
  SELECT bool_or(e->>'status' IN ('published', 'results')) INTO v_useful FROM jsonb_array_elements(p_entries) e;
  IF NOT coalesce(v_useful, false) THEN RETURN jsonb_build_object('saved', false, 'reason', 'nothing useful'); END IF;
  INSERT INTO wazuh_cve_research (cve, variant, entries) VALUES (upper(p_cve), p_variant, p_entries)
  -- a patch-only refresh never replaces a full bundle that is still fresh
  ON CONFLICT (cve) DO UPDATE SET entries = EXCLUDED.entries, fetched_at = now(), variant = EXCLUDED.variant
  WHERE NOT (wazuh_cve_research.variant = 'full' AND EXCLUDED.variant = 'patch'
             AND wazuh_cve_research.fetched_at > now() - interval '7 days');
  RETURN jsonb_build_object('saved', true);
END $$;

-- What the Analyst gets before it starts on a CVE group: the cached research bundle (if fresh) and what
-- earlier runs concluded about the same CVE on other hosts, and about the same package version on this host.
CREATE OR REPLACE FUNCTION wazuh_cve_context(p_cve text, p_group bigint) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
  g wazuh_alert_group;
  v_pkg text; v_ver text; v_ip text;
  v_res wazuh_cve_research;
BEGIN
  IF coalesce(p_cve, '') !~ '^CVE-[0-9]{4}-[0-9]+$' THEN RETURN '{}'::jsonb; END IF;
  SELECT * INTO g FROM wazuh_alert_group WHERE id = p_group;
  SELECT e.raw#>>'{data,vulnerability,package,name}', e.raw#>>'{data,vulnerability,package,version}', nullif(e.raw#>>'{agent,ip}', '') INTO v_pkg, v_ver, v_ip
    FROM wazuh_alert_event e WHERE e.group_id = p_group ORDER BY e.id DESC LIMIT 1;
  UPDATE wazuh_cve_research SET hits = hits + 1
   WHERE cve = upper(p_cve) AND fetched_at > now() - interval '7 days' RETURNING * INTO v_res;
  RETURN jsonb_build_object(
    'package', v_pkg, 'version', v_ver,
    'research', CASE WHEN v_res.cve IS NOT NULL THEN v_res.entries END,
    'research_variant', v_res.variant,
    'research_fetched_at', v_res.fetched_at,
    'same_cve', coalesce((SELECT jsonb_agg(x ORDER BY x->>'analyzed_at' DESC) FROM (
        SELECT jsonb_build_object('group', o.id, 'agent', o.agent, 'status', o.status, 'confidence', o.confidence,
                 'analyzed_at', to_char(o.analyzed_at, 'YYYY-MM-DD HH24:MI'),
                 'package', ev.pkg, 'version', ev.ver, 'patch_available', o.analysis->>'patch_available',
                 'mitigation', o.mitigation, 'mitigation_applied_at', o.mitigation_applied_at,
                 'cve_change', o.analysis->>'cve_change',
                 'summary', lab_left(o.summary, 450)) x
          FROM wazuh_alert_group o
          LEFT JOIN LATERAL (SELECT e.raw#>>'{data,vulnerability,package,name}' pkg, e.raw#>>'{data,vulnerability,package,version}' ver
                               FROM wazuh_alert_event e WHERE e.group_id = o.id ORDER BY e.id DESC LIMIT 1) ev ON true
         WHERE o.id <> p_group AND (o.fingerprint LIKE '%|' || upper(p_cve) OR o.description LIKE upper(p_cve) || ' affects %') AND o.analyzed_at > now() - interval '60 days'
           AND o.summary IS NOT NULL AND o.status IN ('false_positive', 'benign', 'needs_action', 'resolved')
         ORDER BY o.analyzed_at DESC LIMIT 4) s), '[]'::jsonb),
    'same_package_here', coalesce((SELECT jsonb_agg(x) FROM (
        SELECT jsonb_build_object('group', o.id, 'cve', substring(o.description FROM 'CVE-[0-9]{4}-[0-9]+'), 'status', o.status,
                 'analyzed_at', to_char(o.analyzed_at, 'YYYY-MM-DD HH24:MI'), 'summary', lab_left(o.summary, 300),
                 'recent_observations', CASE WHEN o.analyzed_at > now() - interval '15 minutes'
                   AND NOT EXISTS (SELECT 1 FROM lab_cmdb_history h WHERE h.at > o.analyzed_at
                     AND (h.entity LIKE 'service:%:' || v_pkg OR h.entity = 'server:' || coalesce(v_ip, g.agent) OR h.entity LIKE 'server:%' AND
                       h.entity IN (SELECT e.entity FROM lab_cmdb_entity e WHERE e.details->>'name' = g.agent)))
                   THEN (SELECT jsonb_agg(lab_left(value, 350)) FROM
                     (SELECT value FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(o.analysis->'evidence') = 'array'
                       THEN o.analysis->'evidence' ELSE '[]' END) LIMIT 5) e)
                   END) x
          FROM wazuh_alert_group o
         WHERE v_pkg IS NOT NULL AND o.id <> p_group AND o.agent = g.agent AND o.rule_id LIKE '235%'
           AND o.description LIKE '% affects ' || v_pkg AND o.analyzed_at > now() - interval '30 days' AND o.summary IS NOT NULL
           AND EXISTS (SELECT 1 FROM wazuh_alert_event e WHERE e.group_id = o.id
                        AND e.raw#>>'{data,vulnerability,package,name}' = v_pkg
                        AND e.raw#>>'{data,vulnerability,package,version}' = v_ver
                        AND nullif(e.raw#>>'{agent,ip}', '') IS NOT DISTINCT FROM v_ip)
         ORDER BY o.analyzed_at DESC LIMIT 3) s), '[]'::jsonb));
END $$;

-- Hub startup (hub/server.py, before the Wazuh workers start): the previous hub process is gone, so every run it held
-- is dead. Requeue them now instead of waiting for their leases to expire. A restart does not spend the run's
-- one automatic lease retry or a mitigation-research attempt. Analysis runs that already started a repair keep the
-- lease-expiry outcome (error), as wazuh_native_claim does.
CREATE OR REPLACE FUNCTION wazuh_native_restart_recover() RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE q wazuh_native_analysis; c wazuh_native_check; t timestamptz := clock_timestamp(); e bigint;
        why constant text := 'Interrupted by hub restart; requeued';
        n_analysis int := 0; n_check int := 0; n_research int := 0; n_other int := 0;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  FOR q IN SELECT * FROM wazuh_native_analysis WHERE claimed_at IS NOT NULL FOR UPDATE LOOP
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = why,
      path = lab_native_terminal_path(path, 'crashed', t),
      native_trace = lab_native_terminal_trace(native_trace, 'crashed', why)
     WHERE slug = 'wazuh' AND exec_id = q.exec_id AND status = 'running';
    DELETE FROM wazuh_native_analysis WHERE exec_id = q.exec_id;
    PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_cancel', 'id', k.id))
      FROM kuma_command k WHERE k.exec_id = q.exec_id AND k.class = 'repair_native' AND k.status = 'pending';
    IF EXISTS (SELECT FROM kuma_command WHERE exec_id = q.exec_id AND class = 'repair_native' AND status <> 'canceled') THEN
      UPDATE wazuh_alert_group SET status = 'error', summary = 'Investigation did not finish. Manual attention is needed.',
        analyzed_at = now(), analyzed_level = max_level
       WHERE status = 'analyzing' AND exec_id = q.exec_id::text;
      CONTINUE;
    END IF;
    e := nextval('lab_native_run_seq');
    UPDATE wazuh_alert_group SET exec_id = e::text, analysis_started_at = t
     WHERE status = 'analyzing' AND exec_id = q.exec_id::text;
    IF FOUND THEN
      INSERT INTO wazuh_native_analysis (exec_id, group_id, payload, queued_at, recovery_attempt)
      SELECT e, active.id, q.payload || jsonb_build_object('previous_run_id', q.exec_id::text), q.queued_at, q.recovery_attempt
        FROM wazuh_alert_group active WHERE active.exec_id = e::text ORDER BY (active.id = q.group_id) DESC, active.id LIMIT 1;
      INSERT INTO wazuh_group_activity (group_id, kind, actor, text, exec_id, data)
      SELECT active.id, 'snooze_recheck', 'agent', 'Interrupted by a hub restart. Requeued.', e::text,
             '{"auto_retry":true,"restart_recovery":true}'
        FROM wazuh_alert_group active WHERE active.exec_id = e::text;
      n_analysis := n_analysis + 1;
    END IF;
  END LOOP;
  -- operator questions: back to the queue under a new run id (the old History row keeps its id)
  FOR c IN SELECT * FROM wazuh_native_check WHERE claimed_at IS NOT NULL FOR UPDATE LOOP
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = why,
      path = lab_native_terminal_path(path, 'crashed', t),
      native_trace = lab_native_terminal_trace(native_trace, 'crashed', why)
     WHERE slug = 'wazuh' AND exec_id = c.exec_id AND status = 'running';
    DELETE FROM wazuh_native_check WHERE exec_id = c.exec_id;
    INSERT INTO wazuh_native_check (exec_id, activity_id, payload, queued_at)
    VALUES (nextval('lab_native_run_seq'), c.activity_id, c.payload, c.queued_at);
    n_check := n_check + 1;
  END LOOP;
  -- mitigation research: the attempt the dead process took is given back
  WITH r AS (
    UPDATE wazuh_mitigation_research SET state = 'queued', claimed_at = NULL, exec_id = NULL,
           attempts = CASE WHEN exec_id ~ '^[0-9]+$' THEN greatest(attempts - 1, 0) ELSE attempts END
     WHERE state = 'running' RETURNING 1)
  SELECT count(*) INTO n_research FROM r;
  -- the kernel sweep and anything else still marked running: close it; the sweep runs again on its next tick
  WITH x AS (
    UPDATE lab_activity SET status = 'crashed', stopped_at = t, error = why,
      path = lab_native_terminal_path(path, 'crashed', t),
      native_trace = lab_native_terminal_trace(native_trace, 'crashed', why)
     WHERE slug = 'wazuh' AND status = 'running' AND runtime = 'native' RETURNING trigger)
  SELECT count(*) INTO n_other FROM x;
  IF n_other > 0 THEN DELETE FROM wazuh_agent_settings WHERE key = 'kernel_sweep_at'
    AND value::timestamptz > t - interval '6 hours'
    AND NOT EXISTS (SELECT FROM lab_activity WHERE slug = 'wazuh' AND trigger = 'Wazuh kernel mitigation sweep'
                     AND status = 'success' AND started_at >= value::timestamptz); END IF;
  RETURN jsonb_build_object('ok', true, 'analysis', n_analysis, 'checks', n_check,
                            'research', n_research, 'other', n_other);
END $$;
