-- Uptime Kuma agent run log + dashboard API (syndex). Idempotent.
CREATE TABLE IF NOT EXISTS kuma_agent_settings (key text PRIMARY KEY, value text NOT NULL);
INSERT INTO kuma_agent_settings VALUES ('webhook_token', md5(random()::text) || md5(random()::text)) ON CONFLICT DO NOTHING;
INSERT INTO kuma_agent_settings VALUES ('no_outcome_minutes', '45') ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS kuma_agent_run (
  exec_id      bigint PRIMARY KEY,
  received_at  timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  monitor      text,
  monitor_type text,
  target       text,
  alert_status int,            -- Kuma heartbeat: 0 down, 1 up, 2 pending, 3 maintenance
  alert_msg    text,
  outcome      text NOT NULL DEFAULT 'running',
  title        text,
  message      text,
  priority     int,
  agent_status text,
  verified     text,
  root_cause   text,
  actions      jsonb,
  next_steps   text,
  kb_note      text,
  error        text,
  attention    boolean NOT NULL DEFAULT false,
  ack_at       timestamptz,
  ack_note     text
);
CREATE INDEX IF NOT EXISTS kuma_agent_run_recv ON kuma_agent_run (received_at DESC);
CREATE INDEX IF NOT EXISTS kuma_agent_run_mon ON kuma_agent_run (monitor, received_at DESC);

CREATE TABLE IF NOT EXISTS kuma_agent_note (
  id         serial PRIMARY KEY,
  monitor    text NOT NULL,
  exec_id    bigint,
  body       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS kuma_mute (
  monitor    text PRIMARY KEY,
  until      timestamptz,              -- NULL = forever
  reason     text,
  created_at timestamptz NOT NULL DEFAULT now()
);
-- Is a monitor up, judged from its latest DOWN/UP event? Kuma sends no UP after a blip or a reboot recovery,
-- and an agent run whose independent probe passed also means it is up again.
CREATE OR REPLACE FUNCTION kuma_up_event(st int, outcome text, verified text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT st = 1 OR coalesce(outcome, '') IN ('blip', 'reboot_window', 'reboot_all_clear', 'reboot_dup', 'external_back_up', 'recovered') OR coalesce(verified, '') = 'up';
$$;
CREATE OR REPLACE FUNCTION kuma_monitor_up(m text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT kuma_up_event(alert_status, outcome, verified) FROM kuma_agent_run WHERE monitor = m AND alert_status IN (0, 1) ORDER BY received_at DESC LIMIT 1;
$$;
CREATE OR REPLACE FUNCTION kuma_muted(m text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM kuma_mute WHERE monitor = m AND (until IS NULL OR until > now()));
$$;

CREATE OR REPLACE FUNCTION kuma_token_ok(tok text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT coalesce(tok, '') <> '' AND tok = (SELECT value FROM kuma_agent_settings WHERE key = 'webhook_token');
$$;

-- Called from the Kuma workflow: once on receipt ('received'), once per outcome node.
CREATE OR REPLACE FUNCTION kuma_log(exec text, p jsonb) RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  k text := coalesce(p->>'kind', 'received');
  e bigint := exec::bigint;
  pri int := nullif(p->>'priority', '')::int;
BEGIN
  IF k = 'received' THEN
    INSERT INTO kuma_agent_run (exec_id, received_at, monitor, monitor_type, target, alert_status, alert_msg, outcome)
    VALUES (e, coalesce((p->>'at')::timestamptz, now()), p->>'monitor', p->>'monitor_type', p->>'target',
            nullif(p->>'alert_status', '')::int, lab_left(p->>'alert_msg', 1000),
            CASE nullif(p->>'alert_status', '')::int WHEN 0 THEN 'running' WHEN 1 THEN 'recovered' ELSE 'other' END)
    ON CONFLICT (exec_id) DO UPDATE SET
      monitor = EXCLUDED.monitor, monitor_type = EXCLUDED.monitor_type, target = EXCLUDED.target,
      alert_status = EXCLUDED.alert_status, alert_msg = EXCLUDED.alert_msg, received_at = EXCLUDED.received_at;
    RETURN 'ok';
  END IF;
  INSERT INTO kuma_agent_run (exec_id, outcome) VALUES (e, k) ON CONFLICT (exec_id) DO NOTHING;
  UPDATE kuma_agent_run SET
    outcome      = k,
    updated_at   = coalesce((p->>'at')::timestamptz, now()),
    title        = coalesce(lab_left(p->>'title', 300), title),
    message      = coalesce(lab_left(p->>'message', 8000), message),
    priority     = coalesce(pri, priority),
    agent_status = coalesce(p->>'agent_status', agent_status),
    verified     = coalesce(p->>'verified', verified),
    root_cause   = coalesce(lab_left(p->>'root_cause', 3000), root_cause),
    actions      = coalesce(CASE WHEN jsonb_typeof(p->'actions') = 'array' THEN p->'actions' END, actions),
    next_steps   = coalesce(lab_left(p->>'next_steps', 3000), next_steps),
    kb_note      = coalesce(lab_left(p->>'kb_note', 3000), kb_note),
    error        = coalesce(lab_left(p->>'error', 2000), error),
    -- the agent's own Gotify priority is the urgency signal: >=7 means "a human should look"
    attention    = CASE WHEN k = 'investigating' THEN false
                        ELSE coalesce(pri, priority, 0) >= 7 OR k IN ('no_outcome', 'agent_error') END
  WHERE exec_id = e;
  -- muted monitors never ask for attention (ack instead of unflag, so the history stays honest)
  UPDATE kuma_agent_run SET ack_at = now(), ack_note = 'muted: ' || coalesce((SELECT reason FROM kuma_mute WHERE monitor = kuma_agent_run.monitor), '')
  WHERE exec_id = e AND attention AND ack_at IS NULL AND kuma_muted(monitor);
  RETURN 'ok';
END $$;

-- Down alerts that never reached an outcome node (LLM error, crash) become 'no_outcome'.
CREATE OR REPLACE FUNCTION kuma_sweep() RETURNS int LANGUAGE sql AS $$
  WITH u AS (
    UPDATE kuma_agent_run SET outcome = 'no_outcome', attention = true, updated_at = now(),
      title = coalesce(title, '[' || coalesce(monitor, '?') || '] no report - the run ended without an outcome')
    WHERE outcome IN ('running', 'investigating')
      AND received_at < now() - make_interval(mins => (SELECT value::int FROM kuma_agent_settings WHERE key = 'no_outcome_minutes'))
    RETURNING 1)
  SELECT count(*)::int FROM u;
$$;

CREATE OR REPLACE FUNCTION kuma_outcome_group(o text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN o IN ('agent_report') THEN 'Agent investigated'
    WHEN o IN ('agent_error', 'no_outcome') THEN 'Agent failed'
    WHEN o IN ('not_investigated') THEN 'Not investigated'
    WHEN o IN ('blip', 'reboot_window') THEN 'Short blip'
    WHEN o IN ('reboot_all_clear', 'reboot_dup') THEN 'Host reboot'
    WHEN o IN ('external_outage', 'external_back_up') THEN 'External outage'
    WHEN o IN ('recovered') THEN 'Back up'
    WHEN o IN ('running', 'investigating') THEN 'In progress'
    ELSE 'Other' END;
$$;

CREATE OR REPLACE FUNCTION kuma_run_row(r kuma_agent_run) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'id', r.exec_id, 'at', r.received_at, 'done', r.updated_at, 'monitor', r.monitor, 'type', r.monitor_type,
    'status', r.alert_status, 'msg', lab_left(r.alert_msg, 200), 'outcome', r.outcome, 'group', kuma_outcome_group(r.outcome),
    'title', r.title, 'priority', r.priority, 'agent_status', r.agent_status, 'verified', r.verified,
    'attention', r.attention, 'ack', r.ack_at IS NOT NULL, 'ack_note', r.ack_note, 'replay', lab_replay_ok('kuma', r.exec_id::text),
    'next_steps', lab_left(r.next_steps, 400), 'error', lab_left(r.error, 300), 'muted', kuma_muted(r.monitor),
    'secs', CASE WHEN r.outcome IN ('agent_report', 'agent_error') THEN round(extract(epoch FROM r.updated_at - r.received_at)) END);
$$;

CREATE OR REPLACE FUNCTION kuma_stats(tok text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE out jsonb;
BEGIN
  IF NOT kuma_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM kuma_sweep();
  WITH last AS (
    SELECT DISTINCT ON (monitor) monitor, alert_status, received_at, outcome, kuma_up_event(alert_status, outcome, verified) AS up
    FROM kuma_agent_run WHERE monitor IS NOT NULL AND alert_status IN (0, 1)
    ORDER BY monitor, received_at DESC)
  SELECT jsonb_build_object(
    'generated', now(),
    'kpi', (SELECT jsonb_build_object(
        'runs', count(*),
        'runs_24h', count(*) FILTER (WHERE received_at > now() - interval '24 hours'),
        'down_alerts', count(*) FILTER (WHERE alert_status = 0),
        'agent_runs', count(*) FILTER (WHERE outcome IN ('agent_report', 'agent_error', 'no_outcome')),
        'agent_ok', count(*) FILTER (WHERE outcome = 'agent_report' AND (verified = 'up' OR agent_status IN ('fixed', 'recovered_on_its_own', 'mitigated'))),
        'agent_failed', count(*) FILTER (WHERE outcome IN ('agent_error', 'no_outcome')),
        'handled_without_agent', count(*) FILTER (WHERE outcome IN ('blip', 'reboot_window', 'reboot_all_clear', 'reboot_dup', 'external_outage', 'not_investigated')),
        'attention', count(*) FILTER (WHERE attention AND ack_at IS NULL),
        'median_agent_secs', (percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM updated_at - received_at))
                              FILTER (WHERE outcome = 'agent_report'))::int,
        'down_now', (SELECT count(*) FROM last WHERE NOT up),
        'first', min(received_at)) FROM kuma_agent_run),
    'down_now', (SELECT coalesce(jsonb_agg(jsonb_build_object('monitor', monitor, 'since', received_at, 'outcome', outcome) ORDER BY received_at), '[]') FROM last WHERE NOT up),
    'daily', (SELECT coalesce(jsonb_agg(x ORDER BY x->>'day'), '[]') FROM (
        SELECT jsonb_build_object('day', d::date::text, 'groups', coalesce((
          SELECT jsonb_object_agg(g, n) FROM (SELECT kuma_outcome_group(outcome) g, count(*) n FROM kuma_agent_run
            WHERE (received_at AT TIME ZONE 'UTC')::date = d::date GROUP BY 1) q), '{}')) x
        FROM generate_series((now() AT TIME ZONE 'UTC')::date - 29, (now() AT TIME ZONE 'UTC')::date, interval '1 day') d) s),
    'hours', (SELECT jsonb_agg(coalesce(n, 0) ORDER BY h) FROM generate_series(0, 23) h LEFT JOIN (
        SELECT extract(hour FROM received_at AT TIME ZONE 'UTC')::int hh, count(*) n FROM kuma_agent_run
        WHERE alert_status = 0 GROUP BY 1) q ON q.hh = h),
    'outcomes', (SELECT coalesce(jsonb_object_agg(g, n), '{}') FROM (SELECT kuma_outcome_group(outcome) g, count(*) n FROM kuma_agent_run GROUP BY 1) q),
    'agent_results', (SELECT coalesce(jsonb_object_agg(g, n), '{}') FROM (
        SELECT CASE WHEN outcome <> 'agent_report' THEN 'Failed / no report'
                    WHEN verified = 'up' THEN 'Verified up'
                    WHEN verified = 'down' THEN 'Still down'
                    WHEN agent_status IN ('fixed', 'recovered_on_its_own', 'mitigated') THEN 'Claimed fixed'
                    ELSE 'Needs a human' END g, count(*) n
        FROM kuma_agent_run WHERE outcome IN ('agent_report', 'agent_error', 'no_outcome') GROUP BY 1) q),
    'monitors', (SELECT coalesce(jsonb_agg(m ORDER BY (m->>'down')::int DESC, m->>'monitor'), '[]') FROM (
        SELECT jsonb_build_object('monitor', r.monitor, 'type', max(r.monitor_type), 'target', max(r.target),
          'down', count(*) FILTER (WHERE r.alert_status = 0),
          'agent', count(*) FILTER (WHERE r.outcome IN ('agent_report', 'agent_error', 'no_outcome')),
          'attention', count(*) FILTER (WHERE r.attention AND r.ack_at IS NULL),
          'last_at', max(r.received_at),
          'state', (SELECT CASE WHEN up THEN 'up' ELSE 'down' END FROM last WHERE last.monitor = r.monitor),
          'notes', (SELECT count(*) FROM kuma_agent_note n WHERE n.monitor = r.monitor)) m
        FROM kuma_agent_run r WHERE r.monitor IS NOT NULL GROUP BY r.monitor) s),
    'attention', (SELECT coalesce(jsonb_agg(kuma_run_row(r) || jsonb_build_object('now_up', l.up) ORDER BY r.received_at DESC), '[]')
                  FROM kuma_agent_run r LEFT JOIN last l ON l.monitor = r.monitor WHERE r.attention AND r.ack_at IS NULL),
    'runs', (SELECT coalesce(jsonb_agg(kuma_run_row(r) ORDER BY r.received_at DESC), '[]') FROM (
        SELECT * FROM kuma_agent_run ORDER BY received_at DESC LIMIT 400) r),
    'approval_mode', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_mode'),
    'approval_timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'),
    'pending', (SELECT coalesce(jsonb_agg(to_jsonb(c) || jsonb_build_object('snooze', kuma_snooze_target(c)) ORDER BY c.id), '[]') FROM kuma_command c WHERE c.status = 'pending'),
    'commands', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.id DESC), '[]') FROM (SELECT * FROM kuma_command ORDER BY id DESC LIMIT 100) c),
    'muted', (SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY m.created_at DESC), '[]') FROM kuma_mute m WHERE m.until IS NULL OR m.until > now())
  ) INTO out;
  RETURN out;
END $$;

-- What "Snooze 1 day / 7 days" on an approval card silences: the open health incident or the Kuma monitor the plan is for.
-- NULL when the plan has no such source (Wazuh has its own snooze, overseer plans are one-offs).
CREATE OR REPLACE FUNCTION kuma_snooze_target(c kuma_command) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(
    (SELECT CASE d.source_slug
       WHEN 'health' THEN (SELECT jsonb_build_object('kind', 'health', 'ref', h.id::text, 'label', h.check_name || ' check', 'until', h.snoozed_until)
                           FROM lab_health_incident h WHERE h.id::text = d.ref AND h.resolved_at IS NULL)
       WHEN 'kuma' THEN (SELECT jsonb_build_object('kind', 'kuma', 'ref', k.monitor, 'label', 'Kuma monitor ' || k.monitor)
                         FROM kuma_agent_run k WHERE k.exec_id::text = d.ref) END
     FROM lab_dispatch d WHERE c.exec_id IS NOT NULL AND d.exec_id = c.exec_id ORDER BY d.id DESC LIMIT 1),
    (SELECT jsonb_build_object('kind', 'kuma', 'ref', k.monitor, 'label', 'Kuma monitor ' || k.monitor)
     FROM kuma_agent_run k WHERE c.agent = 'kuma' AND k.exec_id = c.exec_id));
$$;

-- Only retain plans with a stale-state exit and a current target. The execution path
-- and the Inbox share this predicate so old links cannot run superseded plans.
CREATE OR REPLACE FUNCTION kuma_saved_plan_current(c kuma_command) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT c.status = 'expired' AND c.class = 'repair_plan' AND c.agent <> 'wazuh'
    AND position('PLAN_STALE' in c.command) > 0
    AND NOT EXISTS (SELECT 1 FROM lab_dispatch d JOIN lab_health_incident h ON h.id::text = d.ref
                    WHERE d.exec_id = c.exec_id AND d.source_slug = 'health'
                      AND (h.resolved_at IS NOT NULL OR h.snoozed_until > now()))
    AND NOT EXISTS (SELECT 1 FROM kuma_command n WHERE n.class = 'repair_plan' AND n.id > c.id
           AND n.host = c.host AND n.service IS NOT DISTINCT FROM c.service AND n.status <> 'preapproved');
$$;

CREATE OR REPLACE FUNCTION kuma_action(tok text, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE lc kuma_command;
  native_decision jsonb;
  tgt jsonb; snooze_until timestamptz;
  act text := a->>'action';
  e bigint := nullif(a->>'id', '')::bigint;
  mon text := nullif(a->>'monitor', '');
  n int;
  ids jsonb;
  rr kuma_agent_run;
BEGIN
  IF NOT kuma_token_ok(tok) THEN RETURN jsonb_build_object('ok', false, 'error', 'unauthorized'); END IF;
  IF act = 'detail' THEN
    SELECT * INTO rr FROM kuma_agent_run WHERE exec_id = e;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'not found'); END IF;
    RETURN jsonb_build_object('ok', true, 'run', to_jsonb(rr) || kuma_run_row(rr),
      'history', (SELECT coalesce(jsonb_agg(kuma_run_row(h) ORDER BY h.received_at DESC), '[]') FROM (
          SELECT * FROM kuma_agent_run WHERE monitor = rr.monitor AND exec_id <> rr.exec_id ORDER BY received_at DESC LIMIT 30) h),
      'notes', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'body', body, 'at', created_at, 'exec_id', exec_id) ORDER BY created_at DESC), '[]')
                FROM kuma_agent_note WHERE monitor = rr.monitor),
      'commands', (SELECT coalesce(jsonb_agg(to_jsonb(c) ORDER BY c.id), '[]') FROM kuma_command c WHERE c.exec_id = rr.exec_id),
      'dispatches', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', d.id, 'status', d.status, 'exec_id', d.exec_id, 'instructions', d.instructions,
                       'summary', d.report->>'summary', 'fix_status', d.report->>'fix_status', 'at', d.created_at) ORDER BY d.id DESC), '[]')
                     FROM lab_dispatch d WHERE d.source_slug = 'kuma' AND d.ref = rr.exec_id::text));
  ELSIF act = 'monitor' THEN
    RETURN jsonb_build_object('ok', true, 'monitor', mon,
      'runs', (SELECT coalesce(jsonb_agg(kuma_run_row(h) ORDER BY h.received_at DESC), '[]') FROM (
          SELECT * FROM kuma_agent_run WHERE monitor = mon ORDER BY received_at DESC LIMIT 60) h),
      'notes', (SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'body', body, 'at', created_at, 'exec_id', exec_id) ORDER BY created_at DESC), '[]')
                FROM kuma_agent_note WHERE monitor = mon));
  ELSIF act = 'ack' THEN
    UPDATE kuma_agent_run SET ack_at = now(), ack_note = nullif(lab_left(a->>'note', 1000), '') WHERE exec_id = e AND ack_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'unack' THEN
    UPDATE kuma_agent_run SET ack_at = NULL, ack_note = NULL WHERE exec_id = e;
    GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'ack_monitor' THEN
    WITH u AS (UPDATE kuma_agent_run SET ack_at = now(), ack_note = coalesce(nullif(lab_left(a->>'note', 1000), ''), 'bulk acknowledge')
      WHERE monitor = mon AND attention AND ack_at IS NULL RETURNING exec_id)
    SELECT count(*), coalesce(jsonb_agg(exec_id), '[]') INTO n, ids FROM u;
  ELSIF act = 'ack_all_up' THEN
    -- acknowledge every open item whose monitor is up again (alias t: "r" would clash with nothing now, but stay explicit)
    WITH u AS (UPDATE kuma_agent_run t SET ack_at = now(), ack_note = 'monitor is up again'
      WHERE t.attention AND t.ack_at IS NULL AND kuma_monitor_up(t.monitor)
      RETURNING t.exec_id)
    SELECT count(*), coalesce(jsonb_agg(exec_id), '[]') INTO n, ids FROM u;
  ELSIF act = 'unack_ids' THEN
    UPDATE kuma_agent_run SET ack_at = NULL, ack_note = NULL
    WHERE exec_id IN (SELECT (x #>> '{}')::bigint FROM jsonb_array_elements(coalesce(a->'ids', '[]')) x);
    GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'mute' THEN
    IF mon IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'monitor required'); END IF;
    INSERT INTO kuma_mute (monitor, until, reason) VALUES (mon,
      CASE WHEN coalesce(a->>'days', '') IN ('', '0', 'forever') THEN NULL ELSE now() + make_interval(days => (a->>'days')::int) END,
      nullif(lab_left(a->>'reason', 500), ''))
    ON CONFLICT (monitor) DO UPDATE SET until = EXCLUDED.until, reason = EXCLUDED.reason, created_at = now();
    WITH u AS (UPDATE kuma_agent_run SET ack_at = now(), ack_note = 'muted: ' || coalesce(nullif(a->>'reason', ''), 'no reason')
      WHERE monitor = mon AND attention AND ack_at IS NULL RETURNING exec_id)
    SELECT count(*), coalesce(jsonb_agg(exec_id), '[]') INTO n, ids FROM u;
  ELSIF act = 'unmute' THEN
    DELETE FROM kuma_mute WHERE monitor = mon;
    UPDATE kuma_agent_run SET ack_at = NULL, ack_note = NULL WHERE monitor = mon AND ack_note LIKE 'muted:%';
    GET DIAGNOSTICS n = ROW_COUNT;
  ELSIF act = 'revalidate' THEN
    RETURN kuma_repair_native_action(jsonb_build_object('action', 'native_repair_revalidate',
      'id', a->>'command_id', 'by', a->>'by'));
  ELSIF act IN ('approve', 'deny') THEN
    IF EXISTS (SELECT 1 FROM kuma_command WHERE id = (a->>'command_id')::int AND class = 'repair_native') THEN
      IF act = 'deny' THEN
        RETURN kuma_repair_native_action(jsonb_build_object('action', 'native_repair_reject', 'id', a->>'command_id', 'note', a->>'note'));
      END IF;
      RETURN jsonb_build_object('ok', false, 'error', 'Native repairs require an approval through the configured hub');
    END IF;
    IF EXISTS (SELECT 1 FROM kuma_command WHERE id = (a->>'command_id')::int AND class = 'repair_shadow') THEN
      RETURN kuma_repair_shadow_decide((a->>'command_id')::int, act, a->>'note');
    END IF;
    native_decision := lab_overseer_decide((a->>'command_id')::int, act, a->>'note');
    IF native_decision IS NOT NULL THEN RETURN native_decision; END IF;
    UPDATE kuma_command SET status = CASE act WHEN 'approve' THEN 'approved' ELSE 'denied' END, decided_at = now(),
      note = nullif(lab_left(a->>'note', 1000), '')
    WHERE id = (a->>'command_id')::int AND status = 'pending'
      AND (class = 'patch_batch' OR requested_at + make_interval(mins => coalesce(
        (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15
      )) > now());
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n = 0 THEN
      -- No approval deadline for repair plans that re-check their own preconditions (PLAN_STALE): once the agent has
      -- stopped waiting, Approve runs the saved script (run_late) and Deny dismisses it.
      UPDATE kuma_command SET status = 'expired', decided_at = now(), note = coalesce(note, 'no decision in time')
       WHERE id = (a->>'command_id')::int AND status = 'pending' AND class = 'repair_plan'
         AND requested_at < now() - make_interval(mins => coalesce(
           (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15));
      IF EXISTS (SELECT 1 FROM kuma_command c WHERE c.id = (a->>'command_id')::int AND c.late_status IS NULL AND kuma_saved_plan_current(c)) THEN
        RETURN kuma_action(tok, a || jsonb_build_object('action', CASE act WHEN 'approve' THEN 'run_late' ELSE 'dismiss_late' END));
      END IF;
      RETURN jsonb_build_object('ok', false, 'error', 'not pending any more (expired or already decided)');
    END IF;
  ELSIF act = 'run_late' THEN
    -- Run an expired repair plan now (Inbox "Run now"): pre-approve the exact saved script once; labagent-hub runs it
    -- through lab-ssh-guard (kuma_gate matches the preapproved row) and stores the outcome with kuma_late_result.
    SELECT c.* INTO lc FROM kuma_command c WHERE c.id = (a->>'command_id')::int
       AND c.late_status IS NULL AND kuma_saved_plan_current(c) FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'this saved plan is no longer actionable'); END IF;
    INSERT INTO kuma_command (agent, service, host, command, class, reason, status, note)
    VALUES (lc.agent, lc.service, lc.host, lc.command, lc.class, lc.reason, 'preapproved', 'approved late from the Inbox (plan #' || lc.id || ')');
    UPDATE kuma_command SET late_status = 'running', late_at = now() WHERE id = lc.id;
    RETURN jsonb_build_object('ok', true, 'run', 'late_plan', 'command_id', lc.id, 'host', lc.host, 'command', lc.command,
      'agent', lc.agent, 'service', coalesce(lc.service, ''), 'force_approval', lc.reason);
  ELSIF act = 'dismiss_late' THEN
    IF EXISTS (SELECT FROM kuma_command WHERE id = (a->>'command_id')::int AND class = 'repair_native') THEN
      RETURN kuma_repair_native_action(jsonb_build_object('action', 'native_repair_reject', 'id', a->>'command_id', 'note', a->>'note'));
    END IF;
    UPDATE kuma_command SET late_status = 'dismissed', late_at = now()
     WHERE id = (a->>'command_id')::int AND status = 'expired' AND class = 'repair_plan' AND (late_status IS NULL OR late_status = 'failed');
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n = 0 THEN RETURN jsonb_build_object('ok', false, 'error', 'No saved repair was waiting to be dismissed'); END IF;
  ELSIF act = 'snooze' THEN
    -- Approval card "Snooze 1 day / 7 days": decline this plan and leave its source alone until then (no new
    -- automatic investigation, no Inbox item). A pending plan is denied, an expired one dismissed.
    IF coalesce(a->>'days', '') NOT IN ('1', '7') THEN RETURN jsonb_build_object('ok', false, 'error', 'choose one day or seven days'); END IF;
    SELECT * INTO lc FROM kuma_command WHERE id = (a->>'command_id')::int
       AND (status = 'pending' OR (status = 'expired' AND class = 'repair_plan' AND (late_status IS NULL OR late_status = 'failed'))) FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'not waiting any more (already decided or dismissed)'); END IF;
    tgt := kuma_snooze_target(lc);
    IF tgt IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'this plan is not for a health check or Kuma monitor, so there is nothing to snooze'); END IF;
    snooze_until := now() + make_interval(days => (a->>'days')::int);
    IF tgt->>'kind' = 'health' THEN
      UPDATE lab_health_incident SET snoozed_until = greatest(snooze_until, snoozed_until), updated_at = now()
       WHERE id = (tgt->>'ref')::bigint RETURNING snoozed_until INTO snooze_until;
      UPDATE lab_dispatch SET status = 'skipped', finished_at = now(),
             report = jsonb_build_object('summary', 'Snoozed from the approval card before it started.')
       WHERE source_slug = 'health' AND ref = tgt->>'ref' AND status = 'queued';
    ELSE
      INSERT INTO kuma_mute (monitor, until, reason) VALUES (tgt->>'ref', snooze_until, 'snoozed from approval #' || lc.id)
      ON CONFLICT (monitor) DO UPDATE SET until = CASE WHEN kuma_mute.until IS NULL THEN NULL ELSE greatest(kuma_mute.until, EXCLUDED.until) END,
        reason = coalesce(kuma_mute.reason, EXCLUDED.reason), created_at = now()
      RETURNING until INTO snooze_until;
      UPDATE kuma_agent_run SET ack_at = now(), ack_note = 'muted: snoozed from approval #' || lc.id
       WHERE monitor = tgt->>'ref' AND attention AND ack_at IS NULL;
    END IF;
    UPDATE kuma_command SET status = 'denied', decided_at = now(),
           note = 'Snoozed for ' || (a->>'days') || ' day(s): do not run this now and do not propose another plan for it. '
                  || coalesce(nullif(lab_left(a->>'note', 800), ''), 'Robin will pick it up later.')
     WHERE id = lc.id AND status = 'pending';
    UPDATE kuma_command SET late_status = 'dismissed', late_at = now() WHERE id = lc.id AND status = 'expired';
    RETURN jsonb_build_object('ok', true, 'changed', 1, 'until', snooze_until, 'label', tgt->>'label');
  ELSIF act = 'set_mode' THEN
    IF a->>'mode' NOT IN ('ask', 'block') THEN RETURN jsonb_build_object('ok', false, 'error', 'bad mode'); END IF;
    UPDATE kuma_agent_settings SET value = a->>'mode' WHERE key = 'approval_mode';
    n := 1;
  ELSIF act = 'add_note' THEN
    IF mon IS NULL OR coalesce(trim(a->>'body'), '') = '' THEN RETURN jsonb_build_object('ok', false, 'error', 'monitor and body required'); END IF;
    INSERT INTO kuma_agent_note (monitor, exec_id, body) VALUES (mon, e, lab_left(trim(a->>'body'), 2000));
    n := 1;
  ELSIF act = 'delete_note' THEN
    DELETE FROM kuma_agent_note WHERE id = (a->>'note_id')::int;
    GET DIAGNOSTICS n = ROW_COUNT;
  ELSE
    RETURN jsonb_build_object('ok', false, 'error', 'unknown action');
  END IF;
  RETURN jsonb_build_object('ok', true, 'changed', coalesce(n, 0), 'ids', coalesce(ids, '[]'));
END $$;

-- ---------------------------------------------------------------- approval gate (kuma-ssh-guard)
INSERT INTO kuma_agent_settings VALUES ('approval_mode', 'ask') ON CONFLICT DO NOTHING;   -- ask (dangerous commands wait for approval) | block (old behaviour)
UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode' AND value NOT IN ('ask', 'block');
INSERT INTO kuma_agent_settings VALUES ('approval_timeout_minutes', '15') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS kuma_command (
  id           serial PRIMARY KEY,
  exec_id      bigint,
  service      text,
  host         text,
  command      text NOT NULL,
  class        text NOT NULL,          -- dangerous | invalid
  reason       text,
  status       text NOT NULL,          -- auto | pending | approved | denied | expired | blocked | preapproved (Inbox "Approve and run", used once by kuma_gate)
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz,
  note         text
);
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS agent text NOT NULL DEFAULT 'kuma';  -- shared by every agent's SSH guard
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS assistant_turn text;
CREATE INDEX IF NOT EXISTS kuma_command_assistant_turn ON kuma_command (assistant_turn) WHERE assistant_turn IS NOT NULL;
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS claimed_at timestamptz;
-- expired repair plans the Inbox offers to run later: NULL (available for approval) | running | ok | failed | dismissed
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS late_status text;
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS ssh_result jsonb;
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS late_at timestamptz;
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS late_output text;
CREATE TABLE IF NOT EXISTS kuma_repair_shadow (
  command_id int PRIMARY KEY REFERENCES kuma_command (id) ON DELETE CASCADE,
  template text NOT NULL,
  preview_sha256 text NOT NULL CHECK (preview_sha256 ~ '^[0-9a-f]{64}$')
);
CREATE TABLE IF NOT EXISTS kuma_repair_native (
  command_id int PRIMARY KEY REFERENCES kuma_command (id) ON DELETE CASCADE,
  template text NOT NULL,
  restart_id text NOT NULL,
  fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
  claim_hash text CHECK (claim_hash ~ '^[0-9a-f]{64}$'),
  approved_by text,
  finished_at timestamptz
);
-- how a failed draft's own rollback ended: undone, failed (the host may be half-changed) or unknown (it did not say)
ALTER TABLE kuma_repair_native ADD COLUMN IF NOT EXISTS undo text CHECK (undo IN ('undone', 'failed', 'unknown'));
CREATE OR REPLACE FUNCTION kuma_undo_words(undo text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE undo WHEN 'undone' THEN ', and the change was undone'
    WHEN 'failed' THEN ', and undoing the change failed too: the host may be left half-changed'
    WHEN 'unknown' THEN ', and it did not report whether the change was undone' ELSE '' END;
$$;
CREATE INDEX IF NOT EXISTS kuma_command_exec ON kuma_command (exec_id);
CREATE INDEX IF NOT EXISTS kuma_command_pending ON kuma_command (status) WHERE status = 'pending';

-- Automatic repair: deterministic template scripts (n8n/agent_fix_plan.js templatePlan, overseer cmdbPlan) run without
-- waiting for Robin when auto_repair = 'on'. The script must equal the template text rebuilt here; protected targets
-- never qualify; one automatic attempt per host+script every 6 h and at most 6 per hour overall.
INSERT INTO kuma_agent_settings VALUES ('auto_repair', 'off') ON CONFLICT DO NOTHING;   -- on | off
INSERT INTO kuma_agent_settings VALUES ('auto_restart', 'false') ON CONFLICT DO NOTHING;
INSERT INTO kuma_agent_settings VALUES ('auto_apt_clean', 'false') ON CONFLICT DO NOTHING;
INSERT INTO kuma_agent_settings VALUES ('auto_check_fix', 'false') ON CONFLICT DO NOTHING;   -- check corrections: lab_check_fix_step
INSERT INTO kuma_agent_settings (key, value)
SELECT k, CASE WHEN value = 'on' THEN 'true' ELSE 'false' END
FROM kuma_agent_settings CROSS JOIN (VALUES ('auto_container_start'), ('auto_unit_start')) v(k)
WHERE key = 'auto_repair' ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS kuma_command_allowlist (
  agent text NOT NULL,
  host text NOT NULL,
  policy text NOT NULL,
  target_key text NOT NULL,
  source_id int NOT NULL,
  added_by text NOT NULL,
  added_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (agent, host, policy, target_key)
);

-- Settings › Repair approvals › Rejected commands: rules added from a rejected row (kuma_command_review).
--   readonly: a sub-command prefix the read-only guard accepts (n8n/wazuh_guard.js ALLOW). The rest of the command line is
--             still checked; hard-denied commands, secrets, redirects and words that change things stay refused.
--   change:   one exact flagged command (whitespace-normalized) kuma_gate approves without asking.
--   never:    one exact command the safety judge may not approve.
-- host NULL = any host.
CREATE TABLE IF NOT EXISTS kuma_command_rule (
  id serial PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('readonly', 'change', 'never')),
  command text NOT NULL,
  host text,
  source_id int,
  added_by text NOT NULL,
  added_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS kuma_command_rule_uq ON kuma_command_rule (kind, command, coalesce(host, ''));
ALTER TABLE kuma_command ADD COLUMN IF NOT EXISTS piece text;            -- read-only rejection: the sub-command that was refused
-- automatic decisions: seen in the Inbox (Handled automatically). Older ones count as seen when the column arrives.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'kuma_command' AND column_name = 'seen_at') THEN
    ALTER TABLE kuma_command ADD COLUMN seen_at timestamptz;
    UPDATE kuma_command SET seen_at = now() WHERE note LIKE 'auto:%' OR note LIKE 'judge:%';
  END IF;
END $$;

-- Safety judge (n8n syndex-judge): off | readonly (blocked read-only commands) | all (also commands that wait for approval)
INSERT INTO kuma_agent_settings VALUES ('auto_judge', 'off') ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS kuma_judge_log (
  id serial PRIMARY KEY,
  at timestamptz NOT NULL DEFAULT now(),
  kind text NOT NULL,          -- readonly | change
  agent text, host text, exec_id bigint, command_id int,
  command text NOT NULL,
  reason text,                 -- why the guard stopped it
  verdict text, risk text, why text, model text,
  allowed boolean NOT NULL
);
CREATE INDEX IF NOT EXISTS kuma_judge_log_at ON kuma_judge_log (at);

CREATE OR REPLACE FUNCTION kuma_norm_cmd(c text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT btrim(regexp_replace(replace(coalesce(c, ''), E'\r', ''), '\s+', ' ', 'g'));
$$;

-- Never automatic, whatever a rule or the judge says (same idea as HARD_DENY in n8n/wazuh_guard.js).
-- Commands that only read but print encryption keys (KEY_OUTPUT in hub/ssh_guard.py).
CREATE OR REPLACE FUNCTION kuma_prints_keys(c text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT x ~* '\mip[[:space:]]+(-[^[:space:]]+[[:space:]]+((?!x)[[:alnum:]_.-]+[[:space:]]+)?)*x[frm]*[[:space:]]+(s(?!\w*[[:space:]]+c(o(u(nt?)?)?)?(?![\w-]))|m)\w*'
    OR x ~* '\msetkey\M[^;|&]*[[:space:]]-\w*[DPcfx]'
    OR x ~* '\mwg[[:space:]]+(showconf\M|show\M[^;|&]*[[:space:]](dump|private-key|preshared-keys)\M)|\mwg-quick[[:space:]]+strip\M'
    OR x ~* '/etc/(wireguard|swanctl|ipsec\.secrets|ipsec\.d|NetworkManager/system-connections)(?![\w-])|/wg[\w-]*\.conf\M|/conf/config\.xml\M'
    OR x ~* '\mnmcli\M[^;|&]*[[:space:]](--show-secrets|-\w*s\w*)(?=[[:space:]])'
    OR x ~* '\mdmsetup\M[^;|&]*--showkeys|\mcryptsetup\M[^;|&]*--dump-(master|volume)-key|\mgpg2?\M[^;|&]*--export-secret'
  FROM (SELECT regexp_replace(coalesce(c, ''), '[\\"'']', '', 'g') AS x) s;
$$;

CREATE OR REPLACE FUNCTION kuma_hard_deny(c text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  -- command position only (start of a line, after ; & | ( or sudo / nohup / timeout), not words in comments or paths
  SELECT coalesce(c, '') ~* ('(^|[;&|(`\n][[:space:]]*|\m(sudo|nohup)[[:space:]]+(-[^[:space:]]+[[:space:]]+)*|\mtimeout[[:space:]]+[^[:space:]]+[[:space:]]+)([^[:space:]]*/)?'
      || '(reboot|shutdown|poweroff|halt|mkfs(\.[a-z0-9]+)?|wipefs|kexec|init[[:space:]]+[06])([[:space:];&|)]|$)')
    OR coalesce(c, '') ~* 'systemctl[[:space:]]+([^;&|]*[[:space:]])?(reboot|poweroff|halt|kexec)\M'
    OR coalesce(c, '') ~* '\mrm[[:space:]]+(-[a-z]*[[:space:]]+)*-[a-z]*r[a-z]*[[:space:]]+(-[a-z]+[[:space:]]+)*/(\*)?([[:space:];&|]|$)'
    OR coalesce(c, '') ~* '\mdd[[:space:]][^;&|]*of=/dev/'
    OR coalesce(c, '') ~* '(^|[;&|(`\n][[:space:]]*|\msudo[[:space:]]+)(fdisk|sfdisk|parted)[[:space:]]+[^-[:space:]]'
    OR coalesce(c, '') ~* '(/etc/(g?shadow|sudoers)|id_rsa|id_ed25519|\mapi[-_]?keys?\M)'
    OR kuma_prints_keys(c);
$$;

-- A word that changes things; a read-only rule never covers a command line that has one (CHANGING in n8n/wazuh_guard.js).
CREATE OR REPLACE FUNCTION kuma_changing_word(c text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT x FROM unnest(regexp_split_to_array(kuma_norm_cmd(c), ' ')) x
  WHERE x ~* '^(rm|rmi|kill|stop|restart|start|down|up|prune|delete|destroy|remove|purge|install|uninstall|upgrade|update|reset|reload|enable|disable|mask|unmask|create|set|set-[a-z0-9-]+|apply|push|exec|run|flushall|flushdb|drop|truncate|vacuum[a-z0-9-]*|rotate|-i|--in-place|--delete|--remove|--vacuum[a-z0-9=-]*|--rotate)$'
  LIMIT 1;
$$;

-- NULL when p may become a read-only rule, else why not.
CREATE OR REPLACE FUNCTION kuma_readonly_prefix_error(p text) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE w text[] := regexp_split_to_array(kuma_norm_cmd(p), ' '); w0 text; bad text;
BEGIN
  IF kuma_norm_cmd(p) = '' THEN RETURN 'Give the start of the command to allow'; END IF;
  IF length(p) > 200 THEN RETURN 'Keep the allowed command under 200 characters'; END IF;
  IF p ~ '[;&|<>`$\\(){}]' THEN RETURN 'One command only: no ; & | < > $ ( ) { } \ or backticks'; END IF;
  w0 := regexp_replace(w[1], '^.*/', '');
  IF w0 ~* '^(rm|rmdir|unlink|dd|mkfs.*|wipefs|fdisk|sfdisk|parted|shred|truncate|reboot|shutdown|poweroff|halt|init|kexec|kill|killall|pkill|su|sudo|doas|chmod|chown|chgrp|chattr|setfacl|mv|cp|install|ln|tee|sed|eval|exec|source|\.|sh|bash|dash|zsh|python.*|perl|ruby|php|node|crontab|passwd|chpasswd|useradd|userdel|usermod|groupadd|groupdel|visudo|iptables|ip6tables|nft|ufw|mount|umount|psql|mysql|mariadb|sqlite3|redis-cli|mongo.*)$' THEN
    RETURN format('"%s" can change the system or run arbitrary code; ask the safety judge or approve it per run instead', w0);
  END IF;
  IF w0 ~* '^(docker|podman|systemctl|apt|apt-get|dpkg|snap|pip3?|npm|git|pct|qm|pvesh|pvesm|zfs|zpool|ip|virsh|kubectl|journalctl)$'
     AND NOT EXISTS (SELECT 1 FROM unnest(w[2:]) x WHERE x !~ '^-') THEN
    RETURN format('"%s" alone is too broad: include the subcommand, e.g. "%s ps"', w0, w0);
  END IF;
  bad := kuma_changing_word(p);
  IF bad IS NOT NULL THEN RETURN format('"%s" changes things; a read-only rule cannot include it', bad); END IF;
  IF kuma_hard_deny(p) THEN RETURN 'This command is never allowed automatically'; END IF;
  RETURN NULL;
END $$;

-- Rejected read-only rows the Rules can cover: refused by the parser, not by the budget, time limit or hard rules.
CREATE OR REPLACE FUNCTION kuma_readonly_rejection_ruleable(reason text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(reason, '') !~ '^(TOOL BUDGET|TIME LIMIT|[0-9]+ commands in this run|hard-denied|reading secrets|this command prints encryption keys|missing |invalid host|disk-destroying|reboot/shutdown)';
$$;


-- Workload names the start, restart and Compose recovery templates leave alone (hub/repair_templates.py
-- name_protected). The system part always applies; ssh.unprotected_names takes names off the application part.
CREATE OR REPLACE FUNCTION lab_repair_name_protected(p_name text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT p_name ~* '(ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)'
    OR EXISTS (SELECT FROM unnest(ARRAY['n8n','hookshot','postgres','mariadb','mysql','redis','traefik','haproxy','synapse',
                                        'qdrant','wazuh','authentik']) app
               WHERE strpos(lower(p_name), app) > 0
                 AND NOT app = ANY (coalesce(lab_site_list('ssh.unprotected_names'), '{}')));
$$;

-- kuma_start_plan_kind / kuma_restart_plan_kind recognise a standard plan on any host, for repairs an operator approves.
-- kuma_start_template / kuma_restart_template also refuse ssh.protected_hosts: every automatic path uses these.
-- Match the whole script emitted by n8n/restart_plan.js before approving any restart.
CREATE OR REPLACE FUNCTION kuma_restart_plan_kind(p_host text, c text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE n text; target_id text;
BEGIN
  IF lab_site_addr_ok(p_host) IS DISTINCT FROM true THEN RETURN NULL; END IF;
  n := substring(split_part(c, E'\n', 1) FROM ' ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})\) \|\| \{ echo PLAN_STALE; exit 1; \}$');
  target_id := substring(split_part(c, E'\n', 2) FROM '^\[ "\$s" = "/[a-zA-Z0-9_.-]+ ([a-f0-9]{64}) running/unhealthy" \]');
  IF n IS NOT NULL AND target_id IS NOT NULL AND NOT lab_repair_name_protected(n)
     AND c = concat_ws(E'\n',
       format($cmd$s=$(sudo -n docker inspect --type container --format '{{.Name}} {{.Id}} {{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' %s) || { echo PLAN_STALE; exit 1; }$cmd$, n),
       format($cmd$[ "$s" = "/%s %s running/unhealthy" ] || { echo PLAN_STALE; exit 1; }$cmd$, n, target_id),
       format('sudo -n docker restart %s || exit 1', target_id),
       format($cmd$i=0; while [ $i -lt 24 ]; do s=$(sudo -n docker inspect --type container --format '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' %s); [ "$s" = running/healthy ] && { echo PLAN_OK; exit 0; }; sleep 5; i=$((i+1)); done$cmd$, target_id),
       'echo "$s"; exit 1') THEN
    RETURN 'container_restart';
  END IF;
  n := substring(split_part(c, E'\n', 1) FROM '^i=\$\(systemctl show --property=InvocationID --value ([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service)\)');
  target_id := substring(split_part(c, E'\n', 2) FROM '^\[ "\$i" = "([a-f0-9]{32})" \]');
  IF n IS NOT NULL AND target_id IS NOT NULL AND target_id !~ '^0+$' AND NOT lab_repair_name_protected(n)
     AND c = concat_ws(E'\n',
       format($cmd$i=$(systemctl show --property=InvocationID --value %s) || { echo PLAN_STALE; exit 1; }$cmd$, n),
       format($cmd$[ "$i" = "%s" ] && [ "$(systemctl show --property=Id --value %s)" = "%s" ] && systemctl is-active --quiet %s && d=$(systemctl show --property=BoundBy,ConsistsOf,PropagatesStopTo,RequiredBy --value %s) && [ -z "$d" ] || { echo PLAN_STALE; exit 1; }$cmd$, target_id, n, n, n, n),
       format('sudo -n systemctl restart %s || exit 1', n),
       format($cmd$sleep 5; n=$(systemctl show --property=InvocationID --value %s) && [ -n "$n" ] && [ "$n" != "$i" ] && systemctl is-active --quiet %s && echo PLAN_OK$cmd$, n, n)) THEN
    RETURN 'unit_restart';
  END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION kuma_restart_template(p_host text, c text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN p_host = ANY (lab_protected_hosts()) THEN NULL ELSE kuma_restart_plan_kind(p_host, c) END;
$$;

CREATE OR REPLACE FUNCTION kuma_restart_policy(p_host text, c text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM kuma_agent_settings WHERE key = 'auto_restart') = 'true'
              THEN kuma_restart_template(p_host, c) END;
$$;

CREATE OR REPLACE FUNCTION kuma_start_plan_kind(p_host text, c text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE n text;
BEGIN
  IF lab_site_addr_ok(p_host) IS DISTINCT FROM true THEN RETURN NULL; END IF;
  n := substring(c FROM '^s=\$\(sudo -n docker inspect --type container --format ''\{\{\.State\.Status\}\}'' ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})\)');
  IF n IS NOT NULL AND NOT lab_repair_name_protected(n)
     AND c = concat_ws(E'\n',
       format('s=$(sudo -n docker inspect --type container --format ''{{.State.Status}}'' %s) || { echo PLAN_STALE; exit 1; }', n),
       '[ "$s" = exited ] || { echo PLAN_STALE; exit 1; }',
       format('sudo -n docker start %s || exit 1', n),
       format('i=0; while [ $i -lt 30 ]; do s=$(sudo -n docker inspect --type container --format ''{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}'' %s); case "$s" in running/healthy|running/) echo PLAN_OK; exit 0;; esac; sleep 5; i=$((i+1)); done', n),
       'echo "$s"; exit 1') THEN
    RETURN 'container_start';
  END IF;
  n := substring(c FROM '^\[ "\$\(systemctl show --property=ActiveState --value ([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service)\)" = failed \]');
  IF n IS NOT NULL AND NOT lab_repair_name_protected(n)
     AND c = concat_ws(E'\n',
       format('[ "$(systemctl show --property=ActiveState --value %s)" = failed ] || { echo PLAN_STALE; exit 1; }', n),
       format('sudo -n systemctl start %s || exit 1', n),
       format('sleep 5; systemctl is-active --quiet %s && echo PLAN_OK || { systemctl status --no-pager -n 20 %s; exit 1; }', n, n)) THEN
    RETURN 'unit_start';
  END IF;
  n := substring(c FROM '^\[ "\$\(systemctl show --property=ActiveState --value ([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service)\)" = inactive \]');
  IF n IS NOT NULL AND NOT lab_repair_name_protected(n)
     AND c = concat_ws(E'\n',
       format($cmd$[ "$(systemctl show --property=ActiveState --value %s)" = inactive ] && [ "$(systemctl show --property=Id --value %s)" = "%s" ] || { echo PLAN_STALE; exit 1; }$cmd$, n, n, n),
       format('sudo -n systemctl start %s || exit 1', n),
       format('sleep 5; systemctl is-active --quiet %s && echo PLAN_OK || { systemctl status --no-pager -n 20 %s; exit 1; }', n, n)) THEN
    RETURN 'unit_start';
  END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION kuma_start_template(p_host text, c text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN p_host = ANY (lab_protected_hosts()) THEN NULL ELSE kuma_start_plan_kind(p_host, c) END;
$$;

CREATE OR REPLACE FUNCTION kuma_policy_allowed(p_agent text, p_host text, p_command text, p_policy text)
RETURNS boolean LANGUAGE sql STABLE AS $$
  WITH plan AS (SELECT split_part(p_command, E'\n', 1) AS target_key),
  start_target AS (
    SELECT target_key, CASE p_policy
      WHEN 'container_start' THEN substring(target_key FROM ' ([a-zA-Z0-9][a-zA-Z0-9_.-]{0,127})\) \|\| \{ echo PLAN_STALE; exit 1; \}$')
      WHEN 'unit_start' THEN substring(target_key FROM '^\[ "\$\(systemctl show --property=ActiveState --value ([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service)\)"')
    END AS name FROM plan
  )
  SELECT (coalesce((SELECT value = 'true' FROM kuma_agent_settings WHERE key =
    CASE p_policy WHEN 'container_start' THEN 'auto_container_start'
                  WHEN 'unit_start' THEN 'auto_unit_start'
                  WHEN 'container_restart' THEN 'auto_restart'
                  WHEN 'unit_restart' THEN 'auto_restart' END), false)
    AND (p_policy <> 'unit_start' OR strpos(s.target_key, ' = inactive ]') = 0))
    OR EXISTS (SELECT 1 FROM kuma_command_allowlist a WHERE a.agent = p_agent AND a.host = p_host AND (
      (a.policy = p_policy AND a.target_key = s.target_key)
      OR (p_policy = 'container_start' AND a.policy = 'container_restart' AND s.name IS NOT NULL
        AND a.target_key = format($cmd$s=$(sudo -n docker inspect --type container --format '{{.Name}} {{.Id}} {{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' %s) || { echo PLAN_STALE; exit 1; }$cmd$, s.name))
      OR (p_policy = 'unit_start' AND a.policy = 'unit_restart' AND s.name IS NOT NULL
        AND a.target_key = format($cmd$i=$(systemctl show --property=InvocationID --value %s) || { echo PLAN_STALE; exit 1; }$cmd$, s.name))
    )) FROM start_target s;
$$;

CREATE OR REPLACE FUNCTION kuma_auto_policy(p_agent text, p_host text, p_command text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE pol text; c text := replace(coalesce(p_command, ''), E'\r', '');
BEGIN
  IF p_host IS NULL OR NOT lab_site_addr_ok(p_host) THEN RETURN NULL; END IF;
  -- Overseer CMDB change set: lab_overseer_cmdb_apply checks and rolls back in one transaction (database metadata only).
  IF p_agent = 'overseer' AND (SELECT value FROM kuma_agent_settings WHERE key = 'auto_repair') = 'on' AND p_host = lab_site_text('db.host')
     AND c ~ ('^cd /tmp; export LC_ALL=C\nops=\$\(cat <<''OPS_JSON''\n\[[^\n]*\]\nOPS_JSON\n\)\n'
              || 'out=\$\(printf ''%s\\n'' "SELECT lab_overseer_cmdb_apply\(:''ops''::jsonb\);" \| sudo -n -u postgres psql -d ' || lab_site_re(lab_site_text('db.name')) || ' -At -v ON_ERROR_STOP=1 -v ops="\$ops" 2>&1\); rc=\$\?\n'
              || 'echo "\$out"\n\[ \$rc -eq 0 \] \|\| \{ case "\$out" in \*PLAN_STALE\*\) echo PLAN_STALE;; esac; exit 1; \}$') THEN
    RETURN 'cmdb_change_set';
  END IF;
  pol := kuma_start_template(p_host, c);
  RETURN CASE WHEN kuma_policy_allowed(p_agent, p_host, p_command, pol) THEN pol END;
END $$;

CREATE OR REPLACE FUNCTION kuma_command_candidate(c kuma_command) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN c.agent IN ('dispatcher', 'wazuh') AND c.class = 'repair_plan'
    AND c.status IN ('denied', 'blocked', 'expired') AND length(c.command) < 4000
    THEN coalesce(kuma_restart_template(c.host, c.command), kuma_start_template(c.host, c.command)) END;
$$;

-- What a rejected row can become: template (kuma_command_allowlist), readonly (prefix rule), change (exact rule) or NULL.
CREATE OR REPLACE FUNCTION kuma_command_allow_kind(c kuma_command) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN kuma_command_candidate(c) IS NOT NULL THEN 'template'
    WHEN c.class = 'investigation_rejected' AND kuma_readonly_rejection_ruleable(c.reason) THEN 'readonly'
    WHEN c.class IN ('dangerous', 'repair_plan') AND c.host IS NOT NULL AND NOT kuma_hard_deny(c.command) THEN 'change'
  END;
$$;

-- The blocked sub-command (guard output; older rows: the command word named in the reason).
CREATE OR REPLACE FUNCTION kuma_command_piece(c kuma_command) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT coalesce(nullif(c.piece, ''), substring(c.reason FROM '"([^"]+)" is not on the read-only allowlist'));
$$;

CREATE OR REPLACE FUNCTION kuma_command_review(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE c kuma_command; pol text; cursor_id int := nullif(a->>'before', '')::int; kind text; cmd text; err text;
  target_id int := nullif(a->>'id', '')::int; action text := a->>'action'; n int;
  scope_host text; by_name text := lab_left(coalesce(nullif(a->>'by', ''), 'operator'), 60);
BEGIN
  IF action = 'command_review' THEN
    RETURN jsonb_build_object('ok', true, 'agents', coalesce((
      SELECT jsonb_agg(DISTINCT agent ORDER BY agent) FROM kuma_command WHERE status IN ('denied', 'blocked', 'expired')
    ), '[]'::jsonb), 'rows', coalesce((
      SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id DESC) FROM (
        SELECT id, agent, host, command, status, class, reason, requested_at, kuma_command_candidate(logged) AS policy,
          kuma_command_allow_kind(logged) AS allow, kuma_command_piece(logged) AS piece
        FROM kuma_command logged
        WHERE status IN ('denied', 'blocked', 'expired')
          AND (cursor_id IS NULL OR id < cursor_id)
          AND (nullif(a->>'agent', '') IS NULL OR agent = a->>'agent')
        ORDER BY id DESC LIMIT 50
      ) r), '[]'::jsonb), 'allowlist', coalesce((
        SELECT jsonb_agg(jsonb_build_object('agent', x.agent, 'host', x.host, 'policy', x.policy, 'id', x.source_id,
          'command', logged.command) ORDER BY x.added_at DESC)
        FROM kuma_command_allowlist x JOIN kuma_command logged ON logged.id = x.source_id
      ), '[]'::jsonb), 'rules', coalesce((
        SELECT jsonb_agg(to_jsonb(r) ORDER BY r.added_at DESC) FROM kuma_command_rule r
      ), '[]'::jsonb));
  END IF;
  IF action = 'command_seen' THEN
    UPDATE kuma_command SET seen_at = now()
     WHERE seen_at IS NULL AND (target_id IS NULL OR id = target_id) AND (note LIKE 'auto:%' OR note LIKE 'judge:%'
       OR id IN (SELECT command_id FROM kuma_repair_native WHERE undo = 'failed'));
    GET DIAGNOSTICS n = ROW_COUNT;
    -- a check correction has the negative id of its lab_check_fix row
    UPDATE lab_check_fix SET seen_at = now() WHERE seen_at IS NULL AND status = 'applied' AND (target_id IS NULL OR id = -target_id);
    RETURN jsonb_build_object('ok', true, 'changed', n);
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
  IF action = 'command_unallow' THEN
    IF nullif(a->>'rule', '') IS NOT NULL THEN
      DELETE FROM kuma_command_rule WHERE id = (a->>'rule')::int;
    ELSE
      DELETE FROM kuma_command_allowlist WHERE source_id = target_id;
    END IF;
  ELSIF action = 'command_allow' THEN
    SELECT * INTO c FROM kuma_command WHERE id = target_id;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Unknown command'); END IF;
    kind := CASE WHEN a->>'kind' = 'never' THEN 'never'
                 WHEN c.class = 'investigation_judged' THEN 'readonly'
                 WHEN c.status = 'approved' AND c.note LIKE 'auto: judge%' THEN 'change'
                 ELSE kuma_command_allow_kind(c) END;
    scope_host := CASE WHEN a->>'scope' = 'host' THEN c.host END;
    IF kind = 'template' THEN
      pol := kuma_command_candidate(c);
      INSERT INTO kuma_command_allowlist (agent, host, policy, target_key, source_id, added_by)
      VALUES (c.agent, c.host, pol, split_part(c.command, E'\n', 1), c.id, by_name)
      ON CONFLICT DO NOTHING;
    ELSIF kind = 'readonly' THEN
      cmd := kuma_norm_cmd(coalesce(nullif(a->>'prefix', ''), kuma_command_piece(c)));
      err := kuma_readonly_prefix_error(cmd);
      IF err IS NOT NULL THEN RETURN jsonb_build_object('ok', false, 'error', err); END IF;
      INSERT INTO kuma_command_rule (kind, command, host, source_id, added_by)
      VALUES ('readonly', cmd, scope_host, c.id, by_name) ON CONFLICT DO NOTHING;
    ELSIF kind IN ('change', 'never') THEN
      IF kind = 'change' AND kuma_hard_deny(c.command) THEN
        RETURN jsonb_build_object('ok', false, 'error', 'This command is never allowed automatically');
      END IF;
      INSERT INTO kuma_command_rule (kind, command, host, source_id, added_by)
      VALUES (kind, kuma_norm_cmd(c.command), scope_host, c.id, by_name) ON CONFLICT DO NOTHING;
    ELSE
      RETURN jsonb_build_object('ok', false, 'error', 'This rejection comes from a limit (budget, time, hard rule), not from the command');
    END IF;
  END IF;
  RETURN jsonb_build_object('ok', true);
END $$;

-- Record read-only guard rejections alongside approval-gate rejections. p_piece: the sub-command the guard refused.
CREATE OR REPLACE FUNCTION kuma_log_rejection(p_exec text, p_agent text, p_host text, p_command text, p_reason text, p_piece text)
RETURNS void LANGUAGE sql AS $$
  INSERT INTO kuma_command (exec_id, agent, host, command, class, reason, status, piece)
  VALUES (CASE WHEN split_part(p_exec, ':', 1) ~ '^[0-9]{1,18}$' THEN split_part(p_exec, ':', 1)::bigint END,
    lab_left(coalesce(nullif(p_agent, ''),
      (SELECT 'dispatcher' FROM lab_dispatch WHERE exec_id::text = split_part(p_exec, ':', 1) LIMIT 1),
      (SELECT 'wazuh' FROM wazuh_alert_group WHERE exec_id = split_part(p_exec, ':', 1) LIMIT 1),
      (SELECT 'wazuh' FROM wazuh_remediation WHERE exec_id = split_part(p_exec, ':', 1) LIMIT 1),
      'unknown'), 60), lab_left(p_host, 253), lab_left(coalesce(p_command, ''), 4000),
    'investigation_rejected', lab_left(p_reason, 1000), 'blocked', lab_left(nullif(kuma_norm_cmd(p_piece), ''), 400));
$$;
CREATE OR REPLACE FUNCTION kuma_log_rejection(p_exec text, p_agent text, p_host text, p_command text, p_reason text)
RETURNS void LANGUAGE sql AS $$ SELECT kuma_log_rejection(p_exec, p_agent, p_host, p_command, p_reason, NULL); $$;

-- Read-only rules for one host (wazuh-ssh-guard Read Switch).
CREATE OR REPLACE FUNCTION kuma_readonly_rules(p_host text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(DISTINCT command), '[]'::jsonb) FROM kuma_command_rule
  WHERE kind = 'readonly' AND (host IS NULL OR host = p_host);
$$;

-- Safety judge may look at this command (hard limits it can never override).
CREATE OR REPLACE FUNCTION kuma_judge_eligible(p_kind text, p_host text, p_command text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT CASE (SELECT value FROM kuma_agent_settings WHERE key = 'auto_judge')
           WHEN 'all' THEN p_kind IN ('readonly', 'change')
           WHEN 'readonly' THEN p_kind = 'readonly'
           ELSE false END
    AND lab_site_addr_ok(p_host) IS TRUE
    AND NOT (p_host = ANY (lab_protected_hosts()) AND p_kind = 'change')
    AND NOT kuma_hard_deny(p_command)
    AND length(coalesce(p_command, '')) BETWEEN 1 AND 4000
    AND NOT EXISTS (SELECT 1 FROM kuma_command_rule r WHERE r.kind = 'never' AND r.command = kuma_norm_cmd(p_command)
                      AND (r.host IS NULL OR r.host = p_host));
$$;

-- syndex-judge result. p = {kind, agent, host, exec, command_id, command, reason, piece, verdict, risk, why, model}.
-- Allows only verdict=allow with risk=low that is still eligible; a change also needs a free slot in the automatic-repair
-- limit (6 per hour) and must still be pending. Returns {allow, why}.
CREATE OR REPLACE FUNCTION kuma_judge_record(p jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE kind text := p->>'kind'; cid int := nullif(p->>'command_id', '')::int; ok boolean; why text := lab_left(coalesce(p->>'why', ''), 600);
  c kuma_command;
BEGIN
  ok := p->>'verdict' = 'allow' AND p->>'risk' = 'low' AND kuma_judge_eligible(kind, p->>'host', p->>'command');
  IF kind = 'change' THEN
    PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
    SELECT * INTO c FROM kuma_command WHERE id = cid FOR UPDATE;
    ok := ok AND FOUND AND c.status = 'pending' AND kuma_norm_cmd(c.command) = kuma_norm_cmd(p->>'command')
      AND (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') < 6;
    IF ok THEN
      UPDATE kuma_command SET status = 'approved', decided_at = now(), note = lab_left('auto: judge ' || why, 1000) WHERE id = cid;
    ELSIF FOUND AND c.status = 'pending' THEN
      UPDATE kuma_command SET note = lab_left('judge declined: ' || coalesce(nullif(why, ''), 'no usable answer'), 1000) WHERE id = cid;
    END IF;
  ELSIF kind = 'readonly' AND ok THEN
    INSERT INTO kuma_command (exec_id, agent, host, command, class, reason, status, decided_at, note, piece)
    VALUES (CASE WHEN split_part(p->>'exec', ':', 1) ~ '^[0-9]{1,18}$' THEN split_part(p->>'exec', ':', 1)::bigint END,
      lab_left(coalesce(nullif(p->>'agent', ''), 'unknown'), 60), lab_left(p->>'host', 253), lab_left(p->>'command', 4000),
      'investigation_judged', lab_left(p->>'reason', 1000), 'auto', now(), lab_left('judge: ' || why, 1000),
      lab_left(nullif(kuma_norm_cmd(p->>'piece'), ''), 400))
    RETURNING id INTO cid;
  END IF;
  INSERT INTO kuma_judge_log (kind, agent, host, exec_id, command_id, command, reason, verdict, risk, why, model, allowed)
  VALUES (coalesce(kind, '?'), p->>'agent', p->>'host',
    CASE WHEN split_part(p->>'exec', ':', 1) ~ '^[0-9]{1,18}$' THEN split_part(p->>'exec', ':', 1)::bigint END, cid,
    lab_left(coalesce(p->>'command', ''), 4000), lab_left(p->>'reason', 1000), lab_left(p->>'verdict', 20), lab_left(p->>'risk', 20),
    why, lab_left(p->>'model', 120), coalesce(ok, false));
  RETURN jsonb_build_object('allow', coalesce(ok, false), 'why', why, 'command_id', cid);
END $$;

-- Inbox "Handled automatically": what the agents ran without asking (templates, rules, judge), newest first.
-- A repair plan row also carries wrong / did / result: the run's root cause (else the plan's Issue line), the plan's
-- Change line, and the outcome from the run's final report (lab_dispatch / lab_overseer / wazuh_remediation by exec_id).
-- result_state: ok | warn | bad | running | unknown.
-- The phone notification for one automatic repair or command: what was done, where, and whether it worked. NULL while it
-- runs, when nothing was changed (the target had moved on), and for read-only checks.
CREATE OR REPLACE FUNCTION kuma_auto_notice(r jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN r->>'undo' = 'failed' THEN jsonb_strip_nulls(jsonb_build_object(
      'title', 'Undo failed on ' || lab_notice_name('server:' || (r->>'host')),
      'body', btrim('A repair did not work, and undoing it failed too. ' || coalesce(lab_notice_sentence(lab_notice_prose(r->>'did'), 160), '')),
      'cause', CASE WHEN r->>'wrong' <> 'see the command' THEN lab_notice_sentence(lab_notice_prose(r->>'wrong'), 160) END,
      'next', 'Check the host: it may be left half-changed.', 'ticket', r->>'ticket', 'level', 'alert'))
    WHEN r->>'class' LIKE 'investigation%' OR r->>'note' NOT LIKE 'auto:%' OR st = 'running'
      OR (native AND r->>'status' IN ('stale', 'pending')) THEN NULL
    ELSE jsonb_strip_nulls(jsonb_build_object(
      'title', lab_notice_text(CASE
        WHEN NOT repair THEN 'Ran a command'
        WHEN thing IS NULL THEN CASE st WHEN 'bad' THEN 'Repair failed' WHEN 'warn' THEN 'Repair not finished' ELSE 'Repair ran' END
        WHEN st = 'bad' THEN 'Could not ' || verb || ' ' || thing
        ELSE CASE verb WHEN 'start' THEN 'Started ' WHEN 'restart' THEN 'Restarted ' ELSE 'Repaired ' END || thing END, 40)
        || ' on ' || lab_notice_name('server:' || (r->>'host')),
      'body', CASE WHEN NOT repair THEN lab_notice_text(r->>'command', 160)
        ELSE btrim(CASE WHEN st = 'ok' THEN 'It worked.' WHEN st = 'unknown' THEN 'The outcome was not recorded.' ELSE '' END
          || CASE WHEN thing IS NULL THEN coalesce(' ' || lab_notice_sentence(lab_notice_prose(r->>'did'), 160), '') ELSE '' END) END,
      'cause', CASE WHEN repair AND r->>'wrong' <> 'see the command' THEN lab_notice_sentence(lab_notice_prose(r->>'wrong'), 160) END,
      'next', CASE WHEN st IN ('bad', 'warn') THEN CASE st WHEN 'bad' THEN 'It did not work.' ELSE 'The problem is not solved.' END || ' Open the run to see why.' END,
      'ticket', r->>'ticket',
      'level', CASE WHEN st IN ('bad', 'warn') THEN 'alert' ELSE 'routine' END)) END
  FROM (SELECT r->>'result_state' AS st, r->>'class' = 'repair_native' AS native, r->>'class' LIKE 'repair%' AS repair,
          CASE WHEN r->>'service' ~ '^(container|unit)_start:' THEN 'start' WHEN r->>'service' ~ '^(container|unit)_restart:' THEN 'restart' ELSE 'repair' END AS verb,
          -- container_start:web -> web, unit_restart:web.service -> web, compose_recover:<project>:... -> the project
          CASE WHEN r->>'service' LIKE 'apt\_cache\_clean:%' THEN 'the apt cache' WHEN r->>'class' = 'repair_native' THEN nullif(regexp_replace(split_part(r->>'service', ':', 2), '\.service$', ''), '') END AS thing) q;
$$;

CREATE OR REPLACE FUNCTION kuma_auto_actions() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('unseen', (SELECT count(*) FROM kuma_command WHERE seen_at IS NULL AND requested_at > now() - interval '7 days'
                                         AND (note LIKE 'auto:%' OR note LIKE 'judge:%'
                                           OR id IN (SELECT command_id FROM kuma_repair_native WHERE undo = 'failed')))
      + (SELECT count(*) FROM lab_check_fix WHERE seen_at IS NULL AND status = 'applied' AND decided_at > now() - interval '7 days'),
    'rows', coalesce((SELECT jsonb_agg(x ORDER BY (x->>'requested_at')::timestamptz DESC, (x->>'id')::bigint DESC) FROM jsonb_array_elements(
      coalesce(jsonb_agg(to_jsonb(r) || jsonb_build_object('notice', kuma_auto_notice(to_jsonb(r)))), '[]') || lab_check_fix_rows()) x), '[]'))
  FROM (SELECT c.id, c.agent, c.host, c.service, c.exec_id, c.class, c.status, lab_left(c.command, 2000) AS command,
          lab_left(c.reason, 600) AS reason, c.note, c.piece, c.requested_at, c.late_status, c.ssh_result,
          c.seen_at IS NOT NULL AS seen, n.undo,
          o.ticket, o.title,
          lab_left(coalesce(nullif(o.rep->>'root_cause', ''), substring(c.reason FROM E'\nIssue: ([^\n]+)'), o.title), 600) AS wrong,
          lab_left(coalesce(substring(c.reason FROM E'\nChange: ([^\n]+)'), split_part(c.command, E'\n', 1)), 400) AS did,
          -- a native repair: by its own status, unless the Dispatcher run that proposed it is still going or has
          -- since judged the recovery; then by that run's final report
          CASE WHEN n.undo = 'failed' THEN 'bad'
               WHEN c.class = 'repair_native' THEN
                 CASE WHEN c.status IN ('approved', 'running') OR (o.rep->>'fix_status' IS NOT NULL AND o.st IN ('queued', 'running'))
                        THEN 'running'
                      WHEN c.status = 'verified' THEN
                        CASE WHEN coalesce(o.rep->>'fix_status', 'fixed') IN ('fixed', 'not_needed') THEN 'ok' ELSE 'warn' END
                      WHEN c.status = 'stale' THEN 'warn'
                      WHEN c.status = 'pending' THEN 'unknown'
                      ELSE 'bad' END
               WHEN o.rep IS NULL THEN CASE WHEN o.st IN ('done', 'failed', 'skipped') OR o.st IS NULL THEN 'unknown' ELSE 'running' END
               WHEN o.rep->>'fix_status' = 'fixed' OR o.rep->>'repair_verification' = 'passed'
                 OR o.st IN ('fixed', 'not_needed') THEN 'ok'
               WHEN o.rep->>'fix_status' = 'not_needed' THEN 'ok'
               WHEN o.rep->>'repair_verification' = 'not_run' OR o.st = 'partially_fixed' THEN 'warn'
               ELSE 'bad' END AS result_state,
          lab_left(CASE WHEN n.undo = 'failed' THEN c.note
                        WHEN c.class = 'repair_native' AND (o.rep IS NULL OR coalesce(o.rep->>'fix_status', '') = '') THEN c.note
                        WHEN o.rep IS NULL THEN CASE WHEN o.st IN ('done', 'failed', 'skipped') OR o.st IS NULL
                                                     THEN 'No outcome recorded. Open the run to see what it printed.'
                                                     ELSE 'The run is still going.' END
                        ELSE coalesce(nullif(rtrim(replace(split_part(o.rep->>'summary', '. ', 1), 'the approved plan', 'the plan'),
                                                   '.'), '') || '.', o.st) END
                   || CASE WHEN o.closed THEN ' ' || o.ticket || ' is closed.' ELSE '' END, 400) AS result
        FROM kuma_command c
        LEFT JOIN kuma_repair_native n ON n.command_id = c.id
        LEFT JOIN LATERAL (
          SELECT CASE d.source_slug WHEN 'health' THEN 'INC-H-' WHEN 'wazuh' THEN 'INC-W-' WHEN 'kuma' THEN 'INC-K-'
                   WHEN 'overseer' THEN 'INC-O-' END || d.ref AS ticket0, 'INC-D-' || d.id AS ticketd, d.title, d.status AS st,
                 d.report AS rep, d.source_slug = 'health' AND EXISTS (SELECT 1 FROM lab_health_incident h
                   WHERE h.id::text = d.ref AND h.resolved_at IS NOT NULL) AS closed
            FROM lab_dispatch d WHERE d.exec_id = c.exec_id AND c.class = 'repair_plan'
          UNION ALL
          -- a native repair: the Dispatcher run that proposed it, or the recurring repair attempt that ran it
          SELECT CASE d.source_slug WHEN 'health' THEN 'INC-H-' WHEN 'wazuh' THEN 'INC-W-' WHEN 'kuma' THEN 'INC-K-'
                   WHEN 'overseer' THEN 'INC-O-' END || d.ref, 'INC-D-' || d.id, d.title, d.status, d.report, false
            FROM lab_dispatch d WHERE c.class = 'repair_native' AND (d.exec_id = c.exec_id OR d.id IN (
              SELECT a.dispatch_id FROM lab_recurring_attempt a WHERE a.command_id = c.id))
          UNION ALL
          SELECT 'INC-O-' || ov.id, NULL, ov.title, ov.status, ov.report, false
            FROM lab_overseer ov WHERE ov.exec_id = c.exec_id AND c.class = 'repair_plan'
          UNION ALL
          SELECT 'INC-W-' || w.group_id, NULL, NULL, w.status,
                 jsonb_build_object('summary', coalesce(nullif(w.summary::text, ''), 'Remediation ' || replace(w.status, '_', ' '))), false
            FROM wazuh_remediation w WHERE w.exec_id = c.exec_id::text AND c.class = 'repair_plan'
          LIMIT 1) o0 ON true
        LEFT JOIN LATERAL (SELECT coalesce(o0.ticket0, o0.ticketd) AS ticket, o0.title, o0.st, o0.rep, coalesce(o0.closed, false) AS closed) o ON true
        -- the newest 30, plus the newest 30 changes: a busy hour of read-only checks must not push a repair off the list.
        -- Also a repair the operator approved when its rollback failed: the host may be half-changed.
        WHERE c.id IN ((SELECT id FROM kuma_command WHERE (note LIKE 'auto:%' OR note LIKE 'judge:%') AND requested_at > now() - interval '7 days'
                          ORDER BY id DESC LIMIT 30)
                       UNION (SELECT k.id FROM kuma_command k JOIN kuma_repair_native u ON u.command_id = k.id
                          WHERE u.undo = 'failed' AND k.requested_at > now() - interval '7 days')
                       UNION (SELECT id FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '7 days'
                          ORDER BY id DESC LIMIT 30))) r;
$$;


-- lab-ssh-guard: a command the safety filter flagged. p = {exec, agent, service, host, command, class, reason}
-- Returns {decision: wait|deny, id}. Commands the filter passes never reach this.
CREATE OR REPLACE FUNCTION kuma_gate(p jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE mode text := (SELECT value FROM kuma_agent_settings WHERE key = 'approval_mode');
        st text; i int; pol text; restart boolean := false;
BEGIN
  IF p->>'agent' = 'assistant' AND p->>'assistant_turn' ~ '^[0-9a-f]{12}$' AND length(p->>'command') > 4000 THEN
    RETURN jsonb_build_object('decision','deny','status','blocked');
  END IF;
  st := CASE WHEN p->>'class' = 'invalid' OR mode = 'block' THEN 'blocked' ELSE 'pending' END;
  -- Robin approved this exact repair script in advance (Inbox "Approve and run" on a plan that expired
  -- unanswered): use that approval once. A different script falls through to a normal approval request.
  IF st = 'pending' AND p->>'class' = 'repair_plan' AND p->'manual_only' IS DISTINCT FROM 'true'::jsonb THEN
    UPDATE kuma_command SET status = 'expired', decided_at = now(), note = 'advance approval not used within 30 minutes'
     WHERE status = 'preapproved' AND requested_at < now() - interval '30 minutes';
    SELECT id INTO i FROM kuma_command
     WHERE status = 'preapproved' AND agent = coalesce(nullif(p->>'agent', ''), 'kuma') AND host IS NOT DISTINCT FROM p->>'host'
       AND md5(command) = md5(lab_left(p->>'command', 4000))
     ORDER BY id DESC LIMIT 1 FOR UPDATE;
    IF FOUND THEN
      UPDATE kuma_command SET status = 'approved', requested_at = now(), decided_at = now(), exec_id = nullif(p->>'exec', '')::bigint,
             service = coalesce(nullif(p->>'service', ''), service), reason = coalesce(p->>'reason', reason)
       WHERE id = i;
      RETURN jsonb_build_object('decision', 'wait', 'id', i, 'status', 'approved', 'preapproved', true,
        'timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'));
    END IF;
  END IF;
  -- Automatic repair (kuma_auto_policy): a standard template runs without waiting, within the rate limits.
  IF st = 'pending' AND p->>'class' = 'repair_plan' AND p->'manual_only' IS DISTINCT FROM 'true'::jsonb
    AND length(p->>'command') <= 4000 THEN
    pol := kuma_auto_policy(coalesce(nullif(p->>'agent', ''), 'kuma'), p->>'host', p->>'command');
    IF pol IS NULL AND (p->>'agent' = 'wazuh' OR (p->>'agent' = 'dispatcher' AND EXISTS (
      SELECT 1 FROM lab_dispatch d JOIN lab_health_incident h ON h.id::text = d.ref
      WHERE d.exec_id = nullif(p->>'exec', '')::bigint AND d.source_slug = 'health' AND d.status = 'running'
        AND h.resolved_at IS NULL AND h.suppressed_by IS NULL
        AND (h.snoozed_until IS NULL OR h.snoozed_until <= now())
    ))) THEN
      pol := kuma_restart_template(p->>'host', p->>'command');
      restart := kuma_policy_allowed(p->>'agent', p->>'host', p->>'command', pol);
      IF NOT restart THEN pol := NULL; END IF;
    END IF;
    -- Serialize grants so concurrent checks share the same cooldown and global limit.
    IF pol IS NOT NULL THEN
      PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
    END IF;
    IF pol IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM kuma_command WHERE note LIKE 'auto:%' AND host = p->>'host'
        AND requested_at > now() - interval '6 hours'
        AND CASE WHEN restart THEN
          split_part(note, ' ', 2) = pol AND split_part(command, E'\n', 1) = split_part(p->>'command', E'\n', 1)
        ELSE md5(command) = md5(p->>'command') END)
       AND (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') < 6 THEN
      INSERT INTO kuma_command (exec_id, agent, service, host, command, class, reason, status, decided_at, note)
      VALUES (nullif(p->>'exec', '')::bigint, coalesce(nullif(p->>'agent', ''), 'kuma'), p->>'service', p->>'host',
              p->>'command', 'repair_plan', p->>'reason', 'approved', now(),
              'auto: ' || pol || ' (standard template)')
      RETURNING id INTO i;
      RETURN jsonb_build_object('decision', 'wait', 'id', i, 'status', 'approved', 'auto', pol,
        'timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'));
    END IF;
  END IF;
  -- Settings › Repair approvals: Robin allowed this exact command (kuma_command_rule kind change). Shares the
  -- automatic-repair limit of 6 per hour; hard-denied commands never qualify.
  IF st = 'pending' AND coalesce(p->>'class', 'dangerous') IN ('dangerous', 'repair_plan')
     AND p->'manual_only' IS DISTINCT FROM 'true'::jsonb AND NOT kuma_hard_deny(p->>'command')
     AND EXISTS (SELECT 1 FROM kuma_command_rule r WHERE r.kind = 'change' AND r.command = kuma_norm_cmd(p->>'command')
                   AND (r.host IS NULL OR r.host = p->>'host')) THEN
    PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
    IF (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') < 6 THEN
      INSERT INTO kuma_command (exec_id, agent, service, host, command, class, reason, status, decided_at, note)
      VALUES (nullif(p->>'exec', '')::bigint, coalesce(nullif(p->>'agent', ''), 'kuma'), p->>'service', p->>'host',
              lab_left(p->>'command', 4000), coalesce(p->>'class', 'dangerous'), p->>'reason', 'approved', now(),
              'auto: allowlist (exact command allowed in Settings)')
      RETURNING id INTO i;
      RETURN jsonb_build_object('decision', 'wait', 'id', i, 'status', 'approved', 'auto', 'allowlist',
        'timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'));
    END IF;
  END IF;
  INSERT INTO kuma_command (exec_id, agent, service, host, command, class, reason, status, assistant_turn)
  VALUES (nullif(p->>'exec', '')::bigint, coalesce(nullif(p->>'agent', ''), 'kuma'), p->>'service', p->>'host',
          lab_left(p->>'command', 4000), coalesce(p->>'class', 'dangerous'), p->>'reason', st,
          CASE WHEN p->>'agent' = 'assistant' AND p->>'assistant_turn' ~ '^[0-9a-f]{12}$' THEN p->>'assistant_turn' END)
  RETURNING id INTO i;
  -- judge: lab-ssh-guard asks syndex-judge before waiting (Settings › Repair approvals › Safety judge = all)
  RETURN jsonb_build_object('decision', CASE st WHEN 'pending' THEN 'wait' ELSE 'deny' END, 'id', i, 'status', st,
    'judge', st = 'pending' AND coalesce(p->>'class', 'dangerous') IN ('dangerous', 'repair_plan')
             AND p->'manual_only' IS DISTINCT FROM 'true'::jsonb AND kuma_judge_eligible('change', p->>'host', p->>'command')
             AND (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') < 6,
    'timeout', (SELECT value FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'));
END $$;

CREATE OR REPLACE FUNCTION kuma_poll(cid int) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE c kuma_command; reply_status text; pol text;
BEGIN
  UPDATE kuma_command SET status = 'expired', decided_at = now(), note = coalesce(note, 'no decision in time')
  WHERE id = cid AND status = 'pending'
    AND requested_at < now() - make_interval(mins => (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'));
  SELECT * INTO c FROM kuma_command WHERE id = cid;
  IF c.class IN ('repair_shadow', 'repair_native') THEN
    RETURN jsonb_build_object('status', 'blocked', 'note', 'Syndex manages this approval directly');
  END IF;
  pol := split_part(c.note, ' ', 2);
  -- an exact-command permission removed before the agent picked the approval up
  IF c.status = 'approved' AND c.claimed_at IS NULL AND pol = 'allowlist' AND NOT EXISTS (
      SELECT 1 FROM kuma_command_rule r WHERE r.kind = 'change' AND r.command = kuma_norm_cmd(c.command) AND (r.host IS NULL OR r.host = c.host)) THEN
    UPDATE kuma_command SET status = 'pending', decided_at = NULL, note = 'Automatic command permission removed before execution'
    WHERE id = cid AND status = 'approved' AND claimed_at IS NULL RETURNING * INTO c;
    IF NOT FOUND THEN SELECT * INTO c FROM kuma_command WHERE id = cid; END IF;
  END IF;
  IF c.status = 'approved' AND c.claimed_at IS NULL AND c.note LIKE 'auto: %'
     AND pol IN ('unit_restart', 'container_restart', 'unit_start', 'container_start') THEN
    PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
    IF NOT kuma_policy_allowed(c.agent, c.host, c.command, pol) THEN
      UPDATE kuma_command SET status = 'pending', decided_at = NULL, note = 'Automatic command permission removed before execution'
      WHERE id = cid AND status = 'approved' AND claimed_at IS NULL RETURNING * INTO c;
      IF NOT FOUND THEN SELECT * INTO c FROM kuma_command WHERE id = cid; END IF;
    END IF;
  END IF;
  reply_status := c.status;
  IF c.class = 'repair_plan' AND c.status = 'approved' THEN
    UPDATE kuma_command SET claimed_at = now()
    WHERE id = cid AND status = 'approved' AND claimed_at IS NULL
      AND requested_at + make_interval(mins => coalesce(
        (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15
      )) > now();
    IF NOT FOUND THEN reply_status := 'already_claimed_or_expired'; END IF;
  END IF;
  RETURN jsonb_build_object('status', reply_status, 'note', coalesce(c.note, ''), 'command', c.command, 'host', c.host);
END $$;

-- A dry-run approval uses an isolated class and never becomes a late repair.
CREATE OR REPLACE FUNCTION kuma_repair_shadow_request(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE plan_host text := a->>'host'; command_text text := a->>'command'; template_name text := a->>'template';
  digest text := a->>'preview_sha256'; kind text; gate jsonb; cid int;
BEGIN
  kind := coalesce(kuma_start_template(plan_host, command_text), kuma_restart_template(plan_host, command_text));
  IF kind IS NULL OR coalesce(template_name, '') !~ '^(container_start|unit_start|unit_start_inactive|container_restart|unit_restart):[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}$'
     OR (CASE split_part(template_name, ':', 1) WHEN 'unit_start_inactive' THEN 'unit_start'
          ELSE split_part(template_name, ':', 1) END) <> kind
     OR digest IS DISTINCT FROM encode(sha256(convert_to(plan_host || E'\n' || template_name || E'\n' || command_text, 'UTF8')), 'hex') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Repair dry run failed template or checksum validation');
  END IF;
  gate := kuma_gate(jsonb_build_object('agent', 'repair-shadow', 'class', 'repair_shadow',
    'host', plan_host, 'command', command_text, 'service', template_name, 'reason', a->>'reason'));
  cid := (gate->>'id')::int;
  INSERT INTO kuma_repair_shadow (command_id, template, preview_sha256) VALUES (cid, template_name, digest);
  RETURN gate || jsonb_build_object('ok', gate->>'status' = 'pending', 'shadow', true,
    'error', CASE WHEN gate->>'status' <> 'pending' THEN 'Repair approvals are disabled' END);
END $$;

CREATE OR REPLACE FUNCTION kuma_repair_shadow_decide(cid int, decision text, detail text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE plan kuma_command; proof kuma_repair_shadow; next_status text;
BEGIN
  SELECT c.* INTO plan
    FROM kuma_repair_shadow s JOIN kuma_command c ON c.id = s.command_id
    WHERE s.command_id = cid AND c.class = 'repair_shadow' FOR UPDATE OF c;
  IF NOT FOUND OR plan.status <> 'pending' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Repair dry run is no longer pending');
  END IF;
  SELECT * INTO STRICT proof FROM kuma_repair_shadow WHERE command_id = cid;
  IF plan.requested_at + make_interval(mins => coalesce(
      (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) <= now() THEN
    next_status := 'expired';
  ELSIF decision = 'cancel' THEN
    next_status := 'canceled';
  ELSIF decision = 'deny' THEN
    next_status := 'denied';
  ELSIF decision = 'approve' AND plan.service = proof.template AND proof.preview_sha256 = encode(sha256(convert_to(
      plan.host || E'\n' || proof.template || E'\n' || plan.command, 'UTF8')), 'hex')
     AND coalesce(kuma_start_template(plan.host, plan.command), kuma_restart_template(plan.host, plan.command)) IS NOT NULL THEN
    next_status := 'approved';
  ELSE
    next_status := 'blocked';
  END IF;
  UPDATE kuma_command SET status = next_status, decided_at = now(),
    claimed_at = CASE WHEN next_status = 'approved' THEN now() END,
    note = CASE next_status WHEN 'approved' THEN 'Dry run verified against the approved script'
      WHEN 'expired' THEN 'Dry run approval expired'
      WHEN 'blocked' THEN 'Dry run no longer matches policy or the reviewed script'
      ELSE lab_left(detail, 1000) END
    WHERE id = cid;
  RETURN jsonb_build_object('ok', next_status IN ('approved', 'denied', 'canceled'), 'shadow', true, 'status', next_status,
    'error', CASE WHEN next_status = 'expired' THEN 'Repair dry run expired'
                  WHEN next_status = 'blocked' THEN 'Repair dry run no longer matches policy' END);
END $$;

-- ---------------------------------------------------------------- expired plans, run later from the Inbox
-- The agent stops waiting after approval_timeout_minutes, but a repair plan that re-checks its own preconditions
-- stays in Approvals (kuma_pending_plans, saved = true) until it is answered or its problem is gone.
-- kuma_late_plans lists only saved plans that are running now or failed with no follow-up agent.
CREATE OR REPLACE FUNCTION kuma_late_plans() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(to_jsonb(c) - 'late_output' || jsonb_build_object('late_output', lab_left(c.late_output, 1500), 'snooze', kuma_snooze_target(c)) ORDER BY c.id DESC), '[]')
  FROM kuma_command c
  WHERE kuma_saved_plan_current(c)
    AND c.late_status IN ('running', 'failed');
$$;

-- Approvals feed (web + phone): live requests plus saved repair plans nobody has answered yet. No deadline on the saved ones.
CREATE OR REPLACE FUNCTION kuma_pending_plans() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(to_jsonb(c) - 'late_output' || jsonb_build_object(
    'snooze', CASE WHEN c.class NOT IN ('repair_shadow', 'repair_native') THEN kuma_snooze_target(c) END,
    'saved', c.status = 'expired',
    'review_expired', c.class = 'repair_native' AND deadline.at <= now(),
    'draft_sha256', (SELECT r.fingerprint FROM kuma_repair_native r WHERE r.command_id = c.id AND r.template LIKE 'draft:%'),
    'wazuh_finding_id', CASE WHEN c.class = 'repair_native' THEN (
      SELECT g.id FROM wazuh_alert_group g
      WHERE g.analysis->>'native_repair_request' = c.id::text AND g.status IN ('needs_action','remediating')
      ORDER BY g.id LIMIT 1
    ) END) ORDER BY c.id), '[]')
  FROM kuma_command c
  CROSS JOIN LATERAL (SELECT c.requested_at + make_interval(mins => coalesce(
    (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) AS at) deadline
  WHERE (c.status = 'pending' AND CASE c.class
    WHEN 'repair_native' THEN EXISTS (SELECT FROM kuma_repair_native WHERE command_id = c.id)
    WHEN 'repair_shadow' THEN deadline.at > now() AND EXISTS (SELECT FROM kuma_repair_shadow WHERE command_id = c.id)
    ELSE true END)
  OR (c.status = 'expired' AND c.late_status IS NULL AND kuma_saved_plan_current(c));
$$;

-- labagent-hub stores what a late run printed. ok: a line starting with PLAN_OK, no nonzero exit code, not rejected.
-- stale: the script's own re-check found the problem gone (PLAN_STALE), so there is nothing left to do and it leaves the Inbox.
CREATE OR REPLACE FUNCTION kuma_late_status(output text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN coalesce(output, '') ~ '(^|\n)PLAN_OK\M' AND coalesce(output, '') !~ '\[exit code [1-9][0-9]*' AND coalesce(output, '') !~ '^REJECTED:' THEN 'ok'
    WHEN coalesce(output, '') ~ 'PLAN_STALE' THEN 'stale'
    ELSE 'failed' END;
$$;
CREATE OR REPLACE FUNCTION kuma_late_result(cid int, output text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE st text := kuma_late_status(output); f jsonb;
BEGIN
  UPDATE kuma_command SET late_status = st, late_at = now(), late_output = lab_left(coalesce(output, ''), 4000)
   WHERE id = cid AND late_status = 'running';
  IF FOUND THEN f := kuma_late_followup(cid, st, output); END IF;
  RETURN jsonb_build_object('ok', st = 'ok', 'status', st, 'followup', f);
END $$;

-- After a late run of a Dispatcher plan. ok: acknowledge the health incident. stale / failed while the problem is still
-- open: queue the Dispatcher again on the same item to find out why and, if a change is still needed, propose a corrected
-- plan (late_status 'followup' takes the card off the page). Problem already gone: nothing to tell.
CREATE OR REPLACE FUNCTION kuma_late_followup(cid int, st text, output text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE c kuma_command; d lab_dispatch; r jsonb;
BEGIN
  SELECT * INTO c FROM kuma_command WHERE id = cid;
  SELECT * INTO d FROM lab_dispatch WHERE c.exec_id IS NOT NULL AND exec_id = c.exec_id ORDER BY id DESC LIMIT 1;
  IF d.id IS NULL THEN RETURN jsonb_build_object('ok', false, 'why', 'no dispatch behind this plan'); END IF;
  IF d.source_slug = 'health' AND NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id::text = d.ref AND resolved_at IS NULL) THEN
    RETURN jsonb_build_object('ok', true, 'why', 'incident already resolved');
  END IF;
  IF st = 'ok' THEN
    IF d.source_slug = 'health' THEN
      UPDATE lab_health_incident SET ack_at = now(), ack_note = 'fixed by approved plan #' || cid WHERE id::text = d.ref AND ack_at IS NULL;
    END IF;
    RETURN jsonb_build_object('ok', true, 'why', 'fixed');
  END IF;
  r := lab_dispatch_create(d.source_slug, d.ref,
    'Auto: late plan follow-up. Your fix plan #' || cid || ' waited for approval and ran later. '
    || CASE st WHEN 'stale' THEN 'It stopped at its own precondition check (PLAN_STALE) without changing anything.'
               ELSE 'It ran but did not pass its own verification.' END
    || E'\nIts output:\n' || lab_left(coalesce(output, ''), 1200)
    || E'\nCheck the host now. If the problem is gone, report fix_status not_needed. If a change is still needed, propose one corrected fix plan.');
  IF r->>'run' = 'dispatch' THEN   -- created as running; the queue starts it (one fix agent at a time)
    UPDATE lab_dispatch SET status = 'queued', started_at = NULL WHERE id = (r->>'dispatch_id')::int;
  END IF;
  IF coalesce((r->>'ok')::boolean, false) THEN UPDATE kuma_command SET late_status = 'followup' WHERE id = cid; END IF;
  RETURN r;
END $$;
-- re-grade runs stored before 'stale' existed
UPDATE kuma_command SET late_status = kuma_late_status(late_output) WHERE late_status = 'failed' AND kuma_late_status(late_output) <> 'failed';
