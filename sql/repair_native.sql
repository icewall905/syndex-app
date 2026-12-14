-- Single-use native standard repairs. The jumphost claims immediately before target SSH.
CREATE TABLE IF NOT EXISTS lab_recurring_repair (
  check_id text PRIMARY KEY,
  check_hash text NOT NULL,
  host text NOT NULL,
  template text NOT NULL,
  source_command int NOT NULL,
  enabled boolean NOT NULL,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS lab_recurring_attempt (
  incident_id bigint PRIMARY KEY,
  dispatch_id int NOT NULL UNIQUE,
  check_hash text NOT NULL,
  host text NOT NULL,
  template text NOT NULL,
  claim_hash text NOT NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  command_id int UNIQUE,
  status text NOT NULL DEFAULT 'preparing',
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS lab_recurring_attempt_started ON lab_recurring_attempt(started_at);

CREATE OR REPLACE FUNCTION lab_recurring_rule(check_key text, spec_hash text)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN saved.check_id IS NOT NULL THEN
      CASE WHEN saved.enabled AND saved.check_hash = spec_hash THEN
        jsonb_build_object('host', saved.host, 'template', saved.template) END
    WHEN configured->>'check_hash' = spec_hash THEN configured END
  FROM (SELECT lab_site('ssh.recurring_repairs')->check_key AS configured) site_rule
  LEFT JOIN lab_recurring_repair saved ON saved.check_id = check_key;
$$;

-- Per-kind name validation for the CVE mitigation templates (mirrors _cve_name_valid and the allowlists in
-- hub/repair_templates.py): only allowlisted names can ever be planned; path traversal and protected targets
-- are rejected outright. Used by kuma_repair_native_valid for kind-enrolled cve_* templates.
CREATE OR REPLACE FUNCTION kuma_cve_name_ok(p_template text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT coalesce(p_template !~ '\.\.' AND CASE split_part(p_template, ':', 1)
    WHEN 'cve_module_block' THEN split_part(p_template, ':', 2) ~ '^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$'
         AND split_part(p_template, ':', 2) !~* '(n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)'
    WHEN 'cve_sysctl' THEN p_template IN ('cve_sysctl:kernel.unprivileged_bpf_disabled=1',
      'cve_sysctl:kernel.io_uring_disabled=2', 'cve_sysctl:user.max_user_namespaces=0',
      'cve_sysctl:kernel.unprivileged_userns_clone=0', 'cve_sysctl:net.ipv4.conf.all.accept_redirects=0')
    WHEN 'cve_pkg_remove' THEN split_part(p_template, ':', 2) ~ '^[a-z0-9][a-z0-9+.-]{0,63}$'
         AND split_part(p_template, ':', 2) !~* '(n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)'
    WHEN 'cve_unit_mask' THEN split_part(p_template, ':', 2) ~ '^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service$'
         AND split_part(p_template, ':', 2) !~* '(n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)'
    WHEN 'cve_sshd_option' THEN p_template IN ('cve_sshd_option:AcceptEnv=-', 'cve_sshd_option:LoginGraceTime=0',
      'cve_sshd_option:AllowAgentForwarding=no', 'cve_sshd_option:X11Forwarding=no')
    WHEN 'cve_setuid_strip' THEN p_template = 'cve_setuid_strip:/usr/bin/pkexec'
    ELSE false END, false);
$$;

CREATE OR REPLACE FUNCTION kuma_repair_native_valid(c kuma_command, r kuma_repair_native) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT coalesce(c.service = r.template
    AND r.fingerprint = encode(sha256(convert_to(c.host || E'\n' || r.template || E'\n' || c.command, 'UTF8')), 'hex')
    AND (coalesce(kuma_start_template(c.host, c.command), kuma_restart_template(c.host, c.command)) IS NOT NULL
      OR (r.template = 'unit_recover:wazuh-agent.service' AND lab_site_addr_ok(c.host)
        AND c.command = concat_ws(E'\n',
          $cmd$[ "$(systemctl show --property=ActiveState --value wazuh-agent.service)" = failed ] && [ "$(systemctl show --property=Id --value wazuh-agent.service)" = "wazuh-agent.service" ] || { echo PLAN_STALE; exit 1; }$cmd$,
          'sudo -n systemctl restart wazuh-agent.service || exit 1',
          'sleep 5; systemctl is-active --quiet wazuh-agent.service && echo PLAN_OK || { systemctl status --no-pager -n 20 wazuh-agent.service; exit 1; }'))
      OR (r.template = 'unit_clear_stale_wazuh_lock:wazuh-agent.service' AND lab_site_addr_ok(c.host)
        AND c.command = concat_ws(E'\n',
          $cmd$[ "$(systemctl show --property=ActiveState --value wazuh-agent.service)" = failed ] && [ "$(systemctl show --property=Id --value wazuh-agent.service)" = "wazuh-agent.service" ] && [ "$(systemctl show --property=Result --value wazuh-agent.service)" = timeout ] && [ "$(systemctl show --property=MainPID --value wazuh-agent.service)" = 0 ] && [ "$(systemctl show --property=ControlPID --value wazuh-agent.service)" = 0 ] || { echo PLAN_STALE; exit 1; }$cmd$,
          'sudo -n rmdir -- /var/ossec/var/start-script-lock || { echo PLAN_STALE; exit 1; }',
          'sudo -n systemctl start wazuh-agent.service || exit 1',
          'sleep 5; systemctl is-active --quiet wazuh-agent.service && echo PLAN_OK || { systemctl status --no-pager -n 20 wazuh-agent.service; exit 1; }'))
      OR (r.template ~ '^compose_recover(:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){3}$'
        AND r.template !~* '(n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)'
        AND lab_site_addr_ok(c.host) AND NOT (c.host = ANY(lab_site_list('ssh.protected_hosts'))))
      OR (r.template ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):[^\s:]{1,127}$'
        AND kuma_cve_name_ok(r.template)
        AND c.command LIKE '%PLAN_STALE%'
        AND c.command LIKE '%' || split_part(r.template, ':', 2) || '%'
        AND c.command LIKE '%' || E'\necho PLAN_CVE_MITIGATED'
        -- protected hosts allowed here: CVE templates still need the enrollment check below
        AND lab_site_addr_ok(c.host)))
    AND (jsonb_typeof(lab_site('ssh.native_repair_targets')->c.host) = 'array'
         AND (lab_site('ssh.native_repair_targets')->c.host) ? r.template
      OR r.template ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):'
         AND jsonb_typeof(coalesce(lab_site('ssh.cve_mitigation_hosts'), '{}'::jsonb)->c.host) = 'array'
         AND (coalesce(lab_site('ssh.cve_mitigation_hosts'), '{}'::jsonb)->c.host) ? split_part(r.template, ':', 1)),
    false);
$$;

CREATE OR REPLACE FUNCTION lab_recurring_option(execution bigint)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('check_id', h.id, 'check_hash', h.hash, 'host', c.host, 'template', r.template,
    'command_id', c.id, 'enabled', coalesce(saved.enabled AND saved.source_command = c.id AND saved.host = c.host
      AND saved.template = r.template AND saved.check_hash = h.hash, false))
  FROM lab_dispatch d
  JOIN lab_health_incident i ON d.source_slug = 'health' AND i.id::text = d.ref
  JOIN lab_health_check h ON h.id = i.check_id AND h.entity = i.entity AND h.enabled
  JOIN kuma_command c ON c.exec_id = execution AND c.id::text = d.report->>'repair_request'
  JOIN kuma_repair_native r ON r.command_id = c.id
  LEFT JOIN lab_recurring_repair saved ON saved.check_id = h.id
  WHERE d.exec_id = execution AND d.status = 'done' AND d.report->>'fix_status' = 'fixed'
    AND d.report->'verification'->>'status' = 'up' AND c.status = 'verified' AND r.finished_at IS NOT NULL
    AND CASE WHEN d.report->'verification' ? 'check_hash' THEN d.report->'verification'->>'check_hash' = h.hash
      ELSE h.updated_at <= r.finished_at END
    AND r.template ~ '^(container_start|container_restart|unit_start):'
    AND lab_health_host(h.entity) = 'server:' || c.host
    AND NOT coalesce(lab_site('ssh.recurring_repairs') ? h.id, false)
    AND kuma_repair_native_valid(c, r)
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lab_recurring_set(execution bigint, a jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE option jsonb; enabled boolean := a->'enabled' = 'true'::jsonb;
BEGIN
  IF (enabled AND execution IS NULL) OR nullif(a->>'by', '') IS NULL
    OR jsonb_typeof(a->'enabled') IS DISTINCT FROM 'boolean' THEN
    RETURN '{"ok":false,"error":"A signed-in admin must select a repair rule"}';
  END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  option := lab_recurring_option(execution);
  IF enabled AND option IS NOT NULL AND a->>'command_id' = option->>'command_id'
      AND a->>'check_hash' = option->>'check_hash' THEN
    INSERT INTO lab_recurring_repair (check_id, check_hash, host, template, source_command, enabled, changed_by)
    VALUES (option->>'check_id', option->>'check_hash', option->>'host', option->>'template',
      (option->>'command_id')::int, true, lab_left(a->>'by', 120))
    ON CONFLICT (check_id) DO UPDATE SET check_hash = EXCLUDED.check_hash, host = EXCLUDED.host,
      template = EXCLUDED.template, source_command = EXCLUDED.source_command, enabled = true,
      changed_by = EXCLUDED.changed_by, changed_at = now();
  ELSIF NOT enabled THEN
    UPDATE lab_recurring_repair r SET enabled = false, changed_by = lab_left(a->>'by', 120), changed_at = now()
    WHERE r.source_command::text = a->>'command_id' AND r.check_id = a->>'check_id' AND r.enabled
      AND (execution IS NULL OR EXISTS (SELECT FROM kuma_command c WHERE c.id = r.source_command AND c.exec_id = execution));
    IF NOT FOUND THEN RETURN '{"ok":false,"error":"This run is no longer the source of the enabled rule"}'; END IF;
  ELSE
    RETURN '{"ok":false,"error":"This fix is unavailable or the health check changed"}';
  END IF;
  RETURN jsonb_build_object('ok', true, 'enabled', enabled);
END $$;

CREATE OR REPLACE FUNCTION lab_recurring_rules() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('ok', true, 'rules', coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.check_id), '[]'))
  FROM (
    SELECT saved.check_id, saved.host, saved.template, saved.source_command AS command_id, false AS site_managed,
      saved.enabled, coalesce(h.enabled AND h.hash = saved.check_hash, false) AS current_check,
      saved.changed_by, saved.changed_at
    FROM lab_recurring_repair saved LEFT JOIN lab_health_check h ON h.id = saved.check_id
    WHERE saved.enabled
    UNION ALL
    SELECT cfg.key, cfg.value->>'host', cfg.value->>'template', NULL, true, true,
      coalesce(h.enabled AND h.hash = cfg.value->>'check_hash', false), NULL, NULL
    FROM jsonb_each(CASE WHEN jsonb_typeof(lab_site('ssh.recurring_repairs')) = 'object'
      THEN lab_site('ssh.recurring_repairs') ELSE '{}' END) cfg
    LEFT JOIN lab_health_check h ON h.id = cfg.key
    WHERE NOT EXISTS (SELECT FROM lab_recurring_repair saved WHERE saved.check_id = cfg.key)
  ) r;
$$;

-- Only fresh failures of the enrolled check qualify. Read this again just before the gate claims SSH.
CREATE OR REPLACE FUNCTION lab_recurring_candidate(job int)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT rule || jsonb_build_object('incident_id', i.id, 'check_hash', h.hash)
  FROM lab_dispatch d
  JOIN lab_health_incident root ON d.source_slug = 'health' AND root.id::text = d.ref
  JOIN lab_health_incident i ON i.id = root.id OR (root.kind = 'storm' AND i.suppressed_by = root.id)
  JOIN lab_health_check h ON h.id = i.check_id AND h.entity = i.entity AND h.enabled
  JOIN lab_health_state s ON s.check_id = h.id
  CROSS JOIN LATERAL (SELECT lab_recurring_rule(h.id, h.hash) AS rule) configured
  WHERE d.id = job AND d.status = 'queued' AND d.instructions LIKE 'Auto:%' AND rule IS NOT NULL
    AND root.resolved_at IS NULL AND root.suppressed_by IS NULL
    AND (root.snoozed_until IS NULL OR root.snoozed_until <= now())
    AND (root.recovery_until IS NULL OR root.recovery_until <= now())
    AND i.resolved_at IS NULL
    AND (i.snoozed_until IS NULL OR i.snoozed_until <= now())
    AND (i.recovery_until IS NULL OR i.recovery_until <= now())
    AND s.status = 'down' AND s.fails >= h.fails_to_alert
    AND coalesce(s.observed_at, s.checked_at) > now() - make_interval(secs => 3 * h.interval_s)
    AND NOT lab_health_muted(h.id) AND NOT lab_cmdb_is_parked(h.entity)
    AND NOT lab_cmdb_is_parked('server:' || (rule->>'host'))
    AND NOT EXISTS (SELECT FROM lab_health_suspended suspended WHERE suspended.entity = h.entity)
    AND NOT EXISTS (SELECT FROM lab_cmdb_health_ignore mute WHERE mute.entity = h.entity AND (mute.until IS NULL OR mute.until > now()))
    AND NOT lab_maintenance_active() AND NOT lab_health_monitoring_paused()
    AND (SELECT value FROM kuma_agent_settings WHERE key = 'approval_mode') = 'ask'
    AND lab_dispatch_runtime() = 'native'
    AND lab_health_host(h.entity) = 'server:' || (rule->>'host')
    AND lab_site_addr_ok(rule->>'host') AND NOT (rule->>'host' = ANY(lab_site_list('ssh.protected_hosts')))
    AND coalesce((lab_site('ssh.native_repair_targets')->(rule->>'host')) ? (rule->>'template'), false)
    AND rule->>'template' ~ '^(container_start|container_restart|unit_start|compose_recover):'
  ORDER BY (h.spec->'critical' = 'true'::jsonb) DESC NULLS LAST, i.id LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION lab_recurring_waiting(job int) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT FROM lab_recurring_attempt a WHERE a.dispatch_id = job AND (
    (a.finished_at IS NULL AND a.started_at > now() - interval '5 minutes')
    OR (a.status = 'verified' AND a.finished_at > now() - interval '4 minutes' AND NOT EXISTS (
      SELECT FROM lab_health_incident i JOIN lab_health_state s ON s.check_id = i.check_id
      WHERE i.id = a.incident_id AND s.status = 'up' AND coalesce(s.observed_at, s.checked_at) >= a.finished_at))));
$$;

CREATE OR REPLACE FUNCTION lab_recurring_offer(job int, capability_hash text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE candidate jsonb;
BEGIN
  IF capability_hash IS NULL OR capability_hash !~ '^[a-f0-9]{64}$' THEN RETURN NULL; END IF;
  candidate := lab_recurring_candidate(job);
  IF candidate IS NULL THEN RETURN NULL; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
  IF EXISTS (SELECT FROM lab_recurring_attempt WHERE incident_id = (candidate->>'incident_id')::bigint
    OR (host = candidate->>'host' AND template = candidate->>'template' AND started_at > now() - interval '6 hours'))
    OR (SELECT count(*) FROM kuma_command
        WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') >= 6 THEN
    RETURN NULL;
  END IF;
  INSERT INTO lab_recurring_attempt (incident_id, dispatch_id, check_hash, host, template, claim_hash)
  VALUES ((candidate->>'incident_id')::bigint, job, candidate->>'check_hash', candidate->>'host',
    candidate->>'template', capability_hash);
  RETURN candidate || jsonb_build_object('kind', 'recurring_repair', 'dispatch_id', job);
END $$;

CREATE OR REPLACE FUNCTION lab_recurring_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE attempt lab_recurring_attempt; candidate jsonb; c kuma_command; r kuma_repair_native; cid int;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
  SELECT * INTO attempt FROM lab_recurring_attempt WHERE dispatch_id::text = a->>'dispatch_id' FOR UPDATE;
  IF NOT FOUND OR attempt.claim_hash IS DISTINCT FROM a->>'claim_hash'
    OR attempt.status <> 'preparing' OR attempt.started_at <= now() - interval '5 minutes' THEN
    RETURN '{"ok":false,"error":"Recurring repair reservation expired"}';
  END IF;
  IF a->>'action' = 'native_recurring_skip' THEN
    UPDATE lab_recurring_attempt SET status = 'skipped', finished_at = now() WHERE dispatch_id = attempt.dispatch_id;
    RETURN '{"ok":true}';
  END IF;
  candidate := lab_recurring_candidate(attempt.dispatch_id);
  IF candidate IS NULL OR candidate->>'incident_id' <> attempt.incident_id::text
    OR candidate->>'check_hash' <> attempt.check_hash OR candidate->>'host' <> attempt.host
    OR candidate->>'template' <> attempt.template THEN
    RETURN '{"ok":false,"error":"The enrolled check or repair changed"}';
  END IF;
  c.host := attempt.host; c.service := attempt.template; c.command := a->>'command';
  r.template := attempt.template; r.fingerprint := a->>'preview_sha256';
  IF NOT kuma_repair_native_valid(c, r) THEN RETURN '{"ok":false,"error":"Repair is outside policy"}'; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
  PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
  IF EXISTS (SELECT FROM kuma_command n WHERE n.host = c.host AND n.class = 'repair_native'
    AND (n.status = 'running' OR (n.status = 'approved' AND n.decided_at > now() - interval '90 seconds')))
    OR (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') >= 6 THEN
    RETURN '{"ok":false,"error":"Another repair or the automatic repair limit takes precedence"}';
  END IF;
  INSERT INTO kuma_command (agent, service, host, command, class, reason, status, decided_at, note)
  VALUES ('repair-native', c.service, c.host, c.command, 'repair_native', 'Recurring health repair for INC-H-' || attempt.incident_id,
    'approved', now(), 'auto: recurring repair') RETURNING id INTO cid;
  INSERT INTO kuma_repair_native(command_id, template, restart_id, fingerprint, claim_hash, approved_by)
  VALUES (cid, r.template, coalesce(a->>'restart_id', ''), r.fingerprint, attempt.claim_hash, 'Recurring repair rule');
  UPDATE lab_recurring_attempt SET command_id = cid, status = 'approved' WHERE dispatch_id = attempt.dispatch_id;
  RETURN jsonb_build_object('ok', true, 'id', cid, 'host', c.host, 'template', r.template,
    'restart_id', coalesce(a->>'restart_id', ''), 'preview_sha256', r.fingerprint);
END $$;

CREATE OR REPLACE FUNCTION kuma_repair_native_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; cid int; gate jsonb; c kuma_command; r kuma_repair_native;
  is_expired boolean; outcome text; approval_mode text; attempt lab_recurring_attempt; candidate jsonb;
  rejection_note text; changed int;
BEGIN
  IF op = 'native_repair_submit' THEN
    c.host := a->>'host'; c.service := a->>'template'; c.command := a->>'command';
    r.template := a->>'template'; r.fingerprint := a->>'preview_sha256';
    IF NOT kuma_repair_native_valid(c, r) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is outside policy');
    END IF;
    -- one open plan per host and template: a sweep or agent re-proposing it would only add a second approval
    PERFORM pg_advisory_xact_lock(hashtext('repair-native-submit:' || c.host || ':' || r.template));
    SELECT o.id INTO cid FROM kuma_command o JOIN kuma_repair_native n ON n.command_id = o.id
     WHERE o.class = 'repair_native' AND o.host = c.host AND n.template = r.template
       AND o.status IN ('pending', 'approved', 'running')
       AND (o.status <> 'pending' OR o.requested_at + make_interval(mins => coalesce(
            (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) > now())
     ORDER BY o.id DESC LIMIT 1;
    IF FOUND THEN
      RETURN jsonb_build_object('ok', false, 'duplicate', true, 'id', cid,
        'error', format('Repair %s for this host and template is already waiting', cid));
    END IF;
    gate := kuma_gate(jsonb_build_object('agent', 'repair-native', 'class', 'repair_native', 'manual_only', true,
      'host', c.host, 'command', c.command, 'service', r.template, 'reason', a->>'reason', 'exec', a->>'exec'));
    IF gate->>'status' <> 'pending' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Repair approvals are disabled');
    END IF;
    INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint)
      VALUES ((gate->>'id')::int, r.template, coalesce(a->>'restart_id', ''), r.fingerprint);
    RETURN gate || jsonb_build_object('ok', true, 'native_repair', true);
  END IF;

  IF coalesce(a->>'id', '') !~ '^[1-9][0-9]{0,8}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid repair ID');
  END IF;
  cid := (a->>'id')::int;
  -- Match the lock order of Wazuh workers before locking the repair row.
  IF op IN ('native_repair_reject','native_repair_revalidate') THEN
    PERFORM pg_advisory_xact_lock(hashtext('wazuh-alert-agent'));
  END IF;
  SELECT * INTO c FROM kuma_command WHERE id = cid AND class = 'repair_native' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'handled', false, 'error', 'No native repair request');
  END IF;
  SELECT * INTO r FROM kuma_repair_native WHERE command_id = cid;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native repair record missing'); END IF;

  IF op = 'native_repair_status' THEN
    outcome := CASE WHEN c.status = 'pending' AND c.requested_at + make_interval(mins => coalesce(
      (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) <= now() THEN 'expired'
      WHEN c.status = 'approved' AND c.decided_at <= now() - interval '90 seconds' THEN 'expired'
      WHEN c.status = 'running' AND c.claimed_at <= now() - interval '5 minutes' THEN 'indeterminate'
      ELSE c.status END;
    RETURN jsonb_build_object('ok', true, 'status', outcome, 'id', cid, 'host', c.host, 'template', r.template);
  END IF;

  IF op = 'native_repair_revalidate' THEN
    IF c.status <> 'pending' OR c.claimed_at IS NOT NULL OR r.claim_hash IS NOT NULL
       OR c.requested_at + make_interval(mins => coalesce(
          (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) > now() THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Only an expired, unclaimed repair can be revalidated');
    END IF;
    IF nullif(a->>'by', '') IS NULL OR NOT kuma_repair_native_valid(c, r)
       OR (SELECT value FROM kuma_agent_settings WHERE key = 'approval_mode') IS DISTINCT FROM 'ask' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The repair is outside current approval policy');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
    IF EXISTS (SELECT FROM kuma_command n
        WHERE n.id > cid AND n.host = c.host AND n.class = 'repair_native' AND n.service = c.service
          AND n.status NOT IN ('canceled','denied','expired')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A newer repair exists for this target and template');
    END IF;
    IF EXISTS (SELECT FROM lab_dispatch d WHERE d.exec_id = c.exec_id AND d.status <> 'running') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The Dispatcher run ended. Re-investigate for a new plan.');
    END IF;
    IF r.template LIKE 'cve\_%' AND NOT EXISTS (
      SELECT FROM wazuh_alert_group g
      WHERE g.analysis->>'native_repair_request' = cid::text
        AND g.analysis#>>'{mitigation,template}' = r.template
        AND g.analysis->>'guarded_plan_ready' = 'true'
        AND g.analysis->>'patch_available' IS DISTINCT FROM 'true'
        AND g.status IN ('needs_action','remediating') AND g.mitigation_applied_at IS NULL
    ) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'No open finding still supports this mitigation. Re-investigate for a new plan.');
    END IF;
    UPDATE kuma_command SET requested_at = clock_timestamp(),
      note = lab_left(format('Approval window reopened by %s (previous request %s)', a->>'by', c.requested_at), 1000)
    WHERE id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'pending', 'id', cid);
  END IF;

  IF op = 'native_repair_authorize' THEN
    is_expired := c.requested_at + make_interval(mins => coalesce(
      (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) <= now();
    IF c.status <> 'pending' OR is_expired THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is no longer pending');
    END IF;
    SELECT value INTO approval_mode FROM kuma_agent_settings WHERE key = 'approval_mode';
    IF approval_mode IS DISTINCT FROM 'ask' OR NOT kuma_repair_native_valid(c, r)
       OR coalesce(a->>'claim_hash', '') !~ '^[0-9a-f]{64}$' OR nullif(a->>'by', '') IS NULL THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is outside policy');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
    IF EXISTS (SELECT 1 FROM kuma_command n WHERE n.id <> cid AND n.host = c.host AND n.class = 'repair_native'
      AND (n.status = 'running' OR (n.status = 'approved' AND n.decided_at > now() - interval '90 seconds'))) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A native repair is already in progress on this host');
    END IF;
    UPDATE kuma_command SET status = 'approved', decided_at = now(), note = 'Manual native repair approval' WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = a->>'claim_hash', approved_by = lab_left(a->>'by', 120) WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'id', cid, 'native_repair', true, 'status', 'approved',
      'host', c.host, 'template', r.template, 'restart_id', r.restart_id, 'preview_sha256', r.fingerprint);
  END IF;

  IF op IN ('native_repair_cancel','native_repair_reject') THEN
    IF c.status NOT IN ('pending', 'approved') AND NOT (op = 'native_repair_reject' AND c.status = 'canceled') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair can no longer be canceled');
    END IF;
    rejection_note := nullif(btrim(lab_left(a->>'note', 900)), '');
    IF c.status <> 'canceled' THEN
      UPDATE kuma_command SET status = 'canceled', decided_at = now(),
        note = CASE WHEN op = 'native_repair_reject' THEN
          'Rejected by operator' || coalesce(': ' || rejection_note, '')
          ELSE 'Native repair canceled before claim' END
      WHERE id = cid;
      UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    END IF;
    IF op = 'native_repair_reject' THEN
      WITH updated AS (
        UPDATE wazuh_alert_group g SET status = 'needs_action',
          -- Keep the underlying assessment and any already applied control. Only remove the rejected plan.
          analysis = g.analysis - (ARRAY['native_repair_request','guarded_plan_ready','plan_decided','cve_change']
                     || CASE WHEN g.analysis->>'cve_change' = 'mitigate' THEN ARRAY['mitigation'] ELSE ARRAY[]::text[] END),
          snoozed_until = CASE WHEN g.mitigation_applied_at IS NOT NULL
                               THEN coalesce(g.snoozed_until, now() + interval '7 days') ELSE g.snoozed_until END
        WHERE g.analysis->>'native_repair_request' = cid::text
          AND g.status IN ('needs_action','remediating')
        RETURNING g.id, g.exec_id
      )
      INSERT INTO wazuh_group_activity (group_id,kind,actor,text,exec_id,data)
      SELECT id,'status','human',
             format('Repair #%s rejected by operator',cid) || coalesce(': ' || rejection_note, ''),
             exec_id,jsonb_build_object('repair_id',cid,'template',r.template,'status','canceled')
      FROM updated;
      GET DIAGNOSTICS changed = ROW_COUNT;
      RETURN jsonb_build_object('ok', true, 'status', 'canceled', 'changed', changed);
    END IF;
    RETURN jsonb_build_object('ok', true, 'status', 'canceled');
  END IF;

  IF op = 'native_repair_close' THEN
    IF c.status <> 'running' OR c.claimed_at IS NULL OR c.claimed_at > now() - interval '5 minutes'
       OR length(btrim(coalesce(a->>'note', ''))) < 20 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Review the workload and record what you observed after the repair deadline');
    END IF;
    UPDATE kuma_command SET status = 'indeterminate', note = lab_left(a->>'note', 1000) WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'indeterminate');
  END IF;

  IF r.claim_hash IS NULL OR r.claim_hash IS DISTINCT FROM a->>'claim_hash' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid native repair claim');
  END IF;
  IF op = 'native_repair_claim' THEN
    SELECT value INTO approval_mode FROM kuma_agent_settings WHERE key = 'approval_mode';
    IF c.status <> 'approved' OR c.claimed_at IS NOT NULL OR c.decided_at <= now() - interval '90 seconds'
       OR approval_mode IS DISTINCT FROM 'ask' OR c.host IS DISTINCT FROM a->>'host'
       OR r.fingerprint IS DISTINCT FROM a->>'preview_sha256' OR NOT kuma_repair_native_valid(c, r) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Native repair claim is not current');
    END IF;
    SELECT * INTO attempt FROM lab_recurring_attempt WHERE command_id = cid;
    IF FOUND THEN
      candidate := lab_recurring_candidate(attempt.dispatch_id);
      IF candidate IS NULL OR candidate->>'incident_id' <> attempt.incident_id::text
        OR candidate->>'check_hash' <> attempt.check_hash OR candidate->>'host' <> c.host
        OR candidate->>'template' <> r.template OR attempt.started_at <= now() - interval '5 minutes' THEN
        RETURN '{"ok":false,"error":"Recurring repair trigger is no longer current"}';
      END IF;
      UPDATE lab_dispatch SET context = coalesce(context, '{}') ||
        jsonb_build_object('recurring_repair', cid, 'recurring_incident', attempt.incident_id::text)
      WHERE id = attempt.dispatch_id AND status = 'queued';
      IF NOT FOUND THEN RETURN '{"ok":false,"error":"Recurring investigation is no longer queued"}'; END IF;
    END IF;
    UPDATE kuma_command SET status = 'running', claimed_at = now() WHERE id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'running');
  ELSIF op = 'native_repair_finish' THEN
    outcome := a->>'status';
    IF outcome IS NULL OR outcome NOT IN ('verified', 'stale', 'failed', 'indeterminate')
      OR NOT (c.status = 'running' OR (c.status = 'approved' AND outcome = 'failed')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Native repair outcome is no longer writable');
    END IF;
    UPDATE kuma_command SET status = outcome, note = CASE WHEN note LIKE 'auto:%' THEN 'auto: recurring repair ' ELSE 'Native repair ' END || outcome WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    UPDATE lab_recurring_attempt SET status = outcome, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', outcome);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native repair action');
END $$;
