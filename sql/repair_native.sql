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

-- Read-only checks a CVE repair received after it ended without an answer (kuma_native_repair_settle,
-- native_repair_verify_claim): at most three, the first two minutes after the run ended, the next ten minutes
-- after the previous check (settle_at is when the last one was claimed).
ALTER TABLE kuma_repair_native ADD COLUMN IF NOT EXISTS settle_checks int NOT NULL DEFAULT 0;
ALTER TABLE kuma_repair_native ADD COLUMN IF NOT EXISTS settle_at timestamptz;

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

-- Which repairs may run on a host. ssh.native_repair_targets lists exact templates per host; an entry "<kind>:*"
-- (container_start, container_restart, unit_start, unit_restart) enrolls every template of that kind on that host.
-- ssh.native_repair_default = {hosts, kinds, exclude} enrolls kinds on many hosts; exclude holds workload names (* is a
-- wildcard). An agent host an admin set under Settings > Protected hosts is enrolled too. CVE mitigations are enrolled by kind through ssh.cve_mitigation_hosts.
-- A repair draft ('draft:<hash>', a script written for one case) needs its host in ssh.repair_draft_hosts instead.
-- Python twin of the kinds: KIND_ENROLLMENT in hub/repair_templates.py.
CREATE OR REPLACE FUNCTION lab_repair_workload_kind(kind text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT kind IN ('container_start', 'container_restart', 'unit_start', 'unit_restart',
                  'apt_cache_clean', 'journal_vacuum', 'compose_up_service');
$$;

CREATE OR REPLACE FUNCTION lab_repair_enrolled(p_host text, p_template text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE
             WHEN jsonb_typeof(lab_site('ssh.native_repair_targets') -> p_host) = 'array'
             THEN lab_site('ssh.native_repair_targets') -> p_host ELSE '[]'::jsonb END) e(entry)
           WHERE e.entry = p_template
             OR (e.entry = split_part(p_template, ':', 1) || ':*'
                 AND lab_repair_workload_kind(split_part(p_template, ':', 1))))
     OR (lab_repair_workload_kind(split_part(p_template, ':', 1))
         AND substr(p_template, strpos(p_template, ':') + 1) <> ''
         AND (coalesce(lab_site('ssh.native_repair_default') -> 'hosts' ? p_host, false)
              -- an admin chose protected or not protected for this host in Settings: either way it takes repairs
              OR (p_host = ANY (lab_site_list('ssh.agent_hosts'))
                  AND EXISTS (SELECT 1 FROM lab_host_protection chosen WHERE chosen.host = p_host)))
         AND coalesce(lab_site('ssh.native_repair_default') -> 'kinds' ? split_part(p_template, ':', 1), false)
         AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE
               WHEN jsonb_typeof(lab_site('ssh.native_repair_default') -> 'exclude') = 'array'
               THEN lab_site('ssh.native_repair_default') -> 'exclude' ELSE '[]'::jsonb END) x(pattern)
             CROSS JOIN LATERAL (SELECT substr(p_template, strpos(p_template, ':') + 1) AS name) t
             CROSS JOIN LATERAL unnest(ARRAY[t.name] || string_to_array(t.name, ':')) part
             WHERE part LIKE replace(replace(replace(x.pattern, '\', '\\'), '_', '\_'), '*', '%')
                OR regexp_replace(part, '\.service$', '') LIKE replace(replace(replace(x.pattern, '\', '\\'), '_', '\_'), '*', '%')))
     OR (p_template ~ '^draft:[0-9a-f]{12}$' AND p_host = ANY (lab_site_list('ssh.repair_draft_hosts'))
         AND lab_site('ssh.root_hosts') ->> p_host IS NULL)
     OR (p_template ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):'
         AND position('*' in p_template) = 0
         AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(CASE
             WHEN jsonb_typeof(coalesce(lab_site('ssh.cve_mitigation_hosts'), '{}'::jsonb) -> p_host) = 'array'
             THEN lab_site('ssh.cve_mitigation_hosts') -> p_host ELSE '[]'::jsonb END) k(kind)
           WHERE k.kind = split_part(p_template, ':', 1)));
$$;

-- Agent settings > Protected hosts. "repairs": none (agents only report), steps (root login: written steps),
-- approval (a plan waits for the operator) or automatic (runs under the Repair approvals switches).
CREATE OR REPLACE FUNCTION lab_host_protection_list() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('ok', true, 'protected', to_jsonb(lab_protected_hosts()),
    'chosen', coalesce((SELECT jsonb_agg(host ORDER BY host) FROM lab_host_protection), '[]'),
    'hosts', coalesce(jsonb_agg(jsonb_build_object('host', h.host, 'name', nullif(e.details->>'name', ''),
      'protected', h.host = ANY (lab_protected_hosts()), 'why', root.why,
      'repairs', CASE WHEN root.why IS NOT NULL THEN 'steps'
                      WHEN NOT lab_repair_enrolled(h.host, 'container_start:any') AND NOT lab_repair_enrolled(h.host, 'unit_start:any.service') THEN 'none'
                      WHEN h.host = ANY (lab_protected_hosts()) THEN 'approval' ELSE 'automatic' END,
      'changed_by', p.changed_by, 'changed_at', p.changed_at) ORDER BY h.host::inet), '[]'))
  FROM (SELECT unnest(lab_site_list('ssh.agent_hosts')) UNION SELECT unnest(lab_protected_hosts())
        UNION SELECT jsonb_object_keys(CASE WHEN jsonb_typeof(lab_site('ssh.root_hosts')) = 'object'
                                            THEN lab_site('ssh.root_hosts') ELSE '{}' END)) h(host)
  LEFT JOIN lab_cmdb_entity e ON e.entity = 'server:' || h.host
  LEFT JOIN lab_host_protection p ON p.host = h.host
  LEFT JOIN LATERAL (SELECT lab_site('ssh.root_hosts') ->> h.host AS why) root ON true
  WHERE lab_site_addr_ok(h.host);
$$;

CREATE OR REPLACE FUNCTION lab_host_protection_set(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE target text := a->>'host';
BEGIN
  IF nullif(a->>'by', '') IS NULL OR jsonb_typeof(a->'protected') IS DISTINCT FROM 'boolean' THEN
    RETURN '{"ok":false,"error":"A signed-in admin must choose protected or not protected"}';
  END IF;
  IF NOT EXISTS (SELECT FROM jsonb_array_elements(lab_host_protection_list()->'hosts') h WHERE h->>'host' = target) THEN
    RETURN '{"ok":false,"error":"This host is not one the agents sign in to"}';
  END IF;
  INSERT INTO lab_host_protection (host, protected, changed_by) VALUES (target, (a->>'protected')::boolean, lab_left(a->>'by', 120))
    ON CONFLICT (host) DO UPDATE SET protected = EXCLUDED.protected, changed_by = EXCLUDED.changed_by, changed_at = now();
  RETURN lab_host_protection_list();
END $$;

-- Settings > Repair approvals on the native path. An enrolled standard start or restart on an unprotected host
-- runs without asking when its switch is on: Automatic service restarts (container_restart, unit_restart), Start
-- exited Docker containers (container_start) and Start failed systemd services (unit_start for a failed unit;
-- starting an inactive unit always waits). Returns the policy name, or NULL when the repair waits for the operator.
-- Limits are applied where the repair is submitted (kuma_repair_native_action), not here: the claim re-reads this
-- to notice a switch or an enrollment the operator removed in between.
CREATE OR REPLACE FUNCTION kuma_native_auto_policy(p_host text, p_template text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE kind text := split_part(p_template, ':', 1); setting text; switched_on boolean;
BEGIN
  IF p_host IS NULL OR p_template IS NULL
     OR p_host = ANY (lab_protected_hosts())
     OR NOT lab_repair_enrolled(p_host, p_template)
     OR lab_cmdb_is_parked('server:' || p_host)
     OR (SELECT value FROM kuma_agent_settings WHERE key = 'approval_mode') IS DISTINCT FROM 'ask' THEN RETURN NULL; END IF;
  setting := CASE WHEN kind IN ('container_restart', 'unit_restart') THEN 'auto_restart'
                  WHEN kind = 'container_start' THEN 'auto_container_start'
                  WHEN kind = 'unit_start' THEN 'auto_unit_start'
                  WHEN kind = 'apt_cache_clean' THEN 'auto_apt_clean' END;   -- every other kind, and a draft, waits
  IF setting IS NULL THEN RETURN NULL; END IF;
  SELECT value = 'true' INTO switched_on FROM kuma_agent_settings WHERE key = setting;
  IF NOT switched_on THEN RETURN NULL; END IF;
  RETURN kind;
END $$;

-- The fixed script of a housekeeping template (Python twin: _housekeeping_plan in hub/repair_templates.py), or NULL.
CREATE OR REPLACE FUNCTION lab_housekeeping_command(p_template text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE stale text := ' || { echo PLAN_STALE; exit 1; }'; project text; service text; size text; label text;
BEGIN
  IF p_template = 'apt_cache_clean:archives' THEN
    size := 'du -sk /var/cache/apt/archives 2>/dev/null | cut -f1';
    RETURN concat_ws(E'\n', 'before=$(' || size || ')', '[ "${before:-0}" -ge 51200 ]' || stale,
      'sudo -n apt-get clean || exit 1', 'after=$(' || size || ')',
      '[ "${after:-0}" -lt "$before" ] && echo PLAN_OK || exit 1');
  ELSIF p_template ~ '^journal_vacuum:(200M|500M|1G)$' THEN
    size := 'du -sk /var/log/journal 2>/dev/null | cut -f1';
    RETURN concat_ws(E'\n', 'before=$(' || size || ')',
      '[ "${before:-0}" -gt ' || CASE split_part(p_template, ':', 2) WHEN '200M' THEN '204800' WHEN '500M' THEN '512000' ELSE '1048576' END || ' ]' || stale,
      'sudo -n journalctl --rotate --vacuum-size=' || split_part(p_template, ':', 2) || ' || exit 1', 'after=$(' || size || ')',
      '[ "${after:-0}" -lt "$before" ] && echo PLAN_OK || exit 1');
  ELSIF p_template ~ '^compose_up_service:[a-z0-9][a-z0-9_-]{0,62}:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$' THEN
    project := split_part(p_template, ':', 2); service := split_part(p_template, ':', 3);
    IF lab_repair_name_protected(project) OR lab_repair_name_protected(service) THEN RETURN NULL; END IF;
    label := $cmd$=$(sudo -n docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.project.%s"}}' "$p")$cmd$;
    RETURN concat_ws(E'\n',
      'p=$(sudo -n docker ps -aq --filter label=com.docker.compose.project=' || project || ' | head -n 1)' || stale,
      '[ -n "$p" ]' || stale,
      'd' || replace(label, '%s', 'working_dir') || stale,
      'f' || replace(label, '%s', 'config_files') || stale,
      '[ -n "$f" ] && cd "$d"' || stale,
      'dc() { sudo -n env COMPOSE_PATH_SEPARATOR=, COMPOSE_FILE="$f" docker compose --project-directory "$d" -p ' || project || ' "$@"; }',
      'dc config --services | grep -qxF -- ' || service || stale,
      '[ -z "$(dc ps -q --status running ' || service || ')" ]' || stale,
      'dc up -d --no-deps --no-build --pull never ' || service || ' || exit 1',
      'i=0; while [ $i -lt 12 ]; do sleep 5; [ -n "$(dc ps -q --status running ' || service || ')" ] && { echo PLAN_OK; exit 0; }; i=$((i+1)); done',
      'exit 1');
  END IF;
  RETURN NULL;
END $$;

-- Valid means the operator may approve it. A protected host is valid here and never automatic (kuma_native_auto_policy).
CREATE OR REPLACE FUNCTION kuma_repair_native_valid(c kuma_command, r kuma_repair_native) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT coalesce(c.service = r.template
    AND r.fingerprint = encode(sha256(convert_to(c.host || E'\n' || r.template || E'\n' || c.command, 'UTF8')), 'hex')
    AND (coalesce(kuma_start_plan_kind(c.host, c.command), kuma_restart_plan_kind(c.host, c.command)) IS NOT NULL
      OR (lab_site_addr_ok(c.host) AND c.command = lab_housekeeping_command(r.template))
      -- a draft is bound to its text by the template name and the fingerprint; the hub and the gate check the text itself
      OR (r.template = 'draft:' || left(encode(sha256(convert_to(c.command, 'UTF8')), 'hex'), 12)
        AND lab_site_addr_ok(c.host) AND length(c.command) <= 9000
        AND c.command LIKE '%echo PLAN_STALE; exit 1;%' AND c.command LIKE '%echo PLAN_UNDONE || echo PLAN_UNDO_FAILED%')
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
        AND NOT lab_repair_name_protected(split_part(r.template, ':', 2))
        AND NOT lab_repair_name_protected(split_part(r.template, ':', 3))
        AND NOT lab_repair_name_protected(split_part(r.template, ':', 4))
        AND lab_site_addr_ok(c.host))
      OR (r.template ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):[^\s:]{1,127}$'
        AND kuma_cve_name_ok(r.template)
        AND c.command LIKE '%PLAN_STALE%'
        AND c.command LIKE '%' || split_part(r.template, ':', 2) || '%'
        AND c.command LIKE '%' || E'\necho PLAN_CVE_MITIGATED'
        -- protected hosts allowed here: CVE templates still need the enrollment check below
        AND lab_site_addr_ok(c.host)))
    AND lab_repair_enrolled(c.host, r.template),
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
    AND NOT (c.host = ANY (lab_protected_hosts()))   -- a rule repeats without approval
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
    AND lab_site_addr_ok(rule->>'host') AND NOT (rule->>'host' = ANY(lab_protected_hosts()))
    AND lab_repair_enrolled(rule->>'host', rule->>'template')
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
DECLARE op text := a->>'action'; cid int; gate jsonb; c kuma_command; r kuma_repair_native; auto text;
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
    -- Automatic repair policy (Settings > Repair approvals). The hub sends a claim hash only for a repair the Dispatcher
    -- or the Wazuh agent proposed, so Assistant and Matrix proposals always wait. One automatic attempt per agent run,
    -- one per host and template every 6 hours and six automatic repairs per hour, like every other automatic path.
    -- A container that was started automatically within the last day and is down again waits too: it needs a look.
    -- A limit that stops it changes nothing: the repair then waits for the operator like any other proposal.
    auto := CASE WHEN a->>'auto_claim_hash' ~ '^[0-9a-f]{64}$' THEN kuma_native_auto_policy(c.host, r.template) END;
    IF auto IS NOT NULL THEN
      PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
      PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
      IF NOT EXISTS (SELECT 1 FROM kuma_command x WHERE x.note LIKE 'auto:%' AND (
                       (x.host = c.host AND x.service = r.template AND x.requested_at > now() -
                          CASE auto WHEN 'container_start' THEN interval '24 hours' ELSE interval '6 hours' END)
                       OR x.exec_id IS NOT DISTINCT FROM CASE WHEN a->>'exec' ~ '^[0-9]{1,18}$' THEN (a->>'exec')::bigint END))
         AND (SELECT count(*) FROM kuma_command WHERE note LIKE 'auto:%' AND requested_at > now() - interval '1 hour') < 6 THEN
        INSERT INTO kuma_command (exec_id, agent, service, host, command, class, reason, status, decided_at, note)
        VALUES (CASE WHEN a->>'exec' ~ '^[0-9]{1,18}$' THEN (a->>'exec')::bigint END, 'repair-native', r.template, c.host,
                c.command, 'repair_native', a->>'reason', 'approved', now(), 'auto: ' || auto || ' (standard template)')
        RETURNING id INTO cid;
        INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint, claim_hash, approved_by)
        VALUES (cid, r.template, coalesce(a->>'restart_id', ''), r.fingerprint, a->>'auto_claim_hash', 'Automatic repair policy');
        RETURN jsonb_build_object('ok', true, 'id', cid, 'native_repair', true, 'auto', auto, 'status', 'approved',
          'host', c.host, 'template', r.template, 'restart_id', coalesce(a->>'restart_id', ''), 'preview_sha256', r.fingerprint);
      END IF;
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

  -- Read-only check of a CVE mitigation that ended without an answer (hub/server.py native_repair_settle_tick).
  -- The check is booked when it is claimed, so a second hub process leaves the row alone until the next one is due.
  -- "mitigated": the template's verify command reports the change in place, so the repair counts as verified and
  -- wazuh_native_claim closes the covered findings as mitigated. "absent" and "unknown" (the host could not be
  -- reached) leave it with the operator; the note says what the checks found.
  IF op = 'native_repair_verify_claim' THEN
    SELECT x.id, x.host, x.template INTO cid, c.host, r.template FROM (
      SELECT k.id, k.host, n.template
      FROM kuma_command k JOIN kuma_repair_native n ON n.command_id = k.id
      WHERE k.class = 'repair_native' AND k.status = 'indeterminate' AND n.claim_hash IS NULL
        AND n.template ~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):'
        AND kuma_cve_name_ok(n.template) AND lab_repair_enrolled(k.host, n.template)
        AND n.settle_checks < 3
        -- two minutes after the run ended, then ten minutes after the previous check: a run that ended days ago
        -- does not use all three checks in a row
        AND coalesce(n.settle_at + interval '10 minutes', n.finished_at + interval '2 minutes') <= clock_timestamp()
        AND lab_site_addr_ok(k.host)
      ORDER BY k.id LIMIT 1
      FOR UPDATE OF n SKIP LOCKED) x;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', true); END IF;
    UPDATE kuma_repair_native SET settle_checks = settle_checks + 1, settle_at = clock_timestamp() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'id', cid, 'host', c.host, 'template', r.template);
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
    RETURN jsonb_build_object('ok', true, 'status', outcome, 'id', cid, 'host', c.host, 'template', r.template)
      || CASE WHEN r.undo IS NULL THEN '{}' ELSE jsonb_build_object('undo', r.undo) END;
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
    -- a draft is approved one at a time by someone who has its script on screen: the client names the hash it showed
    IF r.template LIKE 'draft:%' AND a->>'reviewed' IS DISTINCT FROM r.fingerprint THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Open this plan and read its script to approve it. It cannot be approved together with others.');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
    IF EXISTS (SELECT 1 FROM kuma_command n WHERE n.id <> cid AND n.host = c.host AND n.class = 'repair_native'
      AND (n.status = 'running' OR (n.status = 'approved' AND n.decided_at > now() - interval '90 seconds'))) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A native repair is already in progress on this host');
    END IF;
    UPDATE kuma_command SET status = 'approved', decided_at = now(), note = CASE
        WHEN c.note LIKE 'auto: % (permission removed before execution)' THEN
          'auto: ' || split_part(c.note, ' ', 2) || ' approved by operator'
        ELSE 'Manual native repair approval' END WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = a->>'claim_hash', approved_by = lab_left(a->>'by', 120) WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'id', cid, 'native_repair', true, 'status', 'approved',
      'host', c.host, 'template', r.template, 'restart_id', r.restart_id, 'preview_sha256', r.fingerprint)
      || CASE WHEN r.template LIKE 'draft:%' THEN jsonb_build_object('command', c.command) ELSE '{}' END;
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

  -- The result of a claimed check (native_repair_verify_claim).
  IF op = 'native_repair_verify' THEN
    IF coalesce(a->>'id', '') !~ '^[1-9][0-9]{0,8}$' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Invalid repair ID');
    END IF;
    SELECT * INTO c FROM kuma_command WHERE id = (a->>'id')::int AND class = 'repair_native' FOR UPDATE;
    SELECT * INTO r FROM kuma_repair_native WHERE command_id = c.id;
    IF NOT FOUND OR c.status <> 'indeterminate' OR r.settle_checks < 1 OR r.claim_hash IS NOT NULL
       OR r.template !~ '^cve_(module_block|sysctl|pkg_remove|unit_mask|sshd_option|setuid_strip):'
       OR coalesce(a->>'result', '') NOT IN ('mitigated', 'absent', 'unknown') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'The repair result was already settled');
    END IF;
    UPDATE kuma_command SET
      status = CASE WHEN a->>'result' = 'mitigated' THEN 'verified' ELSE status END,
      note = CASE
        WHEN a->>'result' = 'mitigated' THEN
          'Native repair verified by a read-only check after the run ended without an answer'
        WHEN r.settle_checks >= 3 AND a->>'result' = 'unknown' THEN
          'Native repair indeterminate: ' || r.settle_checks || ' read-only checks could not reach the host'
        WHEN r.settle_checks >= 3 THEN
          'Native repair indeterminate: ' || r.settle_checks || ' read-only checks did not find the change in place'
        WHEN a->>'result' = 'unknown' THEN
          'Native repair indeterminate: check ' || r.settle_checks || ' of 3 could not reach the host; checking again'
        ELSE 'Native repair indeterminate: check ' || r.settle_checks || ' of 3 did not find the change in place; checking again' END
    WHERE id = c.id;
    RETURN jsonb_build_object('ok', true, 'id', c.id, 'status', CASE WHEN a->>'result' = 'mitigated' THEN 'verified' ELSE 'indeterminate' END,
      'checks', r.settle_checks);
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
    -- An automatic policy withdrawn before the gate claimed SSH goes back to the operator (kuma_poll does the same for
    -- approved plans): the switch is off, the enrollment or the protection changed, or the host was parked.
    IF c.note LIKE 'auto: % (standard template)' THEN
      auto := split_part(c.note, ' ', 2);
      IF auto IS DISTINCT FROM kuma_native_auto_policy(c.host, r.template) THEN
        -- the note keeps its "auto:" marker: this attempt still counts against the automatic repair limits
        UPDATE kuma_command SET status = 'pending', decided_at = NULL,
          note = 'auto: ' || auto || ' (permission removed before execution)' WHERE id = cid;
        UPDATE kuma_repair_native SET claim_hash = NULL, approved_by = NULL WHERE command_id = cid;
        RETURN jsonb_build_object('ok', false, 'error', 'Automatic repair permission removed before execution');
      END IF;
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
    UPDATE kuma_command SET status = outcome, note = coalesce(nullif(a->>'note', ''), CASE
        -- an automatic repair keeps its "auto:" marker: the rate limits and Handled automatically read it
        WHEN note LIKE 'auto: % (standard template)' THEN
          replace(note, ' (standard template)', ' ' || outcome || ' (standard template)')
        ELSE CASE WHEN note LIKE 'auto:%' THEN note || ' ' ELSE 'Native repair ' END || outcome
          || CASE WHEN outcome = 'failed' THEN kuma_undo_words(a->>'undo') ELSE '' END END)
    WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now(),
      undo = CASE WHEN outcome = 'failed' AND a->>'undo' IN ('undone', 'failed', 'unknown') THEN a->>'undo' END WHERE command_id = cid;
    UPDATE lab_recurring_attempt SET status = outcome, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', outcome);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native repair action');
END $$;

-- Repairs the hub no longer reports on. The hub thread that executes a repair ends with its gate process (235 s),
-- so a run still "running" five minutes after the gate claimed SSH has no one left to record its result: the hub
-- restarted or lost the database during it. Left alone the row blocks every later native repair on the host
-- (native_repair_authorize, native_repair_submit) and the finding waits for a person. It is closed as indeterminate
-- here; a CVE mitigation then gets its read-only checks (native_repair_verify_claim). An approval the hub never
-- started is closed as failed. Called by the hub (lab_action native_repair_settle) on every tick.
CREATE OR REPLACE FUNCTION kuma_native_repair_settle() RETURNS int LANGUAGE plpgsql AS $$
DECLARE c kuma_command; r kuma_repair_native; outcome text; settled int := 0;
BEGIN
  FOR c IN SELECT * FROM kuma_command
    WHERE class = 'repair_native'
      AND ((status = 'running' AND claimed_at <= clock_timestamp() - interval '5 minutes')
        OR (status = 'approved' AND claimed_at IS NULL AND decided_at <= clock_timestamp() - interval '5 minutes'))
    ORDER BY id LIMIT 10 LOOP
    SELECT * INTO r FROM kuma_repair_native WHERE command_id = c.id;
    IF NOT FOUND THEN CONTINUE; END IF;
    outcome := CASE WHEN c.status = 'running' THEN 'indeterminate' ELSE 'failed' END;
    -- an automatic repair keeps its "auto:" marker: the rate limits and Handled automatically read it
    PERFORM kuma_repair_native_action(jsonb_build_object('action', 'native_repair_finish', 'id', c.id,
      'status', outcome, 'claim_hash', r.claim_hash, 'note',
      CASE WHEN c.note LIKE 'auto:%' THEN c.note || ' never completed (the hub restarted during it)'
           WHEN outcome = 'indeterminate' THEN
             'Native repair indeterminate: no result was recorded (the hub restarted or lost the database during the repair)'
           ELSE 'Native repair failed: it never started (the hub restarted after the approval)' END));
    settled := settled + 1;
  END LOOP;
  RETURN settled;
END $$;
