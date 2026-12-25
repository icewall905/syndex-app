-- Syndex Scout + Settings (syndex). Idempotent; plpgsql throughout (resolved at call time).
-- Scout: nightly read-only sweep of the homelab networks. It adds new devices to the CMDB, flags devices
-- that stopped answering, proposes removing them (Inbox → your yes), and polishes names/descriptions.
-- It never writes to a host: the sweep and its checks go through wazuh-ssh-guard (read-only allowlist);
-- every write goes to Syndex through the functions below, as actor 'scout'.
-- lab_scout_finding lives in sql/lab_agent.sql (lab_attention reads it); lab_cmdb_retired in sql/cmdb_operations.sql.

-- ================================================================ settings
CREATE TABLE IF NOT EXISTS lab_syndex_setting (
  key text PRIMARY KEY,
  value jsonb NOT NULL,
  section text NOT NULL,
  label text NOT NULL,
  help text NOT NULL DEFAULT '',
  kind text NOT NULL CHECK (kind IN ('bool','int','time','enum','cidrs','list')),
  opts jsonb NOT NULL DEFAULT '{}',
  sort int NOT NULL DEFAULT 100,
  store text CHECK (store IN ('kuma','wazuh')),   -- null: value lives here; else in that agent's settings table under opts->>'key'
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by text
);

INSERT INTO lab_syndex_setting (key, value, section, label, help, kind, opts, sort, store) VALUES
  ('maintenance.enabled', 'false', 'maintenance', 'Daily maintenance window', 'Pause automatic agent runs during this window. Monitoring and manual actions stay available.', 'bool', '{}', 10, NULL),
  ('maintenance.timezone', '"UTC"', 'maintenance', 'Time zone', 'The start and end times use this zone and follow its daylight saving rules.', 'enum',
    (SELECT jsonb_build_object('select', true, 'choices', jsonb_agg(jsonb_build_array(name, replace(name, '_', ' ')) ORDER BY name <> 'UTC', name))
       FROM pg_timezone_names
      WHERE name = 'UTC' OR name ~ '^(Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific)/'),
    15, NULL),
  ('maintenance.start', '"23:00"', 'maintenance', 'Starts at', 'Automatic runs pause at this time.', 'time', '{}', 20, NULL),
  ('maintenance.end', '"05:00"', 'maintenance', 'Ends at', 'Automatic runs can resume at this time.', 'time', '{}', 30, NULL),
  ('scout.enabled', 'true', 'scout', 'Nightly run', 'Run the Scout every night. "Run now" works even when this is off.', 'bool', '{}', 10, NULL),
  ('scout.run_at', '"01:00"', 'scout', 'Start time', 'UTC. A run missed by up to 3 hours still starts; when the maintenance window covers this time, it starts once the window ends.', 'time', '{}', 20, NULL),
  ('scout.networks', coalesce(lab_site('site.networks'), '[]'), 'scout', 'Networks to watch', 'LAN ranges get a ping sweep from the jumphost; WireGuard overlay ranges are read from the router''s handshakes instead of scanned. Ranges must sit inside '
     || coalesce(nullif(array_to_string(lab_site_list('site.networks'), ' or '), ''), 'the site networks (syndex.toml site.networks)') || '.', 'cidrs', '{"max":8}', 30, NULL),
  ('scout.auto_add', 'true', 'scout', 'Add new devices', 'Put a device that answers for the first time into the CMDB right away, and tell you in the Inbox.', 'bool', '{}', 40, NULL),
  ('scout.missing_after', '3', 'scout', 'Missing after (nights)', 'A known device that has not answered for this many nights shows up in the Inbox.', 'int', '{"min":1,"max":30}', 50, NULL),
  ('scout.remove_after', '14', 'scout', 'Propose removal after (nights)', 'After this many silent nights the Scout proposes removing the device from the CMDB.', 'int', '{"min":2,"max":180}', 60, NULL),
  ('scout.removal', '"ask"', 'scout', 'Removal', 'Ask: you approve each removal in the Inbox (phone notification). Never: only report. Automatic: remove without asking (Restore undoes it).', 'enum', '{"choices":[["ask","Ask me"],["never","Never remove"],["auto","Remove automatically"]]}', 70, NULL),
  ('scout.polish', 'true', 'scout', 'Polish the CMDB', 'Let the Scout''s AI identify new devices and write missing names and descriptions. It never overwrites text you wrote.', 'bool', '{}', 80, NULL),
  ('scout.max_steps', '25', 'scout', 'AI step budget', 'Most tool calls (CMDB lookups and read-only commands) the Scout''s AI makes per night. SSH commands are also capped by the read-only guard.', 'int', '{"min":0,"max":60}', 90, NULL),
  ('scout.ignore', '[]', 'scout', 'Ignore list', 'Addresses, MACs or CMDB keys the Scout never reports (phones, laptops, guests on DHCP). One per line.', 'list', '{"max":200}', 100, NULL),
  ('scout.watch', 'true', 'scout', 'Watch the router', 'Every 5 minutes read the router''s ARP table, DHCP leases and WireGuard handshakes (passive, no scanning). A new device reaches the Inbox within minutes.', 'bool', '{}', 110, NULL),
  ('scout.scan_new_now', 'true', 'scout', 'Scan new devices at once', 'Identify a new or changed device right away with one careful scan (ports, versions, OS, names). Off: it waits for the nightly run.', 'bool', '{}', 120, NULL),
  ('scout.deep_per_night', '10', 'scout', 'Rescans per night', 'Known devices the nightly run rescans (oldest scan first) besides new and changed ones.', 'int', '{"min":0,"max":40}', 130, NULL),
  ('scout.deep_cooldown_days', '30', 'scout', 'Rescan after (days)', 'A device is rescanned at most this often.', 'int', '{"min":7,"max":365}', 140, NULL),
  ('scout.max_rate', '20', 'scout', 'Scan rate (packets/s)', 'Upper limit for every scan. Lower is quieter and slower; scans of one host must finish within 150 s.', 'int', '{"min":5,"max":50}', 150, NULL),
  ('scout.timing', '"T3"', 'scout', 'Scan timing', 'nmap timing template. T2 waits between probes (quietest); T3 is normal, still capped by the scan rate.', 'enum', '{"choices":[["T2","Polite (T2)"],["T3","Normal (T3)"]]}', 160, NULL),
  ('scout.no_scan', '[]', 'scout', 'Gentle list', 'Addresses or MACs that only get a plain TCP connect scan: no OS detection, no UDP (fragile IoT, printers, medical devices). One per line.', 'list', '{"max":200}', 170, NULL),
  ('scout.reporting_setup', 'false', 'scout', 'Suggest Reporting Client setup', 'Ask the Wiki agent to document client enrollment and relevant config reporting for undocumented hosts. Review the suggested setup before applying it.', 'bool', '{}', 180, NULL),
  ('scout.reporting_install', 'false', 'scout', 'Install Reporting Client automatically', 'Install on observed Linux hosts explicitly enrolled in the Scout Reporting Client worker. Requires an approved release and a pinned host identity.', 'bool', '{}', 190, NULL),
  ('scout.reporting_update', 'false', 'scout', 'Update Reporting Client automatically', 'Update existing clients on enrolled hosts to the release staged for the Scout Reporting Client worker.', 'bool', '{}', 200, NULL),
  ('overseer.cmdb_patrol', 'true', 'overseer', 'CMDB patrol', 'Every 2 hours the Overseer checks one CMDB item with open gaps or unverified connections and proposes a fix plan.', 'bool', '{}', 10, NULL),
  ('overseer.daily_cap', '12', 'overseer', 'Patrol cases per day', 'Most CMDB cases the Overseer opens in 24 hours.', 'int', '{"min":0,"max":24}', 20, NULL),
  ('kuma.approval_mode', '"ask"', 'kuma', 'Dangerous commands', 'Ask: they wait for your approval. Block: they are refused.', 'enum', '{"key":"approval_mode","choices":[["ask","Ask me"],["block","Block"]]}', 10, 'kuma'),
  ('kuma.auto_judge', '"off"', 'kuma', 'Safety judge', 'An AI model (role Safety judge in AI models) decides whether a stopped command is harmless. Read-only checks: blocked investigation commands. Read-only + changes: also non-standard commands that would wait for your approval; those count against the six automatic repairs per hour. Standard repairs use the switches below instead of the judge. Hard-denied commands, protected hosts and commands you marked never are always left to you. Everything it allows shows under Handled automatically in the Inbox.', 'enum', '{"key":"auto_judge","choices":[["off","Off"],["readonly","Read-only checks"],["all","Read-only + changes"]]}', 15, 'kuma'),
  ('kuma.approval_timeout', '15', 'kuma', 'Live wait (minutes)', 'How long an agent waits for your answer. A repair plan that re-checks its own preconditions then stays in Approvals with no deadline and runs when you approve it; other commands expire.', 'int', '{"key":"approval_timeout_minutes","min":5,"max":240}', 20, 'kuma'),
  ('kuma.no_outcome', '45', 'kuma', 'Give up after (minutes)', 'A troubleshooter run without a report after this long counts as crashed.', 'int', '{"key":"no_outcome_minutes","min":10,"max":240}', 30, 'kuma'),
  ('kuma.auto_restart', 'false', 'kuma', 'Automatic service restarts', 'Let the Dispatcher and the Wazuh agent restart one unhealthy Docker container or one unresponsive systemd service without asking. The host must be enrolled for that template (or for every restart, with an entry like container_restart:*) in ssh.native_repair_targets; protected targets are excluded. If the automatic repair fails, the next plan waits for you. Limits: one automatic repair per host and template every 6 hours and six automatic repairs per hour.', 'bool', '{"key":"auto_restart"}', 40, 'kuma'),
  ('kuma.auto_container_start', 'false', 'kuma', 'Start exited Docker containers', 'Automatically run the standard checked start plan for one existing exited container, on a host enrolled for that start (or with container_start:*) in ssh.native_repair_targets. A container that was removed cannot be started. Park items you switched off on purpose so they are left alone.', 'bool', '{"key":"auto_container_start"}', 50, 'kuma'),
  ('kuma.auto_unit_start', 'false', 'kuma', 'Start failed systemd services', 'Automatically run the standard checked start plan for one failed systemd service, on a host enrolled for that start (or with unit_start:*) in ssh.native_repair_targets. An inactive service, stopped cleanly, always waits for you.', 'bool', '{"key":"auto_unit_start"}', 60, 'kuma'),
  ('kuma.auto_apt_clean', 'false', 'kuma', 'Clean the apt cache', 'When a disk fills up, delete the downloaded package files (apt-get clean) on an enrolled, unprotected host without asking. apt downloads them again when needed. Trimming the journal always waits for you.', 'bool', '{"key":"auto_apt_clean"}', 62, 'kuma'),
  ('kuma.auto_check_fix', 'false', 'kuma', 'Correct outdated checks', 'When an investigation finds that a health check looks for an old page text, URL path or container name, try the corrected check twice while the workload is up, then apply it. Undo is under Handled automatically. Dropping a text, parking an item or adding an exception always waits for you.', 'bool', '{"key":"auto_check_fix"}', 65, 'kuma'),
  ('wazuh.notify_min_severity', '"high"', 'wazuh', 'Notify from severity', 'Lowest severity that sends a notification.', 'enum', '{"key":"notify_min_severity","choices":[["low","Low"],["medium","Medium"],["high","High"],["critical","Critical"]]}', 10, 'wazuh'),
  ('wazuh.max_notifications_per_hour', '6', 'wazuh', 'Notifications per hour', 'Most Wazuh notifications in one hour.', 'int', '{"key":"max_notifications_per_hour","min":0,"max":60}', 20, 'wazuh'),
  ('wazuh.notify_cooldown_minutes', '60', 'wazuh', 'Repeat cooldown (minutes)', 'Quiet time before the same alert group notifies again.', 'int', '{"key":"notify_cooldown_minutes","min":0,"max":1440}', 30, 'wazuh'),
  ('wazuh.max_analyses_per_hour', '12', 'wazuh', 'Analyses per hour', 'Most alert groups the Wazuh agent investigates in one hour.', 'int', '{"key":"max_analyses_per_hour","min":0,"max":60}', 40, 'wazuh'),
  ('wazuh.reanalyze_after_hours', '24', 'wazuh', 'Re-check after (hours)', 'An alert group that keeps firing is investigated again after this long.', 'int', '{"key":"reanalyze_after_hours","min":1,"max":720}', 50, 'wazuh'),
  ('wazuh.max_tool_calls', '40', 'wazuh', 'Command budget (investigation)', 'Read-only SSH commands one investigation may run. Shared by every agent that uses ssh_check: Wazuh, Dispatcher, Overseer, Scout and the Assistant.', 'int', '{"key":"max_tool_calls","min":1,"max":150}', 60, 'wazuh'),
  ('wazuh.max_fix_tool_calls', '60', 'wazuh', 'Command budget (approved fix)', 'Commands an approved fix run may use.', 'int', '{"key":"max_fix_tool_calls","min":1,"max":150}', 70, 'wazuh'),
  ('wazuh.personal_devices', '[]', 'wazuh', 'Personal devices', 'Workstations, laptops and gaming PCs you update yourself: Wazuh agent name, address or CMDB name, one per line. Their CVE findings are recorded as known without an investigation or SSH, and the patch agent never touches them. Other alerts on them are still investigated.', 'list', '{"max":100}', 80, NULL)
ON CONFLICT (key) DO UPDATE SET section = EXCLUDED.section, label = EXCLUDED.label, help = EXCLUDED.help, kind = EXCLUDED.kind,
  opts = EXCLUDED.opts, sort = EXCLUDED.sort, store = EXCLUDED.store;
-- an install seeded before its site settings were loaded starts watching site.networks once they are
UPDATE lab_syndex_setting SET value = lab_site('site.networks')
 WHERE key = 'scout.networks' AND value = '[]'::jsonb AND jsonb_array_length(coalesce(lab_site('site.networks'), '[]')) > 0;

-- current value as jsonb (agent tables store text: cast by kind)
CREATE OR REPLACE FUNCTION lab_setting_json(k text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE s lab_syndex_setting; t text;
BEGIN
  SELECT * INTO s FROM lab_syndex_setting WHERE key = k;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF s.store IS NULL THEN RETURN s.value; END IF;
  IF s.store = 'kuma' THEN SELECT value INTO t FROM kuma_agent_settings WHERE key = s.opts->>'key';
  ELSE SELECT value INTO t FROM wazuh_agent_settings WHERE key = s.opts->>'key'; END IF;
  IF t IS NULL THEN RETURN s.value; END IF;
  RETURN CASE s.kind WHEN 'int' THEN to_jsonb(t::int) WHEN 'bool' THEN to_jsonb(t = 'true') ELSE to_jsonb(t) END;
END $$;

-- scalar as text ('true', '12', '01:00'); arrays come back as JSON text
CREATE OR REPLACE FUNCTION lab_setting(k text) RETURNS text LANGUAGE sql STABLE AS $$ SELECT lab_setting_json(k) #>> '{}' $$;

CREATE OR REPLACE FUNCTION lab_maintenance_active(at_time timestamptz DEFAULT statement_timestamp())
RETURNS boolean LANGUAGE plpgsql STABLE AS $$
DECLARE local_time time; starts time; ends time;
BEGIN
  IF lab_setting('maintenance.enabled') IS DISTINCT FROM 'true' THEN RETURN false; END IF;
  local_time := (at_time AT TIME ZONE coalesce(lab_setting('maintenance.timezone'), 'UTC'))::time;
  starts := lab_setting('maintenance.start')::time;
  ends := lab_setting('maintenance.end')::time;
  RETURN CASE WHEN starts <= ends THEN local_time >= starts AND local_time < ends
              ELSE local_time >= starts OR local_time < ends END;
END $$;

-- A personal device (setting wazuh.personal_devices): an entry matches the Wazuh agent name or address, the CMDB name of
-- server:<name|address>, or is an address whose CMDB name is the agent name.
CREATE OR REPLACE FUNCTION lab_personal_device(p_name text, p_ip text DEFAULT NULL) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM jsonb_array_elements_text(coalesce(lab_setting_json('wazuh.personal_devices'), '[]')) x
     WHERE lower(x) IN (lower(coalesce(p_name, '')), lower(coalesce(p_ip, '')))
        OR lower(x) IN (SELECT lower(e.details->>'name') FROM lab_cmdb_entity e
                         WHERE e.entity IN ('server:' || coalesce(p_name, ''), 'server:' || coalesce(p_ip, '')))
        OR EXISTS (SELECT 1 FROM lab_cmdb_entity e WHERE e.entity = 'server:' || x AND lower(e.details->>'name') = lower(coalesce(p_name, ''))))
$$;

-- null when v is valid for the setting, else the reason
CREATE OR REPLACE FUNCTION lab_setting_invalid(s lab_syndex_setting, v jsonb) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE x text; c cidr;
BEGIN
  IF v IS NULL OR jsonb_typeof(v) = 'null' THEN RETURN 'give it a value'; END IF;
  IF s.kind = 'bool' THEN RETURN CASE WHEN jsonb_typeof(v) = 'boolean' THEN NULL ELSE 'use on or off' END;
  ELSIF s.kind = 'int' THEN
    IF jsonb_typeof(v) <> 'number' OR (v #>> '{}') !~ '^-?[0-9]+$' THEN RETURN 'use a whole number'; END IF;
    IF (v #>> '{}')::bigint NOT BETWEEN (s.opts->>'min')::int AND (s.opts->>'max')::int THEN
      RETURN format('use a number from %s to %s', s.opts->>'min', s.opts->>'max'); END IF;
  ELSIF s.kind = 'time' THEN
    IF jsonb_typeof(v) <> 'string' OR (v #>> '{}') !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' THEN RETURN 'use a time like 01:00'; END IF;
  ELSIF s.kind = 'enum' THEN
    IF jsonb_typeof(v) <> 'string' OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(s.opts->'choices') ch WHERE ch->>0 = v #>> '{}') THEN
      RETURN 'pick one of the choices'; END IF;
  ELSIF s.kind IN ('cidrs', 'list') THEN
    IF jsonb_typeof(v) <> 'array' THEN RETURN 'use a list'; END IF;
    IF jsonb_array_length(v) > coalesce((s.opts->>'max')::int, 50) THEN RETURN format('use at most %s entries', s.opts->>'max'); END IF;
    IF s.kind = 'cidrs' AND jsonb_array_length(v) = 0 THEN RETURN 'add at least one network'; END IF;
    FOR x IN SELECT jsonb_array_elements_text(v) LOOP
      IF s.kind = 'list' THEN
        IF x !~ '^[A-Za-z0-9_.:/@-]{1,200}$' THEN RETURN format('"%s" is not an address, MAC or key', lab_left(x, 40)); END IF;
        CONTINUE;
      END IF;
      BEGIN c := x::cidr; EXCEPTION WHEN others THEN
        RETURN format('"%s" is not a network like %s', lab_left(x, 40), coalesce((lab_site_list('site.networks'))[1], '192.0.2.0/24')); END;
      -- only inside syndex.toml site.networks
      IF family(c) <> 4 OR NOT EXISTS (SELECT 1 FROM unnest(lab_site_list('site.networks')) n WHERE c <<= n::cidr) THEN
        RETURN format('%s is outside %s', c, coalesce(nullif(array_to_string(lab_site_list('site.networks'), ' and '), ''), 'the site networks (syndex.toml site.networks is empty)')); END IF;
    END LOOP;
  END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION lab_settings_view() RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN jsonb_build_object(
    'settings', coalesce((SELECT jsonb_agg(jsonb_build_object('key', s.key, 'section', s.section, 'label', s.label, 'help', s.help,
        'kind', s.kind, 'opts', s.opts - 'key', 'value', lab_setting_json(s.key), 'default', s.value,
        'updated_at', s.updated_at, 'updated_by', s.updated_by) ORDER BY s.section, s.sort) FROM lab_syndex_setting s), '[]'),
    'scout', lab_scout_brief());
END $$;

CREATE OR REPLACE FUNCTION lab_settings_set(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE s lab_syndex_setting; v jsonb := a->'value'; err text; who text := lab_left(coalesce(nullif(a->>'by', ''), 'robin'), 60);
  maintenance_enabled boolean; maintenance_start text; maintenance_end text;
BEGIN
  IF a->>'key' LIKE 'maintenance.%' THEN
    PERFORM pg_advisory_xact_lock(hashtext('lab-maintenance-settings'));
  END IF;
  IF a->>'key' IN ('kuma.auto_restart', 'kuma.auto_container_start', 'kuma.auto_unit_start', 'kuma.auto_apt_clean') THEN
    PERFORM pg_advisory_xact_lock(hashtext('kuma_auto_repair'));
  END IF;
  SELECT * INTO s FROM lab_syndex_setting WHERE key = a->>'key' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'unknown setting'); END IF;
  IF s.kind IN ('cidrs', 'list') AND jsonb_typeof(v) = 'array' THEN   -- tidy: trim, drop blanks and duplicates, keep order
    v := coalesce((SELECT jsonb_agg(x ORDER BY i) FROM (SELECT DISTINCT ON (trim(x)) trim(x) x, i
           FROM jsonb_array_elements_text(v) WITH ORDINALITY e(x, i) WHERE trim(x) <> '' ORDER BY trim(x), i) d), '[]');
  END IF;
  err := lab_setting_invalid(s, v);
  IF err IS NOT NULL THEN RETURN jsonb_build_object('ok', false, 'error', s.label || ': ' || err); END IF;
  IF s.section = 'maintenance' THEN
    maintenance_enabled := CASE WHEN s.key = 'maintenance.enabled' THEN v::boolean ELSE lab_setting('maintenance.enabled')::boolean END;
    maintenance_start := CASE WHEN s.key = 'maintenance.start' THEN v #>> '{}' ELSE lab_setting('maintenance.start') END;
    maintenance_end := CASE WHEN s.key = 'maintenance.end' THEN v #>> '{}' ELSE lab_setting('maintenance.end') END;
    IF maintenance_enabled AND maintenance_start = maintenance_end THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Set different start and end times for the maintenance window.');
    END IF;
  END IF;
  IF s.key = 'scout.remove_after' AND (v #>> '{}')::int <= lab_setting('scout.missing_after')::int
     OR s.key = 'scout.missing_after' AND (v #>> '{}')::int >= lab_setting('scout.remove_after')::int THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Removal must come later than "missing"');
  END IF;
  IF s.store = 'kuma' THEN
    UPDATE kuma_agent_settings SET value = v #>> '{}' WHERE key = s.opts->>'key';
  ELSIF s.store = 'wazuh' THEN
    UPDATE wazuh_agent_settings SET value = v #>> '{}', updated_at = now() WHERE key = s.opts->>'key';
  ELSE
    UPDATE lab_syndex_setting SET value = v WHERE key = s.key;
  END IF;
  UPDATE lab_syndex_setting SET updated_at = now(), updated_by = who WHERE key = s.key;
  RETURN jsonb_build_object('ok', true, 'key', s.key, 'value', lab_setting_json(s.key));
END $$;


-- ================================================================ scout tables
CREATE TABLE IF NOT EXISTS lab_scout_run (
  id serial PRIMARY KEY,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','done','error')),
  manual boolean NOT NULL DEFAULT false,
  exec_id bigint,
  swept int,                      -- addresses that answered
  summary jsonb NOT NULL DEFAULT '{}',
  report jsonb
);

ALTER TABLE lab_scout_run ADD COLUMN IF NOT EXISTS runtime text NOT NULL DEFAULT 'n8n'
  CHECK (runtime IN ('n8n', 'native'));

-- what the sweep saw, per address; missed = silent nights in a row (counted at most once per 12 h)
CREATE TABLE IF NOT EXISTS lab_scout_sighting (
  addr text PRIMARY KEY,
  mac text, vendor text, hostname text,
  first_seen timestamptz, last_seen timestamptz,
  missed int NOT NULL DEFAULT 0, missed_at timestamptz,
  last_run int
);

INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('scout', 'pending:scout', 'Syndex scout', 'generic', 'Nightly scout: sweeps the networks, adds new devices, flags missing ones and keeps the CMDB polished. Read-only on hosts.', '--s6', 'radar', true, 60)
ON CONFLICT (slug) DO UPDATE SET description = EXCLUDED.description, color = EXCLUDED.color, icon = EXCLUDED.icon;


-- ================================================================ helpers
-- known servers with an IPv4 key (retired ones are already gone from lab_cmdb_keys)
CREATE OR REPLACE FUNCTION lab_scout_known() RETURNS TABLE (addr text, entity text, name text) LANGUAGE sql STABLE AS $$
  SELECT substring(k FROM 8), k, coalesce(e.details->>'name', (SELECT h.server FROM lab_cmdb_host_alias h WHERE h.alias = substring(k FROM 8) AND h.server IS NOT NULL LIMIT 1))
  FROM lab_cmdb_keys() k LEFT JOIN lab_cmdb_entity e ON e.entity = k
  WHERE k ~ '^server:[0-9]{1,3}(\.[0-9]{1,3}){3}$';
$$;

-- A retired duplicate server key can still be a valid address of a live CI.
CREATE OR REPLACE FUNCTION lab_scout_cmdb_alias(a text)
RETURNS TABLE (addr text, name text, entity text, server_type text)
LANGUAGE sql STABLE AS $$
  SELECT h.host, coalesce(e.details->>'name', nullif(h.server, ''), h.host),
         'server:' || h.host, h.server_type
  FROM lab_cmdb_host_alias h
  LEFT JOIN lab_cmdb_entity e ON e.entity = 'server:' || h.host
  WHERE h.alias = a AND h.host <> a AND lab_cmdb_target(h.host) IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM lab_cmdb_retired r WHERE r.entity = 'server:' || h.host)
$$;

CREATE OR REPLACE FUNCTION lab_scout_nets() RETURNS cidr[] LANGUAGE sql STABLE AS $$
  SELECT coalesce(array_agg(x::cidr), '{}') FROM jsonb_array_elements_text(lab_setting_json('scout.networks')) x;
$$;

CREATE OR REPLACE FUNCTION lab_scout_ignored(addr text, mac text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM jsonb_array_elements_text(coalesce(lab_setting_json('scout.ignore'), '[]')) x
                 WHERE lower(x) IN (lower(addr), lower(coalesce(mac, '-')), 'server:' || lower(addr)));
$$;

CREATE OR REPLACE FUNCTION lab_scout_retire(k text, who text, why text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  PERFORM set_config('lab.actor', lab_left(who, 60), true);
  INSERT INTO lab_cmdb_retired (entity, by, reason) VALUES (k, lab_left(who, 60), lab_left(why, 300))
    ON CONFLICT (entity) DO UPDATE SET retired_at = now(), by = EXCLUDED.by, reason = EXCLUDED.reason;
  UPDATE lab_cmdb_relation SET state = 'retired', retired_at = now(),
         notes = lab_left(coalesce(notes || ' · ', '') || 'retired with ' || k, 600)
   WHERE (child = k OR parent = k) AND state IN ('current', 'proposed');
  INSERT INTO lab_cmdb_history (entity, kind, evidence) VALUES (k, 'retired', jsonb_build_object('by', who, 'reason', why));
END $$;

CREATE OR REPLACE FUNCTION lab_scout_restore(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE k text := a->>'entity'; who text := lab_left(coalesce(nullif(a->>'by', ''), 'robin'), 60);
BEGIN
  DELETE FROM lab_cmdb_retired WHERE entity = k;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'not retired'); END IF;
  PERFORM set_config('lab.actor', who, true);
  INSERT INTO lab_cmdb_history (entity, kind, evidence) VALUES (k, 'restored', jsonb_build_object('by', who));
  -- its relations come back with the next topology refresh; reset the silent-night count so it is not flagged at once
  UPDATE lab_scout_sighting SET missed = 0, missed_at = NULL WHERE addr = substring(k FROM 8);
  RETURN jsonb_build_object('ok', true, 'changed', 1);
END $$;

-- one-line state for Settings and the Agents page
CREATE OR REPLACE FUNCTION lab_scout_brief() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'last_run', (SELECT to_jsonb(r) - 'report' FROM lab_scout_run r ORDER BY id DESC LIMIT 1),
    'running', EXISTS (SELECT 1 FROM lab_scout_run WHERE status = 'running'),
    'next_run', CASE WHEN lab_setting('scout.enabled') = 'true' THEN
      (SELECT CASE WHEN t > now() THEN t ELSE t + interval '1 day' END FROM
        (SELECT ((now() AT TIME ZONE 'UTC')::date + lab_setting('scout.run_at')::time) AT TIME ZONE 'UTC' AS t) x) END);
$$;


-- ================================================================ run lifecycle
CREATE OR REPLACE FUNCTION lab_scout_runtime() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM lab_settings WHERE key = 'scout.runtime') = 'native'
              THEN 'native' ELSE 'n8n' END
$$;

CREATE OR REPLACE FUNCTION lab_scout_agent_meta(metadata jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH active_runs AS (
    SELECT coalesce(jsonb_agg(jsonb_build_object('id', exec_id::text, 'started', started_at)
      ORDER BY started_at), '[]') AS items
    FROM lab_scout_run WHERE status = 'running' AND exec_id IS NOT NULL
      AND (runtime = 'native' OR lab_scout_runtime() = 'native')
  )
  SELECT CASE WHEN lab_scout_runtime() = 'native' THEN
    (metadata - ARRAY['error','error_workflow','calls','webhooks','schedules','native_next'])
      || jsonb_build_object('active', true, 'runtime', 'native', 'running', items)
  WHEN items <> '[]' THEN metadata || jsonb_build_object('running', coalesce(metadata->'running', '[]') || items)
  ELSE metadata END
  FROM active_runs
$$;

-- Each runtime uses the same schedule and lease. Switch ownership under the same advisory lock.
CREATE OR REPLACE FUNCTION lab_scout_start_owned(tok text, exec text, manual boolean, owner text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE loc timestamp := now() AT TIME ZONE 'UTC'; t time; tgt timestamp; r lab_scout_run; eid bigint;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-scout'));
  IF owner IS DISTINCT FROM lab_scout_runtime() THEN
    RETURN jsonb_build_object('start', false, 'why', 'another runtime owns nightly Scout');
  END IF;
  FOR r IN
    UPDATE lab_scout_run SET status = 'error', finished_at = now(), report = jsonb_build_object('summary', 'Timed out after 2 hours')
     WHERE status = 'running' AND started_at < now() - interval '2 hours'
     RETURNING *
  LOOP
    IF r.runtime = 'native' THEN
      PERFORM lab_native_expire('scout', r.exec_id, now());
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM lab_scout_run WHERE status = 'running') THEN RETURN jsonb_build_object('start', false, 'why', 'a scout run is already going'); END IF;
  IF NOT manual THEN
    IF lab_maintenance_active() THEN RETURN jsonb_build_object('start', false, 'why', 'maintenance window'); END IF;
    IF lab_setting('scout.enabled') <> 'true' THEN RETURN jsonb_build_object('start', false, 'why', 'nightly run is off'); END IF;
    t := lab_setting('scout.run_at')::time;
    -- today's start time, or yesterday's when it is after midnight and the window crosses it
    tgt := CASE WHEN loc >= loc::date + t THEN loc::date + t ELSE loc::date - 1 + t END;
    -- the 3-hour start window opens when a maintenance window covering the start time ends
    tgt := coalesce((SELECT min(m) FROM generate_series(tgt, tgt + interval '20 hours', interval '5 minutes') m
                     WHERE NOT lab_maintenance_active(m AT TIME ZONE 'UTC')), tgt);
    IF loc < tgt THEN RETURN jsonb_build_object('start', false, 'why', 'maintenance window'); END IF;
    IF loc >= tgt + interval '3 hours' THEN RETURN jsonb_build_object('start', false, 'why', 'not time yet'); END IF;
    IF EXISTS (SELECT 1 FROM lab_scout_run WHERE NOT lab_scout_run.manual AND started_at >= tgt AT TIME ZONE 'UTC') THEN
      RETURN jsonb_build_object('start', false, 'why', 'already ran tonight'); END IF;
  END IF;
  eid := CASE WHEN owner = 'native' THEN nextval('lab_native_run_seq') ELSE nullif(exec, '')::bigint END;
  INSERT INTO lab_scout_run (manual, exec_id, runtime) VALUES (manual, eid, owner) RETURNING * INTO r;
  IF owner = 'native' THEN
    INSERT INTO lab_activity (slug, exec_id, started_at, status, runtime, trigger, path, native_graph)
      VALUES ('scout', eid, r.started_at, 'running', 'native', CASE WHEN manual THEN 'Run now' ELSE 'Nightly Scout' END,
        jsonb_build_array(jsonb_build_object('n', 'Collect inventory evidence', 'type', 'ssh',
          't', round(extract(epoch FROM r.started_at) * 1000), 's', 'running')), lab_native_graph('scout'));
  END IF;
  RETURN jsonb_build_object('start', true, 'run_id', r.id,
    'exec_id', r.exec_id::text,
    'networks', (SELECT string_agg(host(n) || '/' || masklen(n), ' ') FROM unnest(lab_scout_nets()) n),
    'polish', lab_setting('scout.polish') = 'true', 'max_steps', lab_setting('scout.max_steps')::int,
    'router', lab_scout_router_cmds());   -- sql/scout_inventory.sql
END $$;

-- Preserve the n8n node's existing entry point and arguments.
CREATE OR REPLACE FUNCTION lab_scout_start(tok text, exec text, manual boolean) RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_scout_start_owned(tok, exec, manual, 'n8n')
$$;

CREATE OR REPLACE FUNCTION lab_scout_native_start(tok text, manual boolean) RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_scout_start_owned(tok, NULL, manual, 'native')
$$;

-- obs = {"hosts": [{"addr","mac","vendor","hostname"}]} from the nmap sweep
CREATE OR REPLACE FUNCTION lab_scout_ingest(tok text, rid int, obs jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE run lab_scout_run; nets cidr[] := lab_scout_nets();
  miss_n int := lab_setting('scout.missing_after')::int; rem_n int := lab_setting('scout.remove_after')::int;
  mode text := lab_setting('scout.removal'); auto_add boolean := lab_setting('scout.auto_add') = 'true';
  n_swept int; n_new int; r record; h jsonb; nm text; txt text; res jsonb;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  SELECT * INTO run FROM lab_scout_run WHERE id = rid AND status = 'running' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('error', 'run is not running'); END IF;
  PERFORM set_config('lab.actor', 'scout', true);

  -- 1. what answered
  WITH o AS (
    SELECT DISTINCT ON (h.addr) h.addr, nullif(lower(lab_left(h.mac, 17)), '') mac, nullif(lab_left(h.vendor, 80), '') vendor,
           nullif(lab_left(h.hostname, 160), '') hostname
    FROM jsonb_to_recordset(coalesce(obs->'hosts', '[]')) h(addr text, mac text, vendor text, hostname text)
    WHERE lab_cmdb_target(h.addr) IS NOT NULL AND h.addr::inet <<= ANY (nets))
  INSERT INTO lab_scout_sighting AS s (addr, mac, vendor, hostname, first_seen, last_seen, missed, missed_at, last_run)
  SELECT addr, mac, vendor, hostname, now(), now(), 0, NULL, rid FROM o
  ON CONFLICT (addr) DO UPDATE SET mac = coalesce(EXCLUDED.mac, s.mac), vendor = coalesce(EXCLUDED.vendor, s.vendor),
    hostname = coalesce(EXCLUDED.hostname, s.hostname), first_seen = coalesce(s.first_seen, now()),
    last_seen = now(), missed = 0, missed_at = NULL, last_run = rid;
  GET DIAGNOSTICS n_swept = ROW_COUNT;
  UPDATE lab_scout_run SET swept = n_swept WHERE id = rid;
  IF n_swept < 5 THEN   -- a broken sweep must not make the whole lab look missing
    RETURN jsonb_build_object('ok', false, 'error', format('sweep saw only %s addresses; skipping missing/removal checks', n_swept), 'swept', n_swept);
  END IF;

  -- 2. known devices that did not answer the ping but were reached by the health checks today count as seen
  UPDATE lab_scout_sighting s SET last_seen = now(), missed = 0, missed_at = NULL, last_run = rid
   WHERE s.last_run IS DISTINCT FROM rid AND (
     EXISTS (SELECT 1 FROM lab_cmdb_probe p WHERE p.host = s.addr AND p.reached AND p.checked_at > now() - interval '26 hours')
     OR EXISTS (SELECT 1 FROM lab_scout_device_addr x WHERE x.addr = s.addr AND x.last_seen > now() - interval '26 hours')   -- router watch (sql/scout_inventory.sql)
     OR EXISTS (SELECT 1 FROM lab_cmdb_health h JOIN lab_cmdb_entity e USING (entity)
                WHERE e.details->>'target' = s.addr AND h.status = 'up' AND h.checked_at > now() - interval '26 hours'));

  -- 3. known devices in scope that stayed silent: one more silent night
  INSERT INTO lab_scout_sighting AS s (addr, missed, missed_at, last_run)
  SELECT k.addr, 1, now(), rid FROM lab_scout_known() k
   WHERE k.addr::inet <<= ANY (nets)
     AND NOT EXISTS (SELECT 1 FROM lab_scout_sighting x WHERE x.addr = k.addr AND x.last_run = rid)
     AND NOT EXISTS (SELECT 1 FROM lab_cmdb_probe p WHERE p.host = k.addr AND p.reached AND p.checked_at > now() - interval '26 hours')
     AND NOT EXISTS (SELECT 1 FROM lab_scout_device_addr x WHERE x.addr = k.addr AND x.last_seen > now() - interval '26 hours')
  ON CONFLICT (addr) DO UPDATE SET last_run = rid,
    missed = CASE WHEN s.missed_at IS NULL OR s.missed_at < now() - interval '12 hours' THEN s.missed + 1 ELSE s.missed END,
    missed_at = CASE WHEN s.missed_at IS NULL OR s.missed_at < now() - interval '12 hours' THEN now() ELSE s.missed_at END;

  -- 4. retired devices that answer again come back
  FOR r IN SELECT s.addr, t.entity FROM lab_scout_sighting s JOIN lab_cmdb_retired t ON t.entity = 'server:' || s.addr
            WHERE NOT t.removed_manually AND s.last_run = rid AND s.missed = 0 AND s.last_seen >= run.started_at
              AND NOT EXISTS (SELECT 1 FROM lab_scout_cmdb_alias(s.addr)) LOOP
    PERFORM lab_scout_restore(jsonb_build_object('entity', r.entity, 'by', 'scout'));
    INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail, status)
      VALUES (rid, 'back', r.addr, format('%s answers again; restored to the CMDB', r.addr), jsonb_build_object('entity', r.entity), 'done');
  END LOOP;

  -- 5. devices that answered and are seen again: close their missing/removal cases
  FOR r IN SELECT f.id, f.kind, f.subject FROM lab_scout_finding f JOIN lab_scout_sighting s ON s.addr = f.subject
            WHERE f.status = 'open' AND f.kind IN ('missing', 'removal') AND s.missed = 0 LOOP
    UPDATE lab_scout_finding SET status = 'done', decided_at = now(), decided_by = 'scout', note = 'answers again' WHERE id = r.id;
    INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail, status)
      VALUES (rid, 'back', r.subject, format('%s answers again', r.subject), '{}', 'done');
  END LOOP;

  -- 6. every sighting into the device inventory (sql/scout_inventory.sql): new devices, MAC changes on known addresses, scan queue
  n_new := 0;
  FOR h IN SELECT x FROM jsonb_array_elements(coalesce(obs->'hosts', '[]')) x LIMIT 1000 LOOP
    res := lab_scout_take(rid, coalesce(nullif(h->>'src', ''), 'sweep'), h, n_new < 25);
    IF res IS NOT NULL AND (res->>'flagged')::boolean THEN n_new := n_new + 1; END IF;
  END LOOP;
  PERFORM lab_wiki_queue_scout_hosts(obs, run.exec_id);
  -- a "new" case that was not auto-added closes itself once the device is in the CMDB
  UPDATE lab_scout_finding f SET status = 'done', decided_at = now(), decided_by = 'scout', note = 'now in the CMDB'
   WHERE f.status = 'open' AND f.kind = 'new' AND coalesce(f.detail->>'added', 'false') <> 'true'
     AND EXISTS (SELECT 1 FROM lab_scout_known() k WHERE k.addr = f.subject);

  -- 7. silent devices: missing → removal proposal (or automatic removal)
  FOR r IN SELECT s.addr, s.missed, s.last_seen, s.mac, k.entity, coalesce(k.name, s.addr) AS name
             FROM lab_scout_sighting s JOIN lab_scout_known() k USING (addr)
            WHERE s.missed >= miss_n AND s.first_seen IS NOT NULL   -- only devices the Scout once saw alive can go missing
              AND NOT lab_scout_ignored(s.addr, s.mac)
            ORDER BY s.missed DESC, s.addr::inet LIMIT 15 LOOP
    txt := format('%s (%s) has not answered for %s nights%s.', r.name, r.addr, r.missed,
                  coalesce('; last seen ' || to_char(r.last_seen AT TIME ZONE 'UTC', 'DD Mon YYYY'), '; the Scout has never seen it'));
    IF r.missed >= rem_n AND mode <> 'never'
       AND NOT EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.kind IN ('removal', 'missing') AND f.subject = r.addr
                       AND f.status = 'dismissed' AND f.decided_at > now() - interval '30 days') THEN
      UPDATE lab_scout_finding SET status = 'done', decided_at = now(), decided_by = 'scout', note = 'superseded by removal'
       WHERE kind = 'missing' AND subject = r.addr AND status = 'open';
      IF mode = 'auto' THEN
        PERFORM lab_scout_retire(r.entity, 'scout', txt);
        INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail, status)
          VALUES (rid, 'retired', r.addr, format('Removed %s (%s) from the CMDB', r.name, r.addr),
                  jsonb_build_object('entity', r.entity, 'name', r.name, 'missed', r.missed, 'text', txt), 'done');
      ELSE
        INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail)
          VALUES (rid, 'removal', r.addr, format('Remove %s (%s)? Silent for %s nights', r.name, r.addr, r.missed),
                  jsonb_build_object('entity', r.entity, 'name', r.name, 'missed', r.missed, 'last_seen', r.last_seen, 'text', txt))
          ON CONFLICT (kind, subject) WHERE status = 'open' DO UPDATE SET title = EXCLUDED.title, detail = EXCLUDED.detail;
      END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.subject = r.addr AND (f.kind = 'removal' AND f.status = 'open'
                        OR f.kind = 'missing' AND f.status = 'dismissed' AND f.decided_at > now() - interval '30 days')) THEN
      INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail)
        VALUES (rid, 'missing', r.addr, format('%s (%s) has gone quiet', r.name, r.addr),
                jsonb_build_object('entity', r.entity, 'name', r.name, 'missed', r.missed, 'last_seen', r.last_seen, 'text', txt))
        ON CONFLICT (kind, subject) WHERE status = 'open' DO UPDATE SET detail = EXCLUDED.detail;
    END IF;
  END LOOP;

  -- 8. worklist for the polish step: this run's new devices + known servers with no name or no description
  SELECT jsonb_build_object('ok', true, 'run_id', rid, 'swept', n_swept,
    'never_seen', (SELECT count(*) FROM lab_scout_sighting s WHERE s.last_run = rid AND s.first_seen IS NULL),
    -- open new-device cases the AI has not identified yet (the router watch opens them between runs)
    'new', coalesce((SELECT jsonb_agg(x.info || jsonb_build_object('facts', x.info->>'text') ORDER BY f.id) FROM (
              SELECT * FROM lab_scout_finding WHERE kind = 'new' AND status = 'open' AND NOT detail ? 'identified'
                 AND NOT EXISTS (SELECT 1 FROM lab_scout_cmdb_alias(subject))
                 AND created_at > now() - interval '7 days' ORDER BY id LIMIT 25) f
              CROSS JOIN LATERAL (SELECT lab_scout_new_context(f.subject, f.detail, f.created_at) info) x), '[]'),
    'missing', coalesce((SELECT jsonb_agg(jsonb_build_object('addr', f.subject, 'kind', f.kind, 'text', f.detail->>'text') ORDER BY f.id)
                          FROM lab_scout_finding f WHERE f.status = 'open' AND f.kind IN ('missing', 'removal')), '[]'),
    'unpolished', coalesce((SELECT jsonb_agg(x) FROM (
        SELECT jsonb_build_object('entity', k.entity, 'addr', k.addr, 'name', k.name, 'hostname', s.hostname, 'mac', s.mac, 'vendor', s.vendor,
                                  'description', e.details->>'description', 'facts', lab_scout_facts(k.addr)) x
          FROM lab_scout_known() k LEFT JOIN lab_cmdb_entity e ON e.entity = k.entity LEFT JOIN lab_scout_sighting s ON s.addr = k.addr
         WHERE k.addr::inet <<= ANY (nets) AND (k.name IS NULL OR coalesce(e.details->>'description', '') = '')
           AND NOT EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.kind = 'polished' AND f.subject = k.entity AND f.created_at > now() - interval '30 days')
           AND NOT EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.status = 'open' AND f.kind = 'new' AND f.subject = k.addr)
         ORDER BY (k.name IS NULL) DESC, k.addr::inet LIMIT 12) u), '[]'))
  INTO res;
  RETURN res;
END $$;

-- the polish step's edits. Only names/descriptions/troubleshooting, discovery jobs and notes on this run's new devices.
-- Text Robin wrote is never overwritten: once a person edited a CI, the Scout only fills empty fields.
CREATE OR REPLACE FUNCTION lab_scout_apply(tok text, rid int, ops jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op jsonb; k text; cur jsonb; d jsonb; touched boolean; res jsonb; done int := 0; disc int := 0; rejected jsonb := '[]'; f text;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM 1 FROM lab_scout_run WHERE id = rid AND status = 'running' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('error', 'run is not running'); END IF;
  IF jsonb_typeof(ops) IS DISTINCT FROM 'array' THEN RETURN jsonb_build_object('ok', true, 'applied', 0, 'rejected', '[]'); END IF;
  FOR op IN SELECT x FROM jsonb_array_elements(ops) WITH ORDINALITY e(x, i) WHERE i <= 30 LOOP
    k := op->>'entity';
    IF op->>'action' = 'cmdb_edit' THEN
      IF k IS NULL OR NOT EXISTS (SELECT 1 FROM lab_cmdb_keys() x WHERE x = k) OR k !~ '^(server|service|guest):' THEN
        rejected := rejected || jsonb_build_object('op', op, 'why', 'unknown CMDB item'); CONTINUE; END IF;
      SELECT details INTO cur FROM lab_cmdb_entity WHERE entity = k;
      touched := EXISTS (SELECT 1 FROM lab_cmdb_history WHERE entity = k AND kind = 'edit' AND coalesce(actor, '') NOT IN ('scout', 'overseer'));
      d := '{}';
      FOREACH f IN ARRAY ARRAY['name', 'description', 'troubleshooting'] LOOP
        IF coalesce(op->'details'->>f, '') <> '' AND (NOT touched OR coalesce(cur->>f, '') = '') AND op->'details'->>f IS DISTINCT FROM cur->>f THEN
          d := d || jsonb_build_object(f, lab_left(op->'details'->>f, CASE f WHEN 'name' THEN 120 ELSE 1500 END));
        END IF;
      END LOOP;
      IF d = '{}' THEN rejected := rejected || jsonb_build_object('op', op->'entity', 'why', 'nothing to change (text a person wrote is kept)'); CONTINUE; END IF;
      res := lab_cmdb_operation(jsonb_build_object('action', 'cmdb_edit', 'entity', k, 'details', d, 'actor', 'scout'));
      IF res ? 'error' THEN rejected := rejected || jsonb_build_object('op', op->'entity', 'why', res->>'error'); CONTINUE; END IF;
      INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail, status)
        VALUES (rid, 'polished', k, format('Updated %s of %s', (SELECT string_agg(x, ' and ') FROM jsonb_object_keys(d) x), coalesce(d->>'name', cur->>'name', k)),
                jsonb_build_object('entity', k, 'set', d, 'before', coalesce(cur, '{}') - 'target' - 'port', 'why', lab_left(op->>'why', 300)), 'done');
      done := done + 1;
    ELSIF op->>'action' = 'cmdb_discover' THEN
      IF disc >= 5 OR k IS NULL OR k !~ '^server:' THEN rejected := rejected || jsonb_build_object('op', op, 'why', 'max 5 server discoveries per run'); CONTINUE; END IF;
      res := lab_cmdb_operation(jsonb_build_object('action', 'cmdb_discover', 'entity', k, 'target', substring(k FROM 8), 'actor', 'scout',
               'message', lab_left(coalesce(op->>'why', 'Scout: refresh services'), 300)));
      IF res ? 'error' THEN rejected := rejected || jsonb_build_object('op', op->'entity', 'why', res->>'error'); CONTINUE; END IF;
      disc := disc + 1; done := done + 1;
    ELSIF op->>'action' = 'note' THEN
      UPDATE lab_scout_finding SET detail = detail || jsonb_build_object('identified', lab_left(op->>'note', 400),
             'text', (detail->>'text') || ' Scout: ' || lab_left(op->>'note', 400))
       WHERE kind = 'new' AND status = 'open' AND subject = coalesce(op->>'addr', substring(k FROM 8));
      IF FOUND THEN done := done + 1; ELSE rejected := rejected || jsonb_build_object('op', op, 'why', 'no open new-device case for that address'); END IF;
    ELSE
      rejected := rejected || jsonb_build_object('op', op, 'why', 'action not allowed for the Scout');
    END IF;
  END LOOP;
  RETURN jsonb_build_object('ok', true, 'applied', done, 'rejected', rejected);
END $$;

CREATE OR REPLACE FUNCTION lab_scout_finish(tok text, rid int, rep jsonb, failed boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r lab_scout_run; terminal text := CASE WHEN failed THEN 'error' ELSE 'success' END;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  UPDATE lab_scout_run SET status = CASE WHEN failed THEN 'error' ELSE 'done' END, finished_at = clock_timestamp(), report = rep,
    summary = (SELECT coalesce(jsonb_object_agg(kind, n), '{}') FROM (SELECT kind, count(*) n FROM lab_scout_finding WHERE run_id = rid GROUP BY kind) c)
   WHERE id = rid AND status = 'running' RETURNING * INTO r;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false); END IF;
  IF r.runtime = 'native' THEN
    UPDATE lab_activity SET status = terminal, stopped_at = r.finished_at,
      path = lab_native_terminal_path(path, terminal, r.finished_at),
      native_trace = jsonb_build_object('swept', r.swept, 'findings', r.summary),
      output = CASE WHEN NOT failed THEN format('%s addresses observed.', coalesce(r.swept, 0)) END,
      error = CASE WHEN failed THEN lab_left(rep->>'summary', 300) END
      WHERE slug = 'scout' AND exec_id = r.exec_id AND status = 'running';
  END IF;
  RETURN jsonb_build_object('ok', true);
END $$;

CREATE OR REPLACE FUNCTION lab_scout_native_cancel(e bigint) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE canceled_at timestamptz := clock_timestamp();
BEGIN
  UPDATE lab_scout_run SET status = 'error', finished_at = canceled_at,
    report = '{"summary":"Canceled by an operator","status":"canceled"}'
    WHERE exec_id = e AND runtime = 'native' AND status = 'running';
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native Scout run is no longer active'); END IF;
  UPDATE lab_activity SET status = 'canceled', stopped_at = canceled_at,
    path = lab_native_terminal_path(path, 'canceled', canceled_at),
    native_trace = '{"end":"Canceled by an operator"}'
    WHERE slug = 'scout' AND exec_id = e AND status = 'running';
  RETURN jsonb_build_object('ok', true, 'status', 'canceled');
END $$;

-- A complete evidence batch and its terminal report commit together.
CREATE OR REPLACE FUNCTION lab_scout_native_record(tok text, e bigint, obs jsonb, failure text DEFAULT NULL)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r lab_scout_run; ingested jsonb; summary_text text; eligible int; nets cidr[];
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('ok', false, 'error', 'unauthorized'); END IF;
  SELECT * INTO r FROM lab_scout_run WHERE exec_id = e AND runtime = 'native' AND status = 'running' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native Scout run is no longer active'); END IF;
  IF r.swept IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Native Scout already ingested its evidence');
  END IF;
  IF failure IS NULL THEN
    IF jsonb_typeof(obs->'hosts') IS DISTINCT FROM 'array' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Missing Scout observation batch');
    END IF;
    -- Check the same minimum as legacy ingestion before any native sighting writes.
    nets := lab_scout_nets();
    SELECT count(DISTINCT h.addr) INTO eligible
      FROM jsonb_to_recordset(obs->'hosts') h(addr text)
      WHERE lab_cmdb_target(h.addr) IS NOT NULL AND h.addr::inet <<= ANY (nets);
    IF eligible < 5 THEN
      failure := format('Sweep saw only %s eligible addresses; inventory was not updated.', eligible);
    ELSE
      ingested := lab_scout_ingest(tok, r.id, obs);
      IF ingested->>'ok' IS DISTINCT FROM 'true' THEN
        failure := coalesce(ingested->>'error', 'Scout inventory ingest failed');
      END IF;
    END IF;
  END IF;
  IF failure IS NULL AND lab_setting('scout.polish') = 'true'
     AND jsonb_array_length(ingested->'new') + jsonb_array_length(ingested->'unpolished') > 0 THEN
    UPDATE lab_activity SET path = lab_native_terminal_path(path, 'success', clock_timestamp()) ||
      jsonb_build_array(jsonb_build_object('n', 'Polish inventory', 'type', 'lmChatOpenAi', 's', 'running',
        't', round(extract(epoch FROM clock_timestamp()) * 1000)))
      WHERE slug = 'scout' AND exec_id = e;
    RETURN jsonb_build_object('ok', true, 'worklist', ingested);
  END IF;
  summary_text := coalesce(lab_left(failure, 300), format('%s addresses observed.', ingested->>'swept'));
  PERFORM lab_scout_finish(tok, r.id, jsonb_build_object('summary', summary_text), failure IS NOT NULL);
  RETURN jsonb_build_object('ok', failure IS NULL, 'error', failure, 'swept', ingested->'swept');
END $$;

CREATE OR REPLACE FUNCTION lab_scout_native_polish(tok text, e bigint, ops jsonb, summary text, failure text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r lab_scout_run; applied jsonb;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('ok', false, 'error', 'unauthorized'); END IF;
  SELECT * INTO r FROM lab_scout_run WHERE exec_id = e AND runtime = 'native' AND status = 'running'
    AND swept >= 5 FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native Scout polish is no longer active'); END IF;
  IF failure IS NULL THEN
    applied := lab_scout_apply(tok, r.id, ops);
  END IF;
  PERFORM lab_scout_finish(tok, r.id, jsonb_build_object(
    'summary', concat_ws(' ', format('%s addresses observed.', r.swept), lab_left(coalesce(failure, summary), 500)),
    'applied', applied), failure IS NOT NULL);
  RETURN jsonb_build_object('ok', failure IS NULL, 'error', failure, 'applied', applied);
END $$;

-- Inbox buttons. approve: remove (missing/removal) or keep in CMDB (new); dismiss: keep (missing/removal) or ignore the device (new)
CREATE OR REPLACE FUNCTION lab_scout_decide(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE f lab_scout_finding; dec text := a->>'decision'; who text := lab_left(coalesce(nullif(a->>'by', ''), 'robin'), 60);
BEGIN
  SELECT * INTO f FROM lab_scout_finding WHERE id = nullif(a->>'id', '')::int AND status = 'open' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'already decided'); END IF;
  IF dec NOT IN ('approve', 'dismiss') THEN RETURN jsonb_build_object('ok', false, 'error', 'bad decision'); END IF;
  IF f.kind IN ('missing', 'removal') THEN
    IF dec = 'approve' THEN
      PERFORM lab_scout_retire(f.detail->>'entity', who, coalesce(f.detail->>'text', 'not answering'));
      UPDATE lab_scout_finding SET status = 'approved', decided_at = now(), decided_by = who, note = 'removed from the CMDB' WHERE id = f.id;
    ELSE
      UPDATE lab_scout_finding SET status = 'dismissed', decided_at = now(), decided_by = who, note = 'kept; not asked again for 30 days' WHERE id = f.id;
    END IF;
  ELSIF f.kind = 'new' THEN
    IF EXISTS (SELECT 1 FROM lab_scout_cmdb_alias(f.subject)) THEN
      UPDATE lab_scout_finding SET status = 'done', decided_at = now(), decided_by = who,
             note = 'acknowledged address of an existing CMDB host' WHERE id = f.id;
      RETURN jsonb_build_object('ok', true, 'changed', 1);
    END IF;
    IF dec = 'approve' THEN
      IF coalesce(f.detail->>'added', 'false') <> 'true' THEN
        PERFORM lab_cmdb_operation(jsonb_build_object('action', 'cmdb_edit', 'entity', 'server:' || f.subject, 'actor', who,
          'details', jsonb_build_object('name', f.detail->>'name', 'description', 'Found by the Scout. ' || coalesce(f.detail->>'text', ''))));
      END IF;
      UPDATE lab_scout_finding SET status = 'done', decided_at = now(), decided_by = who, note = 'kept in the CMDB' WHERE id = f.id;
    ELSE
      UPDATE lab_syndex_setting SET value = value || to_jsonb(f.subject), updated_at = now(), updated_by = who
       WHERE key = 'scout.ignore' AND NOT value ? f.subject;
      IF EXISTS (SELECT 1 FROM lab_cmdb_entity WHERE entity = 'server:' || f.subject) THEN
        PERFORM lab_scout_retire('server:' || f.subject, who, 'ignored new device');
      END IF;
      UPDATE lab_scout_finding SET status = 'dismissed', decided_at = now(), decided_by = who, note = 'ignored; added to the ignore list' WHERE id = f.id;
    END IF;
  ELSIF f.kind = 'changed' THEN
    -- approve: expected (closes the case); dismiss: not asked again about the same kind of change for 7 days
    UPDATE lab_scout_finding SET status = CASE WHEN dec = 'approve' THEN 'done' ELSE 'dismissed' END, decided_at = now(), decided_by = who,
           note = CASE WHEN dec = 'approve' THEN 'expected change' ELSE 'kept quiet for 7 days' END WHERE id = f.id;
  ELSE
    RETURN jsonb_build_object('ok', false, 'error', 'nothing to decide');
  END IF;
  RETURN jsonb_build_object('ok', true, 'changed', 1);
END $$;

-- Agents page: KPIs and the log. Each KPI counts with the same predicate as its filter (agents.js SF).
-- plpgsql: it reads sql/scout_inventory.sql, which loads after this file
CREATE OR REPLACE FUNCTION lab_scout_view() RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  RETURN lab_scout_brief() || jsonb_build_object(
    'new_7d', (SELECT count(*) FROM lab_scout_finding WHERE kind = 'new' AND created_at > now() - interval '7 days'),
    'missing', (SELECT count(*) FROM lab_scout_finding WHERE kind IN ('missing', 'removal') AND status = 'open'),
    'polished_7d', (SELECT count(*) FROM lab_scout_finding WHERE kind = 'polished' AND created_at > now() - interval '7 days'),
    'changed_open', (SELECT count(*) FROM lab_scout_finding WHERE kind = 'changed' AND status = 'open'),
    'inventory', lab_scout_device_kpis(),   -- sql/scout_inventory.sql
    'removed_30d', (SELECT count(*) FROM lab_scout_finding WHERE (kind = 'retired' OR kind IN ('missing', 'removal') AND status = 'approved')
                      AND coalesce(decided_at, created_at) > now() - interval '30 days'),
    'runs', coalesce((SELECT jsonb_agg(to_jsonb(r) - 'report' || jsonb_build_object('summary_text', r.report->>'summary') ORDER BY r.id DESC)
                       FROM (SELECT * FROM lab_scout_run ORDER BY id DESC LIMIT 14) r), '[]'),
    'findings', coalesce((SELECT jsonb_agg(to_jsonb(f) ORDER BY f.id DESC) FROM (
                  SELECT * FROM lab_scout_finding WHERE status = 'open' OR coalesce(decided_at, created_at) > now() - interval '30 days'
                  ORDER BY id DESC LIMIT 300) f), '[]'));
END $$;
