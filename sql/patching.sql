-- Patch state, TLS certificate expiry and the patch agent's records.
-- Collectors: tools/cmdb_worker.py patches / certs (also at the end of the daily sweep on worker-example).
-- Patch agent: tools/patch_agent.py (worker-example, agents-cmdb-patch.timer), security updates only, snapshot first.
-- Health kinds `patches` and `certs` (health/README.md) judge this data through lab_patch_feeds().
-- Apply before sql/health.sql (lab_health_view calls lab_patch_feeds) and before sql/agent_api.sql.

-- left() for display text (first file in SQL_FILES, so every later file may use it). The DB is SQL_ASCII, so left() counts bytes and can split a UTF-8 character;
-- a UTF8 client (n8n) then rejects the whole result. This drops a trailing partial character.
CREATE OR REPLACE FUNCTION lab_left(t text, n int) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE b bytea; len int; i int; c int; need int;
BEGIN
  IF t IS NULL OR octet_length(t) <= n THEN RETURN t; END IF;
  b := convert_to(left(t, n), 'SQL_ASCII'); len := length(b);
  FOR i IN REVERSE len .. greatest(1, len - 3) LOOP
    c := get_byte(b, i - 1);
    IF c < 128 THEN RETURN left(t, n); END IF;          -- ASCII: nothing split
    IF c >= 192 THEN                                     -- lead byte: is its sequence complete?
      need := CASE WHEN c >= 240 THEN 4 WHEN c >= 224 THEN 3 ELSE 2 END;
      RETURN CASE WHEN len - i + 1 >= need THEN left(t, n) ELSE left(t, i - 1) END;
    END IF;
  END LOOP;
  RETURN left(t, n);
END $$;

-- Site settings (first file in SQL_FILES, so every later file may use them): one installation's hosts, networks and
-- names from syndex.toml, loaded by `tools/deploy.sh settings` (tools/siteconf.py sql) as lab_settings rows
-- 'site.<key>' holding JSON. Functions read them at call time; an unset key reads as NULL / an empty list.
CREATE TABLE IF NOT EXISTS lab_settings (key text PRIMARY KEY, value text NOT NULL);
CREATE OR REPLACE FUNCTION lab_site(k text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT value::jsonb FROM lab_settings WHERE key = 'site.' || k $$;
-- scalar as text ('' -> NULL); arrays and tables come back as JSON text
CREATE OR REPLACE FUNCTION lab_site_text(k text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT nullif(lab_site(k) #>> '{}', '') $$;
CREATE OR REPLACE FUNCTION lab_site_list(k text) RETURNS text[] LANGUAGE sql STABLE AS $$
  SELECT coalesce((SELECT array_agg(x ORDER BY i) FROM jsonb_array_elements_text(
    CASE WHEN jsonb_typeof(lab_site(k)) = 'array' THEN lab_site(k) END) WITH ORDINALITY t(x, i)), '{}') $$;
-- Hosts where nothing changes without approval: syndex.toml ssh.protected_hosts, changed per host by an admin under
-- Agent settings > Protected hosts. A choice there wins over the file. Read through lab_protected_hosts() only.
CREATE TABLE IF NOT EXISTS lab_host_protection (
  host text PRIMARY KEY, protected boolean NOT NULL, changed_by text NOT NULL, changed_at timestamptz NOT NULL DEFAULT now());
CREATE OR REPLACE FUNCTION lab_protected_hosts() RETURNS text[] LANGUAGE sql STABLE AS $$
  SELECT coalesce(array_agg(h ORDER BY h), '{}') FROM (
    SELECT h FROM unnest(lab_site_list('ssh.protected_hosts')) h
     WHERE NOT EXISTS (SELECT FROM lab_host_protection p WHERE p.host = h AND NOT p.protected)
    UNION SELECT host FROM lab_host_protection WHERE protected) x $$;
-- a bare IPv4 address inside site.networks (the address check every host-taking action uses)
CREATE OR REPLACE FUNCTION lab_site_addr_ok(a text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN a ~ '^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$'
    THEN EXISTS (SELECT 1 FROM unnest(lab_site_list('site.networks')) n WHERE a::inet <<= n::cidr) ELSE false END $$;
-- regex-escape a setting for use inside a pattern
CREATE OR REPLACE FUNCTION lab_site_re(s text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT regexp_replace(s, '([.^$*+?()\[\]{}|\\/-])', '\\\1', 'g') $$;

-- One row per host the sweep reached. observed_at = last good collection; checked_at = last attempt.
CREATE TABLE IF NOT EXISTS lab_host_patch (
  host             text PRIMARY KEY,
  observed_at      timestamptz,
  checked_at       timestamptz NOT NULL DEFAULT now(),
  error            text,
  os               text,
  virt             text,
  pkg_manager      text,
  unattended       boolean,
  security_n       int NOT NULL DEFAULT 0,
  other_n          int NOT NULL DEFAULT 0,
  security         jsonb NOT NULL DEFAULT '[]',   -- [{name, from, to, kernel?}]
  other            jsonb NOT NULL DEFAULT '[]',
  removals         jsonb NOT NULL DEFAULT '[]',
  security_since   timestamptz,                   -- first collection that saw pending security updates (NULL: none)
  other_since      timestamptz,
  reboot_required  boolean,
  reboot_since     timestamptz,                   -- /var/run/reboot-required mtime, or first sight of a newer kernel
  reboot_pkgs      jsonb NOT NULL DEFAULT '[]',
  kernel_running   text,
  kernel_installed text,
  kernel_pending   boolean,
  boot_at          timestamptz,
  lists_at         timestamptz                    -- newest apt list: data is as fresh as this
);
-- Installed packages built by Proxmox {name: version}, for the vendor CVE sweep (sql/wazuh_agent.sql)
ALTER TABLE lab_host_patch ADD COLUMN IF NOT EXISTS vendor_packages jsonb NOT NULL DEFAULT '{}';

-- One row per Traefik-served hostname (Host(...) rules of the internal Traefik), probed with SNI at that Traefik.
CREATE TABLE IF NOT EXISTS lab_tls_cert (
  hostname    text PRIMARY KEY,
  traefik     text NOT NULL,
  router      text,
  observed_at timestamptz NOT NULL DEFAULT now(),
  not_after   timestamptz,
  issuer      text,
  subject     text,
  verified    boolean,       -- chain and name valid for this hostname
  error       text
);

-- Patch agent: one row per host per run (dry_run rows are the report).
CREATE TABLE IF NOT EXISTS lab_patch_run (
  id          bigserial PRIMARY KEY,
  run_id      text NOT NULL,
  mode        text NOT NULL CHECK (mode IN ('dry_run', 'apply')),
  host        text NOT NULL,
  status      text NOT NULL,   -- planned | nothing | skipped | applied | rolled_back | failed | plan_requested
  detail      text,
  guest       text,            -- guest:<node ip>:<vmid>
  snapshot    text,
  packages    jsonb NOT NULL DEFAULT '[]',   -- security packages applied (or planned)
  held        jsonb NOT NULL DEFAULT '{}',   -- {kernel: [...], other: n, reboot: bool}: left for Robin
  health      jsonb NOT NULL DEFAULT '{}',   -- {before: {check: status}, after: {...}, failed: [...]}
  plan_id     int,             -- kuma_command id of the approval request
  started_at  timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);
CREATE INDEX IF NOT EXISTS lab_patch_run_run ON lab_patch_run (run_id);
CREATE INDEX IF NOT EXISTS lab_patch_run_host ON lab_patch_run (host, started_at DESC);

-- off | dry_run (default: report only) | apply
INSERT INTO lab_settings VALUES ('patch_mode', 'dry_run') ON CONFLICT DO NOTHING;
-- extra hosts the patch agent never touches (comma separated), on top of lab_patch_protected()
INSERT INTO lab_settings VALUES ('patch_protected', '') ON CONFLICT DO NOTHING;
-- non-security updates become an approval request once they have waited this long (a reboot need always asks)
INSERT INTO lab_settings VALUES ('patch_other_after_days', '30') ON CONFLICT DO NOTHING;
-- hosts whose pending restart goes to the approval batch instead of an automatic container restart (comma separated),
-- e.g. a backup server busy at night
INSERT INTO lab_settings VALUES ('patch_restart_ask', '') ON CONFLICT DO NOTHING;
-- at most this many approval requests per run
INSERT INTO lab_settings VALUES ('patch_max_plans', '5') ON CONFLICT DO NOTHING;
-- Proxmox nodes with updates or a pending reboot: 'ask' = one approval per weekly run for a rolling update and reboot
-- (one node at a time, each back and healthy before the next), 'off' = only record them
INSERT INTO lab_settings VALUES ('patch_node_reboots', 'ask') ON CONFLICT DO NOTHING;


-- Hosts the patch agent never changes: Proxmox nodes, the site's core hosts in lab_patch_protected_host (Postgres,
-- Traefik, storage, router, jumphost, n8n, Wazuh ...: site data, seeded from site/sql/), the protected hosts
-- (lab_protected_hosts, where automatic repair asks first), lab_settings patch_protected and personal devices.
CREATE TABLE IF NOT EXISTS lab_patch_protected_host (host text PRIMARY KEY, why text NOT NULL);
CREATE OR REPLACE FUNCTION lab_patch_protected() RETURNS TABLE (host text, why text) LANGUAGE sql STABLE AS $$
  SELECT p.host, p.why FROM lab_patch_protected_host p
  UNION SELECT DISTINCT g.host, 'Proxmox node' FROM lab_cmdb_guest g
  UNION SELECT split_part(e.entity, ':', 2), 'Proxmox node' FROM lab_cmdb_entity e
   WHERE e.entity LIKE 'server:%' AND EXISTS (SELECT 1 FROM lab_cmdb_relation r WHERE r.parent = e.entity AND r.kind = 'hosted_on' AND r.state = 'current')
  UNION SELECT h, 'protected host' FROM unnest(lab_protected_hosts()) h
   WHERE h NOT IN (SELECT host FROM lab_patch_protected_host)
  -- Syndex itself: restarting its hub or database host would stop the patch run and every agent
  UNION SELECT lab_site_text('hub.host'), 'Syndex hub' WHERE lab_site_text('hub.host') IS NOT NULL
  UNION SELECT lab_site_text('db.host'), 'Syndex database' WHERE lab_site_text('db.host') IS NOT NULL
  UNION SELECT trim(x), 'lab_settings patch_protected'
   FROM unnest(string_to_array((SELECT value FROM lab_settings WHERE key = 'patch_protected'), ',')) x WHERE trim(x) <> ''
  -- personal devices (setting wazuh.personal_devices) are updated by their owner
  UNION SELECT split_part(e.entity, ':', 2), 'personal device' FROM lab_cmdb_entity e
   WHERE e.entity LIKE 'server:%' AND lab_personal_device(e.details->>'name', split_part(e.entity, ':', 2))
  UNION SELECT x, 'personal device' FROM jsonb_array_elements_text(coalesce(lab_setting_json('wazuh.personal_devices'), '[]')) x
   WHERE x ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$';
$$;


-- The guest a server runs in (guest:<node ip>:<vmid>), from the MAC match (resolves_to) or a declared runs_on.
CREATE OR REPLACE FUNCTION lab_patch_guest(p_host text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT g FROM (
    SELECT r.child g, 1 o FROM lab_cmdb_relation r
     WHERE r.parent = 'server:' || p_host AND r.kind = 'resolves_to' AND r.child LIKE 'guest:%' AND r.state = 'current'
    UNION ALL
    SELECT r.parent, 2 FROM lab_cmdb_relation r
     WHERE r.child = 'server:' || p_host AND r.kind = 'runs_on' AND r.parent LIKE 'guest:%' AND r.state = 'current') q
  ORDER BY o, g LIMIT 1;
$$;


-- Compact data the health kinds judge (health_due 'feeds'): patches by host, certs by Traefik address.
CREATE OR REPLACE FUNCTION lab_patch_feeds() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'now', extract(epoch FROM now())::bigint,
    'patches', coalesce((SELECT jsonb_object_agg(host, jsonb_strip_nulls(jsonb_build_object(
        'observed_at', extract(epoch FROM observed_at)::bigint, 'error', error, 'pkg_manager', pkg_manager,
        'security_n', security_n, 'other_n', other_n,
        'security', (SELECT jsonb_agg(x->>'name') FROM (SELECT x FROM jsonb_array_elements(security) x LIMIT 8) q),
        'kernel_security', (SELECT bool_or(x ? 'kernel') FROM jsonb_array_elements(security) x),
        'security_since', extract(epoch FROM security_since)::bigint,
        'reboot_required', reboot_required OR kernel_pending, 'reboot_since', extract(epoch FROM reboot_since)::bigint,
        'kernel_running', kernel_running, 'kernel_installed', kernel_installed,
        'lists_at', extract(epoch FROM lists_at)::bigint)))
      FROM lab_host_patch), '{}'),
    'certs', coalesce((SELECT jsonb_object_agg(traefik, rows) FROM (
        SELECT traefik, jsonb_agg(jsonb_strip_nulls(jsonb_build_object('host', hostname, 'not_after', extract(epoch FROM not_after)::bigint,
                 'issuer', issuer, 'verified', verified, 'error', error, 'observed_at', extract(epoch FROM observed_at)::bigint))
                 ORDER BY not_after NULLS FIRST) rows
        FROM lab_tls_cert WHERE observed_at > now() - interval '7 days' GROUP BY traefik) t), '{}'));
$$;


CREATE OR REPLACE FUNCTION lab_patch_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; r jsonb; n int := 0; old lab_host_patch; i int; g jsonb; pkgs text[]; rid bigint;
        sec int; oth int; rb boolean; kp boolean; nodes boolean;
BEGIN
  PERFORM set_config('lab.actor', lab_left(coalesce(nullif(a->>'actor', ''), 'patch'), 60), true);

  IF op = 'patch_status' THEN
    -- collector rows (tools/collect_inventory.py patch_state), up to 25 per call
    IF jsonb_typeof(a->'hosts') IS DISTINCT FROM 'array' OR jsonb_array_length(a->'hosts') > 25 THEN
      RETURN jsonb_build_object('error', 'hosts: array of at most 25');
    END IF;
    FOR r IN SELECT * FROM jsonb_array_elements(a->'hosts') LOOP
      IF NOT lab_site_addr_ok(coalesce(r->>'host', '')) THEN RETURN jsonb_build_object('error', 'bad host ' || coalesce(r->>'host', '?')); END IF;
      SELECT * INTO old FROM lab_host_patch WHERE host = r->>'host';
      IF NOT coalesce((r->>'ok')::boolean, false) THEN   -- keep the last good data, record the failure
        INSERT INTO lab_host_patch (host, checked_at, error) VALUES (r->>'host', now(), lab_left(coalesce(r->>'error', 'not reached'), 300))
        ON CONFLICT (host) DO UPDATE SET checked_at = now(), error = EXCLUDED.error;
        n := n + 1; CONTINUE;
      END IF;
      sec := jsonb_array_length(coalesce(r->'security', '[]')); oth := jsonb_array_length(coalesce(r->'other', '[]'));
      rb := coalesce((r->>'reboot_required')::boolean, false); kp := coalesce((r->>'kernel_pending')::boolean, false);
      INSERT INTO lab_host_patch AS t (host, observed_at, checked_at, error, os, virt, pkg_manager, unattended, security_n, other_n,
          security, other, removals, security_since, other_since, reboot_required, reboot_since, reboot_pkgs,
          kernel_running, kernel_installed, kernel_pending, boot_at, lists_at, vendor_packages)
      VALUES (r->>'host', now(), now(), lab_left(r->>'error', 300), lab_left(r->>'os', 60), lab_left(r->>'virt', 20), lab_left(r->>'pkg_manager', 10),
          (r->>'unattended')::boolean, sec, oth,
          coalesce(r->'security', '[]'), coalesce((SELECT jsonb_agg(x) FROM (SELECT x FROM jsonb_array_elements(r->'other') x LIMIT 200) q), '[]'),
          coalesce(r->'removals', '[]'),
          CASE WHEN sec > 0 THEN coalesce(old.security_since, now()) END,
          CASE WHEN oth > 0 THEN coalesce(old.other_since, now()) END,
          rb,
          CASE WHEN rb AND (r->>'reboot_flag_at') ~ '^[0-9]{9,11}$' THEN to_timestamp((r->>'reboot_flag_at')::bigint)
               WHEN rb OR kp THEN coalesce(old.reboot_since, now()) END,
          coalesce(r->'reboot_pkgs', '[]'), lab_left(r->>'kernel_running', 80), lab_left(r->>'kernel_installed', 80), kp,
          CASE WHEN (r->>'boot_at') ~ '^[0-9]{9,11}$' THEN to_timestamp((r->>'boot_at')::bigint) END,
          CASE WHEN (r->>'lists_at') ~ '^[0-9]{9,11}$' THEN to_timestamp((r->>'lists_at')::bigint) END,
          CASE WHEN jsonb_typeof(r->'vendor_packages') = 'object' THEN r->'vendor_packages' ELSE '{}' END)
      ON CONFLICT (host) DO UPDATE SET observed_at = EXCLUDED.observed_at, checked_at = EXCLUDED.checked_at, error = EXCLUDED.error,
          os = EXCLUDED.os, virt = EXCLUDED.virt, pkg_manager = EXCLUDED.pkg_manager, unattended = EXCLUDED.unattended,
          security_n = EXCLUDED.security_n, other_n = EXCLUDED.other_n, security = EXCLUDED.security, other = EXCLUDED.other,
          removals = EXCLUDED.removals, security_since = EXCLUDED.security_since, other_since = EXCLUDED.other_since,
          reboot_required = EXCLUDED.reboot_required, reboot_since = EXCLUDED.reboot_since, reboot_pkgs = EXCLUDED.reboot_pkgs,
          kernel_running = EXCLUDED.kernel_running, kernel_installed = EXCLUDED.kernel_installed, kernel_pending = EXCLUDED.kernel_pending,
          boot_at = EXCLUDED.boot_at, lists_at = EXCLUDED.lists_at, vendor_packages = EXCLUDED.vendor_packages;
      n := n + 1;
    END LOOP;
    RETURN jsonb_build_object('ok', true, 'stored', n);

  ELSIF op = 'patch_tls' THEN
    -- certificate probes (tools/cmdb_worker.py certs), up to 50 per call; finish=true drops hostnames not seen for 3 days
    -- and, with started + traefik, that Traefik's hostnames the finished run did not see
    IF jsonb_typeof(a->'certs') IS DISTINCT FROM 'array' OR jsonb_array_length(a->'certs') > 50 THEN
      RETURN jsonb_build_object('error', 'certs: array of at most 50');
    END IF;
    FOR r IN SELECT * FROM jsonb_array_elements(a->'certs') LOOP
      IF coalesce(r->>'hostname', '') !~ '^[a-z0-9][a-z0-9.-]{0,252}$' OR NOT lab_site_addr_ok(coalesce(r->>'traefik', '')) THEN
        RETURN jsonb_build_object('error', 'bad cert row ' || coalesce(r->>'hostname', '?'));
      END IF;
      INSERT INTO lab_tls_cert (hostname, traefik, router, observed_at, not_after, issuer, subject, verified, error)
      VALUES (r->>'hostname', r->>'traefik', lab_left(r->>'router', 120), now(),
              CASE WHEN (r->>'not_after') ~ '^[0-9]{9,11}$' THEN to_timestamp((r->>'not_after')::bigint) END,
              lab_left(r->>'issuer', 120), lab_left(r->>'subject', 200), (r->>'verified')::boolean, lab_left(r->>'error', 300))
      ON CONFLICT (hostname) DO UPDATE SET traefik = EXCLUDED.traefik, router = EXCLUDED.router, observed_at = now(),
        not_after = EXCLUDED.not_after, issuer = EXCLUDED.issuer, subject = EXCLUDED.subject, verified = EXCLUDED.verified, error = EXCLUDED.error;
      n := n + 1;
    END LOOP;
    IF (a->>'finish')::boolean THEN
      DELETE FROM lab_tls_cert WHERE observed_at < now() - interval '3 days';
      -- a finished run probed every hostname its Traefik routes now: hostnames of that Traefik it did not see
      -- left with their router, so drop them instead of alerting on them for 3 more days
      IF (a->>'started') ~ '^[0-9]{9,11}$' AND lab_site_addr_ok(coalesce(a->>'traefik', '')) THEN
        DELETE FROM lab_tls_cert WHERE traefik = a->>'traefik' AND observed_at < to_timestamp((a->>'started')::bigint);
      END IF;
    END IF;
    RETURN jsonb_build_object('ok', true, 'stored', n);

  ELSIF op = 'patch_run' THEN
    -- tools/patch_agent.py: insert (no id) or update (id) one host's row. Applied security packages queue a re-check of the
    -- host's open Wazuh CVE findings for those packages, so the Wazuh agent closes the ones that are fixed now.
    IF coalesce(a->>'run_id', '') !~ '^[A-Za-z0-9_.:-]{6,60}$' OR a->>'mode' NOT IN ('dry_run', 'apply')
       OR NOT lab_site_addr_ok(coalesce(a->>'host', '')) OR coalesce(a->>'status', '') !~ '^[a-z_]{3,20}$' THEN
      RETURN jsonb_build_object('error', 'bad patch run');
    END IF;
    IF a->>'id' ~ '^[0-9]+$' THEN
      UPDATE lab_patch_run SET status = a->>'status', detail = lab_left(a->>'detail', 4000), guest = coalesce(a->>'guest', guest),
             snapshot = coalesce(a->>'snapshot', snapshot), packages = coalesce(a->'packages', packages), held = coalesce(a->'held', held),
             health = coalesce(a->'health', health), plan_id = coalesce((a->>'plan_id')::int, plan_id),
             finished_at = CASE WHEN (a->>'final')::boolean THEN now() ELSE finished_at END
       WHERE id = (a->>'id')::bigint AND run_id = a->>'run_id' RETURNING id INTO rid;
      IF rid IS NULL THEN RETURN jsonb_build_object('error', 'no such patch run row'); END IF;
    ELSE
      INSERT INTO lab_patch_run (run_id, mode, host, status, detail, guest, snapshot, packages, held, health, plan_id, finished_at)
      VALUES (a->>'run_id', a->>'mode', a->>'host', a->>'status', lab_left(a->>'detail', 4000), a->>'guest', a->>'snapshot',
              coalesce(a->'packages', '[]'), coalesce(a->'held', '{}'), coalesce(a->'health', '{}'), (a->>'plan_id')::int,
              CASE WHEN (a->>'final')::boolean THEN now() END)
      RETURNING id INTO rid;
    END IF;
    IF a->>'mode' = 'apply' AND a->>'status' = 'applied' THEN
      SELECT array_agg(x->>'name') INTO pkgs FROM jsonb_array_elements(coalesce(a->'packages', '[]')) x;
      UPDATE wazuh_alert_group SET recheck_requested_at = clock_timestamp(), snoozed_until = NULL,
             recheck_note = 'Patch agent installed security updates on ' || (a->>'host') || ' (run ' || (a->>'run_id') || '); check whether this CVE is fixed and close it if so.'
       WHERE agent = a->>'host' AND status IN ('needs_action', 'error') AND recheck_requested_at IS NULL
         AND substring(description FROM '^CVE-[0-9]+-[0-9]+ affects (.+)$') = ANY(coalesce(pkgs, '{}'));
      GET DIAGNOSTICS n = ROW_COUNT;
    END IF;
    RETURN jsonb_build_object('ok', true, 'id', rid, 'wazuh_rechecks', n);

  ELSIF op = 'patch_plan' THEN
    -- one approval request (repair plan) per host for what the agent may not do alone: kernel, reboot, non-security.
    -- Same host asked within 6 days and not answered: not asked again.
    IF NOT lab_site_addr_ok(coalesce(a->>'host', '')) OR length(coalesce(a->>'command', '')) NOT BETWEEN 10 AND 4000 THEN
      RETURN jsonb_build_object('error', 'bad plan');
    END IF;
    IF EXISTS (SELECT 1 FROM lab_patch_protected() p WHERE p.host = a->>'host') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'protected host');
    END IF;
    SELECT id INTO i FROM kuma_command WHERE agent = 'patch' AND host = a->>'host' AND class = 'repair_plan'
       AND requested_at > now() - interval '6 days' AND (status IN ('pending', 'approved') OR (status = 'expired' AND late_status IS NULL))
     ORDER BY id DESC LIMIT 1;
    IF FOUND THEN RETURN jsonb_build_object('ok', true, 'id', i, 'existing', true); END IF;
    g := kuma_gate(jsonb_build_object('agent', 'patch', 'service', 'patching', 'host', a->>'host', 'command', a->>'command',
                                      'class', 'repair_plan', 'reason', lab_left(a->>'reason', 1500)));
    RETURN jsonb_build_object('ok', true, 'id', (g->>'id')::int, 'status', g->>'status');

  ELSIF op = 'patch_batch' THEN
    -- One approval per patch run for every host the agent may not patch alone. It does not expire: Robin approves it when
    -- awake and the agent runs it in the next maintenance window, re-checking each host first. A new batch replaces an
    -- unanswered older one. command = one line per host: '<host>  <what>'.
    -- A node batch (every line '<node> node-reboot ...') updates and reboots Proxmox nodes one at a time; it may only
    -- name Proxmox nodes and replaces only an older node batch, so host and node batches wait side by side.
    IF length(coalesce(a->>'command', '')) NOT BETWEEN 10 AND 4000 THEN RETURN jsonb_build_object('error', 'bad batch'); END IF;
    nodes := split_part(split_part(a->>'command', E'\n', 1), ' ', 2) = 'node-reboot';
    IF EXISTS (SELECT 1 FROM regexp_split_to_table(a->>'command', E'\n') l
               WHERE l <> '' AND (NOT lab_site_addr_ok(split_part(l, ' ', 1))
                                  OR (split_part(l, ' ', 2) = 'node-reboot') <> nodes
                                  OR (NOT nodes AND split_part(l, ' ', 1) IN (SELECT host FROM lab_patch_protected()))
                                  OR (nodes AND split_part(l, ' ', 1) NOT IN (SELECT host FROM lab_patch_protected() WHERE why = 'Proxmox node')))) THEN
      RETURN jsonb_build_object('error', CASE WHEN nodes THEN 'node batch names a host that is not a Proxmox node'
                                              ELSE 'batch names a protected or unknown host' END);
    END IF;
    INSERT INTO kuma_command (agent, service, host, command, class, reason, status)
    VALUES ('patch', 'patching', NULL, a->>'command', 'patch_batch', lab_left(a->>'reason', 1500), 'pending') RETURNING id INTO i;
    UPDATE kuma_command SET status = 'denied', decided_at = now(), note = 'replaced by patch batch #' || i
     WHERE agent = 'patch' AND class = 'patch_batch' AND status = 'pending' AND id <> i
       AND (split_part(split_part(command, E'\n', 1), ' ', 2) = 'node-reboot') = nodes;
    RETURN jsonb_build_object('ok', true, 'id', i);

  ELSIF op = 'patch_batch_done' THEN
    UPDATE kuma_command SET late_status = 'done', late_at = now(), late_output = lab_left(a->>'output', 4000)
     WHERE id = (a->>'id')::int AND agent = 'patch' AND class = 'patch_batch' AND status = 'approved' AND late_status IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', n = 1);

  ELSIF op = 'patch_view' THEN
    -- the lab workers read patch views through the action webhook (same as lab_view 'patch_*')
    RETURN lab_patch_view(a->>'view', coalesce(a->>'slug', ''));

  ELSIF op = 'patch_poll' THEN
    -- the agent waits for Robin's answer during the approval window; afterwards the plan is a late plan in the Inbox
    IF coalesce(a->>'plan_id', '') !~ '^[0-9]+$' OR NOT EXISTS (SELECT 1 FROM kuma_command WHERE id = (a->>'plan_id')::int AND agent = 'patch') THEN
      RETURN jsonb_build_object('error', 'no such patch plan');
    END IF;
    RETURN kuma_poll((a->>'plan_id')::int);
  END IF;
  RETURN jsonb_build_object('error', 'unknown patch action');
END $$;


-- lab_view('patch_*', s)
--   patch_status       every host: pending security/other updates, reboot, kernel, plus the latest patch-agent result
--   patch_tls_targets  hostnames the certs collector probes (internal Traefik Host rules, public domains only)
--   patch_candidates   for the patch agent: mode, maintenance window, hosts with their guest and protection
--   patch_feeds        what the patches / certs health kinds judge (tools/health.py test)
--   patch_runs         s = run_id (default: latest run) rows of one patch-agent run
CREATE OR REPLACE FUNCTION lab_patch_view(v text, s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF v = 'patch_status' THEN
    RETURN jsonb_build_object(
      'observed_at', (SELECT max(observed_at) FROM lab_host_patch),
      'hosts', coalesce((SELECT jsonb_agg(to_jsonb(p) - 'other' - 'vendor_packages' || jsonb_build_object(
          'name', (SELECT details->>'name' FROM lab_cmdb_entity WHERE entity = 'server:' || p.host),
          'protected', (SELECT why FROM lab_patch_protected() x WHERE x.host = p.host LIMIT 1),
          'guest', lab_patch_guest(p.host),
          'other_sample', (SELECT jsonb_agg(x->>'name') FROM (SELECT x FROM jsonb_array_elements(p.other) x LIMIT 10) q),
          'last_run', (SELECT jsonb_build_object('run_id', run_id, 'mode', mode, 'status', status, 'at', started_at, 'detail', lab_left(detail, 300))
                       FROM lab_patch_run r WHERE r.host = p.host ORDER BY id DESC LIMIT 1))
        ORDER BY p.security_n DESC, p.host) FROM lab_host_patch p WHERE s = '' OR p.host = s), '[]'));
  ELSIF v = 'patch_tls_targets' THEN
    RETURN jsonb_build_object('targets', coalesce((SELECT jsonb_agg(DISTINCT jsonb_build_object('hostname', lower(m[1]), 'traefik', r.evidence->>'traefik',
                                       'router', split_part(r.child, ':', 4)))
      FROM lab_cmdb_relation r, regexp_matches(r.evidence->>'rule', 'Host\(`([^`]+)`\)', 'g') m
      WHERE r.kind = 'exposed_by' AND r.state = 'current' AND lab_site_addr_ok(r.evidence->>'traefik')
        AND lower(m[1]) ~ '(^|\.)(example\.net|example\.edu)$'), '[]'));
  ELSIF v = 'patch_candidates' THEN
    RETURN jsonb_build_object(
      'mode', coalesce((SELECT value FROM lab_settings WHERE key = 'patch_mode'), 'dry_run'),
      'maintenance', lab_maintenance_active(),
      'maintenance_enabled', lab_setting('maintenance.enabled') = 'true',
      'other_after_days', coalesce((SELECT value::int FROM lab_settings WHERE key = 'patch_other_after_days'), 30),
      'max_plans', coalesce((SELECT value::int FROM lab_settings WHERE key = 'patch_max_plans'), 5),
      'node_reboots', coalesce((SELECT value FROM lab_settings WHERE key = 'patch_node_reboots'), 'ask'),
      -- approved patch batches not run yet, and when the last full apply run started (the timer is daily; a full run weekly)
      'approved_batches', coalesce((SELECT jsonb_agg(jsonb_build_object('id', id, 'command', command) ORDER BY id) FROM kuma_command
         WHERE agent = 'patch' AND class = 'patch_batch' AND status = 'approved' AND late_status IS NULL), '[]'),
      'last_full_apply', (SELECT max(started_at) FROM lab_patch_run WHERE mode = 'apply' AND run_id LIKE 'apply-%'),
      -- Proxmox node name -> the address the agent reaches it on (corosync ring addresses are not reachable)
      'nodes', coalesce((SELECT jsonb_object_agg(node, host) FROM (SELECT DISTINCT ON (node) node, host FROM lab_cmdb_guest ORDER BY node, observed_at DESC) n), '{}'),
      'hosts', coalesce((SELECT jsonb_agg(jsonb_build_object('host', p.host, 'virt', p.virt, 'os', p.os, 'pkg_manager', p.pkg_manager,
          'name', (SELECT details->>'name' FROM lab_cmdb_entity WHERE entity = 'server:' || p.host),
          'observed_at', p.observed_at, 'security_n', p.security_n, 'other_n', p.other_n, 'other_since', p.other_since,
          'reboot', coalesce(p.reboot_required, false) OR coalesce(p.kernel_pending, false), 'reboot_since', p.reboot_since,
          'protected', (SELECT why FROM lab_patch_protected() x WHERE x.host = p.host LIMIT 1),
          'restart_ask', p.host = ANY(SELECT trim(x) FROM unnest(string_to_array(
             (SELECT value FROM lab_settings WHERE key = 'patch_restart_ask'), ',')) x),
          'guest', lab_patch_guest(p.host)) ORDER BY p.host)
        FROM lab_host_patch p WHERE p.observed_at > now() - interval '8 days' AND p.pkg_manager = 'apt'), '[]'));
  ELSIF v = 'patch_feeds' THEN
    RETURN lab_patch_feeds();
  ELSIF v = 'patch_runs' THEN
    RETURN jsonb_build_object('rows', coalesce((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.status, r.host) FROM lab_patch_run r
      WHERE r.run_id = coalesce(nullif(s, ''), (SELECT run_id FROM lab_patch_run ORDER BY id DESC LIMIT 1))), '[]'));
  END IF;
  RETURN jsonb_build_object('error', 'unknown patch view');
END $$;
