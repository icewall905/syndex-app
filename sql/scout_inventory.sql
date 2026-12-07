-- Scout device inventory (syndex). Idempotent; plpgsql throughout (resolved at call time).
-- A device is one physical/virtual box, keyed by MAC (LAN), WireGuard key (overlay) or, failing both, its IP.
-- Addresses, identity changes and open ports are kept with first/last seen. Sources:
--   sweep  nightly nmap -sn on the LAN (syndex-scout)
--   arp    OPNsense ARP table, dhcp Kea leases, wg WireGuard handshakes (syndex-scout-watch, every 5 min, passive)
--   scan   careful single-host nmap (TCP + version + OS, UDP names for new/changed devices)
-- Load order: lab_agent.sql (finding kinds), scout.sql (settings, findings), then this file.

-- ================================================================ tables
CREATE TABLE IF NOT EXISTS lab_scout_device (
  id serial PRIMARY KEY,
  ident text NOT NULL UNIQUE,            -- mac:aa:bb:.. | wg:<pubkey> | ip:198.51.100.5
  mac text, wg_key text,
  name text,                             -- best name from scans (NetBIOS, mDNS) or DHCP
  hostname text,                         -- DNS / DHCP hostname
  vendor text, os text, os_accuracy int,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  last_source text, last_addr text, first_addr text,
  scanned_at timestamptz, open_ports int
);
ALTER TABLE lab_scout_device ADD COLUMN IF NOT EXISTS first_addr text;
CREATE INDEX IF NOT EXISTS lab_scout_device_last_addr ON lab_scout_device (last_addr);

CREATE TABLE IF NOT EXISTS lab_scout_device_addr (
  device_id int NOT NULL REFERENCES lab_scout_device(id) ON DELETE CASCADE,
  addr text NOT NULL,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  source text,
  PRIMARY KEY (device_id, addr)
);
CREATE INDEX IF NOT EXISTS lab_scout_device_addr_addr ON lab_scout_device_addr (addr, last_seen DESC);

-- identity history: one row per change (first seen, new address, MAC moved, hostname/OS/vendor/name changed)
CREATE TABLE IF NOT EXISTS lab_scout_observation (
  id bigserial PRIMARY KEY,
  device_id int NOT NULL REFERENCES lab_scout_device(id) ON DELETE CASCADE,
  at timestamptz NOT NULL DEFAULT now(),
  source text NOT NULL, field text NOT NULL, old text, new text
);
CREATE INDEX IF NOT EXISTS lab_scout_observation_dev ON lab_scout_observation (device_id, at DESC);

CREATE TABLE IF NOT EXISTS lab_scout_service (
  device_id int NOT NULL REFERENCES lab_scout_device(id) ON DELETE CASCADE,
  proto text NOT NULL, port int NOT NULL,
  service text, product text, version text, extra text,
  first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(), gone_at timestamptz,
  PRIMARY KEY (device_id, proto, port)
);

-- careful scans, one host at a time. mode: full = TCP+version+OS then UDP names; os = TCP+version+OS; tcp = TCP connect+version only
CREATE TABLE IF NOT EXISTS lab_scout_scan (
  id serial PRIMARY KEY,
  device_id int NOT NULL REFERENCES lab_scout_device(id) ON DELETE CASCADE,
  addr text NOT NULL,
  reason text NOT NULL CHECK (reason IN ('new','changed','stale','manual')),
  mode text NOT NULL CHECK (mode IN ('full','os','tcp')),
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','done','error','skipped')),
  queued_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz, finished_at timestamptz,
  exec_id text, result jsonb, error text
);
CREATE UNIQUE INDEX IF NOT EXISTS lab_scout_scan_open ON lab_scout_scan (device_id) WHERE state IN ('queued','running');

-- MAC vendor prefixes (tools/load_oui.py); nmap's own table on the jumphost is from 2024
CREATE TABLE IF NOT EXISTS lab_scout_oui (prefix text PRIMARY KEY, vendor text NOT NULL);
INSERT INTO lab_scout_oui VALUES ('BC2411', 'Proxmox Server Solutions GmbH') ON CONFLICT DO NOTHING;


-- ================================================================ helpers
CREATE OR REPLACE FUNCTION lab_scout_vendor(mac text, given text) RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE v text;
BEGIN
  IF coalesce(given, '') <> '' THEN RETURN lab_left(given, 80); END IF;
  IF mac IS NULL OR mac !~* '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$' THEN RETURN NULL; END IF;
  SELECT vendor INTO v FROM lab_scout_oui WHERE prefix = upper(replace(lab_left(mac, 8), ':', ''));
  IF v IS NOT NULL THEN RETURN v; END IF;
  -- locally administered bit: phones and laptops on private Wi-Fi addresses, VMs with made-up MACs
  IF substr(lower(mac), 2, 1) IN ('2', '6', 'a', 'e') THEN RETURN 'Private (randomized) MAC'; END IF;
  RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION lab_scout_in_scope(addr text) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF lab_cmdb_target(addr) IS NULL THEN RETURN false; END IF;
  RETURN addr::inet <<= ANY (lab_scout_nets());
END $$;

CREATE OR REPLACE FUNCTION lab_scout_no_scan(addr text, mac text) RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM jsonb_array_elements_text(coalesce(lab_setting_json('scout.no_scan'), '[]')) x
                 WHERE lower(x) IN (lower(addr), lower(coalesce(mac, '-')), 'server:' || lower(addr)));
$$;

CREATE OR REPLACE FUNCTION lab_scout_note(dev int, src text, f text, o text, n text) RETURNS void LANGUAGE sql AS $$
  INSERT INTO lab_scout_observation (device_id, source, field, old, new) VALUES (dev, src, f, lab_left(o, 300), lab_left(n, 300));
$$;

-- one sighting of one host from any source. h = {addr, mac?, vendor?, hostname?, wg?}
-- Returns the identity's initial/previous address and whether this address is new to it.
CREATE OR REPLACE FUNCTION lab_scout_seen(src text, h jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE a text := h->>'addr'; m text := nullif(lower(lab_left(h->>'mac', 17)), ''); w text := nullif(lab_left(h->>'wg', 60), '');
  hn text := nullif(lab_left(h->>'hostname', 160), ''); v text; idt text; d lab_scout_device; created boolean := false;
  prev_addr text; initial_addr text := a; new_addr boolean := true;
  prev record; prev_mac text;
BEGIN
  IF NOT coalesce(lab_scout_in_scope(a), false) THEN RETURN NULL; END IF;
  IF m IS NOT NULL AND m !~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$' THEN m := NULL; END IF;
  IF m IN ('ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00') THEN m := NULL; END IF;
  v := lab_scout_vendor(m, h->>'vendor');
  idt := CASE WHEN m IS NOT NULL THEN 'mac:' || m WHEN w IS NOT NULL THEN 'wg:' || w ELSE 'ip:' || a END;

  SELECT * INTO d FROM lab_scout_device WHERE ident = idt FOR UPDATE;
  IF NOT FOUND AND idt NOT LIKE 'ip:%' THEN
    -- an IP-only device on this address becomes this MAC/peer
    UPDATE lab_scout_device SET ident = idt, mac = coalesce(m, mac), wg_key = coalesce(w, wg_key)
     WHERE ident = 'ip:' || a RETURNING * INTO d;
    IF FOUND THEN PERFORM lab_scout_note(d.id, src, 'identity', 'ip:' || a, idt); END IF;
  ELSIF NOT FOUND THEN
    -- no MAC in this sighting (routed or ARP-less): the MAC/peer device that held the address in the last day
    SELECT dv.* INTO d FROM lab_scout_device_addr x JOIN lab_scout_device dv ON dv.id = x.device_id
     WHERE x.addr = a AND x.last_seen > now() - interval '1 day' ORDER BY x.last_seen DESC LIMIT 1;
  END IF;

  -- who held this address before (MAC moved = replaced box, DHCP reuse or spoofing)
  IF m IS NOT NULL THEN
    SELECT dv.id, dv.mac INTO prev FROM lab_scout_device_addr x JOIN lab_scout_device dv ON dv.id = x.device_id
     WHERE x.addr = a AND dv.mac IS NOT NULL AND dv.mac <> m AND x.last_seen > now() - interval '30 days'
       AND dv.last_addr = a ORDER BY x.last_seen DESC LIMIT 1;
    IF FOUND THEN prev_mac := prev.mac; END IF;
  END IF;

  IF d.id IS NULL THEN
    INSERT INTO lab_scout_device (ident, mac, wg_key, hostname, vendor, last_source, last_addr, first_addr)
    VALUES (idt, m, w, hn, v, src, a, a) RETURNING * INTO d;
    created := true;
    PERFORM lab_scout_note(d.id, src, 'first_seen', NULL, a || coalesce(' ' || m, '') || coalesce(' ' || hn, ''));
  ELSE
    prev_addr := d.last_addr;
    -- A sweep can record several addresses in one transaction with the same timestamp.
    initial_addr := coalesce(d.first_addr, (
      SELECT split_part(o.new, ' ', 1) FROM lab_scout_observation o
      WHERE o.device_id = d.id AND o.field = 'first_seen' ORDER BY o.id LIMIT 1
    ), prev_addr, a);
    new_addr := NOT EXISTS (SELECT 1 FROM lab_scout_device_addr aa WHERE aa.device_id = d.id AND aa.addr = a);
    IF hn IS NOT NULL AND hn IS DISTINCT FROM d.hostname THEN PERFORM lab_scout_note(d.id, src, 'hostname', d.hostname, hn); END IF;
    IF v IS NOT NULL AND d.vendor IS NULL THEN PERFORM lab_scout_note(d.id, src, 'vendor', NULL, v); END IF;
    IF a IS DISTINCT FROM d.last_addr THEN PERFORM lab_scout_note(d.id, src, 'address', d.last_addr, a); END IF;
    UPDATE lab_scout_device SET hostname = coalesce(hn, hostname), vendor = coalesce(vendor, v),
      mac = coalesce(mac, m), wg_key = coalesce(wg_key, w), last_seen = now(), last_source = src, last_addr = a,
      first_addr = initial_addr
     WHERE id = d.id;
  END IF;
  IF prev_mac IS NOT NULL THEN
    PERFORM lab_scout_note(d.id, src, 'mac_on_address', prev_mac, m);
    UPDATE lab_scout_device SET last_addr = NULL WHERE id = prev.id AND last_addr = a;
  END IF;

  INSERT INTO lab_scout_device_addr AS x (device_id, addr, source) VALUES (d.id, a, src)
  ON CONFLICT (device_id, addr) DO UPDATE SET last_seen = now(), source = EXCLUDED.source;
  RETURN jsonb_build_object('id', d.id, 'created', created, 'prev_addr', prev_addr, 'prev_mac', prev_mac,
    'initial_addr', initial_addr, 'new_addr', new_addr, 'mac', m, 'vendor', v, 'hostname', hn);
END $$;

-- what the inventory knows about an address, one line for the AI polish prompt
CREATE OR REPLACE FUNCTION lab_scout_facts(a text) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT nullif(concat_ws(' ',
    CASE WHEN d.vendor IS NOT NULL THEN 'Vendor ' || d.vendor || '.' END,
    CASE WHEN d.name IS NOT NULL THEN 'Calls itself ' || d.name || '.' END,
    CASE WHEN d.os IS NOT NULL THEN format('OS %s (%s%%).', d.os, d.os_accuracy) END,
    (SELECT 'Open: ' || string_agg(v.proto || '/' || v.port || coalesce(' ' || nullif(concat_ws(' ', v.service, v.product, v.version), ''), ''), ', ') || '.'
       FROM (SELECT * FROM lab_scout_service WHERE device_id = d.id AND gone_at IS NULL ORDER BY proto DESC, port LIMIT 15) v),
    CASE WHEN d.scanned_at IS NULL THEN 'Not scanned yet.' END,
    format('Seen since %s via %s.', to_char(d.first_seen AT TIME ZONE 'UTC', 'DD Mon YYYY'), d.last_source)), '')
  FROM lab_scout_device d WHERE d.last_addr = a ORDER BY d.last_seen DESC LIMIT 1;
$$;

-- Build the Inbox summary when it is read. A lease, scan or CMDB update may
-- have arrived after the initial sighting. Match by finding MAC or device ID
-- so evidence from a new occupant of the same address is not inherited.
CREATE OR REPLACE FUNCTION lab_scout_new_context(a text, info jsonb, opened timestamptz)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH device AS (
    SELECT dv.* FROM lab_scout_device_addr x JOIN lab_scout_device dv ON dv.id = x.device_id
    WHERE x.addr = a
      AND CASE WHEN info->>'mac' IS NOT NULL THEN dv.mac = info->>'mac'
               WHEN info->>'device_id' IS NOT NULL THEN dv.id::text = info->>'device_id'
               ELSE dv.first_seen <= opened END
    ORDER BY x.last_seen DESC, dv.id DESC LIMIT 1
  )
  SELECT info || jsonb_strip_nulls(jsonb_build_object(
    'device_id', d.id,
    'entity', alias.entity,
    'known_alias', alias.entity IS NOT NULL,
    'name', coalesce(alias.name, label.name),
    'hostname', nullif(d.hostname, ''),
    'identity_title', CASE WHEN alias.entity IS NOT NULL
      THEN format('%s is already in the CMDB (%s)', alias.name, a)
      WHEN label.name IS NOT NULL THEN format('New device %s (%s)', label.name, a)
      ELSE format('Unidentified device at %s', a) END,
    'text', concat_ws(' ',
      CASE WHEN alias.entity IS NOT NULL THEN format('The CMDB lists %s as the LAN address of %s%s. Canonical address %s.',
        a, alias.name, CASE WHEN alias.server_type = 'pve' THEN ' (Proxmox)' ELSE '' END, alias.addr) END,
      format('Reported %s via %s.', to_char(opened AT TIME ZONE 'UTC', 'DD Mon HH24:MI'),
        CASE info->>'source' WHEN 'arp' THEN 'the router ARP table' WHEN 'dhcp' THEN 'a DHCP lease'
        WHEN 'wg' THEN 'a WireGuard handshake' WHEN 'sweep' THEN 'the nightly sweep' ELSE 'Scout' END),
      CASE WHEN label.name IS NOT NULL THEN format('%s: %s.',
        CASE WHEN d.name IS NOT NULL THEN 'Advertised name'
             WHEN o.source = 'dhcp' OR (o.source IS NULL AND info->>'source' = 'dhcp') THEN 'DHCP hostname'
             ELSE 'Observed hostname' END, label.name)
        WHEN alias.entity IS NULL THEN 'No hostname found.' END,
      CASE WHEN coalesce(d.mac, info->>'mac') IS NOT NULL THEN
        'MAC ' || coalesce(d.mac, info->>'mac') || coalesce(' (adapter vendor: ' || coalesce(d.vendor, info->>'vendor') || ')', '') || '.' END,
      CASE WHEN other.addrs IS NOT NULL THEN 'The same Scout identity was also seen at ' || other.addrs || '.' END,
      CASE WHEN d.os IS NOT NULL THEN format('OS fingerprint: %s (%s%% match).', d.os, d.os_accuracy) END,
      CASE WHEN ports.services IS NOT NULL THEN 'Last observed services: ' || ports.services || '.' END,
      CASE s.state WHEN 'queued' THEN 'Follow-up scan queued.'
        WHEN 'running' THEN 'Follow-up scan in progress.'
        WHEN 'error' THEN 'Last scan did not complete: ' || lab_left(coalesce(nullif(s.error, ''), 'no result'), 140) || '.'
        WHEN 'skipped' THEN 'Identification scan skipped.'
        WHEN 'done' THEN CASE WHEN ports.services IS NULL THEN 'Last scan reported no open services on the ports it checked.' END
        ELSE CASE WHEN d.scanned_at IS NULL AND alias.entity IS NULL THEN 'No scan result yet.' END END,
      CASE WHEN alias.entity IS NULL THEN nullif(info->>'identified', '') END)
  ))
  FROM (VALUES (1)) seed(n)
  LEFT JOIN device d ON true
  LEFT JOIN LATERAL lab_scout_cmdb_alias(a) alias ON true
  LEFT JOIN LATERAL (SELECT coalesce(nullif(d.name, ''), nullif(d.hostname, ''), nullif(info->>'hostname', '')) AS name) label ON true
  LEFT JOIN LATERAL (SELECT source FROM lab_scout_observation
    WHERE device_id = d.id AND (field = 'hostname' AND new = d.hostname OR field = 'first_seen')
    ORDER BY id DESC LIMIT 1) o ON true
  LEFT JOIN LATERAL (SELECT state, error FROM lab_scout_scan
    WHERE device_id = d.id AND addr = a ORDER BY id DESC LIMIT 1) s ON true
  LEFT JOIN LATERAL (SELECT string_agg(x.addr, ', ' ORDER BY x.last_seen DESC) AS addrs
    FROM (SELECT addr, last_seen FROM lab_scout_device_addr WHERE device_id = d.id AND addr <> a
      ORDER BY last_seen DESC LIMIT 4) x) other ON true
  LEFT JOIN LATERAL (SELECT string_agg(concat_ws(' ', v.proto || '/' || v.port, nullif(v.service, ''),
      nullif(v.product, ''), nullif(v.version, '')), ', ' ORDER BY v.proto, v.port) AS services
    FROM (SELECT * FROM lab_scout_service WHERE device_id = d.id AND gone_at IS NULL
      ORDER BY proto, port LIMIT 5) v) ports ON true
$$;

CREATE OR REPLACE FUNCTION lab_scout_queue_scan(dev int, a text, why text) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE m text; scanned timestamptz; md text;
BEGIN
  IF NOT coalesce(lab_scout_in_scope(a), false) THEN RETURN false; END IF;
  SELECT mac, scanned_at INTO m, scanned FROM lab_scout_device WHERE id = dev;
  IF NOT FOUND THEN RETURN false; END IF;
  IF lab_scout_ignored(a, m) THEN RETURN false; END IF;
  md := CASE WHEN lab_scout_no_scan(a, m) THEN 'tcp'
             WHEN scanned IS NULL OR why IN ('new', 'changed', 'manual') THEN 'full' ELSE 'os' END;
  INSERT INTO lab_scout_scan (device_id, addr, reason, mode) VALUES (dev, a, why, md) ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;

-- a device that is not in the CMDB: add it (scout.auto_add) and open a "new" Inbox case. rid is null for the watch.
CREATE OR REPLACE FUNCTION lab_scout_flag_new(rid int, src text, a text, m text, v text, hn text) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE nm text; txt text; auto_add boolean := lab_setting('scout.auto_add') = 'true';
BEGIN
  IF EXISTS (SELECT 1 FROM lab_scout_cmdb_alias(a))
     OR EXISTS (SELECT 1 FROM lab_scout_known() k WHERE k.addr = a) OR lab_scout_ignored(a, m)
     OR EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.kind = 'new' AND f.subject = a
                AND (f.status = 'open' OR f.created_at > now() - interval '30 days')) THEN RETURN false; END IF;
  nm := coalesce(nullif(split_part(hn, '.', 1), ''), a);
  txt := format('First seen %s (%s).%s%s', to_char(now() AT TIME ZONE 'UTC', 'DD Mon HH24:MI'),
    CASE src WHEN 'sweep' THEN 'nightly sweep' WHEN 'arp' THEN 'router ARP table' WHEN 'dhcp' THEN 'DHCP lease' WHEN 'wg' THEN 'WireGuard handshake' ELSE src END,
    CASE WHEN hn IS NOT NULL THEN ' Name ' || hn || '.' ELSE ' No DNS name.' END,
    CASE WHEN m IS NOT NULL THEN ' MAC ' || m || coalesce(' (' || v || ')', '') || '.' ELSE '' END);
  IF auto_add THEN
    PERFORM lab_cmdb_operation(jsonb_build_object('action', 'cmdb_edit', 'entity', 'server:' || a, 'actor', 'scout',
      'details', jsonb_build_object('name', nm, 'description', 'Found by the Scout. ' || txt)));
  END IF;
  INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail)
    VALUES (rid, 'new', a, CASE WHEN auto_add THEN format('New device %s (%s) added to the CMDB', nm, a)
                                ELSE format('New device on the network: %s (%s)', nm, a) END,
            jsonb_build_object('addr', a, 'entity', 'server:' || a, 'name', nm, 'hostname', hn, 'mac', m,
                               'vendor', v, 'added', auto_add, 'text', txt, 'source', src))
    ON CONFLICT DO NOTHING;
  RETURN FOUND;
END $$;

-- Remember both directions of an address's MAC change, even after the finding is closed.
CREATE TABLE IF NOT EXISTS lab_scout_reported_mac_pair (
  addr text NOT NULL,
  mac_low text NOT NULL,
  mac_high text NOT NULL,
  PRIMARY KEY (addr, mac_low, mac_high)
);

INSERT INTO lab_scout_reported_mac_pair (addr, mac_low, mac_high)
SELECT subject, least(lower(detail->>'old_mac'), lower(detail->>'mac')),
       greatest(lower(detail->>'old_mac'), lower(detail->>'mac'))
FROM lab_scout_finding
WHERE kind = 'changed' AND detail->>'what' = 'mac'
  AND lower(detail->>'old_mac') <> lower(detail->>'mac')
ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION lab_scout_flag_changed(rid int, a text, ttl text, d jsonb) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  IF lab_scout_ignored(a, d->>'mac') THEN RETURN false; END IF;
  IF EXISTS (SELECT 1 FROM lab_scout_finding WHERE kind = 'changed' AND subject = a AND status = 'dismissed'
             AND decided_at > now() - interval '7 days' AND detail->>'what' = d->>'what') THEN RETURN false; END IF;
  IF d->>'what' = 'mac' AND lower(d->>'old_mac') <> lower(d->>'mac') THEN
    INSERT INTO lab_scout_reported_mac_pair (addr, mac_low, mac_high)
    VALUES (a, least(lower(d->>'old_mac'), lower(d->>'mac')), greatest(lower(d->>'old_mac'), lower(d->>'mac')))
    ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RETURN false; END IF;
  END IF;
  INSERT INTO lab_scout_finding (run_id, kind, subject, title, detail) VALUES (rid, 'changed', a, ttl, d)
  ON CONFLICT (kind, subject) WHERE status = 'open'
  DO UPDATE SET title = EXCLUDED.title, detail = EXCLUDED.detail || jsonb_build_object('text',
       (lab_scout_finding.detail->>'text') || ' Also: ' || (EXCLUDED.detail->>'text'));
  RETURN true;
END $$;

-- one sighting plus what follows from it: new device, MAC change on a known address, scan queue
CREATE OR REPLACE FUNCTION lab_scout_take(rid int, src text, h jsonb, flag boolean) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r jsonb; a text := h->>'addr'; known record; cmdb_alias record; flagged boolean := false; changed boolean := false; dname text;
BEGIN
  r := lab_scout_seen(src, h);
  IF r IS NULL THEN RETURN NULL; END IF;
  SELECT * INTO cmdb_alias FROM lab_scout_cmdb_alias(a);
  IF flag THEN
    -- A known inventory identity at a new address is not new hardware. Keep the
    -- address observation and report it separately instead of opening a new case.
    IF a = r->>'initial_addr' AND cmdb_alias.entity IS NULL THEN
      flagged := lab_scout_flag_new(rid, src, a, r->>'mac', r->>'vendor', r->>'hostname');
    END IF;
    IF r->>'prev_mac' IS NOT NULL THEN
      SELECT k.entity, k.name INTO known
      FROM (SELECT cmdb_alias.entity AS entity, cmdb_alias.name AS name WHERE cmdb_alias.entity IS NOT NULL
            UNION ALL SELECT k.entity, k.name FROM lab_scout_known() k WHERE k.addr = a AND cmdb_alias.entity IS NULL) k;
      IF FOUND THEN
        -- The observation proves that this address changed MAC; it does not
        -- prove that the named CMDB device changed its own hardware identity.
        changed := lab_scout_flag_changed(rid, a, format('Address %s now answers with another MAC (previously %s)', a, coalesce(known.name, known.entity, 'the known device')),
          jsonb_build_object('what', 'mac', 'entity', known.entity, 'name', known.name, 'addr', a, 'device_id', (r->>'id')::int,
            'mac', r->>'mac', 'old_mac', r->>'prev_mac', 'vendor', r->>'vendor',
            'old_vendor', lab_scout_vendor(r->>'prev_mac', NULL),
            'text', format('Address %s previously answered with MAC %s%s and now answers with %s%s.',
                   a,
                   r->>'prev_mac', coalesce(' (' || lab_scout_vendor(r->>'prev_mac', NULL) || ')', ''),
                   r->>'mac', coalesce(' (' || (r->>'vendor') || ')', ''))));
      END IF;
    ELSIF (r->>'new_addr')::boolean AND r->>'prev_addr' IS NOT NULL AND r->>'prev_addr' <> a
      AND EXISTS (SELECT 1 FROM lab_scout_known() k WHERE k.addr IN (a, r->>'prev_addr'))
      -- Only a real overlap is worth a question: the old address answered within the last 15 minutes. Otherwise the
      -- device just took a new DHCP lease (phones and smart speakers do that every few hours) and the move is recorded.
      AND EXISTS (SELECT 1 FROM lab_scout_device_addr x WHERE x.device_id = (r->>'id')::int AND x.addr = r->>'prev_addr'
                  AND x.last_seen > now() - interval '15 minutes') THEN
        SELECT coalesce(r->>'hostname', dv.name, (SELECT k.name FROM lab_scout_known() k WHERE k.addr = r->>'prev_addr'
                          AND k.name !~ '^[0-9.]+$' LIMIT 1), dv.vendor || ' device', 'Known device')
          INTO dname FROM lab_scout_device dv WHERE dv.id = (r->>'id')::int;
        changed := lab_scout_flag_changed(rid, a,
          format('%s also seen at %s', dname, a),
          jsonb_build_object('what', 'address', 'name', dname,
            'old_addr', r->>'prev_addr', 'addr', a, 'device_id', (r->>'id')::int, 'mac', r->>'mac',
            'text', format('Observed the same %s at %s and %s.',
              coalesce('MAC ' || (r->>'mac'), 'WireGuard peer'), r->>'prev_addr', a)));
    END IF;
  END IF;
  IF flagged OR changed THEN PERFORM lab_scout_queue_scan((r->>'id')::int, a, CASE WHEN flagged THEN 'new' ELSE 'changed' END);
  ELSIF (r->>'created')::boolean AND flag AND cmdb_alias.entity IS NULL THEN PERFORM lab_scout_queue_scan((r->>'id')::int, a, 'stale');
  END IF;
  RETURN r || jsonb_build_object('flagged', flagged, 'changed', changed);
END $$;


-- ================================================================ passive watch (syndex-scout-watch, every 5 min)
-- two read-only calls on the router (root, csh) through wazuh-ssh-guard; each answer must stay under the SSH tool's
-- 12 000-character cap. 0: ARP table + Kea leases, 1: WireGuard handshakes + allowed IPs (keys cut to 16 chars).
CREATE OR REPLACE FUNCTION lab_scout_router_cmds() RETURNS jsonb LANGUAGE sql IMMUTABLE AS $f$
  SELECT jsonb_build_array(
    $c$echo ==ARP; arp -an | grep -v incomplete | cut -d' ' -f2,4; echo ==KEA; cut -d, -f1,2,5,9 /var/db/kea/kea-leases4.csv$c$,
    $c$echo ==WG; wg show wg0 latest-handshakes | awk '$2!=0{print substr($1,1,16),$2}'; echo ==AL; wg show wg0 allowed-ips | awk '{print substr($1,1,16),$2}'$c$);
$f$;

-- Internal rollout switch, separate from the operator's Scout Watch toggle.
CREATE OR REPLACE FUNCTION lab_scout_watch_runtime() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM lab_settings WHERE key = 'scout.watch_runtime') = 'native'
              THEN 'native' ELSE 'n8n' END;
$$;

CREATE OR REPLACE FUNCTION lab_scout_watch_start(tok text) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  IF lab_scout_watch_runtime() <> 'n8n' THEN RETURN jsonb_build_object('go', false, 'why', 'native worker owns watch'); END IF;
  IF lab_setting('scout.watch') <> 'true' THEN RETURN jsonb_build_object('go', false, 'why', 'watch is off'); END IF;
  -- the read-only guard counts commands per parent execution; old watch counters are noise
  DELETE FROM wazuh_tool_calls WHERE exec_id ~ ':(watch|scan:[0-9]+)$' AND last_at < now() - interval '1 day';
  IF lab_site_text('network.router') IS NULL THEN RETURN jsonb_build_object('go', false, 'why', 'no router (syndex.toml network.router)'); END IF;
  RETURN jsonb_build_object('go', true, 'host', lab_site_text('network.router'), 'commands', lab_scout_router_cmds());
END $$;

-- obs = {"hosts": [{addr, mac?, hostname?, wg?, src: arp|dhcp|wg}], "errors": [...]}
CREATE OR REPLACE FUNCTION lab_scout_watch_owned(tok text, obs jsonb, runtime text, run_id text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE h jsonb; r jsonb; n int := 0; nnew int := 0; nchg int := 0; newl jsonb := '[]';
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-scout-watch'));
  IF runtime IS DISTINCT FROM lab_scout_watch_runtime() OR lab_setting('scout.watch') IS DISTINCT FROM 'true' THEN
    RETURN jsonb_build_object('ok', true, 'skipped', true);
  END IF;
  IF runtime = 'native' AND coalesce(run_id, '') !~ '^native-watch:[a-f0-9]{32}$' THEN
    RETURN jsonb_build_object('error', 'invalid native Scout Watch run');
  END IF;
  PERFORM set_config('lab.actor', 'scout', true);
  -- DHCP first: its hostname rides along when the ARP row for the same MAC comes next
  FOR h IN SELECT x FROM jsonb_array_elements(coalesce(obs->'hosts', '[]')) x
           ORDER BY CASE x->>'src' WHEN 'dhcp' THEN 0 WHEN 'arp' THEN 1 ELSE 2 END LIMIT 1000 LOOP
    r := lab_scout_take(NULL, coalesce(h->>'src', 'arp'), h, nnew < 25);
    IF r IS NULL THEN CONTINUE; END IF;
    n := n + 1;
    IF (r->>'flagged')::boolean THEN nnew := nnew + 1; newl := newl || jsonb_build_array(h->>'addr'); END IF;
    IF (r->>'changed')::boolean THEN nchg := nchg + 1; END IF;
  END LOOP;
  -- one careful scan per tick: new/changed devices at once (scout.scan_new_now), stale rescans only in the nightly window
  RETURN jsonb_build_object('ok', true, 'seen', n, 'new', newl, 'changed', nchg, 'night', lab_scout_night(),
    'scans', CASE WHEN NOT lab_maintenance_active() AND (lab_scout_night() OR lab_setting('scout.scan_new_now') = 'true')
                  THEN lab_scout_scan_claim_inner(1, lab_scout_night(), run_id) ELSE '[]' END,
    'rate', least(50, greatest(5, coalesce(lab_setting('scout.max_rate')::int, 20))),
    'timing', CASE WHEN lab_setting('scout.timing') = 'T2' THEN 'T2' ELSE 'T3' END);
END $$;

CREATE OR REPLACE FUNCTION lab_scout_watch(tok text, obs jsonb) RETURNS jsonb LANGUAGE sql AS $$
  SELECT lab_scout_watch_owned(tok, obs, 'n8n', NULL);
$$;

-- ================================================================ careful scans
-- the nightly window: from scout.run_at for 4 hours (Copenhagen), while the nightly run is on
CREATE OR REPLACE FUNCTION lab_scout_night() RETURNS boolean LANGUAGE plpgsql STABLE AS $$
DECLARE loc timestamp := now() AT TIME ZONE 'UTC'; t time; tgt timestamp;
BEGIN
  IF lab_setting('scout.enabled') <> 'true' THEN RETURN false; END IF;
  t := lab_setting('scout.run_at')::time;
  tgt := CASE WHEN loc >= loc::date + t THEN loc::date + t ELSE loc::date - 1 + t END;
  RETURN loc < tgt + interval '4 hours';
END $$;

-- the exact commands; wazuh-ssh-guard only passes nmap in this shape (single host, rate cap, three safe scripts)
CREATE OR REPLACE FUNCTION lab_scout_scan_cmds(md text, a text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE rate int := least(50, greatest(5, coalesce(lab_setting('scout.max_rate')::int, 20)));
  t text := CASE WHEN lab_setting('scout.timing') = 'T2' THEN 'T2' ELSE 'T3' END;
  keep text := '<(address|hostname|port|state|service|osmatch|script) [^>]*>';
  tcp text; udp text;
BEGIN
  IF NOT lab_site_addr_ok(a) THEN RETURN '[]'; END IF;
  tcp := format('nmap %s -sV --version-light %s--top-ports 200 -%s --max-rate %s --max-retries 1 --host-timeout 150s -Pn -oX - %s | grep -oE %s | head -c 11000',
    CASE md WHEN 'tcp' THEN '-sT' ELSE '-sS' END, CASE md WHEN 'tcp' THEN '' ELSE '-O --osscan-limit ' END, t, rate, a, quote_literal(keep));
  IF md <> 'full' THEN RETURN jsonb_build_array(jsonb_build_object('part', 'tcp', 'command', tcp)); END IF;
  udp := format('nmap -sU -p 53,67,123,137,161,1900,5353 --script nbstat,dns-service-discovery,upnp-info -%s --max-rate %s --max-retries 1 --host-timeout 120s -Pn -n -oX - %s | grep -oE %s | head -c 11000',
    t, least(rate, 10), a, quote_literal(keep));
  RETURN jsonb_build_array(jsonb_build_object('part', 'tcp', 'command', tcp), jsonb_build_object('part', 'udp', 'command', udp));
END $$;

-- claim up to n queued scans (marks them running). nightly also queues stale devices first, up to scout.deep_per_night.
CREATE OR REPLACE FUNCTION lab_scout_scan_claim_inner(n int, nightly boolean, ex text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r record; out jsonb := '[]'; budget int := coalesce(lab_setting('scout.deep_per_night')::int, 10);
  cool int := coalesce(lab_setting('scout.deep_cooldown_days')::int, 30);
BEGIN
  UPDATE lab_scout_scan SET state = 'error', finished_at = now(), error = 'no result after 30 minutes'
   WHERE state = 'running' AND started_at < now() - interval '30 minutes';
  -- stale rescans already queued tonight count against the budget
  budget := budget - (SELECT count(*) FROM lab_scout_scan WHERE reason = 'stale' AND queued_at > now() - interval '12 hours');
  IF nightly AND budget > 0 THEN
    PERFORM lab_scout_queue_scan(d.id, d.last_addr, 'stale') FROM (
      SELECT dv.id, dv.last_addr FROM lab_scout_device dv
       WHERE dv.last_addr IS NOT NULL AND dv.last_seen > now() - interval '2 days'
         AND (dv.scanned_at IS NULL OR dv.scanned_at < now() - make_interval(days => cool))
         AND lab_scout_in_scope(dv.last_addr) AND NOT lab_scout_ignored(dv.last_addr, dv.mac)
         AND NOT EXISTS (SELECT 1 FROM lab_scout_scan s WHERE s.device_id = dv.id AND s.state IN ('queued', 'running'))
         AND NOT EXISTS (SELECT 1 FROM lab_scout_scan s WHERE s.device_id = dv.id AND s.state = 'error' AND s.finished_at > now() - interval '7 days')
       ORDER BY dv.scanned_at NULLS FIRST, dv.first_seen DESC LIMIT budget) d;
  END IF;
  FOR r IN SELECT s.id, s.addr, s.mode, s.reason, s.device_id FROM lab_scout_scan s
            WHERE s.state = 'queued' AND (nightly OR s.reason IN ('new', 'changed', 'manual'))
            ORDER BY CASE s.reason WHEN 'manual' THEN 0 WHEN 'new' THEN 1 WHEN 'changed' THEN 2 ELSE 3 END, s.id
            LIMIT greatest(0, n) FOR UPDATE SKIP LOCKED LOOP
    UPDATE lab_scout_scan SET state = 'running', started_at = now(), exec_id = ex WHERE id = r.id;
    out := out || jsonb_build_array(jsonb_build_object('id', r.id, 'addr', r.addr, 'mode', r.mode, 'reason', r.reason,
      'device_id', r.device_id, 'cmds', lab_scout_scan_cmds(r.mode, r.addr)));
  END LOOP;
  RETURN out;
END $$;

CREATE OR REPLACE FUNCTION lab_scout_scan_claim(tok text, n int, nightly boolean, ex text) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-scout-scan'));
  RETURN jsonb_build_object('scans', lab_scout_scan_claim_inner(n, nightly, ex));
END $$;

-- obs = {os, os_accuracy, hostname, names: {netbios, mdns: [..], upnp}, ports: [{proto, port, state, service, product, version, extra}],
--        parts: ["tcp","udp"], up: bool, error?}
CREATE OR REPLACE FUNCTION lab_scout_scan_done(tok text, sid int, obs jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE s lab_scout_scan; d lab_scout_device; p jsonb; first_scan boolean; ins boolean; newports text[] := '{}'; nm text;
  os_new text; summary text; ports_txt text; fam_old text; fam_new text;
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  SELECT * INTO s FROM lab_scout_scan WHERE id = sid AND state = 'running' FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'scan is not running'); END IF;
  IF obs->>'error' IS NOT NULL OR NOT coalesce((obs->>'up')::boolean, false) THEN
    UPDATE lab_scout_scan SET state = 'error', finished_at = now(), result = obs,
      error = lab_left(coalesce(obs->>'error', 'host did not answer the scan'), 400) WHERE id = sid;
    RETURN jsonb_build_object('ok', true, 'state', 'error');
  END IF;
  SELECT * INTO d FROM lab_scout_device WHERE id = s.device_id FOR UPDATE;
  first_scan := d.scanned_at IS NULL;
  PERFORM set_config('lab.actor', 'scout', true);

  -- ports seen in this scan's parts
  FOR p IN SELECT x FROM jsonb_array_elements(coalesce(obs->'ports', '[]')) x
            WHERE x->>'state' = 'open' AND (x->>'port') ~ '^[0-9]{1,5}$' LIMIT 300 LOOP
    INSERT INTO lab_scout_service AS v (device_id, proto, port, service, product, version, extra)
    VALUES (d.id, coalesce(p->>'proto', 'tcp'), (p->>'port')::int, lab_left(p->>'service', 60), lab_left(p->>'product', 120), lab_left(p->>'version', 80), lab_left(p->>'extra', 160))
    ON CONFLICT (device_id, proto, port) DO UPDATE SET last_seen = now(), gone_at = NULL,
      service = coalesce(EXCLUDED.service, v.service), product = coalesce(EXCLUDED.product, v.product),
      version = coalesce(EXCLUDED.version, v.version), extra = coalesce(EXCLUDED.extra, v.extra)
    RETURNING (xmax = 0) INTO ins;
    IF ins THEN
      newports := newports || (coalesce(p->>'proto', 'tcp') || '/' || (p->>'port') || coalesce(' ' || (p->>'service'), ''));
      IF NOT first_scan THEN PERFORM lab_scout_note(d.id, 'scan', 'port_opened', NULL, newports[array_length(newports, 1)]); END IF;
    END IF;
  END LOOP;
  -- ports that this kind of scan covers but no longer answer
  UPDATE lab_scout_service v SET gone_at = now() WHERE v.device_id = d.id AND v.gone_at IS NULL AND v.last_seen < now() - interval '1 minute'
     AND v.proto = ANY (ARRAY(SELECT jsonb_array_elements_text(coalesce(obs->'parts', '["tcp"]')))::text[]);

  os_new := CASE WHEN coalesce((obs->>'os_accuracy')::int, 0) >= 85 THEN lab_left(obs->>'os', 120) END;
  IF os_new IS NOT NULL AND os_new IS DISTINCT FROM d.os THEN PERFORM lab_scout_note(d.id, 'scan', 'os', d.os, os_new); END IF;
  nm := coalesce(nullif(obs->'names'->>'netbios', ''), nullif(obs->'names'->'mdns'->>0, ''), nullif(obs->'names'->>'upnp', ''));
  IF nm IS NOT NULL AND nm IS DISTINCT FROM d.name THEN PERFORM lab_scout_note(d.id, 'scan', 'name', d.name, nm); END IF;
  IF nullif(obs->>'hostname', '') IS NOT NULL AND obs->>'hostname' IS DISTINCT FROM d.hostname THEN
    PERFORM lab_scout_note(d.id, 'scan', 'hostname', d.hostname, obs->>'hostname'); END IF;
  UPDATE lab_scout_device SET os = coalesce(os_new, os), os_accuracy = CASE WHEN os_new IS NOT NULL THEN (obs->>'os_accuracy')::int ELSE os_accuracy END,
    name = coalesce(lab_left(nm, 120), name), vendor = coalesce(vendor, lab_scout_vendor(coalesce(mac, obs->>'mac'), obs->>'vendor')), hostname = coalesce(nullif(lab_left(obs->>'hostname', 160), ''), hostname), scanned_at = now(),
    open_ports = (SELECT count(*) FROM lab_scout_service WHERE device_id = d.id AND gone_at IS NULL)
   WHERE id = d.id RETURNING * INTO d;
  UPDATE lab_scout_scan SET state = 'done', finished_at = now(), result = obs WHERE id = sid;

  SELECT string_agg(v.proto || '/' || v.port || coalesce(' ' || nullif(concat_ws(' ', v.service, v.product, v.version), ''), ''), ', ' ORDER BY v.proto DESC, v.port)
    INTO ports_txt FROM (SELECT * FROM lab_scout_service WHERE device_id = d.id AND gone_at IS NULL ORDER BY proto DESC, port LIMIT 12) v;
  summary := concat_ws(' ', CASE WHEN d.os IS NOT NULL THEN format('OS %s (%s%%).', d.os, d.os_accuracy) END,
    CASE WHEN nm IS NOT NULL THEN format('Calls itself %s.', nm) END,
    CASE WHEN ports_txt IS NOT NULL THEN 'Open: ' || ports_txt || '.' ELSE 'No open ports among the top 200.' END);
  -- the open "new" case for this address shows what the scan found
  UPDATE lab_scout_finding SET detail = detail || jsonb_build_object('scan', summary, 'device_id', d.id,
         'text', (detail->>'text') || ' Scan: ' || summary)
   WHERE kind = 'new' AND status = 'open' AND subject = s.addr AND NOT detail ? 'scan'
     AND coalesce(detail->>'mac', d.mac, '') = coalesce(d.mac, '')
     AND coalesce(detail->>'device_id', d.id::text) = d.id::text;
  -- a known device that opened ports or changed OS family since its last scan
  fam_old := split_part(coalesce((SELECT o.old FROM lab_scout_observation o WHERE o.device_id = d.id AND o.field = 'os' ORDER BY o.id DESC LIMIT 1), ''), ' ', 1);
  fam_new := split_part(coalesce(os_new, ''), ' ', 1);
  IF NOT first_scan AND (array_length(newports, 1) > 0 OR (fam_old <> '' AND fam_new <> '' AND fam_old <> fam_new)) THEN
    PERFORM lab_scout_flag_changed(NULL, s.addr, format('%s (%s): %s', coalesce(d.name, d.hostname, s.addr), s.addr,
        CASE WHEN array_length(newports, 1) > 0 THEN 'new open port' || CASE WHEN array_length(newports, 1) > 1 THEN 's' ELSE '' END ELSE 'OS changed' END),
      jsonb_build_object('what', CASE WHEN array_length(newports, 1) > 0 THEN 'ports' ELSE 'os' END, 'addr', s.addr, 'device_id', d.id,
        'entity', 'server:' || s.addr, 'mac', d.mac, 'ports', to_jsonb(newports), 'os', d.os,
        'text', concat_ws(' ', CASE WHEN array_length(newports, 1) > 0 THEN 'Newly open: ' || array_to_string(newports, ', ') || '.' END,
                          CASE WHEN fam_old <> fam_new AND fam_new <> '' AND fam_old <> '' THEN format('OS was %s, now %s.', fam_old, d.os) END)));
  END IF;
  RETURN jsonb_build_object('ok', true, 'state', 'done', 'device_id', d.id, 'summary', summary, 'new_ports', to_jsonb(newports));
END $$;

-- The native worker uses the same inventory and scan queue as the legacy workflow.
CREATE OR REPLACE FUNCTION lab_scout_watch_worker(tok text, payload jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE run_id text := payload->>'run_id'; sid int; router text := lab_site_text('network.router');
BEGIN
  IF NOT lab_token_ok(tok) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  IF payload->>'action' = 'start' THEN
    RETURN jsonb_build_object('go', lab_scout_watch_runtime() = 'native'
      AND coalesce(lab_setting('scout.watch') = 'true', false) AND router IS NOT NULL, 'router', router);
  END IF;
  IF coalesce(run_id, '') !~ '^native-watch:[a-f0-9]{32}$' THEN
    RETURN jsonb_build_object('error', 'invalid native Scout Watch run');
  END IF;
  IF payload->>'action' = 'ingest' THEN
    IF router IS NULL OR router IS DISTINCT FROM payload->>'router'
       OR jsonb_typeof(payload->'obs'->'hosts') IS DISTINCT FROM 'array' THEN
      RETURN jsonb_build_object('error', 'invalid router observations');
    END IF;
    RETURN lab_scout_watch_owned(tok, payload->'obs', 'native', run_id);
  END IF;
  IF payload->>'action' = 'finish' THEN
    sid := (payload->>'scan_id')::int;
    PERFORM 1 FROM lab_scout_scan WHERE id = sid AND state = 'running' AND exec_id = run_id FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', true, 'skipped', true); END IF;
    RETURN lab_scout_scan_done(tok, sid, payload->'obs');
  END IF;
  RETURN jsonb_build_object('error', 'unsupported Scout Watch action');
END $$;

-- ================================================================ hub views
-- one predicate per filter; lab_scout_view counts with the same ones (devices.js F)
-- cmdb: the CMDB name of its address (null: not in the CMDB)
CREATE OR REPLACE FUNCTION lab_scout_device_flags(d lab_scout_device, cmdb text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'active', d.last_seen > now() - interval '24 hours',
    'new', d.first_seen > now() - interval '7 days',
    'quiet', d.last_seen < now() - make_interval(days => coalesce(lab_setting('scout.missing_after')::int, 3)),
    'unidentified', d.vendor IS NULL AND d.os IS NULL AND d.name IS NULL AND d.hostname IS NULL AND cmdb IS NULL,
    'unscanned', d.scanned_at IS NULL,
    'changed', EXISTS (SELECT 1 FROM lab_scout_finding f WHERE f.kind = 'changed' AND f.status = 'open'
                       AND (f.detail->>'device_id')::int = d.id));
$$;

CREATE OR REPLACE FUNCTION lab_scout_devices(s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE d lab_scout_device; kn record;
BEGIN
  IF s ~ '^[0-9]+$' THEN
    SELECT * INTO d FROM lab_scout_device WHERE id = s::int;
    IF NOT FOUND THEN RETURN jsonb_build_object('error', 'no such device'); END IF;
    SELECT k.entity, k.name INTO kn FROM lab_scout_known() k WHERE k.addr = d.last_addr;
    RETURN jsonb_build_object('device', to_jsonb(d) || jsonb_build_object('flags', lab_scout_device_flags(d, coalesce(kn.name, kn.entity)),
        'entity', kn.entity, 'cmdb_name', kn.name),
      'addrs', coalesce((SELECT jsonb_agg(to_jsonb(x) - 'device_id' ORDER BY x.last_seen DESC) FROM lab_scout_device_addr x WHERE x.device_id = d.id), '[]'),
      'services', coalesce((SELECT jsonb_agg(to_jsonb(v) - 'device_id' ORDER BY v.gone_at NULLS FIRST, v.proto DESC, v.port) FROM lab_scout_service v WHERE v.device_id = d.id), '[]'),
      'history', coalesce((SELECT jsonb_agg(to_jsonb(o) - 'device_id' ORDER BY o.id DESC) FROM (SELECT * FROM lab_scout_observation WHERE device_id = d.id ORDER BY id DESC LIMIT 100) o), '[]'),
      'scans', coalesce((SELECT jsonb_agg(to_jsonb(c) - 'result' - 'device_id' ORDER BY c.id DESC) FROM (SELECT * FROM lab_scout_scan WHERE device_id = d.id ORDER BY id DESC LIMIT 10) c), '[]'),
      'findings', coalesce((SELECT jsonb_agg(jsonb_build_object('id', f.id, 'kind', f.kind, 'status', f.status, 'title', f.title, 'created_at', f.created_at) ORDER BY f.id DESC)
                   FROM lab_scout_finding f WHERE f.subject IN (SELECT addr FROM lab_scout_device_addr WHERE device_id = d.id)), '[]'));
  END IF;
  RETURN jsonb_build_object('devices', coalesce((SELECT jsonb_agg(jsonb_build_object(
      'id', dv.id, 'ident', dv.ident, 'mac', dv.mac, 'name', dv.name, 'hostname', dv.hostname, 'vendor', dv.vendor, 'os', dv.os,
      'addr', dv.last_addr, 'addrs', (SELECT jsonb_agg(x.addr ORDER BY x.last_seen DESC) FROM lab_scout_device_addr x WHERE x.device_id = dv.id),
      'first_seen', dv.first_seen, 'last_seen', dv.last_seen, 'source', dv.last_source, 'scanned_at', dv.scanned_at, 'open_ports', dv.open_ports,
      'cmdb', k.name, 'entity', k.entity, 'flags', lab_scout_device_flags(dv, coalesce(k.name, k.entity))) ORDER BY dv.last_seen DESC)
    FROM lab_scout_device dv LEFT JOIN (SELECT DISTINCT ON (addr) * FROM lab_scout_known()) k ON k.addr = dv.last_addr), '[]'),
    'queue', (SELECT count(*) FROM lab_scout_scan WHERE state IN ('queued', 'running')));
END $$;

-- The management worker intersects these observations with its private host enrollment.
CREATE OR REPLACE FUNCTION lab_scout_reporting_observations() RETURNS jsonb
LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'install', NOT lab_maintenance_active() AND lab_setting('scout.reporting_install') = 'true',
    'update', NOT lab_maintenance_active() AND lab_setting('scout.reporting_update') = 'true',
    'addresses', coalesce((
      SELECT jsonb_agg(a.addr ORDER BY a.addr) FROM (
        SELECT DISTINCT x.addr FROM lab_scout_device_addr x JOIN lab_scout_device d ON d.id = x.device_id
        WHERE x.last_seen > now() - interval '24 hours' AND lab_scout_in_scope(x.addr)
          AND NOT lab_scout_ignored(x.addr, d.mac)
      ) a
    ), '[]'::jsonb));
$$;

-- device KPIs for the Agents page (each links to /devices.html#f=<flag>)
CREATE OR REPLACE FUNCTION lab_scout_device_kpis() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'devices', count(*), 'active', count(*) FILTER (WHERE (f->>'active')::boolean),
    'new_devices', count(*) FILTER (WHERE (f->>'new')::boolean), 'quiet', count(*) FILTER (WHERE (f->>'quiet')::boolean),
    'unidentified', count(*) FILTER (WHERE (f->>'unidentified')::boolean), 'unscanned', count(*) FILTER (WHERE (f->>'unscanned')::boolean),
    'changed', count(*) FILTER (WHERE (f->>'changed')::boolean))
  FROM (SELECT lab_scout_device_flags(d, coalesce(k.name, k.entity)) f FROM lab_scout_device d
          LEFT JOIN (SELECT DISTINCT ON (addr) * FROM lab_scout_known()) k ON k.addr = d.last_addr) x;
$$;


-- ================================================================ backfill from the old per-address sightings (once)
DO $$
DECLARE g record;
BEGIN
  IF EXISTS (SELECT 1 FROM lab_scout_device) THEN RETURN; END IF;
  FOR g IN SELECT * FROM lab_scout_sighting WHERE first_seen IS NOT NULL ORDER BY last_seen LOOP
    PERFORM lab_scout_seen('sweep', jsonb_build_object('addr', g.addr, 'mac', g.mac, 'vendor', g.vendor, 'hostname', g.hostname));
  END LOOP;
  UPDATE lab_scout_device d SET first_seen = x.first_seen, last_seen = x.last_seen
    FROM (SELECT a.device_id, min(s.first_seen) first_seen, max(s.last_seen) last_seen
            FROM lab_scout_device_addr a JOIN lab_scout_sighting s ON s.addr = a.addr GROUP BY a.device_id) x WHERE x.device_id = d.id;
  UPDATE lab_scout_device_addr a SET first_seen = s.first_seen, last_seen = s.last_seen FROM lab_scout_sighting s WHERE s.addr = a.addr AND s.first_seen IS NOT NULL;
  UPDATE lab_scout_observation o SET at = d.first_seen FROM lab_scout_device d WHERE d.id = o.device_id AND o.field = 'first_seen';
END $$;
