-- Node events and lab-wide failures (sql/health.sql): a Proxmox node reboot or a stopped guest becomes one incident per
-- node, existing host storms move under it, and failures on many hosts at once become one lab-wide incident.
BEGIN;
DO $$
DECLARE
  nd text := 'server:192.0.2.10';         -- rebooted 5 minutes ago
  qt text := 'server:192.0.2.11';        -- up for 10 days, one guest stopped
  web text := 'server:192.0.2.40';          -- guest 140 on node (server resolves_to guest)
  db text := 'server:192.0.2.41';           -- guest 141 on node (server runs_on guest)
  box text := 'server:192.0.2.42';          -- guest 142 on node, fails before the hub reports the boot
  off text := 'server:192.0.2.60';          -- guest 160 on quiet, stopped
  up_host text := 'server:192.0.2.61';      -- guest 161 on quiet, running
  lone text := 'server:192.0.2.50';         -- no Proxmox guest
  svc text := 'service:192.0.2.40:app';
  route text := 'group:route:192.0.2.70:app';
  box_svc text[] := ARRAY['service:192.0.2.42:a', 'service:192.0.2.42:b', 'service:192.0.2.42:c'];
  e text; c lab_health_check; st lab_health_state; ev bigint; ev2 bigint; storm bigint; lw bigint; i int;
BEGIN
  INSERT INTO lab_settings VALUES ('health_auto_dispatch', 'false') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  DELETE FROM lab_settings WHERE key IN ('health_storm_min', 'health_storm_window_min', 'health_node_window_min',
                                         'health_labwide_hosts', 'health_labwide_window_min');
  INSERT INTO lab_cmdb_relation(parent, child, kind, source) VALUES
    (web, 'guest:192.0.2.10:140', 'resolves_to', 'test'), (nd, 'guest:192.0.2.10:140', 'hosted_on', 'test'),
    ('guest:192.0.2.10:141', db, 'runs_on', 'test'),
    (box, 'guest:192.0.2.10:142', 'resolves_to', 'test'),
    (off, 'guest:192.0.2.11:160', 'resolves_to', 'test'), (up_host, 'guest:192.0.2.11:161', 'resolves_to', 'test'),
    (web, svc, 'runs_on', 'test');
  INSERT INTO lab_cmdb_relation(parent, child, kind, source, requirement, evidence)
    VALUES (svc, route, 'exposed_by', 'test', 'required', '{"backend":"http://192.0.2.40:8080"}');
  FOREACH e IN ARRAY box_svc LOOP
    INSERT INTO lab_cmdb_relation(parent, child, kind, source) VALUES (box, e, 'runs_on', 'test');
  END LOOP;
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES
    (svc || '#container', svc, 'container', 'container', '{}', 'test'),
    (route || '#route', route, 'route', 'http', '{"host_header":"app.example.net"}', 'test'),
    (db || '#resource-thresholds', db, 'resource-thresholds', 'http', '{}', 'test'),
    (off || '#web', off, 'web', 'http', '{}', 'test'),
    (up_host || '#web', up_host, 'web', 'http', '{}', 'test'),
    (lone || '#web', lone, 'web', 'http', '{}', 'test');
  FOREACH e IN ARRAY box_svc LOOP
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (e || '#container', e, 'container', 'container', '{}', 'test');
  END LOOP;

  st.status := 'down'; st.fails := 3; st.oks := 0; st.detail := 'HTTP 502';

  -- Before the hub reports anything: three failures on box form a host storm as before.
  FOREACH e IN ARRAY box_svc LOOP
    SELECT * INTO c FROM lab_health_check WHERE id = e || '#container'; PERFORM lab_health_incident_step(c, st);
  END LOOP;
  SELECT id INTO storm FROM lab_health_incident WHERE check_id = box || '#storm' AND resolved_at IS NULL;
  IF storm IS NULL THEN RAISE EXCEPTION 'Host storm did not open before the node report'; END IF;

  -- The hub reports the boot and the stopped guest: the storm's children move under the node event.
  PERFORM lab_health_node_observe(jsonb_build_object('nodes', jsonb_build_array(
    jsonb_build_object('node', nd, 'booted_at', extract(epoch FROM now() - interval '5 minutes'), 'stopped', '[]'::jsonb),
    jsonb_build_object('node', qt, 'booted_at', extract(epoch FROM now() - interval '10 days'),
                       'stopped', jsonb_build_array('guest:192.0.2.11:160')),
    jsonb_build_object('node', 'not a node', 'booted_at', 1))));
  IF (SELECT count(*) FROM lab_health_node_state WHERE node IN (nd, qt)) <> 2
     OR EXISTS (SELECT 1 FROM lab_health_node_state WHERE node = 'not a node')
  THEN RAISE EXCEPTION 'Node state not stored as sent'; END IF;
  SELECT id INTO ev FROM lab_health_incident WHERE check_id = nd || '#node' AND resolved_at IS NULL;
  IF ev IS NULL THEN RAISE EXCEPTION 'No node event after the boot report'; END IF;
  IF (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = ev AND resolved_at IS NULL AND entity = ANY(box_svc)) <> 3
  THEN RAISE EXCEPTION 'Host storm children were not adopted by the node event'; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = storm AND resolution = 'grouped under a node event')
  THEN RAISE EXCEPTION 'Emptied host storm stayed open'; END IF;

  -- New failures on the node's guests join it: a service, its route and a resource alert on another guest.
  SELECT * INTO c FROM lab_health_check WHERE id = svc || '#container'; PERFORM lab_health_incident_step(c, st);
  SELECT * INTO c FROM lab_health_check WHERE id = route || '#route'; PERFORM lab_health_incident_step(c, st);
  SELECT * INTO c FROM lab_health_check WHERE id = db || '#resource-thresholds'; PERFORM lab_health_incident_step(c, st);
  IF (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = ev AND resolved_at IS NULL) <> 6
  THEN RAISE EXCEPTION 'Node event should carry 6 failures, got %',
    (SELECT count(*) FROM lab_health_incident WHERE suppressed_by = ev AND resolved_at IS NULL); END IF;
  IF (SELECT last_detail FROM lab_health_incident WHERE id = ev) !~ '^192\.0\.2\.10 rebooted [0-9-]+ [0-9:]+ UTC: 6 checks on 6 items'
  THEN RAISE EXCEPTION 'Node event headline: %', (SELECT last_detail FROM lab_health_incident WHERE id = ev); END IF;

  -- A stopped guest on a quiet node: its own node event says which guest; a running guest there and a host
  -- outside Proxmox stay ordinary incidents.
  SELECT * INTO c FROM lab_health_check WHERE id = off || '#web'; PERFORM lab_health_incident_step(c, st);
  SELECT * INTO c FROM lab_health_check WHERE id = up_host || '#web'; PERFORM lab_health_incident_step(c, st);
  SELECT * INTO c FROM lab_health_check WHERE id = lone || '#web'; PERFORM lab_health_incident_step(c, st);
  SELECT id INTO ev2 FROM lab_health_incident WHERE check_id = qt || '#node' AND resolved_at IS NULL;
  IF ev2 IS NULL OR (SELECT suppressed_by FROM lab_health_incident WHERE entity = off AND resolved_at IS NULL) IS DISTINCT FROM ev2
  THEN RAISE EXCEPTION 'Stopped guest not carried by its node event'; END IF;
  IF (SELECT last_detail FROM lab_health_incident WHERE id = ev2) !~ 'guests stopped: guest[ :](192\.0\.2\.11:)?160'
     OR (SELECT last_detail FROM lab_health_incident WHERE id = ev2) ~ 'rebooted'
  THEN RAISE EXCEPTION 'Stopped-guest headline: %', (SELECT last_detail FROM lab_health_incident WHERE id = ev2); END IF;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE entity IN (up_host, lone) AND resolved_at IS NULL AND suppressed_by IS NOT NULL)
  THEN RAISE EXCEPTION 'A failure outside any node event was carried'; END IF;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE check_id = 'lab#storm') THEN RAISE EXCEPTION 'Lab-wide opened below 5 hosts'; END IF;

  -- Recovery: the node event stays while anything is open and closes after its last child.
  st.status := 'up'; st.oks := 2; st.fails := 0;
  FOREACH e IN ARRAY box_svc || ARRAY[svc, route] LOOP
    SELECT * INTO c FROM lab_health_check WHERE entity = e; PERFORM lab_health_incident_step(c, st);
  END LOOP;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE id = ev AND resolved_at IS NOT NULL) THEN RAISE EXCEPTION 'Node event closed early'; END IF;
  SELECT * INTO c FROM lab_health_check WHERE id = db || '#resource-thresholds'; PERFORM lab_health_incident_step(c, st);
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = ev AND resolution = 'all checks recovered')
  THEN RAISE EXCEPTION 'Node event did not close after its last child recovered'; END IF;

  -- Jitter in the reported boot time keeps the boot; a real new boot replaces it.
  PERFORM lab_health_node_observe(jsonb_build_object('nodes', jsonb_build_array(
    jsonb_build_object('node', nd, 'booted_at', extract(epoch FROM now() - interval '3 minutes')))));
  IF (SELECT booted_at FROM lab_health_node_state WHERE node = nd) > now() - interval '4 minutes'
  THEN RAISE EXCEPTION 'Boot jitter replaced the boot time'; END IF;

  -- Lab-wide: failures on 5 hosts at once, a running guest on the quiet node and four hosts outside Proxmox.
  st.status := 'down'; st.fails := 3; st.oks := 0;
  FOR i IN 1..4 LOOP
    e := 'server:192.0.2.8' || i;
    INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (e || '#web', e, 'web', 'http', '{}', 'test');
    SELECT * INTO c FROM lab_health_check WHERE id = e || '#web'; PERFORM lab_health_incident_step(c, st);
  END LOOP;
  SELECT id INTO lw FROM lab_health_incident WHERE check_id = 'lab#storm' AND resolved_at IS NULL;
  IF lw IS NULL THEN RAISE EXCEPTION 'No lab-wide incident with failures on 5+ hosts'; END IF;
  IF EXISTS (SELECT 1 FROM lab_health_incident WHERE resolved_at IS NULL AND suppressed_by IS NULL AND id <> lw)
  THEN RAISE EXCEPTION 'Something stayed visible beside the lab-wide incident: %',
    (SELECT string_agg(check_id, ', ') FROM lab_health_incident WHERE resolved_at IS NULL AND suppressed_by IS NULL AND id <> lw); END IF;
  IF (SELECT suppressed_by FROM lab_health_incident WHERE id = ev2) IS DISTINCT FROM lw
  THEN RAISE EXCEPTION 'The quiet node event did not join the lab-wide incident'; END IF;
  IF (SELECT last_detail FROM lab_health_incident WHERE id = lw) !~ '^Lab-wide failure on 7 hosts: 7 checks'
  THEN RAISE EXCEPTION 'Lab-wide headline: %', (SELECT last_detail FROM lab_health_incident WHERE id = lw); END IF;

  -- Everything recovers: the node event closes and the lab-wide incident follows.
  st.status := 'up'; st.oks := 2; st.fails := 0;
  FOR c IN SELECT * FROM lab_health_check WHERE entity IN (off, up_host, lone) OR entity LIKE 'server:192.0.2.8_' LOOP
    PERFORM lab_health_incident_step(c, st);
  END LOOP;
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = ev2 AND resolved_at IS NOT NULL)
  THEN RAISE EXCEPTION 'Stopped-guest node event stayed open'; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE id = lw AND resolution = 'all checks recovered')
  THEN RAISE EXCEPTION 'Lab-wide incident did not close with its groups'; END IF;
END $$;
ROLLBACK;
