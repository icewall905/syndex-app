-- Status agent flapping / dedupe: run against the disposable schema loaded by tools/sql_selftest.sh.
-- Covers: reopen within 30 min instead of a new incident, a suppressed child keeping its incident open, no repeated update.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.8';
  guest text := 'guest:192.0.2.9';
  ping text := host || '#ping';
  web text := guest || '#web';
  h1 bigint; h2 bigint; h3 bigint; p bigint; c bigint;
  s1 bigint; sp bigint; sc bigint; n int; claim1 text; claim2 text;
BEGIN
  INSERT INTO lab_status_infra(entity, name) VALUES (host, 'Flap host'), (guest, 'Flap guest');
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES
    (ping, host, 'ping', 'tcp', '{}', 'test'), (web, guest, 'web', 'http', '{}', 'test');
  INSERT INTO lab_health_state(check_id, status) VALUES (ping, 'up'), (web, 'down');

  -- 1. reopen window: the same check fails again 2 min after recovery -> the same status incident, one "came back" update
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (guest, web, 'web', 'http', 'timeout', 'timeout') RETURNING id INTO h1;
  PERFORM lab_status_tick();
  SELECT id INTO s1 FROM lab_status_incident WHERE h1 = ANY(health_incidents);
  IF s1 IS NULL THEN RAISE EXCEPTION 'outage did not open a status incident'; END IF;
  SELECT wording_claim::text INTO claim1 FROM lab_status_incident WHERE id = s1;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(lab_status_tick()->'pending') entry WHERE entry->>'id' = s1::text)
  THEN RAISE EXCEPTION 'a second tick claimed the same wording revision'; END IF;
  PERFORM lab_status_write(jsonb_build_array(jsonb_build_object('id', s1, 'claim', claim1, 'title', 'Flap guest is down', 'text', 'Flap guest cannot be reached.')));
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = h1;
  UPDATE lab_health_state SET status = 'up' WHERE check_id = web;
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = s1 AND state = 'resolved' AND pending = 'resolved')
  THEN RAISE EXCEPTION 'recovery did not resolve the status incident'; END IF;
  SELECT wording_claim::text INTO claim2 FROM lab_status_incident WHERE id = s1;
  IF claim2 IS NULL OR claim2 = claim1 OR (lab_status_write(jsonb_build_array(
    jsonb_build_object('id', s1, 'claim', claim1, 'text', 'This old report is stale.')))->>'written')::int <> 0
  THEN RAISE EXCEPTION 'an old wording claim could write a new revision'; END IF;
  UPDATE lab_status_incident SET wording_lease_until = clock_timestamp() - interval '1 second' WHERE id = s1;
  IF EXISTS (SELECT 1 FROM jsonb_array_elements(lab_status_tick()->'pending') entry WHERE entry->>'id' = s1::text)
     OR (lab_status_write(jsonb_build_array(jsonb_build_object('id', s1, 'claim', claim2,
             'text', 'Flap guest works again.')))->>'written')::int <> 0
  THEN RAISE EXCEPTION 'an expired rewrite retried or replaced its template'; END IF;

  UPDATE lab_health_state SET status = 'down' WHERE check_id = web;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (guest, web, 'web', 'http', 'timeout', 'timeout') RETURNING id INTO h2;
  PERFORM lab_status_tick();
  SELECT count(*) INTO n FROM lab_status_incident WHERE components && ARRAY['Flap guest'];
  IF n <> 1 THEN RAISE EXCEPTION 'flap opened % status incidents, want 1', n; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = s1 AND state = 'investigating' AND resolved_at IS NULL
                   AND pending IS NULL AND title = 'Flap guest is down' AND health_incidents = ARRAY[h1, h2]
                   AND updates->-1->>'text' LIKE 'The problem has come back%')
  THEN RAISE EXCEPTION 'flap did not reopen the status incident: %', (SELECT to_jsonb(s) FROM lab_status_incident s WHERE id = s1); END IF;
  PERFORM lab_status_tick();   -- nothing changed: nothing new to post
  IF (SELECT jsonb_array_length(updates) FROM lab_status_incident WHERE id = s1) <> 3
  THEN RAISE EXCEPTION 'idle tick added updates'; END IF;

  -- past the window: a fresh incident
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = h2;
  UPDATE lab_health_state SET status = 'up' WHERE check_id = web;
  PERFORM lab_status_tick();
  UPDATE lab_status_incident SET resolved_at = now() - interval '31 minutes', pending = NULL WHERE id = s1;
  UPDATE lab_health_state SET status = 'down' WHERE check_id = web;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (guest, web, 'web', 'http', 'timeout', 'timeout') RETURNING id INTO h3;
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id <> s1 AND health_incidents = ARRAY[h3] AND pending = 'new')
     OR NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = s1 AND state = 'resolved')
  THEN RAISE EXCEPTION 'an old resolved incident was reopened'; END IF;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = h3;
  PERFORM lab_status_tick();
  UPDATE lab_status_incident SET pending = NULL;

  -- 2. suppressed child: the guest is still down while its host is down too -> its status incident stays open
  UPDATE lab_health_state SET status = 'down' WHERE check_id IN (ping, web);
  INSERT INTO lab_cmdb_relation(child, parent, kind, state, source) VALUES (guest, host, 'runs_on', 'current', 'selftest') ON CONFLICT DO NOTHING;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (host, ping, 'ping', 'tcp', 'no route', 'no route') RETURNING id INTO p;
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, suppressed_by)
    VALUES (guest, web, 'web', 'http', 'timeout', 'timeout', p) RETURNING id INTO c;
  INSERT INTO lab_status_incident(health_incident, health_incidents, title, components)
    VALUES (p, ARRAY[p], 'Flap host is unavailable', ARRAY['Flap host']) RETURNING id INTO sp;
  INSERT INTO lab_status_incident(health_incident, health_incidents, title, components)
    VALUES (c, ARRAY[c], 'Flap guest is unavailable', ARRAY['Flap guest']) RETURNING id INTO sc;
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = sc AND state <> 'resolved')
  THEN RAISE EXCEPTION 'suppressed child counted as recovered'; END IF;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = p;   -- host back, guest still down
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = sc AND state <> 'resolved')
     OR NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = sp AND state = 'resolved')
  THEN RAISE EXCEPTION 'host recovery mishandled the still-down guest'; END IF;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = c;
  PERFORM lab_status_tick();
  IF NOT EXISTS (SELECT 1 FROM lab_status_incident WHERE id = sc AND state = 'resolved')
  THEN RAISE EXCEPTION 'guest recovery did not resolve'; END IF;

  -- 3. dedupe: the same phase or the same words twice in a row is not posted again
  UPDATE lab_status_incident SET pending = NULL WHERE id = sc;
  n := (SELECT jsonb_array_length(updates) FROM lab_status_incident WHERE id = sc);
  IF lab_status_post(sc, 'resolved', 'This is working normally again.', 'resolved')
     OR lab_status_post(sc, 'identified', (SELECT updates->-1->>'text' FROM lab_status_incident WHERE id = sc), 'identified')
     OR (SELECT jsonb_array_length(updates) FROM lab_status_incident WHERE id = sc) <> n
     OR (SELECT pending FROM lab_status_incident WHERE id = sc) IS NOT NULL
  THEN RAISE EXCEPTION 'a repeated update was posted'; END IF;
  IF NOT lab_status_post(sc, 'investigating', 'Something new.', NULL)
  THEN RAISE EXCEPTION 'a new update was refused'; END IF;
END $$;
ROLLBACK;
