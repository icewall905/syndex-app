-- Run against the disposable schema loaded by tools/sql_selftest.sh.
-- lab_incident_timeline: zero-filled 15-minute buckets counting incidents by opened_at, filters, interval widening.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.7';
  chk text := host || '#web';
  t0 timestamptz := date_bin(interval '15 minutes', now(), timestamptz '2000-01-01 00:00+00') - interval '2 hours';
  r jsonb; b jsonb;
BEGIN
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (chk, host, 'web', 'http', '{}', 'test');
  INSERT INTO lab_health_incident(entity, check_id, check_name, kind, first_detail, last_detail, opened_at, updated_at, resolved_at)
    VALUES (host, chk, 'web', 'http', 'a', 'a', t0 + interval '1 minute', t0 + interval '1 minute', t0 + interval '2 minutes'),
           (host, chk, 'web', 'http', 'b', 'b', t0 + interval '14 minutes', t0 + interval '14 minutes', t0 + interval '20 minutes'),
           (host, chk, 'web', 'http', 'c', 'c', t0 + interval '50 minutes', now(), NULL),
           (host, chk, 'web', 'http', 'old', 'old', now() - interval '3 days', now(), now() - interval '2 days');

  r := lab_incident_timeline(jsonb_build_object('from', t0, 'to', t0 + interval '2 hours', 'source', 'health'));
  IF r->>'interval' <> '15m' OR jsonb_array_length(r->'buckets') <> 8 THEN RAISE EXCEPTION 'expected 8 x 15m buckets: %', r; END IF;
  IF (r->>'total')::int <> 3 OR jsonb_array_length(r->'rows') <> 3 THEN RAISE EXCEPTION 'expected 3 incidents in window: %', r->'total'; END IF;
  b := r->'buckets';
  IF (b->0->>'n')::int <> 2 OR (b->1->>'n')::int <> 0 OR (b->3->>'n')::int <> 1 THEN RAISE EXCEPTION 'wrong bucket counts: %', b; END IF;
  IF (b->0->'sev'->>'high')::int <> 2 THEN RAISE EXCEPTION 'severity split missing: %', b->0; END IF;
  IF (r->'by_source'->>'health')::int <> 3 THEN RAISE EXCEPTION 'by_source wrong: %', r->'by_source'; END IF;

  r := lab_incident_timeline(jsonb_build_object('from', t0, 'to', t0 + interval '2 hours', 'source', 'kuma'));
  IF (r->>'total')::int <> 0 OR jsonb_array_length(r->'buckets') <> 8 THEN RAISE EXCEPTION 'source filter / zero fill broken: %', r; END IF;

  r := lab_incident_timeline('{"period": "30d"}');
  IF r->>'interval' <> '1h' OR jsonb_array_length(r->'buckets') > 2000 THEN RAISE EXCEPTION '30d did not widen to 1h: % / %', r->>'interval', jsonb_array_length(r->'buckets'); END IF;
  r := lab_incident_timeline('{}');
  IF r->>'interval' <> '15m' OR jsonb_array_length(r->'buckets') NOT IN (96, 97) THEN RAISE EXCEPTION 'default 24h/15m wrong: %', jsonb_array_length(r->'buckets'); END IF;
END $$;
ROLLBACK;
