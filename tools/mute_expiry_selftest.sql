-- Mutes and ignores need a reason and end by themselves (blank = 30 days; 0 = until undone, on purpose).
-- Run against the disposable schema loaded by tools/sql_selftest.sh.
BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.9';
  chk text := host || '#web';
  r jsonb;
  u timestamptz;
BEGIN
  INSERT INTO lab_health_check(id, entity, name, kind, spec, hash) VALUES (chk, host, 'web', 'http', '{}', 'test');

  r := lab_health_action(jsonb_build_object('action', 'health_mute', 'id', chk, 'reason', '  '));
  IF (r->>'ok')::boolean IS NOT FALSE OR EXISTS (SELECT 1 FROM lab_health_mute WHERE check_id = chk)
  THEN RAISE EXCEPTION 'A mute without a reason was accepted: %', r; END IF;

  r := lab_health_action(jsonb_build_object('action', 'health_mute', 'id', chk, 'reason', 'flaky test target'));
  SELECT until INTO u FROM lab_health_mute WHERE check_id = chk;
  IF u IS NULL OR u < now() + interval '29 days' OR u > now() + interval '31 days'
  THEN RAISE EXCEPTION 'A mute without days did not default to 30 days: % (%)', u, r; END IF;

  r := lab_health_action(jsonb_build_object('action', 'health_mute', 'id', chk, 'reason', 'kept on purpose', 'days', '0'));
  IF NOT EXISTS (SELECT 1 FROM lab_health_mute WHERE check_id = chk AND until IS NULL)
  THEN RAISE EXCEPTION 'days 0 did not mute until unmuted: %', r; END IF;

  r := lab_cmdb_operation(jsonb_build_object('action', 'cmdb_health_ignore', 'entity', host, 'reason', ''));
  IF r->>'error' IS NULL OR EXISTS (SELECT 1 FROM lab_cmdb_health_ignore WHERE entity = host)
  THEN RAISE EXCEPTION 'An ignore without a reason was accepted: %', r; END IF;

  r := lab_cmdb_operation(jsonb_build_object('action', 'cmdb_health_ignore', 'entity', host, 'reason', 'started a few times a year'));
  SELECT until INTO u FROM lab_cmdb_health_ignore WHERE entity = host;
  IF u IS NULL OR u < now() + interval '29 days' OR u > now() + interval '31 days'
  THEN RAISE EXCEPTION 'An ignore without days did not default to 30 days: % (%)', u, r; END IF;

  r := lab_cmdb_operation(jsonb_build_object('action', 'cmdb_health_ignore', 'entity', host, 'reason', 'lab toy', 'days', '0'));
  IF NOT EXISTS (SELECT 1 FROM lab_cmdb_health_ignore WHERE entity = host AND until IS NULL)
  THEN RAISE EXCEPTION 'days 0 did not ignore until watched again: %', r; END IF;
END $$;
ROLLBACK;
