-- kuma_prints_keys and the hub's KEY_OUTPUT (hub/ssh_guard.py) agree on tools/key_commands.json. Run from the repo root.
\set cases `cat tools/key_commands.json`
BEGIN;
SELECT set_config('selftest.cases', :'cases', true) \g /dev/null
DO $$
DECLARE k jsonb := current_setting('selftest.cases')::jsonb; c text;
BEGIN
  IF jsonb_array_length(k->'block') < 20 THEN RAISE EXCEPTION 'No cases loaded'; END IF;
  INSERT INTO lab_settings VALUES ('site.site.networks', '["192.0.2.0/24"]') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  UPDATE kuma_agent_settings SET value = 'all' WHERE key = 'auto_judge';
  IF NOT kuma_judge_eligible('readonly', '192.0.2.23', 'locale -a') THEN RAISE EXCEPTION 'The judge is off, so this proves nothing'; END IF;
  FOR c IN SELECT jsonb_array_elements_text(k->'block') LOOP
    IF NOT kuma_prints_keys(c) OR NOT kuma_hard_deny(c) THEN RAISE EXCEPTION 'Prints keys, but allowed: %', c; END IF;
    IF kuma_judge_eligible('readonly', '192.0.2.23', c) THEN RAISE EXCEPTION 'The judge may allow: %', c; END IF;
  END LOOP;
  FOR c IN SELECT jsonb_array_elements_text(k->'pass') LOOP
    IF kuma_prints_keys(c) THEN RAISE EXCEPTION 'Prints no keys, but blocked: %', c; END IF;
  END LOOP;
  IF kuma_readonly_prefix_error('ip xfrm state') IS NULL THEN RAISE EXCEPTION 'A rule may cover ip xfrm state'; END IF;
  IF kuma_readonly_rejection_ruleable('this command prints encryption keys - never allowed') THEN RAISE EXCEPTION 'Offered as a rule'; END IF;
END $$;
ROLLBACK;
