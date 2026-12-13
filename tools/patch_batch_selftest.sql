-- Patch batches: one approval per patch run, no deadline, refused for protected hosts, replaced by a newer batch,
-- listed for the agent once approved and closed once run. Run against the disposable schema loaded by tools/sql_selftest.sh.
BEGIN;
DO $$
DECLARE r jsonb; first_id int; second_id int; tok text;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('site.site.networks', '["192.0.2.0/24"]')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO lab_settings (key, value) VALUES ('patch_protected', '192.0.2.99')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  INSERT INTO kuma_agent_settings (key, value) VALUES ('webhook_token', 'selftest-token')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  tok := 'selftest-token';

  r := lab_patch_action('{"action":"patch_batch","command":"192.0.2.99  db: reboot required","reason":"x"}');
  IF r->>'error' IS NULL THEN RAISE EXCEPTION 'a batch with a protected host was accepted: %', r; END IF;
  r := lab_patch_action('{"action":"patch_batch","command":"203.0.113.5  elsewhere: reboot required","reason":"x"}');
  IF r->>'error' IS NULL THEN RAISE EXCEPTION 'a batch with an address outside the site was accepted: %', r; END IF;

  first_id := (lab_patch_action('{"action":"patch_batch","command":"192.0.2.53  vm1: reboot required","reason":"x"}')->>'id')::int;
  second_id := (lab_patch_action('{"action":"patch_batch","command":"192.0.2.53  vm1: reboot required\n192.0.2.54  vm2: reboot required","reason":"x"}')->>'id')::int;
  IF (SELECT status FROM kuma_command WHERE id = first_id) <> 'denied' THEN RAISE EXCEPTION 'the newer batch did not replace the older one'; END IF;

  -- no deadline: approvable long after the approval timeout
  UPDATE kuma_command SET requested_at = now() - interval '2 days' WHERE id = second_id;
  r := kuma_action(tok, jsonb_build_object('action', 'approve', 'command_id', second_id));
  IF (SELECT status FROM kuma_command WHERE id = second_id) <> 'approved' THEN RAISE EXCEPTION 'an old batch could not be approved: %', r; END IF;
  IF jsonb_array_length(lab_patch_view('patch_candidates', '')->'approved_batches') <> 1 THEN
    RAISE EXCEPTION 'the approved batch is not offered to the agent';
  END IF;
  r := lab_patch_action(jsonb_build_object('action', 'patch_batch_done', 'id', second_id, 'output', '192.0.2.53: ok'));
  IF NOT (r->>'ok')::boolean OR jsonb_array_length(lab_patch_view('patch_candidates', '')->'approved_batches') <> 0 THEN
    RAISE EXCEPTION 'a batch that ran is still offered to the agent';
  END IF;
END $$;
ROLLBACK;
