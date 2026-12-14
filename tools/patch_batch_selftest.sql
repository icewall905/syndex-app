-- Patch batches: one approval per patch run, no deadline, refused for protected hosts, replaced by a newer batch,
-- listed for the agent once approved and closed once run. Certificate rows: a finished run drops the hostnames of its
-- Traefik it no longer saw, and leaves other Traefik instances alone. Run against the disposable schema loaded by tools/sql_selftest.sh.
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
  -- node batches: Proxmox nodes only, and they do not replace a pending host batch
  INSERT INTO lab_cmdb_guest(host, node, vmid, kind, name, status) VALUES ('192.0.2.10', 'pve-a', 100, 'lxc', 'ct', 'running');
  first_id := (lab_patch_action('{"action":"patch_batch","command":"192.0.2.53  vm1: reboot required","reason":"x"}')->>'id')::int;
  r := lab_patch_action('{"action":"patch_batch","command":"192.0.2.53 node-reboot vm1: x","reason":"x"}');
  IF r->>'error' IS NULL THEN RAISE EXCEPTION 'a node batch naming a guest was accepted: %', r; END IF;
  r := lab_patch_action('{"action":"patch_batch","command":"192.0.2.10 node-reboot pve-a: x\n192.0.2.53  vm1: reboot","reason":"x"}');
  IF r->>'error' IS NULL THEN RAISE EXCEPTION 'a mixed node and host batch was accepted: %', r; END IF;
  r := lab_patch_action('{"action":"patch_batch","command":"192.0.2.10  pve-a: reboot","reason":"x"}');
  IF r->>'error' IS NULL THEN RAISE EXCEPTION 'a host batch naming a node was accepted: %', r; END IF;
  second_id := (lab_patch_action('{"action":"patch_batch","command":"192.0.2.10 node-reboot pve-a: 1 security","reason":"x"}')->>'id')::int;
  IF second_id IS NULL OR (SELECT status FROM kuma_command WHERE id = first_id) <> 'pending'
  THEN RAISE EXCEPTION 'the node batch replaced the host batch (or was refused)'; END IF;
  r := lab_patch_action('{"action":"patch_batch","command":"192.0.2.10 node-reboot pve-a: 2 security","reason":"x"}');
  IF r->>'id' IS NULL OR (SELECT status FROM kuma_command WHERE id = second_id) <> 'denied'
  THEN RAISE EXCEPTION 'a newer node batch did not replace the older one'; END IF;
  IF lab_patch_view('patch_candidates', '')->>'node_reboots' <> 'ask' THEN RAISE EXCEPTION 'node_reboots not offered'; END IF;
  -- certificate rows: a finished run prunes its own Traefik's unseen hostnames only
  INSERT INTO lab_tls_cert (hostname, traefik, observed_at) VALUES
    ('gone.example.net', '192.0.2.60', now() - interval '1 hour'), ('other.example.net', '192.0.2.61', now() - interval '1 hour');
  r := lab_patch_action(jsonb_build_object('action', 'patch_tls', 'finish', true, 'traefik', '192.0.2.60',
         'started', extract(epoch FROM now() - interval '1 minute')::bigint,
         'certs', '[{"hostname":"kept.example.net","traefik":"192.0.2.60","not_after":"2000000000"}]'::jsonb));
  IF r->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'patch_tls failed: %', r; END IF;
  IF EXISTS (SELECT 1 FROM lab_tls_cert WHERE hostname = 'gone.example.net') THEN RAISE EXCEPTION 'a hostname the finished run did not see was kept'; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_tls_cert WHERE hostname = 'kept.example.net') THEN RAISE EXCEPTION 'the probed hostname was not stored'; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_tls_cert WHERE hostname = 'other.example.net') THEN RAISE EXCEPTION 'another Traefik''s hostname was pruned'; END IF;
END $$;
ROLLBACK;
