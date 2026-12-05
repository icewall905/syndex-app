-- Manually approved, single-use native standard repairs. The jumphost claims immediately before target SSH.
CREATE OR REPLACE FUNCTION kuma_repair_native_valid(c kuma_command, r kuma_repair_native) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT coalesce(c.service = r.template
    AND r.fingerprint = encode(sha256(convert_to(c.host || E'\n' || r.template || E'\n' || c.command, 'UTF8')), 'hex')
    AND coalesce(kuma_start_template(c.host, c.command), kuma_restart_template(c.host, c.command)) IS NOT NULL
    AND jsonb_typeof(lab_site('ssh.native_repair_targets')->c.host) = 'array'
    AND (lab_site('ssh.native_repair_targets')->c.host) ? r.template, false);
$$;

CREATE OR REPLACE FUNCTION kuma_repair_native_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; cid int; gate jsonb; c kuma_command; r kuma_repair_native;
  is_expired boolean; outcome text; approval_mode text;
BEGIN
  IF op = 'native_repair_submit' THEN
    c.host := a->>'host'; c.service := a->>'template'; c.command := a->>'command';
    r.template := a->>'template'; r.fingerprint := a->>'preview_sha256';
    IF NOT kuma_repair_native_valid(c, r) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is outside policy');
    END IF;
    gate := kuma_gate(jsonb_build_object('agent', 'repair-native', 'class', 'repair_native', 'manual_only', true,
      'host', c.host, 'command', c.command, 'service', r.template, 'reason', a->>'reason', 'exec', a->>'exec'));
    IF gate->>'status' <> 'pending' THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Repair approvals are disabled');
    END IF;
    INSERT INTO kuma_repair_native (command_id, template, restart_id, fingerprint)
      VALUES ((gate->>'id')::int, r.template, coalesce(a->>'restart_id', ''), r.fingerprint);
    RETURN gate || jsonb_build_object('ok', true, 'native_repair', true);
  END IF;

  IF coalesce(a->>'id', '') !~ '^[1-9][0-9]{0,8}$' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid repair ID');
  END IF;
  cid := (a->>'id')::int;
  SELECT * INTO c FROM kuma_command WHERE id = cid AND class = 'repair_native' FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'handled', false, 'error', 'No native repair request');
  END IF;
  SELECT * INTO r FROM kuma_repair_native WHERE command_id = cid;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'Native repair record missing'); END IF;

  IF op = 'native_repair_status' THEN
    outcome := CASE WHEN c.status = 'pending' AND c.requested_at + make_interval(mins => coalesce(
      (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) <= now() THEN 'expired'
      WHEN c.status = 'approved' AND c.decided_at <= now() - interval '90 seconds' THEN 'expired'
      WHEN c.status = 'running' AND c.claimed_at <= now() - interval '5 minutes' THEN 'indeterminate'
      ELSE c.status END;
    RETURN jsonb_build_object('ok', true, 'status', outcome, 'id', cid, 'host', c.host, 'template', r.template);
  END IF;

  IF op = 'native_repair_authorize' THEN
    is_expired := c.requested_at + make_interval(mins => coalesce(
      (SELECT value::int FROM kuma_agent_settings WHERE key = 'approval_timeout_minutes'), 15)) <= now();
    IF c.status <> 'pending' OR is_expired THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is no longer pending');
    END IF;
    SELECT value INTO approval_mode FROM kuma_agent_settings WHERE key = 'approval_mode';
    IF approval_mode IS DISTINCT FROM 'ask' OR NOT kuma_repair_native_valid(c, r)
       OR coalesce(a->>'claim_hash', '') !~ '^[0-9a-f]{64}$' OR nullif(a->>'by', '') IS NULL THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair is outside policy');
    END IF;
    PERFORM pg_advisory_xact_lock(hashtext('lab-native-repair'), hashtext(c.host));
    IF EXISTS (SELECT 1 FROM kuma_command n WHERE n.id <> cid AND n.host = c.host AND n.class = 'repair_native'
      AND (n.status = 'running' OR (n.status = 'approved' AND n.decided_at > now() - interval '90 seconds'))) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A native repair is already in progress on this host');
    END IF;
    UPDATE kuma_command SET status = 'approved', decided_at = now(), note = 'Manual native repair approval' WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = a->>'claim_hash', approved_by = lab_left(a->>'by', 120) WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'id', cid, 'native_repair', true, 'status', 'approved',
      'host', c.host, 'template', r.template, 'restart_id', r.restart_id, 'preview_sha256', r.fingerprint);
  END IF;

  IF op = 'native_repair_cancel' THEN
    IF c.status NOT IN ('pending', 'approved') THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Standard repair can no longer be canceled');
    END IF;
    UPDATE kuma_command SET status = 'canceled', decided_at = now(), note = 'Native repair canceled before claim' WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'canceled');
  END IF;

  IF op = 'native_repair_close' THEN
    IF c.status <> 'running' OR c.claimed_at IS NULL OR c.claimed_at > now() - interval '5 minutes'
       OR length(btrim(coalesce(a->>'note', ''))) < 20 THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Review the workload and record what you observed after the repair deadline');
    END IF;
    UPDATE kuma_command SET status = 'indeterminate', note = lab_left(a->>'note', 1000) WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'indeterminate');
  END IF;

  IF r.claim_hash IS NULL OR r.claim_hash IS DISTINCT FROM a->>'claim_hash' THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Invalid native repair claim');
  END IF;
  IF op = 'native_repair_claim' THEN
    SELECT value INTO approval_mode FROM kuma_agent_settings WHERE key = 'approval_mode';
    IF c.status <> 'approved' OR c.claimed_at IS NOT NULL OR c.decided_at <= now() - interval '90 seconds'
       OR approval_mode IS DISTINCT FROM 'ask' OR c.host IS DISTINCT FROM a->>'host'
       OR r.fingerprint IS DISTINCT FROM a->>'preview_sha256' OR NOT kuma_repair_native_valid(c, r) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Native repair claim is not current');
    END IF;
    UPDATE kuma_command SET status = 'running', claimed_at = now() WHERE id = cid;
    RETURN jsonb_build_object('ok', true, 'status', 'running');
  ELSIF op = 'native_repair_finish' THEN
    outcome := a->>'status';
    IF outcome IS NULL OR outcome NOT IN ('verified', 'stale', 'failed', 'indeterminate')
      OR NOT (c.status = 'running' OR (c.status = 'approved' AND outcome = 'failed')) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'Native repair outcome is no longer writable');
    END IF;
    UPDATE kuma_command SET status = outcome, note = 'Native repair ' || outcome WHERE id = cid;
    UPDATE kuma_repair_native SET claim_hash = NULL, finished_at = now() WHERE command_id = cid;
    RETURN jsonb_build_object('ok', true, 'status', outcome);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'Unsupported native repair action');
END $$;
