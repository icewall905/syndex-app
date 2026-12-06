-- Native read-only SSH executor (hub ssh_check, hub/ssh_guard.py): the same per-execution budget and audit rows as
-- the n8n wazuh-ssh-guard workflow (its "Read Switch" and "Count block" nodes). Idempotent.

-- One ssh_check: counts the call and returns what the guard needs (limits, read-only rules, judge mode, fix-run grant).
CREATE OR REPLACE FUNCTION lab_ssh_begin(p_token text, p_exec text, p_host text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_exec text := coalesce(nullif(p_exec, ''), 'unknown'); v jsonb;
BEGIN
  IF NOT lab_token_ok(p_token) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  SELECT to_jsonb(r) INTO v FROM (
    SELECT wazuh_tool_tick(v_exec) AS calls,
           (SELECT blocked FROM wazuh_tool_calls WHERE exec_id = v_exec) AS blocked,
           (SELECT extract(epoch FROM now() - first_at)::int FROM wazuh_tool_calls WHERE exec_id = v_exec) AS elapsed_s,
           coalesce(nullif(wazuh_setting('max_run_minutes'), '')::int, 20) AS max_minutes,
           coalesce(nullif(wazuh_setting('max_blocked_calls'), '')::int, 5) AS max_blocked,
           g.granted, g.allows_power,
           CASE WHEN g.granted THEN wazuh_setting('max_fix_tool_calls') ELSE wazuh_setting('max_tool_calls') END::int AS max_calls,
           kuma_readonly_rules(trim(coalesce(p_host, ''))) AS allow,
           coalesce((SELECT value FROM kuma_agent_settings WHERE key = 'auto_judge'), 'off') AS judge_mode
    FROM (SELECT m.id IS NOT NULL AS granted, coalesce(m.plan->>'allows_power', 'false') = 'true' AS allows_power
          FROM (SELECT 1) one LEFT JOIN LATERAL (
            SELECT id, plan FROM wazuh_remediation WHERE status = 'running' AND exec_id = v_exec
              AND requested_at > now() - interval '60 minutes' ORDER BY id DESC LIMIT 1) m ON true) g) r;
  RETURN v;
END $$;

-- A refused command: counts toward wazuh.max_blocked_calls and lands under Rejected commands.
CREATE OR REPLACE FUNCTION lab_ssh_block(p_token text, p_exec text, p_agent text, p_host text, p_command text,
                                         p_reason text, p_piece text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_exec text := coalesce(nullif(p_exec, ''), 'unknown'); n int;
BEGIN
  IF NOT lab_token_ok(p_token) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  n := wazuh_tool_block(v_exec);
  PERFORM kuma_log_rejection(v_exec, coalesce(p_agent, ''), p_host, p_command, p_reason, coalesce(p_piece, ''));
  RETURN jsonb_build_object('ok', true, 'blocked', n);
END $$;

-- Safety judge (hub safety_judge, the native syndex-judge): eligibility and the recorded verdict, through
-- kuma_judge_eligible / kuma_judge_record (sql/kuma_agent.sql), which keep the last word.
CREATE OR REPLACE FUNCTION lab_judge_eligible(p_token text, p_kind text, p_host text, p_command text) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(p_token) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  RETURN jsonb_build_object('ok', coalesce(kuma_judge_eligible(p_kind, p_host, p_command), false));
END $$;
CREATE OR REPLACE FUNCTION lab_judge_record(p_token text, p jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(p_token) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  RETURN kuma_judge_record(p);
END $$;

CREATE OR REPLACE FUNCTION lab_judged_ssh_result(p_token text, p_id int, p_result jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT lab_token_ok(p_token) THEN RETURN jsonb_build_object('error', 'unauthorized'); END IF;
  UPDATE kuma_command SET ssh_result = p_result
   WHERE id = p_id AND class = 'investigation_judged' AND ssh_result IS NULL;
  RETURN jsonb_build_object('ok', FOUND);
END $$;
