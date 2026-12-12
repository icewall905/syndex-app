-- CVE intel cache for the Wazuh agent's mitigation research: hub/cve_intel.py (deterministic collector) fills
-- intel, this file stores it and decides when a refresh is due. Idempotent. tools/deploy.sh applies it after
-- sql/wazuh_agent.sql; it must also apply cleanly before wazuh_agent.sql defines the queue function.
BEGIN;

CREATE TABLE IF NOT EXISTS cve_intel (
  cve text PRIMARY KEY,
  intel jsonb,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  intel_sha text,            -- sha256 of intel::text; a change means new mitigation intelligence arrived
  refresh_after timestamptz  -- 48 h while an open, unpatched, unmitigated group references the CVE, else 14 d
);
CREATE INDEX IF NOT EXISTS cve_intel_refresh_idx ON cve_intel (refresh_after) WHERE refresh_after IS NOT NULL;

CREATE OR REPLACE FUNCTION cve_intel_get(p_cve text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT intel FROM cve_intel WHERE cve = upper(p_cve)
$$;

CREATE OR REPLACE FUNCTION cve_intel_save(p_cve text, p_intel jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_cve text := upper(p_cve);
  v_sha text;
  v_prev text;
  v_any_open boolean;
  v_open boolean;
  v_refresh timestamptz := now() + interval '14 days';
BEGIN
  IF v_cve !~ '^CVE-[0-9]{4}-[0-9]{4,}$' THEN
    RETURN NULL;
  END IF;
  v_sha := encode(sha256(convert_to(coalesce(p_intel::text, 'null'), 'UTF8')), 'hex');
  SELECT intel_sha INTO v_prev FROM cve_intel WHERE cve = v_cve;
  -- Refresh rule: 48 h while any open, unpatched, unmitigated wazuh group references the CVE, else 14 d.
  -- Run as dynamic SQL and guarded, so this file also works against a wazuh_agent.sql whose group table or
  -- columns are absent: then no group is open and the refresh falls back to 14 d.
  BEGIN
    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM wazuh_alert_group g
                       WHERE (g.fingerprint LIKE %L OR g.description LIKE %L)
                         AND g.status NOT IN (''resolved'',''benign'',''false_positive'',''known'')),
             EXISTS (SELECT 1 FROM wazuh_alert_group g
                       WHERE (g.fingerprint LIKE %L OR g.description LIKE %L)
                         AND g.status NOT IN (''resolved'',''benign'',''false_positive'',''known'')
                         AND g.mitigation_applied_at IS NULL
                         AND coalesce(g.analysis->>''patch_available'', '''') <> ''true'')',
      '%|' || v_cve, '%' || v_cve || '%', '%|' || v_cve, '%' || v_cve || '%')
    INTO v_any_open, v_open;
  EXCEPTION WHEN undefined_table OR undefined_column THEN
    v_any_open := false;
    v_open := false;
  END;
  IF v_open THEN
    v_refresh := now() + interval '48 hours';
  END IF;
  INSERT INTO cve_intel (cve, intel, fetched_at, intel_sha, refresh_after)
  VALUES (v_cve, p_intel, now(), v_sha, v_refresh)
  ON CONFLICT (cve) DO UPDATE SET intel = EXCLUDED.intel, fetched_at = EXCLUDED.fetched_at,
    intel_sha = EXCLUDED.intel_sha, refresh_after = EXCLUDED.refresh_after;
  -- New intel for a CVE that open groups still reference: requeue mitigation research. The queue function
  -- is defined later in sql/wazuh_agent.sql; until then this must not fail, so the
  -- call is dynamic and guarded by to_regprocedure.
  IF v_prev IS DISTINCT FROM v_sha AND v_any_open
     AND to_regprocedure('wazuh_queue_mitigation_research(text)') IS NOT NULL THEN
    EXECUTE 'SELECT wazuh_queue_mitigation_research($1)' USING v_cve;
  END IF;
  RETURN jsonb_build_object('cve', v_cve, 'intel_sha', v_sha,
                            'changed', v_prev IS DISTINCT FROM v_sha, 'refresh_after', v_refresh);
END $$;

COMMIT;
