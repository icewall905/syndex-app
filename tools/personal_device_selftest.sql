-- Personal devices (setting wazuh.personal_devices): CVE findings become known without an investigation,
-- other alerts stay open, and the patch agent treats the device as protected.
-- Run against the disposable schema loaded by tools/sql_selftest.sh.
BEGIN;
DO $$
DECLARE
  cve_gid bigint; other_gid bigint; server_gid bigint;
  alert jsonb := '{"rule":{"id":"23505","level":10},"agent":{"name":"gamebox","ip":"192.0.2.55"},
                   "data":{"vulnerability":{"cve":"CVE-2026-0001","severity":"High","package":{"name":"openssl","version":"3.0.1"}}}}';
BEGIN
  INSERT INTO lab_cmdb_entity(entity, details) VALUES ('server:192.0.2.55', '{"name":"gamebox"}') ON CONFLICT DO NOTHING;
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level, status)
    VALUES ('gamebox|23505|openssl|CVE-2026-0001', 'gamebox', '23505', 10, 10, 'needs_action') RETURNING id INTO cve_gid;
  INSERT INTO wazuh_alert_event (group_id, agent, rule_id, level, disposition, raw) VALUES (cve_gid, 'gamebox', '23505', 10, 'analyzed', alert);
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level, status)
    VALUES ('gamebox|510|rootkit', 'gamebox', '510', 7, 7, 'needs_action') RETURNING id INTO other_gid;
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level, status)
    VALUES ('srv|23505|openssl|CVE-2026-0001', 'srv', '23505', 10, 10, 'needs_action') RETURNING id INTO server_gid;
  INSERT INTO wazuh_alert_event (group_id, agent, rule_id, level, disposition, raw)
    VALUES (server_gid, 'srv', '23505', 10, 'analyzed', jsonb_set(alert, '{agent}', '{"name":"srv","ip":"192.0.2.56"}'));

  -- nothing listed: nothing changes
  IF wazuh_personal_sweep() <> 0 OR lab_personal_device('gamebox', '192.0.2.55')
  THEN RAISE EXCEPTION 'An empty personal device list matched'; END IF;

  -- listed by CMDB name of its address
  UPDATE lab_syndex_setting SET value = '["192.0.2.55"]' WHERE key = 'wazuh.personal_devices';
  IF NOT lab_personal_device('gamebox', NULL) THEN RAISE EXCEPTION 'The agent name did not resolve through the CMDB'; END IF;
  UPDATE lab_syndex_setting SET value = '["gamebox"]' WHERE key = 'wazuh.personal_devices';
  IF wazuh_personal_sweep() <> 1 THEN RAISE EXCEPTION 'The sweep did not settle exactly one personal CVE finding'; END IF;
  IF NOT EXISTS (SELECT 1 FROM wazuh_alert_group WHERE id = cve_gid AND status = 'known' AND analysis->>'policy' = 'personal_device')
  THEN RAISE EXCEPTION 'The personal CVE finding is not known/personal_device'; END IF;
  IF EXISTS (SELECT 1 FROM wazuh_alert_group WHERE id IN (other_gid, server_gid) AND status <> 'needs_action')
  THEN RAISE EXCEPTION 'A non-CVE alert or another host was changed'; END IF;
  IF EXISTS (SELECT 1 FROM wazuh_inbox_open() WHERE id = cve_gid) THEN RAISE EXCEPTION 'The personal finding is still in the Inbox'; END IF;
  IF NOT EXISTS (SELECT 1 FROM lab_patch_protected() WHERE host = '192.0.2.55' AND why = 'personal device')
     OR EXISTS (SELECT 1 FROM lab_patch_protected() WHERE host = '192.0.2.56')
  THEN RAISE EXCEPTION 'The patch agent does not protect exactly the personal device'; END IF;

  -- after a package version change only version-independent policies apply: a kernel package in a container still settles
  INSERT INTO lab_cmdb_entity(entity, details)
    VALUES ('server:192.0.2.57', '{"name":"ct","description":"Debian 12 (kernel Linux 7.0.14-30-pve, virt lxc)"}') ON CONFLICT DO NOTHING;
  INSERT INTO wazuh_alert_group (fingerprint, agent, rule_id, rule_level, max_level, status)
    VALUES ('ct|23505|linux-image-rt-amd64|CVE-2026-0002', '192.0.2.57', '23505', 10, 10, 'needs_action') RETURNING id INTO cve_gid;
  IF wazuh_vuln_shortcut(cve_gid, jsonb_set(jsonb_set(alert, '{agent}', '{"name":"ct","ip":"192.0.2.57"}'),
       '{data,vulnerability,package}', '{"name":"linux-image-rt-amd64","version":"6.1.158-1"}'), true)->>'policy' IS DISTINCT FROM 'kernel_in_container'
  THEN RAISE EXCEPTION 'A kernel package in a container was not settled after a version change'; END IF;
  IF wazuh_vuln_shortcut(server_gid, jsonb_set(alert, '{agent}', '{"name":"srv","ip":"192.0.2.56"}'), true) IS NOT NULL
  THEN RAISE EXCEPTION 'A version-dependent finding was settled after a version change'; END IF;
END $$;
ROLLBACK;
