-- Vendor CVE sweep: inventory -> finding -> snooze -> fix -> resolved -> regression.
BEGIN;
DO $$
DECLARE
  tok text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  host constant text := '192.0.2.10';
  aff constant jsonb := '[{"from":"0","below":"3.4.3"}]';
  finding jsonb; r jsonb; g wazuh_alert_group; gid bigint;
BEGIN
  INSERT INTO lab_settings (key, value) VALUES ('site.site.networks', '["192.0.2.0/24"]'), ('wazuh.runtime', 'native')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  finding := jsonb_build_object('host', host, 'package', 'spiceterm', 'installed', '3.4.2', 'fixed', '3.4.3', 'cve', 'CVE-2099-10001',
    'severity', 'critical', 'score', 9.9, 'description', 'Fixture 100% overflow', 'affected', aff);
  r := lab_patch_action(jsonb_build_object('action', 'patch_status', 'hosts', jsonb_build_array(jsonb_build_object(
    'host', host, 'ok', true, 'vendor_packages', '{"spiceterm":"3.4.2"}'::jsonb))));
  IF r->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'inventory refused: %', r; END IF;
  UPDATE lab_host_patch SET observed_at = now() - interval '2 hours' WHERE lab_host_patch.host = '192.0.2.10';

  r := lab_action(tok, '{"action":"native_wazuh_vendor_sweep_claim"}');
  IF r->>'claimed' <> 'true' OR r#>>'{hosts,0,packages,spiceterm}' IS DISTINCT FROM '3.4.2' THEN RAISE EXCEPTION 'claim: %', r; END IF;
  -- a version the inventory does not have is not stored
  r := lab_action(tok, jsonb_build_object('action', 'native_wazuh_vendor_sweep_store', 'fixed', '[]'::jsonb,
         'findings', jsonb_build_array(finding || '{"installed":"3.4.1"}')));
  IF r->>'opened' <> '0' THEN RAISE EXCEPTION 'stale finding stored: %', r; END IF;
  r := lab_action(tok, jsonb_build_object('action', 'native_wazuh_vendor_sweep_store', 'fixed', '[]'::jsonb, 'findings', jsonb_build_array(finding)));
  SELECT * INTO g FROM wazuh_alert_group WHERE fingerprint = '192.0.2.10|23506||CVE-2099-10001';
  gid := g.id;
  IF r->>'opened' <> '1' OR g.status <> 'needs_action' OR g.severity <> 'critical' OR g.summary NOT LIKE '%Fixed in 3.4.3.%'
     OR NOT EXISTS (SELECT FROM wazuh_inbox_open() x WHERE x.id = gid) OR EXISTS (SELECT FROM wazuh_native_analysis WHERE group_id = gid) THEN
    RAISE EXCEPTION 'finding not opened: % %', r, to_jsonb(g);
  END IF;
  IF lab_action(tok, '{"action":"native_wazuh_vendor_sweep_claim"}')->>'claimed' <> 'false' THEN RAISE EXCEPTION 'sweep not throttled'; END IF;
  -- the next sweep leaves an open finding alone, and no analyst rechecks it
  r := wazuh_vendor_sweep_store(jsonb_build_object('fixed', '[]'::jsonb, 'findings', jsonb_build_array(finding)));
  UPDATE wazuh_alert_group SET analyzed_at = now() - interval '9 days', last_seen = now() - interval '9 days' WHERE id = gid;
  IF r->>'opened' <> '0' OR wazuh_claim_snoozed_owned('1')->>'group_id' = gid::text THEN RAISE EXCEPTION 'open finding reworked: %', r; END IF;
  UPDATE wazuh_alert_group SET snoozed_until = now() - interval '1 minute' WHERE id = gid;
  IF wazuh_claim_snoozed_owned('1')->>'group_id' = gid::text THEN RAISE EXCEPTION 'expired snooze went to the analyst'; END IF;
  r := wazuh_vendor_sweep_claim(true);
  IF r#>>'{open,0,id}' <> gid::text OR r#>'{open,0,affected}' <> aff OR (SELECT snoozed_until FROM wazuh_alert_group WHERE id = gid) IS NOT NULL THEN
    RAISE EXCEPTION 'open list or snooze: %', r;
  END IF;

  -- "fixed" needs a newer inventory that agrees
  r := wazuh_vendor_sweep_store(jsonb_build_object('findings', '[]'::jsonb, 'fixed', jsonb_build_array(jsonb_build_object('id', gid, 'version', '3.4.3'))));
  IF r->>'resolved' <> '0' THEN RAISE EXCEPTION 'resolved without evidence: %', r; END IF;
  UPDATE lab_host_patch SET vendor_packages = '{"spiceterm":"3.4.3"}', observed_at = now() - interval '1 hour' WHERE lab_host_patch.host = '192.0.2.10';
  r := wazuh_vendor_sweep_store(jsonb_build_object('findings', '[]'::jsonb, 'fixed', jsonb_build_array(jsonb_build_object('id', gid, 'version', '3.4.3'))));
  SELECT * INTO g FROM wazuh_alert_group WHERE id = gid;
  IF r->>'resolved' <> '1' OR g.status <> 'resolved' OR g.resolved_at IS NULL OR g.summary NOT LIKE 'Fixed: the host now has version 3.4.3.%' THEN
    RAISE EXCEPTION 'fixed package not resolved: % %', r, to_jsonb(g);
  END IF;
  -- a resolved finding reopens only on inventory newer than the closing
  UPDATE lab_host_patch SET vendor_packages = '{"spiceterm":"3.4.2"}' WHERE lab_host_patch.host = '192.0.2.10';
  r := wazuh_vendor_sweep_store(jsonb_build_object('fixed', '[]'::jsonb, 'findings', jsonb_build_array(finding)));
  IF r->>'opened' <> '0' THEN RAISE EXCEPTION 'reopened on old inventory: %', r; END IF;
  UPDATE lab_host_patch SET observed_at = now() + interval '1 minute' WHERE lab_host_patch.host = '192.0.2.10';
  r := wazuh_vendor_sweep_store(jsonb_build_object('fixed', '[]'::jsonb, 'findings', jsonb_build_array(finding)));
  IF r->>'opened' <> '1' OR (SELECT status FROM wazuh_alert_group WHERE id = gid) <> 'needs_action' THEN RAISE EXCEPTION 'regression not reopened: %', r; END IF;
  PERFORM lab_patch_view('patch_hosts', '');
END $$;
ROLLBACK;
