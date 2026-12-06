BEGIN;
DO $$
DECLARE s text; metadata jsonb := '{"active":false,"webhooks":["legacy"],"running":[]}'::jsonb;
BEGIN
  FOREACH s IN ARRAY ARRAY['wazuh','dispatcher','assistant','scout','matrix'] LOOP
    DELETE FROM lab_settings WHERE key=s || '.runtime';
    UPDATE lab_agent SET workflow_id='fixture-' || s,enabled=true,meta=metadata WHERE slug=s;
    IF NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug=s) OR lab_agent_duty_meta(s,metadata) IS DISTINCT FROM (metadata - 'webhooks') THEN
      RAISE EXCEPTION 'Legacy % lost collector ownership or exposed obsolete webhook metadata',s;
    END IF;
    INSERT INTO lab_settings(key,value) VALUES (s || '.runtime','native');
    IF EXISTS (SELECT FROM lab_agents_due() WHERE slug=s)
       OR lab_agent_duty_meta(s,metadata) ? 'webhooks'
       OR lab_agent_duty_meta(s,metadata)->>'active' IS DISTINCT FROM 'true'
       OR lab_agent_duty_meta(s,metadata)->>'runtime' IS DISTINCT FROM 'native' THEN
      RAISE EXCEPTION 'Native % still depends on collector metadata',s;
    END IF;
    PERFORM lab_ingest(jsonb_build_object('slug',s,'watermark',100,'runs','[]'::jsonb,
      'meta',jsonb_build_object('active',false,'stale_fixture',true)));
    IF (SELECT meta FROM lab_agent WHERE slug=s) IS DISTINCT FROM metadata THEN
      RAISE EXCEPTION 'Late collector batch overwrote native % metadata',s;
    END IF;
    DELETE FROM lab_settings WHERE key=s || '.runtime';
    IF NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug=s) THEN
      RAISE EXCEPTION 'Legacy % did not return after rollback',s;
    END IF;
  END LOOP;
END $$;
ROLLBACK;
