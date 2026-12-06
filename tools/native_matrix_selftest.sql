BEGIN;
DO $$
DECLARE token text := (SELECT value FROM lab_settings WHERE key='webhook_token');
        event jsonb := '{"event_id":"$fixture","room_id":"!fixture:example.net","query":"Hello"}';
        l1 text := repeat('a',32); l2 text := repeat('b',32);
        claim jsonb; run jsonb; result jsonb;
BEGIN
  DELETE FROM lab_settings WHERE key='matrix.runtime';
  UPDATE lab_agent SET workflow_id='fixture-matrix' WHERE slug='matrix';
  IF NOT EXISTS (SELECT FROM lab_agents_due() WHERE slug='matrix') THEN
    RAISE EXCEPTION 'Legacy Matrix disappeared from collector';
  END IF;
  IF lab_action(token,jsonb_build_object('action','native_matrix_ingest','event',event,'ready',true))->>'runtime' <> 'n8n' THEN
    RAISE EXCEPTION 'Matrix legacy routing failed';
  END IF;
  INSERT INTO lab_settings(key,value) VALUES ('matrix.runtime','native');
  IF EXISTS (SELECT FROM lab_agents_due() WHERE slug='matrix')
     OR lab_matrix_agent_meta('{"active":false}')->>'runtime' IS DISTINCT FROM 'native' THEN
    RAISE EXCEPTION 'Native Matrix still depends on collector metadata';
  END IF;
  IF lab_action(token,jsonb_build_object('action','native_matrix_ingest','event',event,'ready',false))->>'ok'
     IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Unready Matrix intake accepted'; END IF;
  IF lab_action(token,jsonb_build_object('action','native_matrix_ingest','event',event,'ready',true))->>'queued'
       IS DISTINCT FROM 'true'
     OR lab_action(token,jsonb_build_object('action','native_matrix_ingest','event',event,'ready',true))->>'queued'
       IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix intake did not deduplicate'; END IF;

  claim := lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l1));
  run := jsonb_build_object('slug','matrix','id',claim->>'id','lease',l1);
  IF claim->>'query' IS DISTINCT FROM 'Hello' OR claim->>'claimed' IS DISTINCT FROM 'true'
     OR lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l2))->>'claimed'
       IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix claim fencing failed'; END IF;
  IF lab_action(token,run || '{"action":"native_matrix_stage","reply":"Hi"}')->>'ok' IS DISTINCT FROM 'true'
     OR lab_action(token,run || '{"action":"native_cancel"}')->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Matrix reply staging did not fence cancellation';
  END IF;

  UPDATE lab_matrix_event SET lease_until=now()-interval '1 second' WHERE event_id='$fixture';
  result := lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l2));
  IF result->>'id' IS DISTINCT FROM claim->>'id' OR result->>'reply' IS DISTINCT FROM 'Hi'
     OR lab_action(token,run || '{"action":"native_matrix_finish"}')->>'ok' IS DISTINCT FROM 'false'
     OR lab_action(token,run || jsonb_build_object('action','native_matrix_finish','lease',l2))->>'status'
       IS DISTINCT FROM 'success' THEN RAISE EXCEPTION 'Staged Matrix reply did not survive re-claim'; END IF;

  PERFORM lab_action(token,jsonb_build_object('action','native_matrix_ingest','ready',true,
    'event',event || '{"event_id":"$second","query":"Again"}'));
  result := lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l1));
  IF result #>> '{history,0,reply}' IS DISTINCT FROM 'Hi' THEN
    RAISE EXCEPTION 'Matrix history missed the delivered reply';
  END IF;
  run := jsonb_build_object('slug','matrix','id',result->>'id','lease',l1);
  IF lab_action(token,run || '{"action":"native_cancel"}')->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(token,run || '{"action":"native_matrix_stage","reply":"late"}')->>'ok'
       IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Canceled Matrix job accepted a late result'; END IF;
END $$;
ROLLBACK;
