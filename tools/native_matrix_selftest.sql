BEGIN;
DO $$
DECLARE token text := (SELECT value FROM lab_settings WHERE key='webhook_token');
        event jsonb := '{"event_id":"$fixture","room_id":"!fixture:example.net","query":"Hello"}';
        l1 text := repeat('a',32); l2 text := repeat('b',32);
        claim jsonb; run jsonb; w jsonb; result jsonb; note_id text;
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
  -- memory and wiki writes are bound to the active, unstaged turn (one call per statement: OR order is not guaranteed)
  w := run || '{"action":"native_matrix_write"}';
  result := lab_action(token,w || '{"op":"memory_save","note":"Backups run at 02:00"}');
  note_id := result->>'id';
  IF result->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Matrix memory save failed: %', result; END IF;
  result := lab_action(token,w || '{"op":"memory_save","note":"Backups run at 02:00"}');
  IF result->>'unchanged' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Matrix memory duplicate saved: %', result; END IF;
  result := lab_action(token,w || '{"op":"memory_search","query":"backup"}');
  IF result #>> '{notes,0,note}' IS DISTINCT FROM 'Backups run at 02:00' THEN RAISE EXCEPTION 'Matrix memory search failed: %', result; END IF;
  result := lab_action(token,w || '{"op":"memory_save","note":"x"}');
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix memory accepted a short note'; END IF;
  result := lab_action(token,w || jsonb_build_object('op','memory_save','note','Other','lease',l2));
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix memory accepted a stale lease'; END IF;
  IF jsonb_array_length(lab_matrix_memory_rows('!fixture:example.net',NULL,12)) <> 1 THEN
    RAISE EXCEPTION 'Matrix memory rows wrong';
  END IF;
  result := lab_action(token,w || '{"op":"wiki_save","page":"","title":"Matrix fixture page","body":"one","base_rev":"","note":""}');
  IF result->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Matrix wiki create failed: %', result; END IF;
  result := lab_action(token,w || '{"op":"wiki_save","page":"matrix-fixture-page","title":"Matrix fixture page","body":"two","base_rev":"","note":""}');
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix wiki edit without base_rev accepted'; END IF;
  result := lab_action(token,w || '{"op":"wiki_save","page":"matrix-fixture-page","title":"Matrix fixture page","body":"two","base_rev":"1","note":"fix"}');
  IF result->>'ok' IS DISTINCT FROM 'true'
     OR (SELECT updated_by FROM lab_wiki_page WHERE slug='matrix-fixture-page') IS DISTINCT FROM 'matrix-agent' THEN
    RAISE EXCEPTION 'Matrix wiki edit failed: %', result;
  END IF;
  UPDATE lab_wiki_page SET agent_locked=true WHERE slug='matrix-fixture-page';
  result := lab_action(token,w || '{"op":"wiki_save","page":"matrix-fixture-page","title":"Matrix fixture page","body":"three","base_rev":"2","note":""}');
  IF result->>'error' IS DISTINCT FROM 'This turn has used its three writes' THEN
    RAISE EXCEPTION 'Matrix write cap failed: %', result;
  END IF;
  PERFORM lab_action(token,run || '{"action":"native_matrix_retry"}');
  UPDATE lab_matrix_event SET available_at=now() WHERE exec_id=(run->>'id')::bigint;
  claim := lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l2));
  run := run || jsonb_build_object('lease',l2);
  w := run || '{"action":"native_matrix_write"}';
  result := lab_action(token,w || jsonb_build_object('op','memory_delete','note_id',note_id));
  IF claim->>'id' IS DISTINCT FROM run->>'id'
     OR result->>'error' IS DISTINCT FROM 'This turn has used its three writes' THEN
    RAISE EXCEPTION 'Matrix write cap did not survive re-claim: %', result;
  END IF;
  PERFORM lab_action(token,run || '{"action":"native_matrix_stage","reply":"done"}');
  PERFORM lab_action(token,run || '{"action":"native_matrix_finish"}');
  PERFORM lab_action(token,jsonb_build_object('action','native_matrix_ingest','ready',true,
    'event',event || '{"event_id":"$third","query":"Delete the note"}'));
  claim := lab_action(token,jsonb_build_object('action','native_matrix_claim','lease',l1));
  IF claim #>> '{memories,0,id}' IS DISTINCT FROM note_id THEN
    RAISE EXCEPTION 'Matrix memory was not recalled in the next turn';
  END IF;
  run := jsonb_build_object('slug','matrix','id',claim->>'id','lease',l1);
  w := run || '{"action":"native_matrix_write"}';
  result := lab_action(token,w || '{"op":"wiki_save","page":"matrix-fixture-page","title":"Matrix fixture page","body":"three","base_rev":"2","note":""}');
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix edited a locked page'; END IF;
  result := lab_action(token,w || jsonb_build_object('op','memory_delete','note_id',note_id));
  IF result->>'ok' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Matrix memory delete failed: %', result; END IF;
  result := lab_action(token,w || jsonb_build_object('op','memory_delete','note_id',note_id));
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix memory deleted twice'; END IF;
  result := lab_action(token,run || '{"action":"native_matrix_stage","reply":"done"}');
  result := lab_action(token,w || '{"op":"memory_save","note":"After the reply"}');
  IF result->>'ok' IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Matrix accepted a write after staging'; END IF;
  -- Unstage the fixture to exercise cancellation.
  UPDATE lab_matrix_event SET reply=NULL WHERE exec_id=(run->>'id')::bigint;
  IF lab_action(token,run || '{"action":"native_cancel"}')->>'status' IS DISTINCT FROM 'canceled'
     OR lab_action(token,run || '{"action":"native_matrix_stage","reply":"late"}')->>'ok'
       IS DISTINCT FROM 'false' THEN RAISE EXCEPTION 'Canceled Matrix job accepted a late result'; END IF;
END $$;
ROLLBACK;
