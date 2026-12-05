BEGIN;
DO $$
DECLARE
  token text := (SELECT value FROM lab_settings WHERE key = 'webhook_token');
  fixture text := 'wiki-shadow-fixture';
  body text := '[[ci:server:192.0.2.54]] uses port 9457.';
  original jsonb;
  request jsonb := jsonb_build_object('action', 'native_wiki_shadow_begin', 'slug', fixture, 'rev', 1);
  review jsonb;
  finish jsonb;
BEGIN
  INSERT INTO lab_activity(slug, exec_id, started_at, stopped_at, status, runtime)
    VALUES ('status', 8000000000000222, now(), now(), 'success', 'native');
  IF lab_wiki_busy(5) IS NOT NULL THEN
    RAISE EXCEPTION 'An idle native Status tick must not defer Wiki reviews';
  END IF;
  UPDATE lab_activity SET agent_ran = true WHERE slug = 'status' AND exec_id = 8000000000000222;
  IF lab_wiki_busy(5) IS NULL THEN
    RAISE EXCEPTION 'Native model work must still defer Wiki reviews';
  END IF;
  PERFORM lab_wiki_save(fixture, 'Wiki shadow fixture', body, '{}', NULL, 'operator', 'fixture');
  INSERT INTO lab_activity(slug, exec_id, started_at, stopped_at, status) VALUES ('wiki', 99, now(), now(), 'success');
  INSERT INTO lab_wiki_review_log(slug, status, note, rev, exec_id) VALUES (fixture, 'ok', 'fixture baseline', 1, 99);
  SELECT to_jsonb(p) INTO original FROM lab_wiki_page p WHERE slug = fixture;

  review := lab_action(token, request);
  IF review->>'state' IS DISTINCT FROM 'reviewing' OR review->'page'->>'body' IS DISTINCT FROM body
     OR review->'linked_cis'->>0 IS DISTINCT FROM 'server:192.0.2.54'
     OR review->'baseline'->>'execution_id' IS DISTINCT FROM '99' THEN
    RAISE EXCEPTION 'Shadow review must read the exact revision and matching historical baseline';
  END IF;
  finish := jsonb_build_object('action', 'native_wiki_shadow_finish', 'id', review->'id',
    'verdict', 'proposed', 'report', jsonb_build_object('proposed_body', replace(body, '9457', '9443')));
  review := lab_action(token, finish);
  IF review->>'state' IS DISTINCT FROM 'proposed' OR review->'report'->>'comparison' IS DISTINCT FROM 'differs'
     OR (SELECT to_jsonb(p) FROM lab_wiki_page p WHERE slug = fixture) IS DISTINCT FROM original
     OR (SELECT count(*) FROM lab_wiki_revision WHERE slug = fixture) <> 1
     OR (SELECT count(*) FROM lab_wiki_review_log WHERE slug = fixture) <> 1 THEN
    RAISE EXCEPTION 'Shadow proposal must be recorded separately and leave the live page and review history alone';
  END IF;

  review := lab_action(token, request);
  UPDATE lab_wiki_page SET agent_locked = true WHERE slug = fixture;
  IF lab_action(token, request)->>'state' IS DISTINCT FROM 'locked'
     OR lab_action(token, finish || jsonb_build_object('id', review->'id'))->>'state' IS DISTINCT FROM 'locked' THEN
    RAISE EXCEPTION 'Reject both a pre-existing lock and a lock applied during review';
  END IF;
  UPDATE lab_wiki_page SET agent_locked = false WHERE slug = fixture;
  review := lab_action(token, request);
  PERFORM lab_wiki_save(fixture, 'Wiki shadow fixture', body || ' Operator edit.', '{}', 1, 'operator', 'edit');
  IF lab_action(token, request)->>'state' IS DISTINCT FROM 'stale'
     OR lab_action(token, finish || jsonb_build_object('id', review->'id'))->>'state' IS DISTINCT FROM 'stale'
     OR (SELECT p.body FROM lab_wiki_page p WHERE p.slug = fixture) IS DISTINCT FROM body || ' Operator edit.' THEN
    RAISE EXCEPTION 'Reject stale proposals and preserve the operator edit';
  END IF;
END $$;
ROLLBACK;
