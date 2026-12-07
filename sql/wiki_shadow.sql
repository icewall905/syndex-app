-- Fixed-revision, operator-started Wiki reviews. This API never opens a live review or saves a page.
CREATE TABLE IF NOT EXISTS lab_wiki_shadow (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  slug text NOT NULL,
  rev integer NOT NULL,
  started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  finished_at timestamptz,
  state text NOT NULL CHECK (state IN ('reviewing','missing','locked','stale','ok','proposed','flagged','error')),
  baseline jsonb,
  report jsonb
);
ALTER TABLE lab_wiki_shadow ADD COLUMN IF NOT EXISTS native_run_id bigint;
ALTER TABLE lab_wiki_shadow DROP CONSTRAINT IF EXISTS lab_wiki_shadow_state_check;
ALTER TABLE lab_wiki_shadow ADD CONSTRAINT lab_wiki_shadow_state_check
  CHECK (state IN ('reviewing','missing','locked','stale','ok','proposed','flagged','error','canceled'));
CREATE UNIQUE INDEX IF NOT EXISTS lab_wiki_shadow_native_page
  ON lab_wiki_shadow(native_run_id, slug) WHERE native_run_id IS NOT NULL;

CREATE OR REPLACE FUNCTION lab_wiki_shadow_action(act text, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE run lab_wiki_shadow; page lab_wiki_page; s text := a->>'slug';
        r integer; key bigint; result text; baseline_run jsonb; revision jsonb;
BEGIN
  IF act = 'native_wiki_shadow_begin' THEN
    IF coalesce(s, '') !~ '^[a-z0-9][a-z0-9-]{0,79}$' OR coalesce(a->>'rev','') !~ '^[1-9][0-9]{0,8}$' THEN
      RETURN jsonb_build_object('error', 'Expected a page slug and a positive revision');
    END IF;
    r := (a->>'rev')::integer;
  ELSE
    IF coalesce(a->>'id','') !~ '^[1-9][0-9]{0,17}$' THEN
      RETURN jsonb_build_object('error', 'Invalid review ID');
    END IF;
    key := (a->>'id')::bigint;
    IF act = 'native_wiki_shadow_report' THEN
      RETURN coalesce((SELECT to_jsonb(x) FROM lab_wiki_shadow x WHERE id = key),
        jsonb_build_object('error', 'No such shadow review'));
    END IF;
    IF act <> 'native_wiki_shadow_finish' THEN
      RETURN jsonb_build_object('error', 'Unknown shadow operation');
    END IF;
    SELECT * INTO run FROM lab_wiki_shadow WHERE id = key FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('error', 'No such shadow review'); END IF;
    IF run.state <> 'reviewing' THEN RETURN to_jsonb(run); END IF;
    IF coalesce(a->>'verdict','') NOT IN ('ok','proposed','flagged','error')
       OR jsonb_typeof(a->'report') IS DISTINCT FROM 'object' THEN
      RETURN jsonb_build_object('error', 'Invalid shadow verdict or report');
    END IF;
    s := run.slug;
    r := run.rev;
  END IF;

  -- Hold a shared lock only while recording the decision, never while a model is running.
  SELECT * INTO page FROM lab_wiki_page WHERE slug = s AND deleted_at IS NULL FOR SHARE;
  result := CASE WHEN NOT FOUND THEN 'missing' WHEN page.agent_locked THEN 'locked' WHEN page.rev <> r THEN 'stale' END;

  IF act = 'native_wiki_shadow_begin' THEN
    IF result IS NULL THEN
      revision := lab_wiki_view('wiki_rev', s || '@' || r);
      IF revision ? 'error' THEN result := 'missing'; END IF;
    END IF;
    -- The n8n review log records the resulting revision for an edit. Only use verdicts that did not edit the page.
    SELECT jsonb_build_object('state', l.status, 'note', l.note, 'at', l.at, 'execution_id', l.exec_id,
                             'basis', 'recorded_revision')
    INTO baseline_run FROM lab_wiki_review_log l JOIN lab_activity x ON x.slug = 'wiki' AND x.exec_id = l.exec_id
    WHERE l.slug = s AND l.rev = r AND l.status IN ('ok','flagged') AND x.runtime = 'n8n'
      AND coalesce(l.note, '') NOT LIKE 'Could not apply:%'
    ORDER BY l.at DESC, l.id DESC LIMIT 1;
    INSERT INTO lab_wiki_shadow(slug, rev, state, baseline, finished_at)
      VALUES (s, r, coalesce(result, 'reviewing'), baseline_run, CASE WHEN result IS NOT NULL THEN clock_timestamp() END)
      RETURNING * INTO run;
    IF result IS NOT NULL THEN RETURN to_jsonb(run); END IF;
    RETURN to_jsonb(run) || jsonb_build_object('page', revision || jsonb_build_object('tags', to_jsonb(page.tags)), 'linked_cis', coalesce((
      SELECT jsonb_agg(k ORDER BY k) FROM (
        SELECT substring(target FROM 4) AS k FROM lab_wiki_link
        WHERE from_slug = s AND target LIKE 'ci:%' ORDER BY target LIMIT 8
      ) refs), '[]'));
  END IF;

  UPDATE lab_wiki_shadow SET state = coalesce(result, a->>'verdict'), finished_at = clock_timestamp(),
    report = a->'report' || jsonb_build_object('verdict', a->>'verdict', 'checked_rev', page.rev,
      'comparison', CASE WHEN result IS NOT NULL OR a->>'verdict' = 'error' THEN NULL
                         WHEN run.baseline IS NULL THEN 'no matching review'
                         WHEN run.baseline->>'state' = a->>'verdict' THEN 'agrees'
                         ELSE 'differs' END)
    WHERE id = key RETURNING * INTO run;
  RETURN to_jsonb(run);
END $$;
