-- Syndex Wiki: markdown pages with [[links]] to pages and CMDB items, full-text search and revisions.
-- UI: hub/static/wiki.js (#/wiki in cmdb.html). MCP: wiki_search / wiki_get / wiki_save (hub/server.py).
-- Wiki agent (n8n syndex-wiki, n8n/lab_build.py): lab_wiki_next() picks pages, lab_wiki_review() stores the verdict.
-- Views: lab_view(tok, 'wiki_*', s) -> lab_wiki_view. Actions: lab_action 'wiki_*' -> lab_wiki_action.

CREATE TABLE IF NOT EXISTS lab_wiki_page (
  slug          text PRIMARY KEY CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
  title         text NOT NULL,
  body          text NOT NULL DEFAULT '',
  tags          text[] NOT NULL DEFAULT '{}',
  rev           int NOT NULL DEFAULT 1,
  agent_locked  boolean NOT NULL DEFAULT false,      -- the wiki agent reads it but never edits it
  created_at    timestamptz NOT NULL DEFAULT now(),
  created_by    text,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  updated_by    text,
  deleted_at    timestamptz,                         -- soft delete; Revert / save brings it back
  reviewed_at   timestamptz,                         -- last wiki agent verdict
  review_status text CHECK (review_status IN ('checking', 'ok', 'updated', 'flagged')),
  review_note   text,
  tsv           tsvector
);
CREATE INDEX IF NOT EXISTS lab_wiki_page_tsv ON lab_wiki_page USING gin (tsv);
-- the CMDB changed something this page links: the wiki agent checks it first (lab_wiki_cmdb_changed)
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS due_at timestamptz;
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS due_reason text;
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS due_change_id bigint;
-- Provenance for the first Scout handoff.
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS scout_exec_id bigint;
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS scout_queued_at timestamptz;
-- page tree (Confluence-style): parent page slug, null = top level
ALTER TABLE lab_wiki_page ADD COLUMN IF NOT EXISTS parent text;
CREATE INDEX IF NOT EXISTS lab_wiki_page_parent ON lab_wiki_page (parent);

CREATE TABLE IF NOT EXISTS lab_wiki_revision (
  id    bigserial PRIMARY KEY,
  slug  text NOT NULL,
  rev   int NOT NULL,
  title text NOT NULL,
  body  text NOT NULL,
  tags  text[] NOT NULL DEFAULT '{}',
  by    text,
  at    timestamptz NOT NULL DEFAULT now(),
  note  text,
  UNIQUE (slug, rev)
);

-- outgoing links, rebuilt on every save: target = 'page:<slug>' or 'ci:<cmdb key>'
CREATE TABLE IF NOT EXISTS lab_wiki_link (
  from_slug text NOT NULL,
  target    text NOT NULL,
  PRIMARY KEY (from_slug, target)
);
CREATE INDEX IF NOT EXISTS lab_wiki_link_target ON lab_wiki_link (target);

-- every wiki agent verdict (daily cap, history on the page)
CREATE TABLE IF NOT EXISTS lab_wiki_review_log (
  id      bigserial PRIMARY KEY,
  slug    text NOT NULL,
  at      timestamptz NOT NULL DEFAULT now(),
  status  text NOT NULL,
  note    text,
  rev     int,
  exec_id bigint
);
CREATE INDEX IF NOT EXISTS lab_wiki_review_log_at ON lab_wiki_review_log (at DESC);
CREATE INDEX IF NOT EXISTS lab_wiki_review_log_slug_latest ON lab_wiki_review_log (slug, id DESC);

-- Native outcomes that did not publish a verdict or revision do not affect review cadence.
CREATE TABLE IF NOT EXISTS lab_wiki_review_attempt (
  slug text NOT NULL,
  exec_id bigint NOT NULL,
  at timestamptz NOT NULL DEFAULT now(),
  status text NOT NULL,
  PRIMARY KEY (slug, exec_id)
);
CREATE INDEX IF NOT EXISTS lab_wiki_review_attempt_latest ON lab_wiki_review_attempt (slug, at DESC);

INSERT INTO lab_syndex_setting (key, value, section, label, help, kind, opts, sort, store) VALUES
  ('wiki.enabled', 'false', 'wiki', 'Review wiki pages', 'Let the wiki agent check pages against the CMDB and live state and correct what is wrong. Every change is a revision you can revert. Pick its model under AI models (role "Wiki") first.', 'bool', '{}', 10, NULL),
  ('wiki.interval_min', '60', 'wiki', 'Run every (minutes)', 'How often the agent looks for pages to check. A run is skipped while other agents are busy.', 'int', '{"min":15,"max":1440}', 20, NULL),
  ('wiki.run_from', '"00:00"', 'wiki', 'Allowed from', 'Local time the agent may start (Copenhagen). Same as "until" = any time.', 'time', '{}', 30, NULL),
  ('wiki.run_to', '"00:00"', 'wiki', 'Allowed until', 'Local time after which no new run starts.', 'time', '{}', 40, NULL),
  ('wiki.pages_per_run', '2', 'wiki', 'Pages per run', 'Pages checked in one run, one after the other.', 'int', '{"min":1,"max":10}', 50, NULL),
  ('wiki.daily_cap', '12', 'wiki', 'Pages per day', 'Most pages checked in 24 hours.', 'int', '{"min":0,"max":200}', 60, NULL),
  ('wiki.idle_minutes', '10', 'wiki', 'Wait for quiet (minutes)', 'Skip a run if any other agent ran, or a dispatch was active, in this many minutes. Keeps the model endpoint free for the agents that matter.', 'int', '{"min":0,"max":120}', 70, NULL),
  ('wiki.review_after_days', '14', 'wiki', 'Re-check after (days)', 'A page is checked again this long after its last check (sooner once it is edited).', 'int', '{"min":1,"max":365}', 80, NULL),
  ('wiki.max_steps', '15', 'wiki', 'Tool budget per page', 'Most read-only lookups (CMDB, routes, containers, health) the agent makes for one page.', 'int', '{"min":1,"max":40}', 90, NULL)
ON CONFLICT (key) DO UPDATE SET section = EXCLUDED.section, label = EXCLUDED.label, help = EXCLUDED.help, kind = EXCLUDED.kind,
  opts = EXCLUDED.opts, sort = EXCLUDED.sort, store = EXCLUDED.store;


CREATE OR REPLACE FUNCTION lab_wiki_slug(t text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT lab_left(trim(BOTH '-' FROM regexp_replace(lower(coalesce(t, '')), '[^a-z0-9]+', '-', 'g')), 80);
$$;

-- [[Title]], [[Title|label]], [[ci:<key>]], [[ci:<key>|label]] -> 'page:<slug>' / 'ci:<key>'
CREATE OR REPLACE FUNCTION lab_wiki_targets(body text) RETURNS SETOF text LANGUAGE sql IMMUTABLE AS $$
  SELECT DISTINCT CASE WHEN t LIKE 'ci:%' THEN 'ci:' || substring(t from 4) ELSE 'page:' || lab_wiki_slug(t) END
  FROM (SELECT trim(split_part(m[1], '|', 1)) AS t FROM regexp_matches(coalesce(body, ''), '\[\[([^\[\]\n]{1,250})\]\]', 'g') m) x
  WHERE t <> '' AND (t LIKE 'ci:%' OR lab_wiki_slug(t) <> '');
$$;

CREATE OR REPLACE FUNCTION lab_wiki_row(p lab_wiki_page) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('slug', p.slug, 'title', p.title, 'tags', to_jsonb(p.tags), 'rev', p.rev, 'agent_locked', p.agent_locked,
    'updated_at', p.updated_at, 'updated_by', p.updated_by, 'created_at', p.created_at, 'created_by', p.created_by,
    'reviewed_at', p.reviewed_at, 'review_status', p.review_status, 'review_note', p.review_note, 'deleted', p.deleted_at IS NOT NULL,
    'parent', p.parent,
    'size', length(p.body));
$$;

-- one save = one revision. base_rev guards against overwriting someone else's newer edit.
CREATE OR REPLACE FUNCTION lab_wiki_save(in_slug text, in_title text, in_body text, in_tags text[], base_rev int, who text, note text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE p lab_wiki_page; sl text; t text := lab_left(trim(coalesce(in_title, '')), 160); tg text[];
BEGIN
  IF t = '' THEN RETURN jsonb_build_object('ok', false, 'error', 'Give the page a title'); END IF;
  IF length(coalesce(in_body, '')) > 200000 THEN RETURN jsonb_build_object('ok', false, 'error', 'Page is too long (200 KB max)'); END IF;
  tg := coalesce((SELECT array_agg(DISTINCT x ORDER BY x) FROM (SELECT lab_wiki_slug(u) x FROM unnest(coalesce(in_tags, '{}')) u) q WHERE x <> ''), '{}');
  sl := coalesce(nullif(in_slug, ''), lab_wiki_slug(t));
  IF sl !~ '^[a-z0-9][a-z0-9-]{0,79}$' THEN RETURN jsonb_build_object('ok', false, 'error', 'The title needs a letter or digit'); END IF;
  SELECT * INTO p FROM lab_wiki_page WHERE slug = sl FOR UPDATE;
  IF FOUND THEN
    IF nullif(in_slug, '') IS NULL AND p.deleted_at IS NULL THEN
      RETURN jsonb_build_object('ok', false, 'error', 'A page with this name exists', 'slug', sl, 'conflict', true);
    END IF;
    IF base_rev IS NOT NULL AND base_rev <> p.rev THEN
      RETURN jsonb_build_object('ok', false, 'conflict', true, 'rev', p.rev, 'updated_by', p.updated_by,
        'error', format('Changed by %s since you opened it (revision %s). Copy your text, reload and merge.', coalesce(p.updated_by, '?'), p.rev));
    END IF;
    IF in_tags IS NULL THEN tg := p.tags; END IF;   -- tags not sent: keep them
    IF p.title = t AND p.body = coalesce(in_body, '') AND p.tags = tg AND p.deleted_at IS NULL THEN
      RETURN jsonb_build_object('ok', true, 'unchanged', true, 'page', lab_wiki_row(p));
    END IF;
    UPDATE lab_wiki_page SET title = t, body = coalesce(in_body, ''), tags = tg, rev = p.rev + 1, updated_at = now(), updated_by = who,
      deleted_at = NULL WHERE slug = sl RETURNING * INTO p;
  ELSE
    INSERT INTO lab_wiki_page (slug, title, body, tags, created_by, updated_by)
    VALUES (sl, t, coalesce(in_body, ''), tg, who, who) RETURNING * INTO p;
  END IF;
  UPDATE lab_wiki_page SET tsv = setweight(to_tsvector('simple', p.title), 'A')
      || setweight(to_tsvector('simple', array_to_string(p.tags, ' ')), 'B')
      || setweight(to_tsvector('simple', regexp_replace(p.body, '[\[\]|#*`>_]', ' ', 'g')), 'C')
    WHERE slug = sl;
  INSERT INTO lab_wiki_revision (slug, rev, title, body, tags, by, note) VALUES (sl, p.rev, p.title, p.body, p.tags, who, lab_left(note, 300));
  DELETE FROM lab_wiki_link WHERE from_slug = sl;
  INSERT INTO lab_wiki_link (from_slug, target) SELECT sl, x FROM lab_wiki_targets(p.body) x WHERE x <> 'page:' || sl ON CONFLICT DO NOTHING;
  RETURN jsonb_build_object('ok', true, 'page', lab_wiki_row(p));
END $$;


-- set a page's parent; refuses a cycle (a page under itself or under one of its children)
CREATE OR REPLACE FUNCTION lab_wiki_move(sl text, par text) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE cur text := nullif(par, ''); n int := 0;
BEGIN
  IF cur IS NOT NULL AND NOT EXISTS (SELECT 1 FROM lab_wiki_page WHERE slug = cur AND deleted_at IS NULL) THEN
    RETURN jsonb_build_object('ok', false, 'error', 'No such parent page');
  END IF;
  WHILE cur IS NOT NULL AND n < 50 LOOP
    IF cur = sl THEN RETURN jsonb_build_object('ok', false, 'error', 'A page cannot sit under itself or its own child'); END IF;
    SELECT parent INTO cur FROM lab_wiki_page WHERE slug = cur; n := n + 1;
  END LOOP;
  UPDATE lab_wiki_page SET parent = nullif(par, '') WHERE slug = sl;
  RETURN jsonb_build_object('ok', FOUND);
END $$;

CREATE OR REPLACE FUNCTION lab_wiki_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; sl text := a->>'slug'; who text := lab_left(coalesce(nullif(a->>'by', ''), 'ui'), 60);
        p lab_wiki_page; r lab_wiki_revision; n int; r2 jsonb; mv jsonb;
BEGIN
  IF op = 'wiki_save' THEN
    r2 := lab_wiki_save(sl, a->>'title', a->>'body',
      CASE WHEN jsonb_typeof(a->'tags') = 'array' THEN ARRAY(SELECT jsonb_array_elements_text(a->'tags')) END,
      nullif(a->>'base_rev', '')::int, who, a->>'note');
    IF (r2->>'ok')::boolean AND a ? 'parent' AND jsonb_typeof(a->'parent') IN ('string', 'null') THEN   -- parent sent: "" or null = top level
      mv := lab_wiki_move(r2->'page'->>'slug', a->>'parent');
      IF NOT (mv->>'ok')::boolean THEN r2 := r2 || jsonb_build_object('warning', mv->>'error'); END IF;
      r2 := jsonb_set(r2, '{page,parent}', coalesce(to_jsonb((SELECT parent FROM lab_wiki_page WHERE slug = r2->'page'->>'slug')), 'null'));
    END IF;
    RETURN r2;
  ELSIF op = 'wiki_move' THEN
    RETURN lab_wiki_move(sl, a->>'parent');
  ELSIF op = 'wiki_delete' THEN
    UPDATE lab_wiki_page SET deleted_at = now(), updated_at = now(), updated_by = who WHERE slug = sl AND deleted_at IS NULL;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', n = 1, 'error', CASE WHEN n = 0 THEN 'No such page' END);
  ELSIF op = 'wiki_revert' THEN
    SELECT * INTO r FROM lab_wiki_revision WHERE slug = sl AND rev = (a->>'rev')::int;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'No such revision'); END IF;
    SELECT * INTO p FROM lab_wiki_page WHERE slug = sl;
    RETURN lab_wiki_save(sl, r.title, r.body, r.tags, p.rev, who, 'Reverted to revision ' || r.rev);
  ELSIF op = 'wiki_lock' THEN
    UPDATE lab_wiki_page SET agent_locked = coalesce((a->>'locked')::boolean, true) WHERE slug = sl;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN jsonb_build_object('ok', n = 1);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'unknown wiki action');
END $$;


CREATE OR REPLACE FUNCTION lab_wiki_view(v text, s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE p lab_wiki_page; q tsquery; sl text; rv int;
BEGIN
  IF v = 'wiki_list' THEN   -- s: '' | 'flagged' | 'tag:<tag>' | 'deleted'
    RETURN jsonb_build_object(
      'pages', coalesce((SELECT jsonb_agg(lab_wiki_row(x) || jsonb_build_object(
                  'links_in', (SELECT count(*) FROM lab_wiki_link l WHERE l.target = 'page:' || x.slug),
                  'ci_links', (SELECT count(*) FROM lab_wiki_link l WHERE l.from_slug = x.slug AND l.target LIKE 'ci:%')) ORDER BY x.updated_at DESC)
        FROM lab_wiki_page x
        WHERE CASE WHEN s = 'deleted' THEN x.deleted_at IS NOT NULL ELSE x.deleted_at IS NULL END
          AND (s IN ('', 'deleted') OR (s = 'flagged' AND x.review_status = 'flagged')
               OR (left(s, 4) = 'tag:' AND substring(s from 5) = ANY (x.tags)))), '[]'),
      'tags', coalesce((SELECT jsonb_agg(jsonb_build_object('tag', t, 'n', n) ORDER BY n DESC, t)
        FROM (SELECT unnest(tags) t, count(*) n FROM lab_wiki_page WHERE deleted_at IS NULL GROUP BY 1) z), '[]'),
      'counts', (SELECT jsonb_build_object('pages', count(*) FILTER (WHERE deleted_at IS NULL),
                   'flagged', count(*) FILTER (WHERE deleted_at IS NULL AND review_status = 'flagged'),
                   'deleted', count(*) FILTER (WHERE deleted_at IS NOT NULL)) FROM lab_wiki_page),
      'agent', jsonb_build_object('enabled', lab_setting('wiki.enabled') = 'true',
                 'last', (SELECT max(at) FROM lab_wiki_review_log),
                 'd1', (SELECT count(*) FROM lab_wiki_review_log WHERE at > now() - interval '24 hours' AND status <> 'checking')));
  ELSIF v = 'wiki_search' THEN
    s := lab_left(trim(coalesce(s, '')), 200);
    IF s = '' THEN RETURN '[]'; END IF;
    q := (SELECT to_tsquery('simple', string_agg(quote_literal(w) || ':*', ' & '))
            FROM regexp_split_to_table(lower(s), '[^a-z0-9.]+') w WHERE w <> '');
    RETURN coalesce((SELECT jsonb_agg(z.j ORDER BY z.rank DESC, z.title) FROM (
      SELECT lab_wiki_row(x) || jsonb_build_object('snippet',
               ts_headline('simple', x.body, coalesce(q, to_tsquery('simple', '')), 'MaxWords=24, MinWords=8, StartSel=<<, StopSel=>>, MaxFragments=1')) AS j,
             (CASE WHEN q IS NOT NULL THEN ts_rank(x.tsv, q) ELSE 0 END) + CASE WHEN position(lower(s) in lower(x.title)) > 0 THEN 1 ELSE 0 END AS rank,
             x.title
        FROM lab_wiki_page x
       WHERE x.deleted_at IS NULL AND ((q IS NOT NULL AND x.tsv @@ q) OR position(lower(s) in lower(x.title)) > 0
                                       OR position(lower(s) in lower(x.body)) > 0)
       ORDER BY 2 DESC LIMIT 30) z), '[]');
  ELSIF v = 'wiki_titles' THEN   -- [[ autocomplete
    RETURN coalesce((SELECT jsonb_agg(jsonb_build_object('slug', slug, 'title', title, 'parent', parent, 'tags', to_jsonb(tags),
        'status', review_status, 'updated_at', updated_at) ORDER BY lower(title))
      FROM lab_wiki_page WHERE deleted_at IS NULL), '[]');
  ELSIF v = 'wiki_page' THEN
    SELECT * INTO p FROM lab_wiki_page WHERE slug = s;
    IF NOT FOUND THEN RETURN jsonb_build_object('error', 'No such page', 'slug', s); END IF;
    RETURN lab_wiki_row(p) || jsonb_build_object('body', p.body,
      'breadcrumbs', coalesce((WITH RECURSIVE up(slug, title, parent, d) AS (
           SELECT x.slug, x.title, x.parent, 1 FROM lab_wiki_page x WHERE x.slug = p.parent
           UNION ALL SELECT x.slug, x.title, x.parent, up.d + 1 FROM lab_wiki_page x JOIN up ON x.slug = up.parent WHERE up.d < 20)
         SELECT jsonb_agg(jsonb_build_object('slug', slug, 'title', title) ORDER BY d DESC) FROM up), '[]'),
      'children', coalesce((SELECT jsonb_agg(jsonb_build_object('slug', x.slug, 'title', x.title, 'updated_at', x.updated_at,
           'excerpt', lab_left(regexp_replace(regexp_replace(x.body, '\*\*CMDB:\*\*[^\n]*|[#*`>\[\]|_-]+', ' ', 'g'), '\s+', ' ', 'g'), 160)) ORDER BY lower(x.title))
         FROM lab_wiki_page x WHERE x.parent = p.slug AND x.deleted_at IS NULL), '[]'),
      'backlinks', coalesce((SELECT jsonb_agg(jsonb_build_object('slug', x.slug, 'title', x.title) ORDER BY x.title)
         FROM lab_wiki_link l JOIN lab_wiki_page x ON x.slug = l.from_slug AND x.deleted_at IS NULL WHERE l.target = 'page:' || p.slug), '[]'),
      'links', coalesce((SELECT jsonb_agg(CASE WHEN l.target LIKE 'page:%' THEN
           jsonb_build_object('target', l.target, 'slug', substring(l.target from 6),
             'title', (SELECT title FROM lab_wiki_page x WHERE x.slug = substring(l.target from 6) AND x.deleted_at IS NULL))
         ELSE jsonb_build_object('target', l.target, 'key', substring(l.target from 4),
             'name', lab_cmdb_node(substring(l.target from 4))->>'name',
             'exists', substring(l.target from 4) IN (SELECT k FROM lab_cmdb_keys() k)) END ORDER BY l.target)
         FROM lab_wiki_link l WHERE l.from_slug = p.slug), '[]'),
      'revisions', coalesce((SELECT jsonb_agg(jsonb_build_object('rev', rev, 'by', by, 'at', at, 'note', note, 'size', length(body)) ORDER BY rev DESC)
         FROM (SELECT * FROM lab_wiki_revision WHERE slug = p.slug ORDER BY rev DESC LIMIT 100) r), '[]'),
      'reviews', coalesce((SELECT jsonb_agg(jsonb_build_object('at', at, 'status', status, 'note', note, 'rev', rev) ORDER BY at DESC)
         FROM (SELECT * FROM lab_wiki_review_log WHERE slug = p.slug ORDER BY at DESC LIMIT 10) r), '[]'));
  ELSIF v = 'wiki_rev' THEN   -- s = '<slug>@<rev>'
    sl := split_part(s, '@', 1); rv := nullif(split_part(s, '@', 2), '')::int;
    RETURN coalesce((SELECT jsonb_build_object('slug', slug, 'rev', rev, 'title', title, 'body', body, 'tags', to_jsonb(tags), 'by', by, 'at', at, 'note', note)
      FROM lab_wiki_revision WHERE slug = sl AND rev = rv), jsonb_build_object('error', 'No such revision'));
  ELSIF v = 'wiki_scout_inventory' THEN
    RETURN lab_wiki_scout_inventory(s);
  ELSIF v = 'wiki_ci' THEN   -- pages that link a CMDB item (CI inspector)
    RETURN coalesce((SELECT jsonb_agg(jsonb_build_object('slug', x.slug, 'title', x.title, 'updated_at', x.updated_at,
      'due_at', x.due_at, 'due_reason', x.due_reason, 'reviewed_at', x.reviewed_at,
      'review_status', x.review_status, 'review_note', x.review_note,
      'scout_exec_id', x.scout_exec_id::text, 'scout_queued_at', x.scout_queued_at,
      'reviews', coalesce(review.events, '[]')) ORDER BY x.title)
      FROM lab_wiki_link l JOIN lab_wiki_page x ON x.slug = l.from_slug AND x.deleted_at IS NULL
      LEFT JOIN LATERAL (
        SELECT jsonb_agg(jsonb_build_object('id', log.exec_id::text, 'at', log.at,
          'status', log.status, 'note', log.note, 'rev', CASE WHEN log.status = 'updated' THEN log.rev END)
          ORDER BY log.at DESC, log.id DESC) AS events
        FROM (
          SELECT * FROM (
            SELECT id, exec_id, at, status, note, rev FROM lab_wiki_review_log WHERE slug = x.slug
            UNION ALL
            SELECT 0::bigint, exec_id, at, status, NULL::text, NULL::int
            FROM lab_wiki_review_attempt WHERE slug = x.slug
          ) events ORDER BY at DESC, id DESC LIMIT 20
        ) log
      ) review ON true
      WHERE l.target = 'ci:' || s), '[]');
  END IF;
  RETURN jsonb_build_object('error', 'unknown wiki view');
END $$;


-- ---------------------------------------------------------------- wiki agent
-- other agents busy? (the hub's LLM gateway also queues the wiki role behind everyone else: hub/server.py do_llm)
CREATE OR REPLACE FUNCTION lab_wiki_busy(mins int) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN EXISTS (SELECT 1 FROM lab_activity WHERE slug <> 'wiki'
                   AND NOT (runtime = 'native' AND status = 'success' AND NOT agent_ran)
                   AND (stopped_at IS NULL AND started_at > now() - interval '3 hours'
                                                                   OR coalesce(stopped_at, started_at) > now() - make_interval(mins => mins)))
      THEN 'another agent ran in the last ' || mins || ' minutes'
    WHEN EXISTS (SELECT 1 FROM lab_dispatch WHERE status IN ('queued', 'running') AND created_at > now() - interval '3 hours')
      THEN 'a dispatch is active'
    WHEN EXISTS (SELECT 1 FROM lab_overseer WHERE status = 'running') THEN 'the Overseer is investigating'
  END;
$$;

-- schedule tick: {start:false, why} or {start:true, pages:[{slug,title,body,tags,links,...}], max_steps}
CREATE OR REPLACE FUNCTION lab_wiki_next(exec text, force boolean DEFAULT false) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE busy text; n int; lt time := (now() AT TIME ZONE 'UTC')::time; f time; t time; pages jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-wiki'));
  IF EXISTS (SELECT FROM lab_native_schedule WHERE slug = 'wiki')
     AND coalesce(exec, '') !~ '^[89][0-9]{15}$' THEN
    RETURN jsonb_build_object('start', false, 'why', 'Wiki runs in Syndex');
  END IF;
  -- a run that died leaves pages in 'checking': release them after an hour
  UPDATE lab_wiki_page SET review_status = NULL WHERE review_status = 'checking' AND reviewed_at < now() - interval '1 hour';
  IF NOT force THEN
    IF coalesce(lab_setting('wiki.enabled'), 'false') <> 'true' THEN RETURN jsonb_build_object('start', false, 'why', 'wiki agent is off in Settings'); END IF;
    IF lab_maintenance_active() THEN RETURN jsonb_build_object('start', false, 'why', 'maintenance window'); END IF;
    f := coalesce(lab_setting('wiki.run_from'), '00:00')::time; t := coalesce(lab_setting('wiki.run_to'), '00:00')::time;
    IF f <> t AND NOT (CASE WHEN f < t THEN lt >= f AND lt < t ELSE lt >= f OR lt < t END) THEN
      RETURN jsonb_build_object('start', false, 'why', 'outside the allowed hours');
    END IF;
    IF EXISTS (SELECT 1 FROM lab_wiki_review_log WHERE status <> 'checking' AND at > now() - make_interval(mins => coalesce(lab_setting('wiki.interval_min')::int, 60) - 2)
               AND exec_id IS DISTINCT FROM nullif(exec, '')::bigint) THEN
      RETURN jsonb_build_object('start', false, 'why', 'ran recently');
    END IF;
    busy := lab_wiki_busy(coalesce(lab_setting('wiki.idle_minutes')::int, 10));
    IF busy IS NOT NULL THEN RETURN jsonb_build_object('start', false, 'why', busy); END IF;
  END IF;
  IF EXISTS (SELECT 1 FROM lab_wiki_page WHERE review_status = 'checking') THEN RETURN jsonb_build_object('start', false, 'why', 'a run is going'); END IF;
  n := least(coalesce(lab_setting('wiki.pages_per_run')::int, 2),
             coalesce(lab_setting('wiki.daily_cap')::int, 12)
               - (SELECT count(*) FROM lab_wiki_review_log WHERE status <> 'checking' AND at > now() - interval '24 hours'));
  IF force THEN n := greatest(n, 1); END IF;
  IF n <= 0 THEN RETURN jsonb_build_object('start', false, 'why', 'daily cap reached'); END IF;
  WITH pick AS (
    SELECT slug, reviewed_at AS previous_reviewed_at, review_status AS previous_review_status FROM lab_wiki_page
     WHERE deleted_at IS NULL AND NOT agent_locked AND length(body) > 0
       AND (reviewed_at IS NULL OR updated_at > reviewed_at OR due_at IS NOT NULL
            OR reviewed_at < now() - make_interval(days => coalesce(lab_setting('wiki.review_after_days')::int, 14)))
       AND (force OR NOT ('stub' = ANY(tags)) OR NOT EXISTS (
         SELECT FROM lab_wiki_link l JOIN lab_scout_scan s ON l.target = 'ci:server:' || s.addr
          WHERE l.from_slug = lab_wiki_page.slug AND s.state IN ('queued', 'running')
            AND s.queued_at > now() - interval '30 minutes'))
     ORDER BY ('stub' = ANY(tags) AND reviewed_at IS NULL) DESC, due_at NULLS LAST,
              reviewed_at NULLS FIRST, updated_at DESC LIMIT n),
  upd AS (UPDATE lab_wiki_page x SET review_status = 'checking', reviewed_at = now() FROM pick WHERE x.slug = pick.slug
    RETURNING x.*, pick.previous_reviewed_at, pick.previous_review_status)
  SELECT jsonb_agg(jsonb_build_object('slug', u.slug, 'title', u.title, 'rev', u.rev, 'tags', to_jsonb(u.tags), 'body', u.body,
           'updated_by', u.updated_by, 'updated_at', u.updated_at, 'due_reason', u.due_reason, 'due_change_id', u.due_change_id,
           'previous_reviewed_at', u.previous_reviewed_at, 'previous_review_status', u.previous_review_status,
           'changed_cis', CASE WHEN u.due_at IS NOT NULL AND u.previous_reviewed_at IS NOT NULL
                                    AND u.updated_at <= u.previous_reviewed_at AND NOT 'stub' = ANY(u.tags)
             THEN (SELECT jsonb_agg(jsonb_build_object('key', h.entity, 'kind', h.kind, 'at', h.at,
                          'ci', lab_cmdb_node(h.entity)) ORDER BY h.at DESC) FROM (
                SELECT DISTINCT ON (l.target) substring(l.target FROM 4) AS entity, ch.kind, ch.at
                FROM lab_wiki_link l JOIN lab_cmdb_history ch
                  ON ch.entity = substring(l.target FROM 4) OR ch.evidence->>'parent' = substring(l.target FROM 4)
                WHERE l.from_slug = u.slug AND l.target LIKE 'ci:%' AND ch.at > u.previous_reviewed_at
                  AND ch.kind IN ('edit', 'relation', 'discovery', 'retired')
                  AND ch.evidence->>'message' IS DISTINCT FROM 'daily sweep'
                ORDER BY l.target, ch.at DESC LIMIT 8
              ) h) END,
           'links', coalesce((SELECT jsonb_agg(l.target) FROM lab_wiki_link l WHERE l.from_slug = u.slug), '[]'))) INTO pages FROM upd u;
  IF pages IS NULL THEN RETURN jsonb_build_object('start', false, 'why', 'every page is checked'); END IF;
  RETURN jsonb_build_object('start', true, 'pages', pages, 'max_steps', coalesce(lab_setting('wiki.max_steps')::int, 15));
END $$;

-- the agent's verdict for one page. status ok | updated (with body) | flagged (note says what is wrong)
CREATE OR REPLACE FUNCTION lab_wiki_review(in_slug text, in_status text, in_note text, in_body text, base_rev int, exec text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE p lab_wiki_page; st text := lower(coalesce(in_status, '')); res jsonb := '{}'; nt text := lab_left(coalesce(in_note, ''), 1000);
BEGIN
  SELECT * INTO p FROM lab_wiki_page WHERE slug = in_slug FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'No such page'); END IF;
  IF st NOT IN ('ok', 'updated', 'flagged') THEN st := 'flagged'; nt := 'Agent gave no clear verdict. ' || nt; END IF;
  IF st = 'updated' THEN
    IF p.agent_locked THEN st := 'flagged'; nt := 'Page is locked from agent edits; suggested change: ' || nt;
    ELSIF coalesce(in_body, '') = '' OR length(in_body) < length(p.body) / 3 THEN
      st := 'flagged'; nt := 'Agent proposed a much shorter page; not applied. ' || nt;   -- never let a run wipe a page
    ELSE
      res := lab_wiki_save(p.slug, p.title, in_body, p.tags, coalesce(base_rev, p.rev), 'wiki-agent', lab_left('Wiki agent: ' || nt, 300));
      IF NOT (res->>'ok')::boolean THEN st := 'flagged'; nt := 'Could not apply: ' || coalesce(res->>'error', '?') || '. ' || nt; END IF;
    END IF;
  END IF;
  UPDATE lab_wiki_page SET review_status = st, review_note = nullif(nt, ''), reviewed_at = now(), due_at = NULL, due_reason = NULL, due_change_id = NULL,
    tags = CASE WHEN st = 'updated' THEN array_remove(tags, 'stub') ELSE tags END
  WHERE slug = in_slug RETURNING * INTO p;
  INSERT INTO lab_wiki_review_log (slug, status, note, rev, exec_id) VALUES (in_slug, st, nullif(nt, ''), p.rev, nullif(exec, '')::bigint);
  RETURN jsonb_build_object('ok', true, 'status', st, 'rev', p.rev);
END $$;


-- the wiki agent on the Agents page (tools/push_workflow.py --register points it at the n8n workflow)
INSERT INTO lab_agent (slug, workflow_id, name, kind, description, color, icon, agent_only, sort) VALUES
  ('wiki', 'pending:wiki', 'Wiki agent', 'generic', 'Checks wiki pages against the CMDB and the live lab and corrects them; every change is a revision you can revert', '--s5', 'bot', true, 70)
ON CONFLICT (slug) DO NOTHING;


-- ---------------------------------------------------------------- CMDB -> wiki
CREATE OR REPLACE FUNCTION lab_wiki_queue_host_stub(k text, nm text, source text, scout_exec bigint) RETURNS void
LANGUAGE plpgsql AS $$
DECLARE sl text; result jsonb;
BEGIN
  IF EXISTS (SELECT FROM lab_wiki_link WHERE target = 'ci:' || k) THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtext('lab-wiki-host-stub'), hashtext(k));
  IF EXISTS (SELECT FROM lab_wiki_link WHERE target = 'ci:' || k) THEN RETURN; END IF;
  nm := coalesce(nullif(nm, ''), k);
  sl := lab_wiki_slug(nm);
  IF coalesce(sl, '') = '' OR EXISTS (SELECT FROM lab_wiki_page WHERE slug = sl) THEN
    nm := k;
    sl := lab_wiki_slug(k);
  END IF;
  IF EXISTS (SELECT FROM lab_wiki_page WHERE slug = sl) THEN RETURN; END IF;
  BEGIN
    result := lab_wiki_save(NULL, nm,
      format(E'**CMDB:** [[ci:%s]]\n\n## What it is\n\nHost inventory pending review.\n\n## How to reach it\n\nManagement access pending verification.\n\n## Notes\n\nServices and configuration reporting pending review.\n', k),
      ARRAY['stub'], NULL, 'cmdb', 'Stub for an undocumented CMDB device');
  EXCEPTION WHEN unique_violation THEN
    RETURN;  -- another writer took the title; a later run can use the CI slug
  END;
  IF result->>'ok' = 'true' THEN
    UPDATE lab_wiki_page SET due_at = now(), due_reason = lab_left(source || ' ' || k, 300),
      scout_exec_id = scout_exec, scout_queued_at = CASE WHEN scout_exec IS NOT NULL THEN now() END
     WHERE slug = sl;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION lab_wiki_queue_host_stub(k text, nm text, source text) RETURNS void
LANGUAGE sql AS $$
  SELECT lab_wiki_queue_host_stub(k, nm, source, NULL::bigint);
$$;

-- Only actual observations in this run qualify, including LAN aliases of a
-- canonical WireGuard host. Auto-add and the existing ignore list still apply.
CREATE OR REPLACE FUNCTION lab_wiki_queue_scout_hosts(obs jsonb, scout_exec bigint) RETURNS void LANGUAGE sql AS $$
  SELECT lab_wiki_queue_host_stub(h.entity, h.name, 'Scout observed undocumented host', scout_exec) FROM (
    SELECT DISTINCT ON (coalesce(a.entity, k.entity)) coalesce(a.entity, k.entity) AS entity,
      coalesce(a.name, k.name) AS name
    FROM jsonb_to_recordset(obs->'hosts') o(addr text, mac text)
    LEFT JOIN LATERAL lab_scout_cmdb_alias(o.addr) a ON true
    LEFT JOIN lab_scout_known() k ON k.addr = o.addr AND a.entity IS NULL
    WHERE coalesce(a.entity, k.entity) IS NOT NULL AND lab_scout_in_scope(o.addr)
      AND NOT lab_scout_ignored(o.addr, o.mac)
    ORDER BY coalesce(a.entity, k.entity), o.addr
  ) h
  WHERE NOT EXISTS (SELECT FROM lab_wiki_link WHERE target = 'ci:' || h.entity);
$$;

CREATE OR REPLACE FUNCTION lab_wiki_queue_scout_hosts(obs jsonb) RETURNS void LANGUAGE sql AS $$
  SELECT lab_wiki_queue_scout_hosts(obs, NULL::bigint);
$$;

CREATE OR REPLACE FUNCTION lab_wiki_scout_inventory(k text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH addresses AS (
    SELECT substring(k FROM 8) AS addr WHERE k LIKE 'server:%'
    UNION
    SELECT alias FROM lab_cmdb_host_alias WHERE 'server:' || host = k
  ), current_device AS (
    SELECT d.id, x.addr, d.hostname, d.vendor, d.os, d.os_accuracy, d.scanned_at, x.last_seen
      FROM addresses a JOIN lab_scout_device_addr x USING (addr) JOIN lab_scout_device d ON d.id = x.device_id
     WHERE lab_scout_in_scope(x.addr) AND NOT lab_scout_ignored(x.addr, d.mac)
       -- An address that changed occupants needs manual identity confirmation.
       AND NOT EXISTS (SELECT FROM lab_scout_device_addr other
                        WHERE other.addr = x.addr AND other.device_id <> d.id)
       AND NOT EXISTS (SELECT FROM lab_scout_cmdb_alias(x.addr) a WHERE a.entity <> k)
     ORDER BY d.scanned_at DESC NULLS LAST, x.last_seen DESC, x.addr
     LIMIT 1
  )
  SELECT jsonb_build_object('suggest_reporting_setup', lab_setting('scout.reporting_setup') = 'true',
    'inventory', (SELECT to_jsonb(d) - 'id' || jsonb_build_object('services', coalesce((
        SELECT jsonb_agg(to_jsonb(s) ORDER BY s.proto, s.port) FROM (
          SELECT v.proto, v.port, v.service, v.product, v.version, v.last_seen
            FROM lab_scout_service v WHERE v.device_id = d.id AND v.gone_at IS NULL
            ORDER BY v.proto, v.port LIMIT 16
        ) s), '[]'::jsonb)) FROM current_device d))
$$;

-- A CMDB change (Scout, discovery refresh, Overseer, UI edits) queues the pages that link the item for the wiki agent;
-- a server or guest seen for the first time gets a stub page the agent fills from the CMDB. Daily sweeps and health
-- flips are not changes. At most one re-check per page per day.
CREATE OR REPLACE FUNCTION lab_wiki_cmdb_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE nm text; why text;
BEGIN
  IF NEW.kind NOT IN ('relation', 'edit', 'retired', 'restored', 'alias', 'discovery') OR coalesce(NEW.actor, '') = 'wiki-agent' THEN RETURN NULL; END IF;
  IF NEW.kind = 'discovery' AND NEW.evidence->>'message' = 'daily sweep' THEN RETURN NULL; END IF;
  why := lab_left(format('%s %s%s by %s', NEW.kind, NEW.entity,
           CASE WHEN NEW.kind = 'relation' THEN format(' (%s %s %s)', NEW.evidence->>'change', NEW.evidence->>'kind', NEW.evidence->>'parent') ELSE '' END,
           coalesce(nullif(NEW.actor, ''), 'discovery')), 300);
  UPDATE lab_wiki_page p SET due_at = coalesce(p.due_at, now()), due_reason = coalesce(p.due_reason, why),
    due_change_id = CASE WHEN p.review_status = 'checking' THEN NEW.id ELSE coalesce(p.due_change_id, NEW.id) END
    FROM lab_wiki_link l
   WHERE l.from_slug = p.slug AND l.target IN ('ci:' || NEW.entity, 'ci:' || coalesce(NEW.evidence->>'parent', ''))
     AND p.deleted_at IS NULL AND (p.review_status = 'checking' OR p.reviewed_at IS NULL
                                  OR p.reviewed_at < now() - interval '1 day');
  -- first time the CMDB sees a device: stub page
  IF (NEW.entity LIKE 'server:%' OR NEW.entity LIKE 'guest:%') AND NEW.kind <> 'retired'
     AND NOT EXISTS (SELECT 1 FROM lab_cmdb_history h WHERE h.entity = NEW.entity AND h.id <> NEW.id)
     AND NOT EXISTS (SELECT 1 FROM lab_wiki_link l WHERE l.target = 'ci:' || NEW.entity) THEN
    nm := coalesce(nullif(lab_cmdb_node(NEW.entity)->>'name', ''), NEW.entity);
    PERFORM lab_wiki_queue_host_stub(NEW.entity, nm, 'New CMDB device');
  END IF;
  RETURN NULL;
EXCEPTION WHEN OTHERS THEN
  RETURN NULL;   -- the wiki never blocks a CMDB write
END $$;
DROP TRIGGER IF EXISTS lab_wiki_cmdb_changed ON lab_cmdb_history;
CREATE TRIGGER lab_wiki_cmdb_changed AFTER INSERT ON lab_cmdb_history FOR EACH ROW EXECUTE FUNCTION lab_wiki_cmdb_changed();
