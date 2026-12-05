-- Typed infrastructure relationships, topology graph and blast-radius simulation.
-- Direction convention: `child` depends on `parent`; impact flows parent -> child
-- unless propagation says otherwise. `member_of` is navigation only.
CREATE TABLE IF NOT EXISTS lab_cmdb_relation (
  rel_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  child text NOT NULL CHECK (length(child) BETWEEN 3 AND 300),
  parent text NOT NULL CHECK (length(parent) BETWEEN 3 AND 300),
  kind text NOT NULL CHECK (kind IN ('hosted_on','runs_on','member_of','exposed_by',
                                     'depends_on','uses_storage','reachable_via','resolves_to')),
  propagation text NOT NULL DEFAULT 'parent_to_child'
    CHECK (propagation IN ('parent_to_child','both','none')),
  requirement text NOT NULL DEFAULT 'required' CHECK (requirement IN ('required','optional')),
  state text NOT NULL DEFAULT 'current' CHECK (state IN ('current','historical','proposed','retired')),
  confidence text NOT NULL DEFAULT 'verified' CHECK (confidence IN ('verified','probable','proposed')),
  source text NOT NULL CHECK (length(source) BETWEEN 2 AND 80),
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  retired_at timestamptz,
  notes text CHECK (notes IS NULL OR length(notes) <= 600)
);
CREATE UNIQUE INDEX IF NOT EXISTS lab_cmdb_relation_live
  ON lab_cmdb_relation (child, parent, kind) WHERE state IN ('current','proposed');
CREATE INDEX IF NOT EXISTS lab_cmdb_relation_child ON lab_cmdb_relation (child) WHERE state = 'current';
CREATE INDEX IF NOT EXISTS lab_cmdb_relation_parent ON lab_cmdb_relation (parent) WHERE state = 'current';

CREATE TABLE IF NOT EXISTS lab_cmdb_relation_history (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  rel_id bigint,
  child text NOT NULL,
  parent text NOT NULL,
  kind text NOT NULL,
  change text NOT NULL,
  before jsonb,
  after jsonb,
  at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS lab_cmdb_relation_history_child ON lab_cmdb_relation_history (child, at DESC);
CREATE INDEX IF NOT EXISTS lab_cmdb_relation_history_parent ON lab_cmdb_relation_history (parent, at DESC);
ALTER TABLE lab_cmdb_relation_history ADD COLUMN IF NOT EXISTS actor text;
DROP TRIGGER IF EXISTS lab_cmdb_relation_history_actor ON lab_cmdb_relation_history;
CREATE TRIGGER lab_cmdb_relation_history_actor BEFORE INSERT ON lab_cmdb_relation_history
  FOR EACH ROW EXECUTE FUNCTION lab_cmdb_actor_fill();   -- defined in sql/cmdb_operations.sql

CREATE TABLE IF NOT EXISTS lab_cmdb_relation_gap (
  gap_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  subject text NOT NULL,
  kind text NOT NULL,
  reason text NOT NULL,
  needed text NOT NULL,
  evidence jsonb NOT NULL DEFAULT '{}'::jsonb,
  weight int NOT NULL DEFAULT 1,
  source text NOT NULL DEFAULT 'discovery',
  at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (subject, kind, reason)
);
-- review state: open gaps show in the worklist; dismissed = accepted as-is (stays dismissed when re-reported);
-- resolved = fixed (re-opens if a refresh reports it again)
ALTER TABLE lab_cmdb_relation_gap ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'open';
ALTER TABLE lab_cmdb_relation_gap ADD COLUMN IF NOT EXISTS resolved_at timestamptz;
ALTER TABLE lab_cmdb_relation_gap ADD COLUMN IF NOT EXISTS resolution text;
ALTER TABLE lab_cmdb_relation_gap DROP CONSTRAINT IF EXISTS lab_cmdb_relation_gap_status_check;
ALTER TABLE lab_cmdb_relation_gap ADD CONSTRAINT lab_cmdb_relation_gap_status_check CHECK (status IN ('open','dismissed','resolved'));

CREATE TABLE IF NOT EXISTS lab_cmdb_refresh (
  refresh_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  status text NOT NULL DEFAULT 'running' CHECK (status IN ('running','ok','partial','failed')),
  summary jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS lab_cmdb_refresh_source (
  refresh_id bigint NOT NULL REFERENCES lab_cmdb_refresh(refresh_id) ON DELETE CASCADE,
  source text NOT NULL,
  status text NOT NULL CHECK (status IN ('ok','partial','failed','skipped')),
  detail text NOT NULL DEFAULT '',
  edges int NOT NULL DEFAULT 0,
  at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (refresh_id, source)
);

-- widen the status check on an already installed table (pass-2 deployments had ok/failed/skipped)
ALTER TABLE lab_cmdb_refresh_source DROP CONSTRAINT IF EXISTS lab_cmdb_refresh_source_status_check;
ALTER TABLE lab_cmdb_refresh_source ADD CONSTRAINT lab_cmdb_refresh_source_status_check
  CHECK (status IN ('ok','partial','failed','skipped'));

-- ---------------------------------------------------------------- helpers
CREATE OR REPLACE FUNCTION lab_cmdb_rel_freshness(t timestamptz) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN t IS NULL THEN 'missing'
              WHEN now() - t <= interval '26 hours' THEN 'fresh'
              WHEN now() - t <= interval '7 days' THEN 'ageing'
              ELSE 'stale' END;
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_node(k text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE parts text[] := string_to_array(k, ':'); e jsonb; h record; g record; p record; out jsonb;
BEGIN
  IF k LIKE 'server:%' THEN
    SELECT details INTO e FROM lab_cmdb_entity WHERE entity = k;
    SELECT status, checked_at INTO h FROM lab_cmdb_health WHERE entity = k;
    SELECT reached, checked_at INTO p FROM lab_cmdb_probe WHERE host = substring(k from 8);
    out := jsonb_build_object('key', k, 'type', 'server', 'name', coalesce(e->>'name', substring(k from 8)),
      'subtitle', case when e->>'port' is not null then 'TCP ' || (e->>'port') else substring(k from 8) end,
      'address', substring(k from 8),
      'aliases', coalesce((SELECT jsonb_agg(alias ORDER BY alias) FROM lab_cmdb_host_alias
                            WHERE host = substring(k from 8) AND alias <> substring(k from 8)), '[]'::jsonb),
      'guests_hosted', coalesce((SELECT jsonb_agg(DISTINCT 'guest:' || host || ':' || vmid::text) FROM lab_cmdb_guest WHERE host = substring(k from 8)), '[]'::jsonb),
      'health', case when h.status is null then null else jsonb_build_object('status', h.status, 'checked_at', h.checked_at) end,
      'probe', case when p.checked_at is null then null else jsonb_build_object('reached', p.reached, 'checked_at', p.checked_at) end);
  ELSIF k LIKE 'service:%' THEN
    SELECT details INTO e FROM lab_cmdb_entity WHERE entity = k;
    SELECT status, checked_at INTO h FROM lab_cmdb_health WHERE entity = k;
    out := jsonb_build_object('key', k, 'type', 'service',
      'name', coalesce(e->>'name', parts[3]), 'subtitle',
      coalesce(case when e->>'port' is not null then 'TCP ' || (e->>'port') || ' on ' || coalesce(e->>'target', parts[2]) end,
               'service instance on ' || parts[2]),
      'address', parts[2], 'port', nullif(e->>'port','')::int,
      'health', case when h.status is null then null else jsonb_build_object('status', h.status, 'checked_at', h.checked_at) end);
  ELSIF k LIKE 'guest:%' THEN
    SELECT * INTO g FROM lab_cmdb_guest WHERE host = parts[2] AND vmid = nullif(parts[3], '')::int;
    out := jsonb_build_object('key', k, 'type', 'guest',
      'name', coalesce(g.name, 'guest ' || parts[3]),
      'subtitle', upper(coalesce(g.kind,'guest')) || ' ' || parts[3] || ' on ' || coalesce(g.node, parts[2]) ||
                  case when g.status is distinct from 'running' then ' · ' || coalesce(g.status, 'unknown') else '' end,
      'address', parts[2], 'vmid', nullif(parts[3], '')::int, 'guest_kind', g.kind, 'runtime_state', g.status,
      'node', g.node, 'observed_at', g.observed_at,
      'cluster', (SELECT r.parent FROM lab_cmdb_relation r WHERE r.child = k AND r.kind = 'member_of'
                   AND r.parent LIKE 'group:cluster:%' AND r.state = 'current' LIMIT 1));
  ELSIF k LIKE 'group:compose:%' THEN
    out := jsonb_build_object('key', k, 'type', 'compose', 'name', parts[4], 'subtitle', 'Compose project on ' || parts[3]);
  ELSIF k LIKE 'group:cluster:%' THEN
    out := jsonb_build_object('key', k, 'type', 'cluster', 'name', substring(k from 15), 'subtitle', 'Proxmox cluster');
  ELSIF k LIKE 'group:route:%' THEN
    out := jsonb_build_object('key', k, 'type', 'route', 'name', substring(k from 13), 'subtitle', 'Traefik router');
  ELSIF k LIKE 'group:datastore:%' THEN
    out := jsonb_build_object('key', k, 'type', 'datastore', 'name', parts[4], 'subtitle', 'datastore on ' || parts[3]);
  ELSIF k LIKE 'group:backup:%' THEN
    SELECT status, checked_at INTO h FROM lab_cmdb_health WHERE entity = k;
    out := jsonb_build_object('key', k, 'type', 'backup', 'name', parts[4], 'address', parts[3],
      'health', case when h.status is null then null else jsonb_build_object('status', h.status, 'checked_at', h.checked_at) end,
      'subtitle', 'PBS backup on ' || coalesce((SELECT details->>'name' FROM lab_cmdb_entity WHERE entity = 'server:' || parts[3]),
                                    (SELECT server FROM lab_cmdb_host_alias WHERE alias = parts[3] AND host = parts[3] LIMIT 1), parts[3]));
  ELSIF k LIKE 'group:%' THEN
    out := jsonb_build_object('key', k, 'type', 'group', 'name', substring(k from 7), 'subtitle', 'group');
  ELSE
    out := jsonb_build_object('key', k, 'type', 'unknown', 'name', k, 'subtitle', 'unrecognised identity');
  END IF;
  RETURN out || jsonb_build_object('freshness', lab_cmdb_rel_freshness((SELECT max(last_seen) FROM lab_cmdb_relation
                                                                       WHERE child = k OR parent = k)));
END $$;

-- ---------------------------------------------------------------- write path: import
CREATE OR REPLACE FUNCTION lab_cmdb_rel_import(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  src text := a->>'source'; complete boolean := coalesce((a->>'complete')::boolean, false);
  side text := coalesce(a->>'scope_side', 'parent');
  scopes text[] := ARRAY(SELECT jsonb_array_elements_text(coalesce(a->'scope', '[]'::jsonb)));
  rid bigint := nullif(a->>'refresh_id','')::bigint;
  e jsonb; g jsonb; old lab_cmdb_relation; nr lab_cmdb_relation; kept text[] := ARRAY[]::text[]; prev text;
  adds int := 0; moves int := 0; retires int := 0; updates int := 0; unchanged int := 0; changes jsonb := '[]'::jsonb;
BEGIN
  IF src IS NULL OR length(src) < 2 THEN RETURN jsonb_build_object('ok', false, 'error', 'source required'); END IF;
  IF jsonb_typeof(a->'edges') IS DISTINCT FROM 'array' THEN RETURN jsonb_build_object('ok', false, 'error', 'edges must be an array'); END IF;
  IF jsonb_array_length(a->'edges') > 4000 THEN RETURN jsonb_build_object('ok', false, 'error', 'batch too large'); END IF;

  FOR e IN SELECT * FROM jsonb_array_elements(a->'edges') LOOP
    CONTINUE WHEN e->>'child' IS NULL OR e->>'parent' IS NULL OR e->>'kind' IS NULL;
    kept := kept || ((e->>'child') || '|' || (e->>'kind'));
    IF e->>'kind' NOT IN ('hosted_on','runs_on','resolves_to') THEN
      -- multi-valued kinds (storage, routes, groups, dependencies) may have several parents
      INSERT INTO lab_cmdb_relation (child,parent,kind,propagation,requirement,state,confidence,source,evidence,first_seen,last_seen)
      VALUES (e->>'child', e->>'parent', e->>'kind', coalesce(e->>'propagation','parent_to_child'),
              coalesce(e->>'requirement','required'), coalesce(e->>'state','current'),
              coalesce(e->>'confidence','verified'), src, coalesce(e->'evidence','{}'::jsonb),
              coalesce((e->>'first_seen')::timestamptz, now()), coalesce((e->>'last_seen')::timestamptz, now()))
      ON CONFLICT (child,parent,kind) WHERE state IN ('current','proposed') DO UPDATE
        SET last_seen = excluded.last_seen, evidence = excluded.evidence,
            confidence = excluded.confidence, requirement = excluded.requirement
      RETURNING * INTO nr;
      IF nr.first_seen = nr.last_seen THEN
        adds := adds + 1;
        INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
        VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'added',NULL,to_jsonb(nr));
        changes := changes || jsonb_build_object('change','added','child',nr.child,'parent',nr.parent,'kind',nr.kind);
      ELSE
        unchanged := unchanged + 1;
      END IF;
      CONTINUE;
    END IF;
    SELECT * INTO old FROM lab_cmdb_relation
      WHERE child = e->>'child' AND kind = e->>'kind' AND state IN ('current','proposed','retired')
      ORDER BY (state = 'current') DESC, (state = 'proposed') DESC, rel_id DESC LIMIT 1;
    IF NOT FOUND THEN
      INSERT INTO lab_cmdb_relation (child,parent,kind,propagation,requirement,state,confidence,source,evidence,first_seen,last_seen)
      VALUES (e->>'child', e->>'parent', e->>'kind', coalesce(e->>'propagation','parent_to_child'),
              coalesce(e->>'requirement','required'), coalesce(e->>'state','current'),
              coalesce(e->>'confidence','verified'), src, coalesce(e->'evidence','{}'::jsonb),
              coalesce((e->>'first_seen')::timestamptz, now()), coalesce((e->>'last_seen')::timestamptz, now()))
      RETURNING * INTO nr;
      adds := adds + 1;
      INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
      VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'added',NULL,to_jsonb(nr));
      INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (nr.child,'relation',
        jsonb_build_object('change','added','parent',nr.parent,'kind',nr.kind,'source',src));
      changes := changes || jsonb_build_object('change','added','child',nr.child,'parent',nr.parent,'kind',nr.kind);
    ELSIF old.parent = e->>'parent' AND old.state IN ('current','proposed') THEN
      IF old.evidence IS NOT DISTINCT FROM coalesce(e->'evidence','{}'::jsonb)
         AND old.confidence = coalesce(e->>'confidence','verified')
         AND old.requirement = coalesce(e->>'requirement','required') THEN
        UPDATE lab_cmdb_relation SET last_seen = coalesce((e->>'last_seen')::timestamptz, now()) WHERE rel_id = old.rel_id;
        unchanged := unchanged + 1;
      ELSE
        UPDATE lab_cmdb_relation SET last_seen = coalesce((e->>'last_seen')::timestamptz, now()),
          evidence = coalesce(e->'evidence', old.evidence), confidence = coalesce(e->>'confidence', old.confidence),
          requirement = coalesce(e->>'requirement', old.requirement) WHERE rel_id = old.rel_id RETURNING * INTO nr;
        updates := updates + 1;
        INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
        VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'updated',to_jsonb(old),to_jsonb(nr));
        changes := changes || jsonb_build_object('change','updated','child',nr.child,'parent',nr.parent,'kind',nr.kind);
      END IF;
    ELSE
      prev := old.parent;
      IF old.state = 'current' THEN
        UPDATE lab_cmdb_relation SET state = 'historical',
          last_seen = coalesce((e->>'first_seen')::timestamptz, now()), retired_at = now() WHERE rel_id = old.rel_id;
        INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
        VALUES (old.rel_id,old.child,old.parent,old.kind,'moved',to_jsonb(old),
                jsonb_build_object('to', e->>'parent','note','previous placement kept as historical'));
      END IF;
      INSERT INTO lab_cmdb_relation (child,parent,kind,propagation,requirement,state,confidence,source,evidence,first_seen,last_seen)
      VALUES (e->>'child', e->>'parent', e->>'kind', coalesce(e->>'propagation','parent_to_child'),
              coalesce(e->>'requirement','required'), coalesce(e->>'state','current'),
              coalesce(e->>'confidence','verified'), src,
              coalesce(e->'evidence','{}'::jsonb) || jsonb_build_object('previous_parent', prev),
              coalesce((e->>'first_seen')::timestamptz, now()), coalesce((e->>'last_seen')::timestamptz, now()))
      RETURNING * INTO nr;
      moves := moves + 1;
      INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
      VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'moved',jsonb_build_object('parent',prev),to_jsonb(nr));
      INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (nr.child,'relation',
        jsonb_build_object('change','moved','from',prev,'to',nr.parent,'source',src));
      changes := changes || jsonb_build_object('change','moved','child',nr.child,'kind',nr.kind,'from',prev,'to',nr.parent);
    END IF;
  END LOOP;

  IF complete AND array_length(scopes, 1) > 0 THEN
    FOR old IN SELECT * FROM lab_cmdb_relation r
      WHERE r.source = src AND r.state = 'current'
        AND ((side IN ('parent','both') AND r.parent = ANY(scopes)) OR (side IN ('child','both') AND r.child = ANY(scopes)))
        AND NOT ((r.child || '|' || r.kind) = ANY(kept)) LOOP
      UPDATE lab_cmdb_relation SET state = 'retired', retired_at = now() WHERE rel_id = old.rel_id;
      retires := retires + 1;
      INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
      VALUES (old.rel_id,old.child,old.parent,old.kind,'retired',to_jsonb(old),
              jsonb_build_object('reason','source reports it gone','refresh',rid));
      INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (old.child,'relation',
        jsonb_build_object('change','retired','parent',old.parent,'kind',old.kind,'source',src));
      changes := changes || jsonb_build_object('change','retired','child',old.child,'parent',old.parent,'kind',old.kind);
    END LOOP;
  END IF;

  IF jsonb_typeof(a->'gaps') = 'array' THEN
    FOR g IN SELECT * FROM jsonb_array_elements(a->'gaps') LOOP
      CONTINUE WHEN coalesce(g->>'subject','') = '' OR coalesce(g->>'reason','') = '';
      INSERT INTO lab_cmdb_relation_gap (subject,kind,reason,needed,evidence,weight,source)
      VALUES (g->>'subject', coalesce(g->>'kind','identity'), g->>'reason', coalesce(g->>'needed',''),
              coalesce(g->'evidence','{}'::jsonb), coalesce((g->>'weight')::int,1), src)
      ON CONFLICT (subject,kind,reason) DO UPDATE SET needed = excluded.needed, evidence = excluded.evidence,
        weight = excluded.weight, at = now(),
        status = CASE WHEN lab_cmdb_relation_gap.status = 'dismissed' THEN 'dismissed' ELSE 'open' END,
        resolved_at = CASE WHEN lab_cmdb_relation_gap.status = 'dismissed' THEN lab_cmdb_relation_gap.resolved_at END;
    END LOOP;
  END IF;

  IF rid IS NOT NULL THEN
    INSERT INTO lab_cmdb_refresh_source (refresh_id, source, status, detail, edges)
    VALUES (rid, src, coalesce(a->>'status','ok'), coalesce(a->>'detail',''), jsonb_array_length(a->'edges'))
    ON CONFLICT (refresh_id, source) DO UPDATE SET status = excluded.status, detail = excluded.detail,
      edges = excluded.edges, at = now();
  END IF;

  RETURN jsonb_build_object('ok', true, 'source', src, 'added', adds, 'moved', moves, 'retired', retires,
    'updated', updates, 'unchanged', unchanged, 'changed', adds + moves + retires + updates, 'changes', changes);
END $$;

-- ---------------------------------------------------------------- write path: manual
CREATE OR REPLACE FUNCTION lab_cmdb_rel(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; c text := a->>'child'; p text := a->>'parent'; k text := a->>'kind';
        d jsonb := coalesce(a->'evidence','{}'::jsonb); old lab_cmdb_relation; nr lab_cmdb_relation; changed int;
        pending record; result jsonb; approved int := 0; conflicts int := 0;
BEGIN
  IF k IS NOT NULL AND k NOT IN ('hosted_on','runs_on','member_of','exposed_by','depends_on','uses_storage','reachable_via','resolves_to') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'unknown relationship kind');
  END IF;
  IF op = 'cmdb_rel_approve_all' THEN
    -- Keep discovery and individual reviews from changing the queue midway through this action.
    LOCK TABLE lab_cmdb_relation IN EXCLUSIVE MODE;
    FOR pending IN
      SELECT child, parent, kind, count(*) OVER (PARTITION BY child, kind) AS candidates
        FROM lab_cmdb_relation
       WHERE state = 'proposed' OR (state = 'current' AND confidence <> 'verified')
    LOOP
      IF pending.kind IN ('hosted_on','runs_on','resolves_to') AND pending.candidates > 1 THEN
        conflicts := conflicts + 1;
        CONTINUE;
      END IF;
      result := lab_cmdb_rel(jsonb_build_object('action', 'cmdb_rel_review', 'decision', 'approve',
        'child', pending.child, 'parent', pending.parent, 'kind', pending.kind));
      IF result->>'ok' IS DISTINCT FROM 'true' THEN
        RAISE EXCEPTION 'Bulk relationship approval failed: %', result->>'error';
      END IF;
      approved := approved + 1;
    END LOOP;
    RETURN jsonb_build_object('ok', true, 'approved', approved, 'conflicts', conflicts);
  ELSIF op = 'cmdb_rel_add' THEN
    IF c IS NULL OR p IS NULL OR k IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'child, parent and kind are required'); END IF;
    IF c = p THEN RETURN jsonb_build_object('ok', false, 'error', 'an item cannot relate to itself'); END IF;
    IF k IN ('hosted_on','runs_on','resolves_to') AND EXISTS (SELECT FROM lab_cmdb_relation WHERE child = c AND kind = k AND state = 'current' AND parent <> p) THEN
      RETURN jsonb_build_object('ok', false, 'error', 'this item already has a current ' || k || ' to another parent; retire it first or use a refresh import to record the move');
    END IF;
    INSERT INTO lab_cmdb_relation (child,parent,kind,propagation,requirement,state,confidence,source,evidence,notes)
    VALUES (c,p,k, coalesce(a->>'propagation', CASE WHEN k = 'member_of' THEN 'none' WHEN k = 'resolves_to' THEN 'both' ELSE 'parent_to_child' END),
            coalesce(a->>'requirement','required'), coalesce(a->>'state','current'),
            coalesce(a->>'confidence','verified'), coalesce(a->>'source','manual'), d, lab_left(a->>'notes',600))
    ON CONFLICT (child,parent,kind) WHERE state IN ('current','proposed') DO UPDATE
      SET evidence = lab_cmdb_relation.evidence || excluded.evidence, last_seen = now()
    RETURNING * INTO nr;
    INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
    VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'added',NULL,to_jsonb(nr));
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (c,'relation',
      jsonb_build_object('change','added','parent',p,'kind',k,'source','manual'));
    RETURN jsonb_build_object('ok', true, 'rel_id', nr.rel_id);
  ELSIF op = 'cmdb_rel_edit' THEN
    UPDATE lab_cmdb_relation SET requirement = coalesce(a->>'requirement', requirement),
      confidence = coalesce(a->>'confidence', confidence), notes = coalesce(lab_left(a->>'notes',600), notes),
      evidence = evidence || d, last_seen = now()
     WHERE child = c AND parent = p AND kind = k AND state IN ('current','proposed')
    RETURNING * INTO nr;
    IF nr.rel_id IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'relationship not found'); END IF;
    INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
    VALUES (nr.rel_id,nr.child,nr.parent,nr.kind,'edited',NULL,to_jsonb(nr));
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (c,'relation',jsonb_build_object('change','edited','parent',p,'kind',k));
    RETURN jsonb_build_object('ok', true, 'rel_id', nr.rel_id);
  ELSIF op = 'cmdb_rel_review' THEN
    -- a person (or reviewing agent) accepts or rejects a proposed / probable relationship
    IF a->>'decision' NOT IN ('approve','reject') THEN RETURN jsonb_build_object('ok', false, 'error', 'decision must be approve or reject'); END IF;
    SELECT * INTO old FROM lab_cmdb_relation WHERE child = c AND parent = p AND kind = k AND state IN ('current','proposed') FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'relationship not found'); END IF;
    IF a->>'decision' = 'reject' THEN
      UPDATE lab_cmdb_relation SET state = 'retired', retired_at = now(),
        notes = coalesce(lab_left(a->>'notes',600), notes) WHERE rel_id = old.rel_id RETURNING * INTO nr;
    ELSE
      IF k IN ('hosted_on','runs_on','resolves_to') THEN
        -- single-valued: the approved placement replaces any other current parent
        UPDATE lab_cmdb_relation SET state = 'historical', retired_at = now()
         WHERE child = c AND kind = k AND state = 'current' AND rel_id <> old.rel_id;
      END IF;
      UPDATE lab_cmdb_relation SET state = 'current', confidence = 'verified', last_seen = now(),
        evidence = evidence || jsonb_build_object('reviewed_by', coalesce(nullif(current_setting('lab.actor', true), ''), 'ui'), 'reviewed_at', now()),
        notes = coalesce(lab_left(a->>'notes',600), notes) WHERE rel_id = old.rel_id RETURNING * INTO nr;
    END IF;
    INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
    VALUES (nr.rel_id,nr.child,nr.parent,nr.kind, CASE WHEN a->>'decision' = 'approve' THEN 'approved' ELSE 'rejected' END, to_jsonb(old), to_jsonb(nr));
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (c,'relation',
      jsonb_build_object('change', CASE WHEN a->>'decision' = 'approve' THEN 'approved' ELSE 'rejected' END,
                         'parent',p,'kind',k,'note',a->>'notes'));
    RETURN jsonb_build_object('ok', true, 'rel_id', nr.rel_id, 'state', nr.state);
  ELSIF op = 'cmdb_rel_retire' THEN
    SELECT * INTO old FROM lab_cmdb_relation WHERE child = c AND parent = p AND kind = k AND state IN ('current','proposed');
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'relationship not found or already retired'); END IF;
    UPDATE lab_cmdb_relation SET state = 'retired', retired_at = now() WHERE rel_id = old.rel_id;
    GET DIAGNOSTICS changed = ROW_COUNT;
    INSERT INTO lab_cmdb_relation_history(rel_id,child,parent,kind,change,before,after)
    VALUES (old.rel_id,old.child,old.parent,old.kind,'retired',to_jsonb(old),
            jsonb_build_object('reason',coalesce(a->>'notes','manual')));
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES (c,'relation',
      jsonb_build_object('change','retired','parent',p,'kind',k,'reason',coalesce(a->>'notes','manual')));
    RETURN jsonb_build_object('ok', true, 'retired', changed);
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'unknown relationship action');
END $$;

-- ---------------------------------------------------------------- refresh bookkeeping
CREATE OR REPLACE FUNCTION lab_cmdb_refresh_finish(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE rid bigint := nullif(a->>'refresh_id','')::bigint; st text := coalesce(a->>'status','ok');
        report jsonb := coalesce(a->'summary','{}'::jsonb);
BEGIN
  IF rid IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'refresh_id required'); END IF;
  IF st NOT IN ('ok','partial','failed') THEN RETURN jsonb_build_object('ok', false, 'error', 'bad status'); END IF;
  UPDATE lab_cmdb_refresh SET finished_at = now(), status = st, summary = report WHERE refresh_id = rid;
  -- The import updates last_seen only for relationships present in its input.
  INSERT INTO lab_cmdb_refresh_source (refresh_id, source, status, detail, edges)
  SELECT rid, source, result->>'status', lab_left(coalesce(result->>'detail',''),400),
         coalesce((result->>'edges')::int,0)
  FROM jsonb_each(report) AS s(source, result)
  WHERE result->>'status' IN ('ok','partial','failed','skipped')
  ON CONFLICT (refresh_id, source) DO UPDATE
  SET status = excluded.status, detail = excluded.detail, edges = excluded.edges;
  RETURN jsonb_build_object('ok', true, 'refresh_id', rid, 'status', st);
END $$;

-- ---------------------------------------------------------------- read path: graph
CREATE OR REPLACE FUNCTION lab_cmdb_graph(s jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE focus text := s->>'focus'; depth int := least(greatest(coalesce((s->>'depth')::int, 2), 1), 5);
        kinds text[] := ARRAY(SELECT jsonb_array_elements_text(coalesce(s->'kinds','[]'::jsonb)));
        types text[] := ARRAY(SELECT jsonb_array_elements_text(coalesce(s->'types','[]'::jsonb)));
        show_groups boolean := coalesce((s->>'groups')::boolean, true);
        nodes jsonb; edges jsonb;
BEGIN
  IF focus IS NULL OR focus = '' THEN RETURN jsonb_build_object('error', 'focus required'); END IF;
  WITH RECURSIVE walk AS (
    SELECT focus::text AS node, 0 AS dist, 'root'::text AS dir, ARRAY[focus]::text[] AS visited
    UNION ALL
    SELECT nxt.node, w.dist + 1, nxt.dir, w.visited || nxt.node
    FROM walk w CROSS JOIN LATERAL (
      SELECT r.parent AS node, 'up'::text AS dir FROM lab_cmdb_relation r
        WHERE r.child = w.node AND r.state IN ('current','proposed') AND (kinds = '{}' OR r.kind = ANY(kinds))
      UNION ALL
      SELECT r.child, 'down' FROM lab_cmdb_relation r
        WHERE r.parent = w.node AND r.state IN ('current','proposed') AND (kinds = '{}' OR r.kind = ANY(kinds))
    ) nxt
    WHERE w.dist < depth AND NOT nxt.node = ANY(w.visited)
  ), best AS (SELECT DISTINCT ON (node) node, dist, dir FROM walk ORDER BY node, dist)
  SELECT coalesce(jsonb_agg(lab_cmdb_node(b.node) || jsonb_build_object('dist', b.dist, 'dir', b.dir) ORDER BY b.dist, b.node), '[]'::jsonb)
    INTO nodes FROM best b WHERE show_groups OR b.node NOT LIKE 'group:%';

  WITH RECURSIVE walk AS (
    SELECT focus::text AS node, 0 AS dist, ARRAY[focus]::text[] AS visited
    UNION ALL
    SELECT nxt.node, w.dist + 1, w.visited || nxt.node
    FROM walk w CROSS JOIN LATERAL (
      SELECT r.parent AS node FROM lab_cmdb_relation r WHERE r.child = w.node AND r.state IN ('current','proposed') AND (kinds = '{}' OR r.kind = ANY(kinds))
      UNION ALL
      SELECT r.child FROM lab_cmdb_relation r WHERE r.parent = w.node AND r.state IN ('current','proposed') AND (kinds = '{}' OR r.kind = ANY(kinds))
    ) nxt
    WHERE w.dist < depth AND NOT nxt.node = ANY(w.visited)
  ), best AS (SELECT DISTINCT ON (node) node FROM walk ORDER BY node, dist)
  SELECT coalesce(jsonb_agg(to_jsonb(r) - 'notes' ORDER BY r.kind, r.child, r.parent), '[]'::jsonb)
    INTO edges FROM lab_cmdb_relation r
    WHERE r.state IN ('current','proposed') AND (kinds = '{}' OR r.kind = ANY(kinds))
      AND (show_groups OR (r.child NOT LIKE 'group:%' AND r.parent NOT LIKE 'group:%'))
      AND r.child IN (SELECT node FROM best) AND r.parent IN (SELECT node FROM best);

  IF types <> '{}' THEN
    nodes := (SELECT coalesce(jsonb_agg(x), '[]'::jsonb) FROM jsonb_array_elements(nodes) x
               WHERE x->>'type' = ANY(types) OR x->>'key' = focus);
    SELECT coalesce(jsonb_agg(x), '[]'::jsonb) INTO edges FROM jsonb_array_elements(edges) x
     WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(nodes) n WHERE n->>'key' = x->>'child')
       AND EXISTS (SELECT 1 FROM jsonb_array_elements(nodes) n WHERE n->>'key' = x->>'parent');
  END IF;

  RETURN jsonb_build_object('focus', focus, 'node', lab_cmdb_node(focus), 'depth', depth,
    'nodes', nodes, 'edges', edges,
    'gaps', coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.weight DESC) FROM lab_cmdb_relation_gap g
                       WHERE g.status = 'open' AND g.subject IN (SELECT n->>'key' FROM jsonb_array_elements(nodes) n)), '[]'::jsonb),
    'node_count', jsonb_array_length(nodes), 'edge_count', jsonb_array_length(edges),
    'relationship_types', (SELECT coalesce(jsonb_agg(DISTINCT kind), '[]'::jsonb) FROM lab_cmdb_relation WHERE state = 'current'),
    'refreshed_at', (SELECT max(finished_at) FROM lab_cmdb_refresh WHERE status IN ('ok','partial')),
    'last_ok_source', (SELECT max(at) FROM lab_cmdb_refresh_source WHERE status = 'ok'));
END $$;

-- ---------------------------------------------------------------- read path: blast radius
CREATE OR REPLACE FUNCTION lab_cmdb_blast(s jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE root text := s->>'root'; mode text := coalesce(s->>'mode','host');
        at timestamptz := nullif(s->>'at','')::timestamptz; depth int := least(greatest(coalesce((s->>'depth')::int, 6), 1), 8);
        items jsonb; summary jsonb; gaps jsonb; published_items jsonb;
BEGIN
  IF root IS NULL OR root = '' THEN RETURN jsonb_build_object('error', 'root required'); END IF;
  -- another address of the router (syndex.toml network.router_aliases): start from the server it is an alias of
  IF root LIKE 'server:%' AND split_part(root, ':', 2) = ANY (lab_site_list('network.router_aliases')) THEN
    SELECT coalesce((SELECT 'server:' || host FROM lab_cmdb_host_alias WHERE alias = split_part(root, ':', 2)), root) INTO root;
  END IF;
  IF NOT EXISTS (SELECT FROM lab_cmdb_relation WHERE child = root OR parent = root)
     AND NOT EXISTS (SELECT FROM lab_cmdb_entity WHERE entity = root)
     AND NOT EXISTS (SELECT FROM lab_cmdb_guest g WHERE 'guest:' || g.host || ':' || g.vmid = root) THEN
    RETURN jsonb_build_object('error', 'unknown entity', 'root', root);
  END IF;

  WITH RECURSIVE walk AS (
    SELECT root::text AS node, 0 AS dist,
           jsonb_build_array(lab_cmdb_node(root) || jsonb_build_object('via','root')) AS path,
           ARRAY[root]::text[] AS visited
    UNION ALL
    SELECT nxt.node, w.dist + 1, w.path || jsonb_build_array(lab_cmdb_node(nxt.node) || jsonb_build_object('via', nxt.kind, 'edge', nxt.edge)),
           w.visited || nxt.node
    FROM walk w CROSS JOIN LATERAL (
      SELECT r.child AS node, r.kind,
             jsonb_build_object('requirement', r.requirement, 'confidence', r.confidence, 'source', r.source,
                                'state', r.state, 'last_seen', r.last_seen, 'first_seen', r.first_seen,
                                'freshness', lab_cmdb_rel_freshness(r.last_seen), 'evidence', r.evidence) AS edge
        FROM lab_cmdb_relation r
       WHERE r.parent = w.node AND r.propagation IN ('parent_to_child','both')
         AND (CASE WHEN at IS NULL THEN r.state = 'current'
                   ELSE r.first_seen <= at AND r.state <> 'proposed'
                        AND (r.state = 'current' OR coalesce(r.last_seen, now()) >= at) END)
      UNION ALL
      SELECT r.parent, r.kind,
             jsonb_build_object('requirement', r.requirement, 'confidence', r.confidence, 'source', r.source,
                                'state', r.state, 'last_seen', r.last_seen, 'first_seen', r.first_seen,
                                'freshness', lab_cmdb_rel_freshness(r.last_seen), 'evidence', r.evidence)
        FROM lab_cmdb_relation r
       WHERE r.child = w.node AND r.propagation = 'both'
         AND (CASE WHEN at IS NULL THEN r.state = 'current'
                   ELSE r.first_seen <= at AND r.state <> 'proposed'
                        AND (r.state = 'current' OR coalesce(r.last_seen, now()) >= at) END)
    ) nxt
    WHERE w.dist < depth AND NOT nxt.node = ANY(w.visited)
      AND NOT (w.node NOT IN ('group:WAN access', 'group:WireGuard access')
               AND coalesce(w.path->-1->'edge'->>'source', '') = 'router-network')
  ), best AS (SELECT DISTINCT ON (node) node, dist, path FROM walk WHERE node <> root ORDER BY node, dist),
  hops AS (
    SELECT b.node, b.dist, b.path,
      (SELECT min((p->'edge'->>'last_seen')::timestamptz) FROM jsonb_array_elements(b.path) p WHERE p ? 'edge' AND p->'edge'->>'source' <> 'router-network') AS oldest_edge,
      (SELECT bool_or((p->'edge'->>'requirement') = 'optional') FROM jsonb_array_elements(b.path) p WHERE p ? 'edge') AS has_optional,
      (SELECT bool_or((p->'edge'->>'confidence') <> 'verified') FROM jsonb_array_elements(b.path) p WHERE p ? 'edge') AS has_unverified,
      (SELECT bool_or((p->'edge'->>'state') <> 'current') FROM jsonb_array_elements(b.path) p WHERE p ? 'edge') AS has_noncurrent
    FROM best b
  ), classified AS (
    SELECT h.*, lab_cmdb_node(h.node) AS label,
      CASE
        WHEN (lab_cmdb_node(h.node)->>'type') = 'guest' AND coalesce(lab_cmdb_node(h.node)->>'runtime_state','') <> 'running' THEN 'not_running'
        WHEN EXISTS (SELECT FROM lab_cmdb_health x WHERE x.entity = h.node AND x.status = 'down' AND x.checked_at > now() - interval '15 minutes') THEN 'confirmed_down'
        WHEN h.has_noncurrent
             OR (h.oldest_edge IS NOT NULL AND h.oldest_edge < now() - interval '26 hours')
             OR (lab_cmdb_node(h.node)->>'type') = 'unknown' THEN 'unknown'
        WHEN h.has_unverified THEN 'degraded'
        WHEN h.has_optional
             OR ((lab_cmdb_node(h.node)->>'type') IN ('service','server')
                 AND EXISTS (SELECT FROM lab_cmdb_relation alt
                              WHERE alt.child = h.node AND alt.state = 'current' AND alt.requirement = 'optional'
                                AND alt.parent NOT IN (SELECT node FROM best))) THEN 'degraded'
        ELSE 'expected_impact'
      END AS severity
    FROM hops h
  )
  SELECT coalesce(jsonb_agg(jsonb_build_object('entity', node, 'label', label, 'dist', dist, 'severity', severity,
      'reason', CASE
        WHEN (label->>'type') = 'route' AND (path->(jsonb_array_length(path) - 1)->>'via') = 'runs_on'
          THEN 'Served by ' || coalesce(path->1->>'name', 'the proxy') || ' (' || coalesce(path->1->>'address', '') ||
               '): this published route stops answering, while the workload behind it keeps running.'
        WHEN severity = 'not_running' THEN 'Already stopped before this failure, so it adds no impact.'
        WHEN severity = 'confirmed_down' THEN 'A fresh native check reports this item down independently of the simulation.'
        WHEN severity = 'unknown' THEN 'Evidence on the path is stale, unverified, historical or the identity is unresolved.'
        WHEN path->-1->'edge'->>'source' = 'router-network' THEN path->-1->'edge'->'evidence'->>'why'
        WHEN severity = 'degraded' THEN 'Only an optional dependency or one provider was lost, an alternative is unproven, or the identity link on the path is probable rather than verified.'
        ELSE 'A current, verified required dependency leads from the failed item.' END,
      'path', path)
      ORDER BY CASE severity WHEN 'confirmed_down' THEN 0 WHEN 'expected_impact' THEN 1 WHEN 'degraded' THEN 2 WHEN 'unknown' THEN 3 ELSE 4 END, dist, node), '[]'::jsonb)
    INTO items FROM classified;

  -- A route that was reached through its proxy was lost at the proxy, not at the workload behind it.
  -- Reverse the exposure edge for exactly those routes: the backend keeps running, its published
  -- endpoint does not. The path still shows the route and the proxy that carried it, so the reason
  -- for inclusion is readable and a backend with another live route is only partially exposed.
  WITH lost AS (
    SELECT i->>'entity' AS route, i->'path' AS path
      FROM jsonb_array_elements(items) i
     WHERE i->'label'->>'type' = 'route'
       AND i->>'severity' IN ('expected_impact', 'degraded')
       AND i->'path'->(jsonb_array_length(i->'path') - 1)->>'via' = 'runs_on'
  ), published AS (
    SELECT r.parent AS backend,
           count(*) FILTER (WHERE lost.route IS NOT NULL) AS lost_routes,
           count(*) AS total_routes,
           (array_agg(lost.path ORDER BY r.child) FILTER (WHERE lost.route IS NOT NULL))[1] AS path
      FROM lab_cmdb_relation r
      LEFT JOIN lost ON lost.route = r.child
     WHERE r.kind = 'exposed_by' AND r.state = 'current'
     GROUP BY r.parent
    HAVING count(*) FILTER (WHERE lost.route IS NOT NULL) > 0
  )
  SELECT coalesce(jsonb_agg(jsonb_build_object(
      'entity', p.backend, 'label', lab_cmdb_node(p.backend), 'dist', jsonb_array_length(p.path) + 1,
      'severity', 'degraded', 'derived', 'published_backend',
      'reason', CASE WHEN p.lost_routes >= p.total_routes
                     THEN 'Endpoint only: the published route went down with its proxy; the workload behind it still runs.'
                     ELSE p.lost_routes || ' of ' || p.total_routes || ' published routes lost with the proxy; a remaining route still carries it.' END,
      'path', p.path || jsonb_build_array(lab_cmdb_node(p.backend) || jsonb_build_object('via', 'exposed_by')))
      ORDER BY p.backend), '[]'::jsonb)
    INTO published_items
    FROM published p
   WHERE NOT EXISTS (SELECT FROM jsonb_array_elements(items) i WHERE i->>'entity' = p.backend)
     AND p.backend <> root;
  items := items || published_items;

  SELECT jsonb_build_object('root', lab_cmdb_node(root), 'mode', mode,
    'topology', CASE WHEN at IS NULL THEN 'current' ELSE 'as_of' END, 'at', at, 'depth', depth,
    'total', jsonb_array_length(items),
    'confirmed_down', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'severity' = 'confirmed_down'),
    'expected_impact', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'severity' = 'expected_impact'),
    'degraded', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'severity' = 'degraded'),
    'unknown', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'severity' = 'unknown'),
    'not_running', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'severity' = 'not_running'),
    'guests', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->'label'->>'type' = 'guest'),
    'services', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->'label'->>'type' = 'service'),
    'endpoints', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE (i->'label'->>'port') IS NOT NULL),
    'routes', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->'label'->>'type' = 'route'),
    'published_unreachable', (SELECT count(*) FROM jsonb_array_elements(items) i WHERE i->>'derived' = 'published_backend')) INTO summary;

  SELECT coalesce(jsonb_agg(to_jsonb(g) ORDER BY g.weight DESC, g.subject), '[]'::jsonb) INTO gaps
    FROM lab_cmdb_relation_gap g
   WHERE g.status = 'open'
     AND (g.subject IN (SELECT node FROM jsonb_array_elements(items) x, LATERAL (SELECT x->>'entity' AS node) t)
          OR g.subject = root);
  RETURN jsonb_build_object('ok', true, 'root_key', root, 'summary', summary, 'items', items, 'gaps', gaps,
    'generated_at', now());
END $$;

-- ---------------------------------------------------------------- read path: maintenance preview
CREATE OR REPLACE FUNCTION lab_cmdb_depends(s jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE root text := s->>'root'; addr text := substring(s->>'root' from 8); res jsonb;
BEGIN
  IF root IS NULL OR root = '' THEN RETURN jsonb_build_object('error', 'root required'); END IF;
  RETURN jsonb_build_object('ok', true, 'root', lab_cmdb_node(root),
    'hosting_paths', coalesce((SELECT jsonb_agg(jsonb_build_object('provider', r.parent, 'label', lab_cmdb_node(r.parent),
                        'kind', r.kind, 'evidence', r.evidence, 'freshness', lab_cmdb_rel_freshness(r.last_seen))
                      ORDER BY r.kind, r.parent) FROM lab_cmdb_relation r WHERE r.child = root AND r.state = 'current'), '[]'::jsonb),
    'workloads', coalesce((SELECT jsonb_agg(jsonb_build_object('service', w.service, 'kind', w.kind, 'state', w.state,
                        'host', w.host, 'compose_project', w.metadata->>'compose_project', 'observed_at', w.observed_at)
                      ORDER BY w.state DESC, w.service)
                     FROM lab_cmdb_observed_service w
                    WHERE (root LIKE 'server:%' AND w.host = addr)
                       -- guest resolves_to server (child guest, parent server); accept either direction
                       OR (root LIKE 'guest:%' AND w.host IN (SELECT substring(CASE WHEN r2.child = root THEN r2.parent ELSE r2.child END from 8)
                             FROM lab_cmdb_relation r2 WHERE (r2.parent = root OR r2.child = root) AND r2.kind = 'resolves_to' AND r2.state = 'current'))
                       OR (root LIKE 'group:datastore:%' AND w.host IN (SELECT substring(CASE WHEN r5.child LIKE 'guest:%' THEN r5.parent ELSE r5.child END from 8)
                             FROM lab_cmdb_relation r5
                             WHERE r5.kind = 'resolves_to' AND r5.state = 'current'
                               AND (r5.child IN (SELECT r4.child FROM lab_cmdb_relation r4 WHERE r4.parent = root AND r4.kind = 'uses_storage' AND r4.state = 'current')
                                 OR r5.parent IN (SELECT r4.child FROM lab_cmdb_relation r4 WHERE r4.parent = root AND r4.kind = 'uses_storage' AND r4.state = 'current'))))), '[]'::jsonb),
    'endpoints', coalesce((SELECT jsonb_agg(jsonb_build_object('entity', e.entity, 'name', e.details->>'name',
                        'port', nullif(e.details->>'port','')::int, 'target', e.details->>'target',
                        'health', (SELECT status FROM lab_cmdb_health h WHERE h.entity = e.entity))
                      ORDER BY e.entity)
                     FROM lab_cmdb_entity e
                    WHERE e.entity LIKE 'service:%' AND e.details->>'port' IS NOT NULL
                      AND (e.details->>'target' = addr
                           OR e.entity IN (SELECT r3.child FROM lab_cmdb_relation r3
                                            WHERE r3.parent = root AND r3.kind IN ('exposed_by','runs_on','resolves_to') AND r3.state = 'current'))), '[]'::jsonb),
    'routes', coalesce((SELECT jsonb_agg(jsonb_build_object('route', x.child,
                        'name', lab_cmdb_node(x.child)->>'name', 'backend', b.parent,
                        'backend_label', lab_cmdb_node(b.parent), 'requirement', b.requirement,
                        'instance', x.parent, 'freshness', lab_cmdb_rel_freshness(x.last_seen))
                      ORDER BY x.child)
                     FROM lab_cmdb_relation x
                     LEFT JOIN lab_cmdb_relation b ON b.child = x.child AND b.kind = 'exposed_by' AND b.state = 'current'
                    WHERE x.kind = 'runs_on' AND x.state = 'current' AND x.child LIKE 'group:route:%'
                      AND (x.parent = root
                           OR x.parent IN (SELECT r6.child FROM lab_cmdb_relation r6
                                            WHERE r6.parent = root AND r6.kind = 'runs_on' AND r6.state = 'current'))), '[]'::jsonb),
    'route_count', (SELECT count(*) FROM lab_cmdb_relation x
                     WHERE x.kind = 'runs_on' AND x.state = 'current' AND x.child LIKE 'group:route:%'
                       AND (x.parent = root
                            OR x.parent IN (SELECT r6.child FROM lab_cmdb_relation r6
                                             WHERE r6.parent = root AND r6.kind = 'runs_on' AND r6.state = 'current'))),
    'recent_incidents', coalesce((SELECT jsonb_agg(jsonb_build_object('ticket', i.ticket, 'title', i.title,
                        'severity', i.severity, 'status', i.status, 'updated_at', i.updated_at, 'host', i.host,
                        'service', i.service) ORDER BY i.updated_at DESC)
                     FROM (SELECT * FROM lab_incidents i0
                            WHERE i0.updated_at > now() - interval '30 days'
                              AND (i0.host = addr OR i0.host IN (SELECT alias FROM lab_cmdb_host_alias WHERE host = addr))
                            ORDER BY i0.updated_at DESC LIMIT 12) i), '[]'::jsonb),
    'gaps', coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.weight DESC) FROM lab_cmdb_relation_gap g WHERE g.subject = root AND g.status = 'open'), '[]'::jsonb),
    'alternatives', coalesce((SELECT jsonb_agg(jsonb_build_object('kind', x.kind, 'provider', x.parent,
                        'label', lab_cmdb_node(x.parent), 'requirement', x.requirement,
                        'shares_proxmox_host', coalesce((SELECT array_agg(DISTINCT p.parent) FROM lab_cmdb_relation p
                                                          WHERE p.child = x.parent AND p.kind = 'hosted_on' AND p.state = 'current')
                                                 && (SELECT array_agg(DISTINCT p2.parent) FROM lab_cmdb_relation p2
                                                       WHERE p2.child = root AND p2.kind = 'hosted_on' AND p2.state = 'current'), false),
                        'shares_datastore', coalesce((SELECT array_agg(DISTINCT p.parent) FROM lab_cmdb_relation p
                                                       WHERE p.child = x.parent AND p.kind = 'uses_storage' AND p.state = 'current')
                                                      && (SELECT array_agg(DISTINCT p2.parent) FROM lab_cmdb_relation p2
                                                            WHERE p2.child = root AND p2.kind = 'uses_storage' AND p2.state = 'current'), false),
                        'shares_proxy', coalesce((SELECT array_agg(DISTINCT p.parent) FROM lab_cmdb_relation p
                                                   WHERE p.child = x.parent AND p.kind = 'exposed_by' AND p.state = 'current')
                                                  && (SELECT array_agg(DISTINCT p2.parent) FROM lab_cmdb_relation p2
                                                        WHERE p2.child = root AND p2.kind = 'exposed_by' AND p2.state = 'current'), false)
                        ))
                      FROM lab_cmdb_relation x WHERE x.child = root AND x.state = 'current' AND x.requirement = 'optional'), '[]'::jsonb),
    'generated_at', now());
END $$;

-- ---------------------------------------------------------------- gaps + stats
CREATE OR REPLACE FUNCTION lab_cmdb_gap_list() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'gaps', coalesce((SELECT jsonb_agg(to_jsonb(g) || jsonb_build_object(
        'inventory_link', '/cmdb.html#/cis?ci=' || g.subject,
        'discovery', jsonb_build_object('action','cmdb_discover','entity',g.subject,
          'target', coalesce(g.evidence->>'target', split_part(g.subject, ':', 2)),
          'message', g.needed,
          'inspect_proxmox', g.subject LIKE 'guest:%'))
        ORDER BY g.weight DESC, g.at DESC) FROM lab_cmdb_relation_gap g WHERE g.status = 'open'), '[]'::jsonb),
    'counts', coalesce((SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_cmdb_relation_gap WHERE status = 'open' GROUP BY kind) t), '{}'::jsonb),
    'total', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status = 'open'),
    'closed', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status <> 'open'),
    -- the router (network.router) wrongly merged with another site's router (network.other_routers)
    'caller_is_router_merged', EXISTS (SELECT FROM lab_cmdb_relation, unnest(lab_site_list('network.other_routers')) o
      WHERE child = 'server:' || lab_site_text('network.router') AND parent = 'server:' || o
         OR child = 'server:' || o AND parent = 'server:' || lab_site_text('network.router'))
  );
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_topology_meta() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'by_kind', coalesce((SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY kind) t), '{}'::jsonb),
    'by_source', coalesce((SELECT jsonb_object_agg(source, n) FROM (SELECT source, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY source) t), '{}'::jsonb),
    'by_state', coalesce((SELECT jsonb_object_agg(state, n) FROM (SELECT state, count(*) n FROM lab_cmdb_relation GROUP BY state) t), '{}'::jsonb),
    'by_confidence', coalesce((SELECT jsonb_object_agg(confidence, n) FROM (SELECT confidence, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY confidence) t), '{}'::jsonb),
    'stale', coalesce((SELECT jsonb_agg(jsonb_build_object('child',child,'parent',parent,'kind',kind,'last_seen',last_seen,
              'freshness',lab_cmdb_rel_freshness(last_seen)) ORDER BY last_seen)
              FROM lab_cmdb_relation WHERE state = 'current' AND last_seen < now() - interval '26 hours'), '[]'::jsonb),
    'gaps', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status = 'open'),
    'refresh', coalesce((SELECT to_jsonb(r) FROM lab_cmdb_refresh r ORDER BY refresh_id DESC LIMIT 1), '{}'::jsonb),
    'sources', coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY s.source) FROM lab_cmdb_refresh_source s
                          WHERE s.refresh_id = (SELECT max(refresh_id) FROM lab_cmdb_refresh)), '[]'::jsonb)
  );
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_edges(s jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('edges', coalesce(jsonb_agg(to_jsonb(r) - 'notes' ORDER BY r.kind, r.child, r.parent), '[]'::jsonb),
                            'count', count(*))
    FROM lab_cmdb_relation r
   WHERE (coalesce(s->>'state','current') = 'all' OR r.state = coalesce(s->>'state','current'))
     AND (s->>'source' IS NULL OR r.source = s->>'source')
     AND (s->>'kind' IS NULL OR r.kind = s->>'kind');
$$;

CREATE OR REPLACE FUNCTION lab_topology(s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE a jsonb; result jsonb; meta jsonb; page_size int; page_offset int;
BEGIN
  IF s IS NULL OR s = '' THEN a := '{}'::jsonb;
  ELSE BEGIN a := s::jsonb; EXCEPTION WHEN others THEN a := jsonb_build_object('focus', s); END; END IF;
  IF a->>'list' = 'edges' THEN
    RETURN lab_cmdb_edges(a) || jsonb_build_object('meta', lab_cmdb_topology_meta());
  END IF;
  IF a->>'list' IN ('summary', 'graph') THEN
    page_size := (a->>'limit')::int;
    page_offset := coalesce((a->>'offset')::int, 0);
    WITH links AS (
      SELECT * FROM lab_cmdb_relation WHERE state IN ('current', 'proposed')
    ), endpoints AS (
      SELECT child AS key FROM links UNION SELECT parent FROM links
    ), totals AS (
      SELECT (SELECT count(*) FROM endpoints) AS nodes, (SELECT count(*) FROM links) AS edges
    )
    SELECT CASE WHEN a->>'list' = 'summary' THEN
      jsonb_build_object('nodes', t.nodes, 'edges', t.edges)
    ELSE
      jsonb_build_object(
        'nodes', (SELECT coalesce(jsonb_agg(lab_cmdb_node(key) ORDER BY key), '[]')
                  FROM (SELECT key FROM endpoints ORDER BY key LIMIT page_size OFFSET page_offset) n),
        'edges', (SELECT coalesce(jsonb_agg(to_jsonb(l) - 'notes' ORDER BY kind, child, parent), '[]')
                  FROM (SELECT * FROM links ORDER BY kind, child, parent LIMIT page_size OFFSET page_offset) l),
        'node_count', t.nodes, 'edge_count', t.edges, 'offset', page_offset,
        'next_offset', CASE WHEN page_offset + page_size < greatest(t.nodes, t.edges) THEN page_offset + page_size END)
    END INTO result FROM totals t;
    meta := lab_cmdb_topology_meta();
    IF page_size IS NOT NULL THEN
      meta := (meta - 'stale') || jsonb_build_object('stale_count', jsonb_array_length(meta->'stale'));
    END IF;
    RETURN result || jsonb_build_object('meta', meta);
  END IF;
  -- blast keeps its own `gaps` (gaps on affected items); totals go to gap_counts
  IF a ? 'root' THEN
    RETURN lab_cmdb_blast(a) || jsonb_build_object('meta', lab_cmdb_topology_meta(),
      'gap_counts', (SELECT jsonb_build_object('total', count(*)) FROM lab_cmdb_relation_gap WHERE status = 'open'));
  END IF;
  RETURN lab_cmdb_graph(a) || jsonb_build_object('meta', lab_cmdb_topology_meta());
END $$;

-- ---------------------------------------------------------------- refresh session
CREATE OR REPLACE FUNCTION lab_cmdb_refresh_start(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE rid bigint;
BEGIN
  INSERT INTO lab_cmdb_refresh (summary) VALUES (coalesce(a->'summary','{}'::jsonb)) RETURNING refresh_id INTO rid;
  RETURN jsonb_build_object('ok', true, 'refresh_id', rid);
END $$;

CREATE OR REPLACE FUNCTION lab_cmdb_refresh_note(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE rid bigint := nullif(a->>'refresh_id','')::bigint; st text := coalesce(a->>'status','skipped');
BEGIN
  IF rid IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'refresh_id required'); END IF;
  IF st NOT IN ('ok','partial','failed','skipped') THEN RETURN jsonb_build_object('ok', false, 'error', 'bad status'); END IF;
  INSERT INTO lab_cmdb_refresh_source (refresh_id, source, status, detail, edges)
  VALUES (rid, coalesce(a->>'source','unknown'), st, lab_left(coalesce(a->>'detail',''),400), coalesce((a->>'edges')::int,0))
  ON CONFLICT (refresh_id, source) DO UPDATE SET status = excluded.status, detail = excluded.detail, edges = excluded.edges, at = now();
  RETURN jsonb_build_object('ok', true);
END $$;

-- ================================================================ CMDB app (hub/static/cmdb.html)
CREATE OR REPLACE FUNCTION lab_cmdb_type(k text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN k LIKE 'server:%' THEN 'server' WHEN k LIKE 'service:%' THEN 'service'
              WHEN k LIKE 'guest:%' THEN 'guest' WHEN k LIKE 'group:compose:%' THEN 'compose'
              WHEN k LIKE 'group:cluster:%' THEN 'cluster' WHEN k LIKE 'group:route:%' THEN 'route'
              WHEN k LIKE 'group:datastore:%' THEN 'datastore' WHEN k LIKE 'group:backup:%' THEN 'backup'
              WHEN k LIKE 'group:%' THEN 'group' ELSE 'unknown' END;
$$;

-- every configuration item the CMDB knows about
CREATE OR REPLACE FUNCTION lab_cmdb_keys() RETURNS SETOF text LANGUAGE sql STABLE AS $$
  SELECT child FROM lab_cmdb_relation WHERE state IN ('current','proposed')
  UNION SELECT parent FROM lab_cmdb_relation WHERE state IN ('current','proposed')
  UNION SELECT entity FROM lab_cmdb_entity
  UNION SELECT 'guest:' || host || ':' || vmid FROM lab_cmdb_guest
  UNION SELECT 'server:' || host FROM lab_cmdb_host_alias WHERE host IS NOT NULL
  UNION SELECT entity FROM lab_health_check WHERE entity LIKE 'group:backup:%'   -- defined by its health checks
  EXCEPT SELECT entity FROM lab_cmdb_retired;
$$;

-- flat CI list for the grid: one cheap, set-based row per item
CREATE OR REPLACE FUNCTION lab_cmdb_cis() RETURNS jsonb LANGUAGE sql STABLE
SET jit = off AS $$
  WITH keys AS (SELECT k, lab_cmdb_type(k) AS t FROM lab_cmdb_keys() k),
  up AS (SELECT child AS k, count(*) n, max(last_seen) ls, array_agg(DISTINCT source) src,
                bool_or(state = 'proposed' OR confidence <> 'verified') unv
           FROM lab_cmdb_relation WHERE state IN ('current','proposed') GROUP BY child),
  dn AS (SELECT parent AS k, count(*) n, max(last_seen) ls FROM lab_cmdb_relation WHERE state IN ('current','proposed') GROUP BY parent),
  gp AS (SELECT subject AS k, count(*) n FROM lab_cmdb_relation_gap WHERE status = 'open' GROUP BY subject),
  names AS (SELECT DISTINCT ON (host) host, server, server_type FROM lab_cmdb_host_alias WHERE alias = host ORDER BY host),
  rows AS (
    SELECT x.k, x.t,
      CASE x.t WHEN 'server' THEN substring(x.k from 8) WHEN 'service' THEN split_part(x.k, ':', 2)
               WHEN 'guest' THEN split_part(x.k, ':', 2) WHEN 'compose' THEN split_part(x.k, ':', 3)
               WHEN 'route' THEN split_part(x.k, ':', 3) WHEN 'datastore' THEN split_part(x.k, ':', 3)
               WHEN 'backup' THEN split_part(x.k, ':', 3) END AS addr
    FROM keys x)
  SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
      'key', r.k, 'type', r.t,
      'name', coalesce(e.details->>'name', g.name,
                CASE r.t WHEN 'server' THEN nm.server WHEN 'service' THEN regexp_replace(r.k, '^service:[^:]+:', '')
                         WHEN 'guest' THEN 'guest ' || split_part(r.k, ':', 3) WHEN 'compose' THEN split_part(r.k, ':', 4)
                         WHEN 'cluster' THEN substring(r.k from 15) WHEN 'route' THEN split_part(r.k, ':', 4)
                         WHEN 'datastore' THEN split_part(r.k, ':', 4) WHEN 'backup' THEN split_part(r.k, ':', 4)
                         WHEN 'group' THEN substring(r.k from 7) END, r.k),
      'address', r.addr, 'host_name', CASE WHEN r.t <> 'server' THEN nm.server END,
      'pve', CASE WHEN nm.server_type = 'pve' OR EXISTS (SELECT FROM lab_cmdb_guest pg WHERE pg.host = r.addr AND r.t = 'server') THEN true END,
      'notes', CASE WHEN e.details ? 'description' OR e.details ? 'troubleshooting' THEN true END,
      'port', e.details->'port', 'target', e.details->>'target',
      'health', h.status, 'checked_at', h.checked_at, 'checks', tc.n, 'stale_min', tc.stale_min,
      'monitoring_suspended', CASE WHEN paused.entity IS NOT NULL THEN true END,
      'parked', CASE WHEN pk.entity IS NOT NULL THEN true END,
      'guest_kind', g.kind, 'runtime_state', g.status, 'node', g.node, 'vmid', g.vmid,
      'up', coalesce(u.n, 0), 'down', coalesce(d.n, 0),
      'last_seen', greatest(u.ls, d.ls), 'freshness', lab_cmdb_rel_freshness(greatest(u.ls, d.ls)),
      'sources', u.src, 'unverified', CASE WHEN u.unv THEN true END, 'gaps', gp.n)) ORDER BY r.t, r.k), '[]'::jsonb)
  FROM rows r
  LEFT JOIN lab_cmdb_entity e ON e.entity = r.k
  LEFT JOIN lab_cmdb_health h ON h.entity = r.k
  LEFT JOIN lab_health_suspended paused ON paused.entity = r.k
  LEFT JOIN lab_cmdb_parked pk ON pk.entity = r.k
  LEFT JOIN (SELECT entity, count(*) n, greatest(15, max(interval_s) * 2 / 60 + 5) stale_min
               FROM lab_health_check WHERE enabled GROUP BY entity) tc ON tc.entity = r.k   -- sql/health.sql
  LEFT JOIN lab_cmdb_guest g ON r.t = 'guest' AND g.host = split_part(r.k, ':', 2) AND g.vmid::text = split_part(r.k, ':', 3)
  LEFT JOIN names nm ON nm.host = r.addr
  LEFT JOIN up u ON u.k = r.k LEFT JOIN dn d ON d.k = r.k LEFT JOIN gp ON gp.k = r.k;
$$;

-- one call for the CI drawer
CREATE OR REPLACE FUNCTION lab_cmdb_ci(k text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE t text := lab_cmdb_type(k); addr text; svc text;
BEGIN
  IF k IS NULL OR k = '' THEN RETURN jsonb_build_object('error', 'key required'); END IF;
  addr := CASE t WHEN 'server' THEN substring(k from 8) WHEN 'service' THEN split_part(k, ':', 2) WHEN 'guest' THEN split_part(k, ':', 2) END;
  svc := CASE WHEN t = 'service' THEN regexp_replace(k, '^service:[^:]+:', '') END;
  RETURN jsonb_build_object('ok', true, 'key', k, 'node', lab_cmdb_node(k),
    'retired', (SELECT to_jsonb(r) FROM lab_cmdb_retired r WHERE r.entity = k),
    'parked', (SELECT to_jsonb(p) FROM lab_cmdb_parked p WHERE p.entity = k),
    'health_ignore', (SELECT to_jsonb(i) FROM lab_cmdb_health_ignore i WHERE i.entity = k AND (i.until IS NULL OR i.until > now())),
    'details', coalesce((SELECT details FROM lab_cmdb_entity WHERE entity = k), '{}'::jsonb),
    'health', (SELECT to_jsonb(h) FROM lab_cmdb_health h WHERE h.entity = k),
    'health_checks', lab_health_view('health_ci', k),   -- typed checks, uptime, INC-H (sql/health.sql)
    'upstream', coalesce((SELECT jsonb_agg((to_jsonb(r) - 'notes') || jsonb_build_object('other', lab_cmdb_node(r.parent),
                    'freshness', lab_cmdb_rel_freshness(r.last_seen)) ORDER BY r.kind, r.parent)
                  FROM lab_cmdb_relation r WHERE r.child = k AND r.state IN ('current','proposed')), '[]'::jsonb),
    'downstream', coalesce((SELECT jsonb_agg((to_jsonb(r) - 'notes') || jsonb_build_object('other', lab_cmdb_node(r.child),
                    'freshness', lab_cmdb_rel_freshness(r.last_seen)) ORDER BY r.kind, r.child)
                  FROM (SELECT * FROM lab_cmdb_relation WHERE parent = k AND state IN ('current','proposed')
                         ORDER BY kind, child LIMIT 400) r), '[]'::jsonb),
    'downstream_total', (SELECT count(*) FROM lab_cmdb_relation WHERE parent = k AND state IN ('current','proposed')),
    'past', coalesce((SELECT jsonb_agg((to_jsonb(r) - 'notes') ORDER BY coalesce(r.retired_at, r.last_seen) DESC)
                  FROM (SELECT * FROM lab_cmdb_relation WHERE (child = k OR parent = k) AND state IN ('historical','retired')
                         ORDER BY coalesce(retired_at, last_seen) DESC LIMIT 20) r), '[]'::jsonb),
    'history', coalesce((SELECT jsonb_agg(x ORDER BY x->>'at' DESC) FROM (
        (SELECT jsonb_build_object('at', at, 'kind', kind, 'actor', actor, 'evidence', evidence - 'services' - 'guests',
                                   'count', jsonb_array_length(coalesce(evidence->'services', '[]'::jsonb))) x
           FROM lab_cmdb_history WHERE entity = k ORDER BY id DESC LIMIT 40)
        UNION ALL
        (SELECT jsonb_build_object('at', at, 'kind', 'relation', 'actor', actor, 'evidence',
                   jsonb_build_object('change', change, 'child', child, 'parent', parent, 'relation', kind))
           FROM lab_cmdb_relation_history WHERE parent = k ORDER BY id DESC LIMIT 20)) t), '[]'::jsonb),
    'jobs', coalesce((SELECT jsonb_agg(to_jsonb(j) - 'lease' || jsonb_build_object('target', host(j.target)) ORDER BY j.job_id DESC)
                  FROM (SELECT * FROM lab_cmdb_discovery WHERE entity = k ORDER BY job_id DESC LIMIT 10) j), '[]'::jsonb),
    'gaps', coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.weight DESC) FROM lab_cmdb_relation_gap g
                  WHERE g.subject = k AND g.status = 'open'), '[]'::jsonb),
    'observations', coalesce((SELECT jsonb_agg(to_jsonb(o) ORDER BY o.kind) FROM lab_cmdb_observed_service o
                  WHERE t = 'service' AND lower(o.service) = lower(svc)
                    AND (o.host = addr OR o.host IN (SELECT alias FROM lab_cmdb_host_alias WHERE host = addr))), '[]'::jsonb),
    'incidents', coalesce((SELECT jsonb_agg(to_jsonb(i) - 'summary' ORDER BY i.updated_at DESC) FROM (
        SELECT * FROM lab_incidents i0
         WHERE addr IS NOT NULL AND (i0.host = addr OR i0.host IN (SELECT alias FROM lab_cmdb_host_alias WHERE host = addr))
           AND (svc IS NULL OR lower(i0.service) = lower(svc))
         ORDER BY i0.updated_at DESC LIMIT 15) i), '[]'::jsonb),
    'incident_total', (SELECT count(*) FROM lab_incidents i0
         WHERE addr IS NOT NULL AND (i0.host = addr OR i0.host IN (SELECT alias FROM lab_cmdb_host_alias WHERE host = addr))
           AND (svc IS NULL OR lower(i0.service) = lower(svc))),
    'depends', CASE WHEN t IN ('server','guest','datastore') THEN lab_cmdb_depends(jsonb_build_object('root', k)) END,
    'generated_at', now());
END $$;

-- open incidents: statuses that still need a person or an agent
CREATE OR REPLACE FUNCTION lab_cmdb_incident_open(st text) RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT st IN ('needs_action','not_investigated','agent_error','error');
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_summary() RETURNS jsonb LANGUAGE sql STABLE
SET jit = off AS $$
  SELECT jsonb_build_object(
    'cis', (SELECT jsonb_object_agg(t, n) FROM (SELECT lab_cmdb_type(k) t, count(*) n FROM lab_cmdb_keys() k GROUP BY 1) x),
    'ci_total', (SELECT count(*) FROM lab_cmdb_keys()),
    'edges', jsonb_build_object(
      'total', (SELECT count(*) FROM lab_cmdb_relation WHERE state = 'current'),
      'proposed', (SELECT count(*) FROM lab_cmdb_relation WHERE state = 'proposed'),
      'unverified', (SELECT count(*) FROM lab_cmdb_relation WHERE state = 'current' AND confidence <> 'verified'),
      'by_kind', coalesce((SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY kind) t), '{}'::jsonb),
      'by_source', coalesce((SELECT jsonb_object_agg(source, n) FROM (SELECT source, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY source) t), '{}'::jsonb),
      'by_freshness', coalesce((SELECT jsonb_object_agg(f, n) FROM (SELECT lab_cmdb_rel_freshness(last_seen) f, count(*) n FROM lab_cmdb_relation WHERE state = 'current' GROUP BY 1) t), '{}'::jsonb),
      'verified_fresh', (SELECT count(*) FROM lab_cmdb_relation WHERE state = 'current' AND confidence = 'verified' AND last_seen > now() - interval '26 hours'),
      'changed_7d', (SELECT count(*) FROM lab_cmdb_relation_history WHERE at > now() - interval '7 days' AND change <> 'updated')),
    'gaps', jsonb_build_object(
      'open', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status = 'open'),
      'closed', (SELECT count(*) FROM lab_cmdb_relation_gap WHERE status <> 'open'),
      'by_kind', coalesce((SELECT jsonb_object_agg(kind, n) FROM (SELECT kind, count(*) n FROM lab_cmdb_relation_gap WHERE status = 'open' GROUP BY kind) t), '{}'::jsonb),
      'subjects', (SELECT count(DISTINCT subject) FROM lab_cmdb_relation_gap WHERE status = 'open')),
    'health', (WITH hc AS (SELECT c.entity, c.stale_after, h.status, h.detail, h.checked_at,
                                  h.checked_at > now() - c.stale_after AS fresh
                             FROM lab_health_cis() c LEFT JOIN lab_cmdb_health h USING (entity))
      SELECT jsonb_build_object(   -- same set and predicates as the Service health list (cmdb.js cmHealth)
      'configured', (SELECT count(*) FROM hc),
      'typed', (SELECT count(DISTINCT entity) FROM lab_health_check WHERE enabled),
      'checks', (SELECT count(*) FROM lab_health_check WHERE enabled),
      'up', (SELECT count(*) FROM hc WHERE status = 'up' AND fresh),
      'degraded', (SELECT count(*) FROM hc WHERE status = 'degraded' AND fresh),
      'down', (SELECT count(*) FROM hc WHERE status = 'down' AND fresh),
      'error', (SELECT count(*) FROM hc WHERE status = 'error' AND fresh),
      'asleep', (SELECT count(*) FROM hc WHERE status = 'asleep' AND fresh),
      'ignored', (SELECT count(*) FROM hc WHERE status = 'ignored' AND fresh),
      'stale', (SELECT count(*) FROM hc WHERE NOT fresh),
      'pending', (SELECT count(*) FROM hc WHERE checked_at IS NULL),
      'open_incidents', (SELECT count(*) FROM lab_health_incident WHERE resolved_at IS NULL),
      'last_check', (SELECT max(checked_at) FROM lab_cmdb_health),
      'down_items', coalesce((SELECT jsonb_agg(jsonb_build_object('key', hc.entity, 'name', coalesce(lab_cmdb_node(hc.entity)->>'name', hc.entity),
                       'detail', hc.detail, 'checked_at', hc.checked_at) ORDER BY hc.checked_at DESC)
                     FROM hc WHERE status = 'down' AND fresh), '[]'::jsonb))),
    'incidents', jsonb_build_object(
      'open', (SELECT count(*) FROM lab_incidents WHERE lab_cmdb_incident_open(status)),
      'd1', (SELECT count(*) FROM lab_incidents WHERE updated_at > now() - interval '24 hours'),
      'd7', (SELECT count(*) FROM lab_incidents WHERE updated_at > now() - interval '7 days'),
      'by_day', coalesce((SELECT jsonb_agg(jsonb_build_object('day', d, 'n', n) ORDER BY d) FROM (
                  SELECT gs::date d, (SELECT count(*) FROM lab_incidents i WHERE i.opened_at::date = gs::date) n
                    FROM generate_series(current_date - 13, current_date, interval '1 day') gs) t), '[]'::jsonb),
      'hot_hosts', coalesce((SELECT jsonb_agg(jsonb_build_object('key', 'server:' || host, 'name', max_server, 'n', n) ORDER BY n DESC) FROM (
                  SELECT host, max(server) max_server, count(*) n FROM lab_incidents
                   WHERE updated_at > now() - interval '7 days' AND host IS NOT NULL GROUP BY host ORDER BY 3 DESC LIMIT 6) t), '[]'::jsonb)),
    'jobs', jsonb_build_object(
      'by_status', coalesce((SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) n FROM lab_cmdb_discovery GROUP BY status) t), '{}'::jsonb),
      'oldest_queued', (SELECT min(created_at) FROM lab_cmdb_discovery WHERE status = 'queued'),
      'last_done', (SELECT max(created_at) FROM lab_cmdb_discovery WHERE status IN ('done','failed'))),
    'refresh', coalesce((SELECT to_jsonb(r) FROM lab_cmdb_refresh r ORDER BY refresh_id DESC LIMIT 1), '{}'::jsonb),
    'sources', coalesce((SELECT jsonb_agg(to_jsonb(s) ORDER BY s.source) FROM lab_cmdb_refresh_source s
                          WHERE s.refresh_id = (SELECT max(refresh_id) FROM lab_cmdb_refresh)), '[]'::jsonb),
    'hotspots', coalesce((SELECT jsonb_agg(jsonb_build_object('key', host, 'name', lab_cmdb_node(host)->>'name', 'guests', guests, 'services', services) ORDER BY services + guests DESC) FROM (
        SELECT r.parent AS host, count(DISTINCT r.child) guests, count(DISTINCT s.child) services
          FROM lab_cmdb_relation r
          LEFT JOIN lab_cmdb_relation rt ON rt.child = r.child AND rt.kind = 'resolves_to' AND rt.state = 'current'
          LEFT JOIN lab_cmdb_relation s ON s.parent = rt.parent AND s.kind = 'runs_on' AND s.state = 'current'
         WHERE r.kind = 'hosted_on' AND r.state = 'current'
         GROUP BY r.parent ORDER BY count(DISTINCT s.child) + count(DISTINCT r.child) DESC LIMIT 8) t), '[]'::jsonb),
    'changes', coalesce((SELECT jsonb_agg(jsonb_build_object('at', h.at, 'entity', h.entity, 'name', lab_cmdb_node(h.entity)->>'name',
                    'type', lab_cmdb_type(h.entity), 'kind', h.kind, 'actor', h.actor, 'evidence', h.evidence - 'services' - 'guests') ORDER BY h.id DESC)
                  FROM (SELECT * FROM lab_cmdb_history ORDER BY id DESC LIMIT 25) h), '[]'::jsonb),
    'generated_at', now());
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_jobs(st text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'jobs', coalesce((SELECT jsonb_agg(to_jsonb(j) - 'lease' || jsonb_build_object('target', host(j.target),
                       'name', lab_cmdb_node(j.entity)->>'name', 'type', lab_cmdb_type(j.entity)) ORDER BY j.job_id DESC)
                     FROM (SELECT * FROM lab_cmdb_discovery WHERE coalesce(st, '') IN ('', status)
                            ORDER BY job_id DESC LIMIT 100) j), '[]'::jsonb),
    'counts', coalesce((SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) n FROM lab_cmdb_discovery GROUP BY status) t), '{}'::jsonb));
$$;

CREATE OR REPLACE FUNCTION lab_cmdb_refreshes() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('refreshes', coalesce((SELECT jsonb_agg(to_jsonb(r) || jsonb_build_object('sources',
      coalesce((SELECT jsonb_agg(to_jsonb(s) - 'refresh_id' ORDER BY s.source) FROM lab_cmdb_refresh_source s WHERE s.refresh_id = r.refresh_id), '[]'::jsonb))
      ORDER BY r.refresh_id DESC) FROM (SELECT * FROM lab_cmdb_refresh ORDER BY refresh_id DESC LIMIT 30) r), '[]'::jsonb));
$$;

-- the upkeep worklist: what agents found that a person should confirm
CREATE OR REPLACE FUNCTION lab_cmdb_review() RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'proposed', coalesce((SELECT jsonb_agg((to_jsonb(r) - 'notes') || jsonb_build_object(
                    'child_name', lab_cmdb_node(r.child)->>'name', 'parent_name', lab_cmdb_node(r.parent)->>'name',
                    'freshness', lab_cmdb_rel_freshness(r.last_seen)) ORDER BY r.state DESC, r.last_seen DESC)
                  FROM (SELECT * FROM lab_cmdb_relation WHERE state = 'proposed' OR (state = 'current' AND confidence <> 'verified')
                         ORDER BY last_seen DESC LIMIT 300) r), '[]'::jsonb),
    'stale', coalesce((SELECT jsonb_agg((to_jsonb(r) - 'notes' - 'evidence') || jsonb_build_object(
                    'child_name', lab_cmdb_node(r.child)->>'name', 'parent_name', lab_cmdb_node(r.parent)->>'name',
                    'freshness', lab_cmdb_rel_freshness(r.last_seen)) ORDER BY r.last_seen)
                  FROM (SELECT * FROM lab_cmdb_relation WHERE state = 'current' AND last_seen < now() - interval '26 hours'
                         ORDER BY last_seen LIMIT 200) r), '[]'::jsonb),
    'stale_total', (SELECT count(*) FROM lab_cmdb_relation WHERE state = 'current' AND last_seen < now() - interval '26 hours'),
    'gaps', lab_cmdb_gap_list()->'gaps',
    'closed', coalesce((SELECT jsonb_agg(to_jsonb(g) ORDER BY g.resolved_at DESC) FROM (
                  SELECT * FROM lab_cmdb_relation_gap WHERE status <> 'open' ORDER BY resolved_at DESC NULLS LAST LIMIT 30) g), '[]'::jsonb),
    'recent', coalesce((SELECT jsonb_agg(jsonb_build_object('at', h.at, 'change', h.change, 'child', h.child, 'parent', h.parent,
                    'kind', h.kind, 'actor', h.actor) ORDER BY h.id DESC)
                  FROM (SELECT * FROM lab_cmdb_relation_history WHERE change <> 'updated' ORDER BY id DESC LIMIT 40) h), '[]'::jsonb));
$$;

-- palette search across names, addresses, aliases, VM IDs and keys
CREATE OR REPLACE FUNCTION lab_cmdb_search(q text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH term AS (SELECT lower(trim(coalesce(q, ''))) AS t),
  cand AS (
    SELECT 'server:' || host AS k, alias AS txt FROM lab_cmdb_host_alias WHERE host IS NOT NULL
    UNION ALL SELECT 'server:' || host, server FROM lab_cmdb_host_alias WHERE host IS NOT NULL AND server IS NOT NULL
    UNION ALL SELECT entity, details->>'name' FROM lab_cmdb_entity WHERE details ? 'name'
    UNION ALL SELECT 'guest:' || host || ':' || vmid, name FROM lab_cmdb_guest
    UNION ALL SELECT 'guest:' || host || ':' || vmid, vmid::text FROM lab_cmdb_guest
    UNION ALL SELECT k, k FROM lab_cmdb_keys() k
  ), hits AS (
    SELECT DISTINCT ON (c.k) c.k, c.txt,
      CASE WHEN lower(c.txt) = t.t THEN 0 WHEN lower(c.txt) LIKE t.t || '%' THEN 1
           WHEN lower(regexp_replace(c.txt, '^[a-z]+:([^:]+:)*', '')) LIKE t.t || '%' THEN 2 ELSE 3 END
      + CASE lab_cmdb_type(c.k) WHEN 'server' THEN 0 WHEN 'guest' THEN 0.1 WHEN 'service' THEN 0.2 ELSE 0.3 END AS score
    FROM cand c, term t
    WHERE t.t <> '' AND c.txt IS NOT NULL AND position(t.t in lower(c.txt)) > 0
    ORDER BY c.k, 3
  )
  SELECT jsonb_build_object('q', q, 'results', coalesce((SELECT jsonb_agg(lab_cmdb_node(h.k) || jsonb_build_object('match', h.txt) ORDER BY h.score, h.k)
    FROM (SELECT * FROM hits ORDER BY score, k LIMIT 25) h), '[]'::jsonb));
$$;

-- gap review: dismiss (accepted), resolve (fixed), reopen, or hand to the discovery agent
CREATE OR REPLACE FUNCTION lab_cmdb_gap_action(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; g lab_cmdb_relation_gap; target inet; jid bigint;
BEGIN
  IF coalesce(a->>'gap_id', '') !~ '^[0-9]{1,18}$' THEN RETURN jsonb_build_object('ok', false, 'error', 'gap_id required'); END IF;
  SELECT * INTO g FROM lab_cmdb_relation_gap WHERE gap_id = (a->>'gap_id')::bigint FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'gap not found'); END IF;
  IF op = 'cmdb_discover_gap' THEN
    target := lab_cmdb_target(coalesce(g.evidence->>'target', split_part(g.subject, ':', 2)));
    IF target IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'this gap has no homelab address to inspect'); END IF;
    INSERT INTO lab_cmdb_discovery(entity, target, message, subject, inspect_proxmox)
    VALUES (g.subject, target, lab_left(coalesce(nullif(a->>'message', ''), g.needed), 1500),
            CASE WHEN g.subject LIKE 'service:%' THEN lab_left(regexp_replace(g.subject, '^service:[^:]+:', ''), 240) END,
            g.subject LIKE 'guest:%')
    RETURNING job_id INTO jid;
    INSERT INTO lab_cmdb_history(entity, kind, evidence) VALUES (g.subject, 'discovery',
      jsonb_build_object('note', 'queued for gap ' || g.gap_id, 'job_id', jid));
    RETURN jsonb_build_object('ok', true, 'job_id', jid);
  END IF;
  UPDATE lab_cmdb_relation_gap SET
    status = CASE op WHEN 'cmdb_gap_dismiss' THEN 'dismissed' WHEN 'cmdb_gap_resolve' THEN 'resolved' ELSE 'open' END,
    resolved_at = CASE WHEN op = 'cmdb_gap_reopen' THEN NULL ELSE now() END,
    resolution = CASE WHEN op = 'cmdb_gap_reopen' THEN NULL ELSE lab_left(coalesce(a->>'notes', ''), 600) END
  WHERE gap_id = g.gap_id;
  INSERT INTO lab_cmdb_history(entity, kind, evidence) VALUES (g.subject, 'gap',
    jsonb_build_object('change', replace(op, 'cmdb_gap_', ''), 'gap_id', g.gap_id, 'reason', g.reason, 'note', a->>'notes'));
  RETURN jsonb_build_object('ok', true, 'gap_id', g.gap_id);
END $$;

-- ---------------------------------------------------------------- routing: every CMDB view
-- lab_view (sql/lab_agent.sql, sql/incidents.sql) hands inventory, topology, blast, gaps and cmdb_* here,
-- so re-applying any schema file keeps all CMDB routes.
CREATE OR REPLACE FUNCTION lab_cmdb_view(v text, s text) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
BEGIN
  IF v = 'inventory' THEN RETURN lab_cmdb_snapshot();
  ELSIF v = 'cmdb_operations' THEN RETURN lab_cmdb_operations(s);
  ELSIF v IN ('topology','blast') THEN RETURN lab_topology(s);
  ELSIF v = 'gaps' THEN RETURN lab_cmdb_gap_list() || jsonb_build_object('meta', lab_cmdb_topology_meta());
  ELSIF v = 'cmdb_summary' THEN RETURN lab_cmdb_summary();
  ELSIF v = 'cmdb_cis' THEN RETURN jsonb_build_object('items', lab_cmdb_cis(), 'generated_at', now());
  ELSIF v = 'cmdb_ci' THEN RETURN lab_cmdb_ci(s);
  ELSIF v = 'cmdb_search' THEN RETURN lab_cmdb_search(s);
  ELSIF v = 'cmdb_jobs' THEN RETURN lab_cmdb_jobs(s);
  ELSIF v = 'cmdb_review' THEN RETURN lab_cmdb_review();
  ELSIF v = 'cmdb_refreshes' THEN RETURN lab_cmdb_refreshes();
  ELSIF v = 'cmdb_depends' THEN RETURN lab_cmdb_depends(jsonb_build_object('root', s));
  END IF;
  RETURN jsonb_build_object('error', 'unknown CMDB view ' || coalesce(v, ''));
END $$;

-- Declared topology the collectors cannot see (router edge, retired duplicates, router reachability) is site data:
-- site/sql/, applied after this file by tools/deploy.sh sql.
