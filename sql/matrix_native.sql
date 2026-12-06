-- One durable turn per Matrix event. Persist the reply before sending its idempotent Matrix PUT.
CREATE TABLE IF NOT EXISTS lab_matrix_event (
  event_id text PRIMARY KEY,
  room_id text NOT NULL,
  body text,
  reply text,
  exec_id bigint UNIQUE,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  lease text,
  lease_until timestamptz,
  attempts int NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','failed','canceled'))
);
CREATE INDEX IF NOT EXISTS lab_matrix_event_ready
  ON lab_matrix_event (received_at, event_id) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS lab_matrix_event_private_history
  ON lab_matrix_event (received_at) WHERE status IN ('done','failed','canceled')
    AND (body IS NOT NULL OR reply IS NOT NULL);
ALTER TABLE lab_matrix_event ADD COLUMN IF NOT EXISTS write_count int NOT NULL DEFAULT 0;

-- Matrix chat memory: short notes the agent saves on request, scoped to the room. Soft-deleted, never sent to Qdrant.
CREATE TABLE IF NOT EXISTS lab_matrix_memory (
  id bigserial PRIMARY KEY,
  room_id text NOT NULL,
  note text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  created_exec bigint,
  deleted_at timestamptz,
  deleted_exec bigint,
  tsv tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig, note)) STORED
);
CREATE INDEX IF NOT EXISTS lab_matrix_memory_live ON lab_matrix_memory (room_id, created_at DESC) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS lab_matrix_memory_tsv ON lab_matrix_memory USING gin (tsv) WHERE deleted_at IS NULL;

CREATE OR REPLACE FUNCTION lab_matrix_memory_rows(room text, q tsquery, n int) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'note', note, 'saved', created_at) ORDER BY rank DESC, created_at DESC), '[]')
  FROM (SELECT id, note, created_at, CASE WHEN q IS NULL THEN 0 ELSE ts_rank(tsv, q) END AS rank
        FROM lab_matrix_memory WHERE room_id = room AND deleted_at IS NULL AND (q IS NULL OR tsv @@ q)
        ORDER BY 4 DESC, created_at DESC LIMIT n) m
$$;

-- One write or memory lookup for an active, unstaged Matrix turn (called by lab_matrix_native_action).
CREATE OR REPLACE FUNCTION lab_matrix_write(job lab_matrix_event, a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'op'; txt text := btrim(coalesce(a->>'note', '')); q tsquery; n int; mid bigint;
        page lab_wiki_page; sl text := lower(btrim(coalesce(a->>'page', ''))); rev int; who text := 'matrix-agent';
BEGIN
  IF op = 'memory_search' THEN
    q := (SELECT to_tsquery('simple', string_agg(quote_literal(w) || ':*', ' | '))
          FROM regexp_split_to_table(lower(lab_left(coalesce(a->>'query', ''), 200)), '[^a-z0-9.æøå]+') w WHERE length(w) > 1);
    RETURN jsonb_build_object('ok', true, 'notes', lab_matrix_memory_rows(job.room_id, q, 8));
  ELSIF op = 'memory_save' THEN
    IF length(txt) NOT BETWEEN 3 AND 1000 THEN
      RETURN '{"ok":false,"error":"A memory note is 3 to 1000 characters"}'::jsonb;
    END IF;
    SELECT id INTO mid FROM lab_matrix_memory WHERE room_id = job.room_id AND deleted_at IS NULL AND note = txt;
    IF FOUND THEN RETURN jsonb_build_object('ok', true, 'id', mid, 'unchanged', true); END IF;
    SELECT count(*) INTO n FROM lab_matrix_memory WHERE room_id = job.room_id AND deleted_at IS NULL;
    IF n >= 300 THEN
      RETURN '{"ok":false,"error":"Memory is full (300 notes); delete notes that are no longer true first"}'::jsonb;
    END IF;
    INSERT INTO lab_matrix_memory(room_id, note, created_exec) VALUES (job.room_id, txt, job.exec_id) RETURNING id INTO mid;
    RETURN jsonb_build_object('ok', true, 'id', mid);
  ELSIF op = 'memory_delete' THEN
    IF coalesce(a->>'note_id', '') !~ '^[0-9]{1,18}$' THEN RETURN '{"ok":false,"error":"Give the note id"}'::jsonb; END IF;
    UPDATE lab_matrix_memory SET deleted_at = clock_timestamp(), deleted_exec = job.exec_id
      WHERE id = (a->>'note_id')::bigint AND room_id = job.room_id AND deleted_at IS NULL RETURNING note INTO txt;
    IF NOT FOUND THEN RETURN '{"ok":false,"error":"No such note"}'::jsonb; END IF;
    RETURN jsonb_build_object('ok', true, 'id', (a->>'note_id')::bigint, 'deleted', txt);
  ELSIF op = 'wiki_save' THEN
    IF sl <> '' THEN
      SELECT * INTO page FROM lab_wiki_page WHERE slug = sl FOR UPDATE;
      IF NOT FOUND OR page.deleted_at IS NOT NULL THEN RETURN '{"ok":false,"error":"No such page; leave page empty to create one"}'::jsonb; END IF;
      IF page.agent_locked THEN RETURN '{"ok":false,"error":"This page is locked from agent edits"}'::jsonb; END IF;
      IF coalesce(a->>'base_rev', '') !~ '^[0-9]{1,9}$' THEN
        RETURN '{"ok":false,"error":"Read the page first and pass its rev as base_rev"}'::jsonb;
      END IF;
      rev := (a->>'base_rev')::int;
    ELSIF EXISTS (SELECT FROM lab_wiki_page WHERE slug=lab_wiki_slug(a->>'title')) THEN
      RETURN '{"ok":false,"error":"Page already exists; read it and pass its slug and revision"}'::jsonb;
    END IF;
    RETURN lab_wiki_save(sl, a->>'title', a->>'body', NULL, rev, who,
                         lab_left('[Matrix chat] ' || coalesce(nullif(btrim(a->>'note'), ''), 'edit requested in chat'), 300));
  ELSIF op = 'howto_note' THEN   -- the hub writes the runbook file; this only binds the write to an active turn
    RETURN '{"ok":true}'::jsonb;
  END IF;
  RETURN '{"ok":false,"error":"Unknown Matrix write"}'::jsonb;
END $$;

CREATE OR REPLACE FUNCTION lab_matrix_runtime() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN (SELECT value FROM lab_settings WHERE key='matrix.runtime')='native' THEN 'native' ELSE 'n8n' END
$$;

CREATE OR REPLACE FUNCTION lab_matrix_agent_meta(metadata jsonb) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN lab_matrix_runtime() = 'native' THEN
    (metadata - ARRAY['error','error_workflow','calls','webhooks','schedules'])
      || jsonb_build_object('active', true, 'runtime', 'native', 'running',
        (SELECT coalesce(jsonb_agg(jsonb_build_object('id',exec_id::text,'started',started_at)
          ORDER BY started_at),'[]') FROM lab_activity
         WHERE slug='matrix' AND runtime='native' AND status='running'))
    ELSE metadata END
$$;

CREATE OR REPLACE FUNCTION lab_matrix_native_action(act text, run_id bigint, a jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE job lab_matrix_event; t timestamptz := clock_timestamp();
        event jsonb := a->'event'; lease_key text := a->>'lease'; added int; history jsonb;
        terminal text; reason text; proposal_id int; proposal_status text; saved_reply text; result jsonb;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('lab-native-matrix'));
  IF act IN ('native_matrix_ingest','native_matrix_claim') AND lab_matrix_runtime() = 'n8n' THEN
    RETURN '{"runtime":"n8n","claimed":false}'::jsonb;
  END IF;
  IF act = 'native_matrix_ingest' THEN
    IF a->'ready' IS DISTINCT FROM 'true'::jsonb THEN
      RETURN '{"runtime":"native","ok":false,"error":"Matrix worker unavailable"}'::jsonb;
    END IF;
    IF event IS NULL OR event = 'null'::jsonb THEN
      RETURN '{"runtime":"native","ok":true,"queued":false}'::jsonb;
    END IF;
    IF coalesce(event->>'event_id','') !~ '^\$.{1,254}$'
       OR coalesce(event->>'room_id','') !~ '^!.{1,254}$'
       OR length(btrim(coalesce(event->>'query',''))) NOT BETWEEN 1 AND 16000
       OR octet_length(event->>'query') > 64000 THEN
      RETURN '{"runtime":"native","ok":false,"invalid":true}'::jsonb;
    END IF;
    INSERT INTO lab_matrix_event(event_id,room_id,body)
      VALUES (event->>'event_id', event->>'room_id', event->>'query') ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS added = ROW_COUNT;
    RETURN jsonb_build_object('runtime','native','ok',true,'queued',added=1);
  ELSIF act = 'native_matrix_claim' THEN
    IF coalesce(lease_key,'') !~ '^[0-9a-f]{32}$' THEN
      RETURN '{"ok":false,"claimed":false}'::jsonb;
    END IF;
    -- Retain event IDs for deduplication but expire old conversation content.
    UPDATE lab_matrix_event SET body=NULL, reply=NULL WHERE status IN ('done','failed','canceled')
      AND received_at < t - interval '24 hours' AND (body IS NOT NULL OR reply IS NOT NULL);
    SELECT * INTO job FROM lab_matrix_event WHERE status IN ('queued','running') ORDER BY received_at,event_id LIMIT 1;
    IF NOT FOUND OR job.available_at > t OR job.lease_until > t THEN
      RETURN '{"runtime":"native","ok":true,"claimed":false}'::jsonb;
    END IF;
    IF job.attempts >= 3 THEN
      SELECT id INTO proposal_id FROM kuma_command WHERE exec_id=job.exec_id AND class='repair_native'
        AND status IN ('pending','approved');
      IF FOUND THEN PERFORM kuma_repair_native_action(jsonb_build_object('action','native_repair_cancel','id',proposal_id)); END IF;
      UPDATE lab_matrix_event SET status='failed', lease=NULL, lease_until=NULL, body=NULL, reply=NULL WHERE event_id=job.event_id;
      UPDATE lab_activity SET status='error', stopped_at=t, error='Matrix delivery attempts exhausted'
        WHERE slug='matrix' AND exec_id=job.exec_id AND status='running';
      RETURN '{"runtime":"native","ok":true,"claimed":false}'::jsonb;
    END IF;
    IF job.exec_id IS NULL THEN
      job.exec_id := nextval('lab_native_run_seq');
      INSERT INTO lab_activity(slug,exec_id,started_at,status,runtime,trigger,path,native_graph)
        VALUES ('matrix',job.exec_id,t,'running','native','Matrix chat','[]',lab_native_graph('matrix'));
    END IF;
    UPDATE lab_matrix_event SET exec_id=job.exec_id,status='running',lease=lease_key,
      lease_until=t+interval '8 minutes',attempts=attempts+1 WHERE event_id=job.event_id;
    SELECT coalesce(jsonb_agg(jsonb_build_object('query',body,'reply',reply) ORDER BY received_at,event_id),'[]') INTO history
      FROM (SELECT body,reply,received_at,event_id FROM lab_matrix_event
          WHERE room_id=job.room_id AND status='done' AND body IS NOT NULL AND reply IS NOT NULL
          ORDER BY received_at DESC,event_id DESC LIMIT 5) recent;
    RETURN jsonb_build_object('runtime','native','ok',true,'claimed',true,'id',job.exec_id::text,
      'room_id',job.room_id,'query',job.body,'reply',job.reply,'history',history,
      'memories',lab_matrix_memory_rows(job.room_id,NULL,12));
  END IF;
  SELECT * INTO job FROM lab_matrix_event WHERE exec_id=run_id AND status='running';
  IF NOT FOUND OR (act <> 'native_cancel' AND (coalesce(lease_key,'') !~ '^[0-9a-f]{32}$'
      OR job.lease IS DISTINCT FROM lease_key OR job.lease_until IS NULL OR job.lease_until <= t)) THEN
    RETURN '{"ok":false,"error":"Matrix run is no longer active"}'::jsonb;
  END IF;
  SELECT id,status INTO proposal_id,proposal_status FROM kuma_command WHERE exec_id=run_id AND class='repair_native';
  IF act = 'native_matrix_write' THEN
    IF job.reply IS NOT NULL OR lab_matrix_runtime() <> 'native' THEN
      RETURN '{"ok":false,"error":"Matrix run is no longer accepting changes"}'::jsonb;
    END IF;
    IF a->>'op' = 'memory_search' THEN
      RETURN lab_matrix_write(job, a);
    END IF;
    IF job.write_count >= 3 THEN
      RETURN '{"ok":false,"error":"This turn has used its three writes"}'::jsonb;
    END IF;
    result := lab_matrix_write(job, a);
    IF result->>'ok' = 'true' AND result->>'unchanged' IS DISTINCT FROM 'true' THEN
      UPDATE lab_matrix_event SET write_count=write_count+1 WHERE event_id=job.event_id;
    END IF;
    RETURN result;
  ELSIF act = 'native_matrix_propose' THEN
    IF job.reply IS NOT NULL OR lab_matrix_runtime() <> 'native' THEN
      RETURN '{"ok":false,"error":"Matrix run is no longer accepting proposals"}'::jsonb;
    END IF;
    IF proposal_id IS NOT NULL THEN
      RETURN jsonb_build_object('ok',proposal_status='pending','id',proposal_id,'status',proposal_status);
    END IF;
    RETURN kuma_repair_native_action(a || jsonb_build_object('action','native_repair_submit','exec',run_id));
  ELSIF act = 'native_matrix_stage' THEN
    IF job.reply IS NOT NULL OR length(btrim(coalesce(a->>'reply',''))) NOT BETWEEN 1 AND 16000
       OR octet_length(a->>'reply') > 64000 THEN
      RETURN '{"ok":false,"error":"Matrix reply already staged or invalid"}'::jsonb;
    END IF;
    saved_reply := a->>'reply';
    IF proposal_id IS NOT NULL AND proposal_status = 'pending' THEN
      saved_reply := lab_left(saved_reply,15000) || E'\n\n' || 'Repair request #' || proposal_id || ' is pending in Syndex Approvals.';
    END IF;
    UPDATE lab_matrix_event SET reply=saved_reply WHERE event_id=job.event_id;
    UPDATE lab_activity SET agent_ran=true, path=path || coalesce(a->'steps', '[]'::jsonb)
      || '[{"n":"Stage reply","type":"postgres","s":"success"}]'::jsonb
      WHERE slug='matrix' AND exec_id=run_id;
    RETURN jsonb_build_object('ok',true,'reply',saved_reply);
  ELSIF act = 'native_matrix_retry' AND job.attempts < 3 THEN
    UPDATE lab_matrix_event SET lease=NULL,lease_until=NULL,available_at=t+interval '30 seconds'
      WHERE event_id=job.event_id;
    RETURN '{"ok":true,"status":"retry"}'::jsonb;
  ELSIF act = 'native_matrix_finish' AND job.reply IS NOT NULL THEN
    terminal := 'success';
  ELSIF act = 'native_matrix_fail' OR act = 'native_matrix_retry' THEN
    terminal := 'error';
    reason := 'Matrix reply could not be completed';
  ELSIF act = 'native_cancel' AND job.reply IS NULL THEN
    terminal := 'canceled';
  ELSE
    RETURN '{"ok":false,"error":"Matrix delivery has started or action is invalid"}'::jsonb;
  END IF;
  IF terminal <> 'success' AND proposal_status IN ('pending','approved') THEN
    PERFORM kuma_repair_native_action(jsonb_build_object('action','native_repair_cancel','id',proposal_id));
  END IF;
  UPDATE lab_matrix_event SET status=CASE terminal WHEN 'success' THEN 'done' WHEN 'error' THEN 'failed' ELSE 'canceled' END,
    lease=NULL,lease_until=NULL,body=CASE WHEN terminal='success' THEN body END,reply=CASE WHEN terminal='success' THEN reply END
    WHERE event_id=job.event_id;
  UPDATE lab_activity SET status=terminal,stopped_at=t,error=reason,
    output=CASE WHEN terminal='success' THEN 'Matrix reply delivered' END,
    path=path || jsonb_build_array(jsonb_build_object('n','Deliver reply','type','httpRequest','s',terminal))
    WHERE slug='matrix' AND exec_id=run_id;
  RETURN jsonb_build_object('ok',true,'status',terminal);
END $$;
