CREATE TABLE IF NOT EXISTS lab_cmdb_entity (
  entity text PRIMARY KEY,
  details jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- soft removal (Scout): retired items drop out of lab_cmdb_keys(); nothing is deleted, Restore brings them back
CREATE TABLE IF NOT EXISTS lab_cmdb_retired (
  entity text PRIMARY KEY, retired_at timestamptz NOT NULL DEFAULT now(), by text NOT NULL, reason text);
ALTER TABLE lab_cmdb_retired ADD COLUMN IF NOT EXISTS removed_manually boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS lab_cmdb_discovery (
  job_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  entity text NOT NULL,
  target inet NOT NULL,
  message text NOT NULL,
  status text NOT NULL DEFAULT 'queued',
  created_at timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  lease text,
  result jsonb
);

ALTER TABLE lab_cmdb_discovery ADD COLUMN IF NOT EXISTS subject text;
ALTER TABLE lab_cmdb_discovery ADD COLUMN IF NOT EXISTS inspect_proxmox boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS lab_cmdb_history (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  entity text NOT NULL,
  kind text NOT NULL,
  evidence jsonb NOT NULL,
  at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS lab_cmdb_history_entity ON lab_cmdb_history(entity, at DESC);
-- who made a change: ui | worker | refresh | health | agent:<name>. Filled from the transaction-local
-- setting lab.actor, which lab_cmdb_operation sets from the request's `actor`.
ALTER TABLE lab_cmdb_history ADD COLUMN IF NOT EXISTS actor text;
CREATE INDEX IF NOT EXISTS lab_cmdb_history_at ON lab_cmdb_history(at DESC);
CREATE OR REPLACE FUNCTION lab_cmdb_actor_fill() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.actor := coalesce(NEW.actor, nullif(current_setting('lab.actor', true), ''));
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS lab_cmdb_history_actor ON lab_cmdb_history;
CREATE TRIGGER lab_cmdb_history_actor BEFORE INSERT ON lab_cmdb_history FOR EACH ROW EXECUTE FUNCTION lab_cmdb_actor_fill();

CREATE TABLE IF NOT EXISTS lab_cmdb_health (
  entity text PRIMARY KEY,
  status text NOT NULL,
  detail text NOT NULL,
  checked_at timestamptz NOT NULL DEFAULT now()
);
-- health checks you chose to ignore (a service you only start now and then): checks still run, but the
-- status is recorded as 'ignored' (real result in the detail), so it is never counted or listed as down
CREATE TABLE IF NOT EXISTS lab_cmdb_health_ignore (
  entity     text PRIMARY KEY,
  until      timestamptz,              -- NULL = until you stop ignoring it
  reason     text,
  by         text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION lab_cmdb_target(address text) RETURNS inet LANGUAGE plpgsql STABLE AS $$
DECLARE ip inet;
BEGIN
  IF address IS NULL OR NOT lab_site_addr_ok(address) THEN RETURN NULL; END IF;
  BEGIN ip := address::inet; EXCEPTION WHEN invalid_text_representation THEN RETURN NULL; END;
  IF split_part(address, '.', 4)::int BETWEEN 1 AND 254 THEN RETURN ip; END IF;
  RETURN NULL;
END $$;

-- TCP health checks: a site address or a public (globally routable) IPv4 address such as an external server.
-- Discovery and SSH stay on lab_cmdb_target. Mirrors health_target() in tools/cmdb_worker.py (ipaddress.is_global).
CREATE OR REPLACE FUNCTION lab_health_target(address text) RETURNS inet LANGUAGE plpgsql STABLE AS $$
DECLARE ip inet;
BEGIN
  ip := lab_cmdb_target(address);
  IF ip IS NOT NULL THEN RETURN ip; END IF;
  IF address IS NULL OR address !~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$' THEN RETURN NULL; END IF;
  BEGIN ip := address::inet; EXCEPTION WHEN invalid_text_representation THEN RETURN NULL; END;
  IF ip <<= ANY (ARRAY['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12',
      '192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24',
      '203.0.113.0/24','224.0.0.0/4','240.0.0.0/4']::inet[]) THEN RETURN NULL; END IF;
  RETURN ip;
END $$;

CREATE OR REPLACE FUNCTION lab_cmdb_operation(a jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE op text := a->>'action'; k text := a->>'entity'; d jsonb := a->'details'; j lab_cmdb_discovery;
        target inet; port int; prev text; new_status text; observations jsonb; cur jsonb; ign lab_cmdb_health_ignore;
BEGIN
  PERFORM set_config('lab.actor', lab_left(coalesce(nullif(a->>'actor', ''),
    CASE WHEN op IN ('cmdb_claim','cmdb_finish') THEN 'worker' WHEN op = 'cmdb_health_result' THEN 'health' END, ''), 60), true);
  -- topology, review and gap actions live in sql/cmdb_topology.sql (plpgsql: resolved at call time)
  IF op = 'cmdb_rel_import' THEN RETURN lab_cmdb_rel_import(a);
  ELSIF op = 'cmdb_refresh_start' THEN RETURN lab_cmdb_refresh_start(a);
  ELSIF op = 'cmdb_refresh_note' THEN RETURN lab_cmdb_refresh_note(a);
  ELSIF op = 'cmdb_refresh_finish' THEN RETURN lab_cmdb_refresh_finish(a);
  ELSIF left(op, 8) = 'cmdb_rel' THEN RETURN lab_cmdb_rel(a);
  ELSIF op IN ('cmdb_gap_dismiss','cmdb_gap_resolve','cmdb_gap_reopen','cmdb_discover_gap') THEN RETURN lab_cmdb_gap_action(a);
  END IF;
  IF op = 'cmdb_claim' THEN
    WITH candidate AS (
      SELECT job_id FROM lab_cmdb_discovery WHERE status = 'queued' OR (status = 'running' AND lease_until < now())
      ORDER BY job_id LIMIT 1 FOR UPDATE SKIP LOCKED
    )
    UPDATE lab_cmdb_discovery q SET status = 'running', lease = gen_random_uuid()::text,
           lease_until = now() + interval '10 minutes'
    FROM candidate c WHERE q.job_id = c.job_id RETURNING q.* INTO j;
    RETURN jsonb_build_object('job', CASE WHEN j.job_id IS NOT NULL THEN to_jsonb(j) || jsonb_build_object('target', host(j.target)) END);
  ELSIF op = 'cmdb_finish' THEN
    IF a->>'job_id' !~ '^[0-9]{1,18}$' THEN RETURN jsonb_build_object('error','Invalid job'); END IF;
    SELECT * INTO j FROM lab_cmdb_discovery WHERE job_id = (a->>'job_id')::bigint
      AND status = 'running' AND lease = a->>'lease' AND lease_until > now() FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('error','Discovery lease expired'); END IF;
    observations := a->'services';
    IF jsonb_typeof(observations) IS DISTINCT FROM 'array' OR jsonb_array_length(observations) > 25 THEN
      RETURN jsonb_build_object('error','Invalid discovery batch');
    END IF;
    INSERT INTO lab_cmdb_observed_service (host, service, kind, state, metadata)
    SELECT host(j.target), CASE WHEN r.kind='systemd' THEN regexp_replace(lower(r.name),'[.]service$','') ELSE lower(r.name) END,
      r.kind, r.state, jsonb_strip_nulls(jsonb_build_object('compose_project',lab_left(r.project,160),
      'compose_service',lab_left(r.compose_service,160),'ports',lab_left(r.ports,300),
      -- docker ps Status ("Exited (0) 3 days ago", "Up 2 hours (unhealthy)"): containers feed tells one-shots from crashes
      'status_text',lab_left(r.status_text,120),'image',lab_left(r.image,200)))
    FROM jsonb_to_recordset(observations) AS r(name text, kind text, state text, project text, compose_service text, ports text,
      status_text text, image text)
    WHERE r.name ~ '^[a-zA-Z0-9_.:@-]{1,240}$' AND r.kind IN ('docker','systemd') AND r.state ~ '^[a-z-]{1,30}$'
    ON CONFLICT (host, service, kind) DO UPDATE SET state = EXCLUDED.state, metadata=EXCLUDED.metadata, observed_at = now();
    IF j.inspect_proxmox AND jsonb_typeof(a->'guests') = 'array' THEN
      IF jsonb_array_length(a->'guests') > 25 THEN RETURN jsonb_build_object('error','Invalid Proxmox batch'); END IF;
      INSERT INTO lab_cmdb_guest(host,node,vmid,kind,name,status)
      SELECT host(j.target), lab_left(g.node,80), g.vmid, g.kind, lab_left(g.name,160), lab_left(g.status,30)
      FROM jsonb_to_recordset(a->'guests') AS g(node text, vmid int, kind text, name text, status text)
      WHERE g.node ~ '^[a-zA-Z0-9_.-]+$' AND g.vmid BETWEEN 100 AND 999999999
        AND g.kind IN ('lxc','qemu') AND g.name IS NOT NULL AND g.status IS NOT NULL
      ON CONFLICT(host,vmid) DO UPDATE SET node=EXCLUDED.node, kind=EXCLUDED.kind,
        name=EXCLUDED.name, status=EXCLUDED.status, observed_at=now();
    END IF;
    IF coalesce(a->>'verified_port','') ~ '^[0-9]{1,5}$' THEN
      port := (a->>'verified_port')::int;
      IF port BETWEEN 1 AND 65535 AND j.subject ~ '^[a-zA-Z0-9_.-]{1,240}$' AND EXISTS (
         SELECT FROM jsonb_to_recordset(observations) AS r(name text, kind text, state text)
         WHERE lower(r.name)=lower(j.subject) AND r.kind='docker' AND r.state='running'
      ) THEN
        INSERT INTO lab_cmdb_entity(entity,details)
        VALUES('service:' || host(j.target) || ':' || lower(j.subject),
               jsonb_build_object('target',host(j.target),'port',port))
        ON CONFLICT(entity) DO NOTHING;
      END IF;
    END IF;
    INSERT INTO lab_cmdb_history(entity, kind, evidence)
    VALUES(j.entity, 'discovery', jsonb_build_object('target', host(j.target), 'message', j.message,
      'services', observations, 'guests', coalesce(a->'guests','[]'::jsonb), 'note', lab_left(a->>'note',1000)));
    IF a->>'more' = 'true' THEN RETURN jsonb_build_object('ok',true); END IF;
    -- last batch of a good run: what this host no longer reports (for the kinds it could read) is gone.
    -- Rows observed after the claim (lease_until - 10 min) were refreshed by this job and stay.
    IF coalesce(a->>'failed','false') <> 'true' AND jsonb_typeof(a->'checked') = 'array' THEN
      DELETE FROM lab_cmdb_observed_service s
      WHERE s.host = host(j.target) AND s.observed_at < j.lease_until - interval '10 minutes'
        AND s.kind IN (SELECT x FROM jsonb_array_elements_text(a->'checked') x WHERE x IN ('docker','systemd'));
    END IF;
    UPDATE lab_cmdb_discovery SET status = CASE WHEN a->>'failed' = 'true' THEN 'failed' ELSE 'done' END,
      lease = NULL, result = jsonb_build_object('note',lab_left(a->>'note',1000), 'count',jsonb_array_length(observations))
      WHERE job_id = j.job_id;
    RETURN jsonb_build_object('ok',true);
  END IF;

  -- ignore / watch again works on any CI with a health check (routes and backups are group:... keys)
  IF k IS NULL OR length(k) > 480 OR (k !~ '^(server|service|guest):[^[:cntrl:]]+$'
     AND NOT (op IN ('cmdb_health_ignore', 'cmdb_health_unignore') AND k ~ '^[a-z]+:[^[:cntrl:]]+$')) THEN
    RETURN jsonb_build_object('error','Invalid inventory item');
  END IF;
  IF op = 'cmdb_edit' THEN
    IF jsonb_typeof(d) IS DISTINCT FROM 'object' THEN RETURN jsonb_build_object('error','Invalid details'); END IF;
    -- merge: keys left out keep their value, keys sent as "" or null are cleared
    SELECT details INTO cur FROM lab_cmdb_entity WHERE entity = k;
    d := coalesce(cur, '{}'::jsonb) || (SELECT coalesce(jsonb_object_agg(key, value), '{}'::jsonb) FROM jsonb_each(d)
                                         WHERE key IN ('name','description','troubleshooting','target','port'));
    IF coalesce(d->>'port','') <> '' THEN
      target := lab_health_target(d->>'target');
      IF target IS NULL OR coalesce(d->>'port','') !~ '^[0-9]{1,5}$' THEN
        RETURN jsonb_build_object('error','Enter a homelab or public IPv4 address and a valid TCP port');
      END IF;
      port := (d->>'port')::int;
      IF port NOT BETWEEN 1 AND 65535 THEN RETURN jsonb_build_object('error','TCP port must be 1–65535'); END IF;
    END IF;
    d := jsonb_strip_nulls(jsonb_build_object('name', nullif(lab_left(d->>'name',120),''), 'description',nullif(lab_left(d->>'description',1500),''),
          'troubleshooting',nullif(lab_left(d->>'troubleshooting',1500),''), 'target',host(target),'port',port));
    INSERT INTO lab_cmdb_entity(entity,details) VALUES(k,d) ON CONFLICT (entity)
      DO UPDATE SET details=EXCLUDED.details, updated_at=now();
    IF (cur->>'target') IS DISTINCT FROM (d->>'target') OR (cur->>'port') IS DISTINCT FROM (d->>'port') THEN
      DELETE FROM lab_cmdb_health WHERE entity=k;
    END IF;
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'edit',d);
  ELSIF op = 'cmdb_discover' THEN
    target := lab_cmdb_target(a->>'target');
    IF target IS NULL THEN RETURN jsonb_build_object('error','Enter a host address in the homelab networks'); END IF;
    INSERT INTO lab_cmdb_discovery(entity,target,message,subject,inspect_proxmox)
      VALUES(k,target,lab_left(coalesce(a->>'message',''),1500),lab_left(a->>'subject',240),coalesce(a->>'inspect_proxmox'='true',false))
      RETURNING * INTO j;
    RETURN jsonb_build_object('ok',true,'job_id',j.job_id);
  ELSIF op = 'cmdb_health_result' THEN
    PERFORM pg_advisory_xact_lock(hashtext('lab-fix-queue'));
    IF EXISTS (SELECT 1 FROM lab_health_suspended p WHERE p.entity=k) THEN
      RETURN jsonb_build_object('ok', true, 'skipped', 'monitoring suspended');
    END IF;
    IF EXISTS (SELECT FROM lab_health_check WHERE entity=k AND enabled) THEN   -- typed checks own this CI (sql/health.sql)
      RETURN jsonb_build_object('ok',true,'skipped','typed checks');
    END IF;
    new_status := a->>'status';
    IF new_status IS NULL OR new_status NOT IN ('up','down','asleep') THEN RETURN jsonb_build_object('error','Invalid status'); END IF;  -- asleep: stopped on purpose by Sablier (cmdb_worker.py)
    PERFORM 1 FROM lab_cmdb_entity WHERE entity=k AND (details->>'port') = a->>'port'
      AND (details->>'target') = a->>'target' FOR UPDATE;
    IF NOT FOUND THEN RETURN jsonb_build_object('error','Health check configuration changed'); END IF;
    SELECT status INTO prev FROM lab_cmdb_health WHERE entity=k;
    SELECT * INTO ign FROM lab_cmdb_health_ignore WHERE entity=k AND (until IS NULL OR until > now());
    IF FOUND THEN
      a := a || jsonb_build_object('detail', 'Last check: ' || new_status || ' (' || coalesce(a->>'detail','') || ')');
      new_status := 'ignored';
    END IF;
    INSERT INTO lab_cmdb_health VALUES(k,new_status,lab_left(coalesce(a->>'detail',''),240),now())
      ON CONFLICT(entity) DO UPDATE SET status=EXCLUDED.status, detail=EXCLUDED.detail, checked_at=EXCLUDED.checked_at;
    IF prev IS DISTINCT FROM new_status THEN
      INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'health',jsonb_build_object('status',new_status));
    END IF;
  ELSIF op = 'cmdb_health_ignore' THEN
    IF NOT EXISTS (SELECT FROM lab_cmdb_entity WHERE entity=k AND details->>'port' IS NOT NULL)
       AND NOT EXISTS (SELECT FROM lab_health_check WHERE entity=k) THEN
      RETURN jsonb_build_object('error','This item has no health check');
    END IF;
    -- An ignore needs a reason and ends by itself (blank = 30 days), so none is forgotten; 0 = until watched again, on purpose.
    IF coalesce(a->>'days','') !~ '^(|[0-9]{1,4})$' THEN RETURN jsonb_build_object('error','Days is a whole number: 0 for no end, empty for 30'); END IF;
    IF btrim(coalesce(a->>'reason','')) = '' THEN RETURN jsonb_build_object('error','Say why it is ignored'); END IF;
    INSERT INTO lab_cmdb_health_ignore(entity,until,reason,by)
      VALUES(k, CASE WHEN a->>'days' = '0' THEN NULL ELSE now() + make_interval(days => coalesce(nullif(a->>'days',''),'30')::int) END,
             nullif(lab_left(a->>'reason',300),''), nullif(lab_left(a->>'by',60),''))
      ON CONFLICT(entity) DO UPDATE SET until=EXCLUDED.until, reason=EXCLUDED.reason, by=EXCLUDED.by, created_at=now();
    UPDATE lab_cmdb_health SET status='ignored', detail=lab_left('Last check: ' || status || ' (' || detail || ')',240)
      WHERE entity=k AND status <> 'ignored';
    -- its open health incidents leave the Inbox and the dispatch queue for as long as the ignore lasts
    UPDATE lab_health_incident SET snoozed_until = coalesce((SELECT until FROM lab_cmdb_health_ignore WHERE entity=k), 'infinity'),
      updated_at = now(), ack_note = coalesce(ack_note, 'health ignored: ' || coalesce(nullif(lab_left(a->>'reason',200),''), 'no reason given'))
      WHERE entity=k AND resolved_at IS NULL;
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'health',jsonb_build_object('status','ignored','reason',a->>'reason'));
  ELSIF op = 'cmdb_park' THEN
    INSERT INTO lab_cmdb_parked(entity, by, reason) VALUES(k, nullif(lab_left(a->>'by',60),''), nullif(lab_left(a->>'reason',300),''))
      ON CONFLICT(entity) DO UPDATE SET by=EXCLUDED.by, reason=EXCLUDED.reason, parked_at=now();
    UPDATE lab_health_incident SET snoozed_until = 'infinity', updated_at = now(),
      ack_note = coalesce(ack_note, 'parked: ' || coalesce(nullif(lab_left(a->>'reason',200),''), 'switched off on purpose'))
      WHERE resolved_at IS NULL AND (snoozed_until IS NULL OR snoozed_until < 'infinity') AND lab_cmdb_is_parked(entity);
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'lifecycle',jsonb_build_object('state','parked','by',a->>'by','reason',a->>'reason'));
  ELSIF op = 'cmdb_unpark' THEN
    DELETE FROM lab_cmdb_parked WHERE entity=k;
    IF NOT FOUND THEN RETURN jsonb_build_object('error','Not parked'); END IF;
    UPDATE lab_health_incident SET snoozed_until = NULL, updated_at = now()
      WHERE resolved_at IS NULL AND snoozed_until = 'infinity' AND ack_note LIKE 'parked:%' AND NOT lab_cmdb_is_parked(entity);
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'lifecycle',jsonb_build_object('state','active','by',a->>'by'));
  ELSIF op = 'cmdb_health_unignore' THEN
    DELETE FROM lab_cmdb_health_ignore WHERE entity=k;
    DELETE FROM lab_cmdb_health WHERE entity=k AND status='ignored';
    UPDATE lab_health_incident SET snoozed_until = NULL, updated_at = now()
      WHERE entity=k AND resolved_at IS NULL AND snoozed_until IS NOT NULL AND ack_note LIKE 'health ignored:%';  -- the next pass (2 min) records the real state
    INSERT INTO lab_cmdb_history(entity,kind,evidence) VALUES(k,'health',jsonb_build_object('status','watched again'));
  ELSE
    RETURN jsonb_build_object('error','Unknown inventory action');
  END IF;
  RETURN jsonb_build_object('ok',true);
END $$;

CREATE OR REPLACE FUNCTION lab_cmdb_operations(k text) RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'entities', coalesce((SELECT jsonb_object_agg(entity,details) FROM lab_cmdb_entity), '{}'),
    'health', coalesce((SELECT jsonb_object_agg(entity,to_jsonb(h)) FROM lab_cmdb_health h), '{}'),
    'jobs', coalesce((SELECT jsonb_agg(to_jsonb(j) - 'lease' ORDER BY job_id DESC) FROM (
      SELECT * FROM lab_cmdb_discovery WHERE entity=k ORDER BY job_id DESC LIMIT 10
    ) j), '[]'),
    'history', coalesce((SELECT jsonb_agg(to_jsonb(h) ORDER BY id DESC) FROM (
      SELECT * FROM lab_cmdb_history WHERE entity=k ORDER BY id DESC LIMIT 15
    ) h), '[]')
  );
$$;
