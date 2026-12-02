BEGIN;
DO $$
DECLARE
  host text := 'server:192.0.2.10';
  service text := 'service:192.0.2.10:example';
  route text := 'group:route:192.0.2.11:example';
  shared text := 'group:route:192.0.2.11:shared';
  result jsonb;
BEGIN
  INSERT INTO lab_cmdb_relation(child,parent,kind,source,requirement) VALUES
    (service,host,'runs_on','test','required'),
    (route,service,'exposed_by','test','required'),
    (shared,host,'exposed_by','test','optional');
  INSERT INTO lab_health_check(id,entity,name,kind,spec,hash,enabled) VALUES
    (host||'#web',host,'web','http','{}','test',true),
    (service||'#unit',service,'unit','systemd','{}','test',true),
    (service||'#off',service,'off','systemd','{}','test',false),
    (route||'#route',route,'route','http','{}','test',true),
    (shared||'#route',shared,'route','http','{}','test',true);
  INSERT INTO lab_health_incident(entity,check_id,check_name,kind,first_detail,last_detail)
    VALUES (route,route||'#route','route','http','down','down');
  INSERT INTO lab_health_state(check_id,status) VALUES (route||'#route','down');

  PERFORM lab_health_action(jsonb_build_object('action','health_suspend','entity',service));
  result := lab_health_action(jsonb_build_object('action','health_suspend','entity',host));
  IF result->>'checks' IS DISTINCT FROM '3'
      OR (SELECT count(*) FROM lab_health_suspended) <> 3
      OR jsonb_array_length(lab_health_view('health_due','all')->'checks') <> 1
      OR NOT EXISTS (SELECT 1 FROM lab_health_incident WHERE entity=route AND resolution='monitoring suspended')
  THEN RAISE EXCEPTION 'Suspend did not cover just the host and owned checks'; END IF;

  result := lab_health_action(jsonb_build_object('action','health_results','internal',true,'results',
    jsonb_build_array(jsonb_build_object('id',route||'#route','hash','test','status','up'))));
  IF result->>'stale' IS DISTINCT FROM '1'
  THEN RAISE EXCEPTION 'Accepted a result for a suspended check'; END IF;

  PERFORM lab_health_action(jsonb_build_object('action','health_resume','entity',host));
  IF EXISTS (SELECT 1 FROM lab_health_suspended WHERE entity=host)
     OR NOT EXISTS (SELECT 1 FROM lab_health_suspended WHERE entity=route)
     OR EXISTS (SELECT 1 FROM lab_health_check WHERE id=service||'#off' AND enabled)
  THEN RAISE EXCEPTION 'Resume changed an independent hold or disabled check'; END IF;
  PERFORM lab_health_action(jsonb_build_object('action','health_resume','entity',service));

  result := lab_health_action(jsonb_build_object('action','health_archive_item','entity',route));
  IF result->>'error' IS NULL THEN RAISE EXCEPTION 'Missing removal confirmation accepted'; END IF;
  PERFORM lab_health_action(jsonb_build_object('action','health_archive_item','entity',route,'confirm_entity',route));
  IF EXISTS (SELECT 1 FROM lab_cmdb_keys() k WHERE k=route)
     OR NOT (lab_health_view('health_removed_items','') ? route)
     OR NOT EXISTS (SELECT 1 FROM lab_health_suspended WHERE entity=route)
     OR NOT EXISTS (SELECT 1 FROM lab_health_check WHERE entity=route)
  THEN RAISE EXCEPTION 'Removal did not retain the check or hide the item'; END IF;
  PERFORM lab_scout_restore(jsonb_build_object('entity',route,'by','test'));
  IF EXISTS (SELECT 1 FROM lab_health_suspended WHERE entity=route)
     OR NOT EXISTS (SELECT 1 FROM lab_cmdb_keys() k WHERE k=route)
  THEN RAISE EXCEPTION 'Removed item was not restored'; END IF;
END $$;
ROLLBACK;
