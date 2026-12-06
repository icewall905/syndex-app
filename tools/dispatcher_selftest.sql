BEGIN;

DO $$
DECLARE
  ci text := 'service:192.0.2.21:dispatch-test';
  host text := 'server:192.0.2.21';
  check_id text := ci || '#unit';
  iid bigint;
  did int;
  evidence jsonb;
  decision jsonb := '{"summary":"Test plan ready","fix_status":"needs_fix"}';
  decision_at_before timestamptz;
  gate jsonb;
  cmd text := E'[ "$(systemctl show --property=ActiveState --value test-demo.service)" = failed ] || { echo PLAN_STALE; exit 1; }\nsudo -n systemctl start test-demo.service || exit 1\nsleep 5; systemctl is-active --quiet test-demo.service && echo PLAN_OK || { systemctl status --no-pager -n 20 test-demo.service; exit 1; }';
BEGIN
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash)
  VALUES (check_id, ci, 'unit', 'systemd', '{"host":"192.0.2.21","unit":"test-demo.service"}', 'test');
  INSERT INTO lab_health_state (check_id, status, detail, observed_at)
  VALUES (check_id, 'down', 'test-demo.service failed (failed, result exit-code)', now());
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
  VALUES (ci, check_id, 'unit', 'systemd', 'first detail', 'last detail') RETURNING id INTO iid;
  INSERT INTO lab_cmdb_relation (child, parent, kind, source) VALUES (ci, host, 'runs_on', 'test');
  INSERT INTO lab_cmdb_health (entity, status, detail) VALUES (host, 'up', 'test');
  INSERT INTO lab_wiki_page (slug, title, body) VALUES ('dispatcher-test', 'Test runbook', 'Runbook excerpt');
  INSERT INTO lab_wiki_link (from_slug, target) VALUES ('dispatcher-test', 'ci:' || ci) ON CONFLICT DO NOTHING;
  INSERT INTO lab_dispatch (source_slug, ref, status) VALUES ('health', iid::text, 'running') RETURNING id INTO did;

  evidence := lab_dispatch_start(did, '21')->'evidence';
  IF evidence->>'check_id' IS DISTINCT FROM check_id
    OR evidence#>>'{current,status}' IS DISTINCT FROM 'down'
    OR evidence#>>'{dependencies,0,ci}' IS DISTINCT FROM host
    OR evidence#>>'{wiki,0,excerpt}' IS DISTINCT FROM 'Runbook excerpt'
    OR lab_dispatch_start(did, '22') IS NOT NULL THEN
    RAISE EXCEPTION 'exact evidence or execution binding failed: %', evidence;
  END IF;
  IF NOT lab_dispatch_record_fast(did, 21, '{"reason":"test"}')
    OR lab_dispatch_record_fast(did, 21, '{"reason":"overwritten"}') THEN
    RAISE EXCEPTION 'shadow assessment was not recorded exactly once';
  END IF;
  IF lab_dispatch_publish(did, 22, decision) OR NOT lab_dispatch_publish(did, 21, decision) THEN
    RAISE EXCEPTION 'decision publication failed its ownership check';
  END IF;
  SELECT d.decision_at INTO decision_at_before FROM lab_dispatch d WHERE id = did;
  IF decision_at_before IS NULL OR lab_dispatch_publish(did, 21, decision)
    OR (SELECT report FROM lab_dispatch WHERE id = did) IS DISTINCT FROM decision
    OR (SELECT ack_at FROM lab_health_incident WHERE id = iid) IS NOT NULL THEN
    RAISE EXCEPTION 'publishing a plan rewrote the decision or acknowledged the incident';
  END IF;
  UPDATE lab_health_state SET status = 'up' WHERE lab_health_state.check_id = ci || '#unit';
  IF lab_dispatch_probe(did, 21, now())->>'status' IS DISTINCT FROM 'up'
    OR lab_dispatch_probe(did, 22, now()) IS NOT NULL
    OR lab_dispatch_probe(did, 21, now() + interval '1 second') IS NOT NULL
  THEN RAISE EXCEPTION 'Independent verification did not enforce execution and sample freshness'; END IF;

  INSERT INTO lab_agent(slug, workflow_id, name) VALUES ('dispatcher', 'test-dispatcher', 'Dispatcher')
    ON CONFLICT (slug) DO NOTHING;
  INSERT INTO lab_activity(slug, exec_id, started_at, status, output, tools, tool_count, tool_errors)
    VALUES ('dispatcher', 984321, now(), 'success', 'Example plan verifier failed.',
      '[{"tool":"ssh_check","output":"BLOCKED: TOOL BUDGET USED"}]', 1, 1);
  IF (lab_history('{"slug":"dispatcher","q":"Example plan verifier failed","f":"guard"}')->>'total')::int <> 1
    OR (lab_history('{"slug":"dispatcher","q":"Example plan verifier failed","f":"budget"}')->>'total')::int <> 1
    OR (lab_history('{"slug":"dispatcher","q":"Example plan verifier failed","f":"verification"}')->>'total')::int <> 1
    OR (lab_history('{"slug":"dispatcher","q":"Example plan verifier failed","f":"failed"}')->>'total')::int <> 0
  THEN RAISE EXCEPTION 'History did not distinguish diagnostic issues from workflow failure'; END IF;

  PERFORM lab_dispatch_done(did, '{"summary":"Waiting for owner","fix_status":"needs_human"}', false);
  IF (SELECT decision_at FROM lab_dispatch WHERE id = did) IS DISTINCT FROM decision_at_before THEN
    RAISE EXCEPTION 'completion rewrote the first-decision timestamp';
  END IF;

  UPDATE kuma_agent_settings SET value = 'on' WHERE key = 'auto_repair';
  UPDATE kuma_agent_settings SET value = 'true' WHERE key = 'auto_unit_start';
  UPDATE kuma_agent_settings SET value = 'ask' WHERE key = 'approval_mode';
  INSERT INTO lab_settings (key, value) VALUES ('site.site.networks', '["192.0.2.0/24"]')
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  IF kuma_auto_policy('dispatcher', '192.0.2.21', cmd) IS DISTINCT FROM 'unit_start' THEN
    RAISE EXCEPTION 'fixture must match the auto-approved systemd template';
  END IF;
  INSERT INTO kuma_command (agent, host, command, status, class)
  VALUES ('dispatcher', '192.0.2.21', cmd, 'preapproved', 'repair_plan');
  gate := kuma_gate(jsonb_build_object('agent', 'dispatcher', 'host', '192.0.2.21',
    'class', 'repair_plan', 'command', cmd, 'manual_only', true));
  IF gate->>'status' IS DISTINCT FROM 'pending' THEN
    RAISE EXCEPTION 'manual-only plan did not wait for fresh approval: %', gate;
  END IF;
END $$;

DO $$
DECLARE
  route text := 'group:route:192.0.2.60:sample';
  backend text := 'service:192.0.2.23:sample';
  request jsonb := jsonb_build_object('action', 'health_dispatch', 'entity', route, 'instructions', 'Verify the route');
  response jsonb;
  incident bigint;
  job lab_dispatch;
BEGIN
  INSERT INTO lab_cmdb_relation (child, parent, kind, source) VALUES (route, backend, 'exposed_by', 'test');
  INSERT INTO lab_health_check (id, entity, name, kind, spec, hash)
    VALUES (route || '#route', route, 'route', 'http', '{"host_header":"sample.example.net","url":"https://sample.example.net/healthz"}', 'test');
  INSERT INTO lab_health_state (check_id, status, detail, observed_at) VALUES (route || '#route', 'down', '502', now());
  INSERT INTO lab_cmdb_health (entity, status, detail) VALUES (route, 'down', 'HTTP 502');
  INSERT INTO lab_health_incident (entity, check_id, check_name, kind, first_detail, last_detail)
    VALUES (route, route || '#route', 'route', 'http', '502', '502') RETURNING id INTO incident;

  response := lab_health_action(request);
  SELECT * INTO job FROM lab_dispatch WHERE id = (response->>'dispatch_id')::int;
  IF response->>'ticket' IS DISTINCT FROM 'INC-H-' || incident
     OR job.source_slug IS DISTINCT FROM 'health'
     OR job.context->'service_health_dispatch' IS DISTINCT FROM 'true'::jsonb
     OR job.context->>'route_backend_ci' IS DISTINCT FROM backend
     OR job.context->>'route_check_id' IS DISTINCT FROM route || '#route'
     OR job.instructions IS DISTINCT FROM 'Verify the route' THEN
    RAISE EXCEPTION 'Service health did not dispatch the route incident with backend context: %', response;
  END IF;
  IF lab_health_action(request)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Duplicate Service health dispatch was accepted';
  END IF;
  UPDATE lab_dispatch SET status = 'skipped' WHERE id = job.id;
  UPDATE lab_health_incident SET resolved_at = now() WHERE id = incident;
  response := lab_health_action(request);
  SELECT * INTO job FROM lab_dispatch WHERE id = (response->>'dispatch_id')::int;
  IF job.source_slug IS DISTINCT FROM 'ci' OR job.context->>'route_backend_ci' IS DISTINCT FROM backend THEN
    RAISE EXCEPTION 'Failing route without an open incident was not dispatched: %', response;
  END IF;
  UPDATE lab_dispatch SET status = 'running', exec_id = 123 WHERE id = job.id;
  UPDATE lab_health_state SET status = 'up', detail = 'HTTP 404 in 38 ms' WHERE check_id = route || '#route';
  IF lab_dispatch_probe(job.id, 123, now()) IS NOT NULL THEN
    RAISE EXCEPTION 'A route accepting HTTP 404 was treated as application recovery';
  END IF;
  UPDATE lab_health_state SET detail = 'HTTP 200 in 5 ms' WHERE check_id = route || '#route';
  IF lab_dispatch_probe(job.id, 123, now())->>'status' IS DISTINCT FROM 'up'
    OR lab_dispatch_probe(job.id, 123, now() + interval '1 second') IS NOT NULL THEN
    RAISE EXCEPTION 'Repair should verify the route using a fresh scheduled result';
  END IF;
  UPDATE lab_cmdb_health SET status = 'up' WHERE entity = route;
  IF lab_health_action(request)->>'ok' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'Recovered Service health check was dispatched';
  END IF;
  UPDATE lab_dispatch SET status = 'done' WHERE id = job.id;
  INSERT INTO lab_settings (key, value) VALUES ('dispatcher.runtime', 'native')
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;
  response := lab_health_action(request || '{"verification_only":true}');
  SELECT * INTO job FROM lab_dispatch WHERE id = (response->>'dispatch_id')::int;
  IF job.instructions IS DISTINCT FROM 'Verification only' OR job.source_slug IS DISTINCT FROM 'ci' THEN
    RAISE EXCEPTION 'Healthy CI could not be queued for verification: %', response;
  END IF;
END $$;

ROLLBACK;
