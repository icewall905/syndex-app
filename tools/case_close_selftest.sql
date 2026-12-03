-- Run against the disposable schema loaded by tools/sql_selftest.sh.
-- lab_case_close (sql/lab_agent.sql) is the only way to settle an Overseer (INC-O) or stand-alone Dispatcher (INC-D)
-- case: their status comes from the agent's fix_status and the incident view has no snoozed_until for those sources,
-- so a case the agent handed back as needs_human would stay needs_action forever.
BEGIN;

DO $$
DECLARE
  o int; d int; run int; r jsonb; ev jsonb;
BEGIN
  INSERT INTO lab_overseer (fingerprint, source, title, detail, status, report, first_at, last_at, finished_at)
  VALUES ('fp-case-close-1', 'cmdb', 'CMDB example: 1 open gap(s), 0 unverified link(s)', '{}', 'done',
          '{"summary": "a gap nobody can act on", "fix_status": "needs_human"}', now() - interval '3 days', now() - interval '3 days', now() - interval '3 days')
  RETURNING id INTO o;
  INSERT INTO lab_dispatch (source_slug, ref, title, status, report, created_at, finished_at)
  VALUES ('cmdb', 'service:192.0.2.9:demo', 'demo is degraded', 'done',
          '{"summary": "near the limit", "fix_status": "needs_human"}', now() - interval '2 days', now() - interval '2 days')
  RETURNING id INTO d;
  INSERT INTO lab_overseer (fingerprint, source, title, detail, status, report, first_at, last_at)
  VALUES ('fp-case-close-run', 'cmdb', 'CMDB example: still being investigated', '{}', 'running',
          '{"fix_status": "needs_human"}', now(), now()) RETURNING id INTO run;

  -- before: both cases sit in needs_action with no follow-up date
  IF (SELECT status FROM lab_incidents WHERE ticket = 'INC-O-' || o) <> 'needs_action'
     OR (SELECT status FROM lab_incidents WHERE ticket = 'INC-D-' || d) <> 'needs_action'
     OR (SELECT snoozed_until FROM lab_incidents WHERE ticket = 'INC-O-' || o) IS NOT NULL
  THEN RAISE EXCEPTION 'an open needs_human case must start as needs_action with no follow-up date'; END IF;

  -- refusals: short note, unknown verdict, a Wazuh ticket, a case still running
  IF coalesce((lab_case_close('INC-O-' || o, 'resolved', 'too short', 'tester')->>'ok')::boolean, true) THEN
    RAISE EXCEPTION 'a note under 20 characters must be refused'; END IF;
  IF coalesce((lab_case_close('INC-O-' || o, 'maybe', 'Checked the gap and the host; nothing left to do here.', 'tester')->>'ok')::boolean, true) THEN
    RAISE EXCEPTION 'an unknown verdict must be refused'; END IF;
  IF coalesce((lab_case_close('INC-W-1', 'resolved', 'Checked the gap and the host; nothing left to do here.', 'tester')->>'ok')::boolean, true) THEN
    RAISE EXCEPTION 'a Wazuh ticket must be refused: it has its own close path'; END IF;
  IF coalesce((lab_case_close('INC-O-' || run, 'resolved', 'Checked the gap and the host; nothing left to do here.', 'tester')->>'ok')::boolean, true) THEN
    RAISE EXCEPTION 'a running case must be refused'; END IF;

  -- close both, keeping the agent report
  r := lab_case_close('INC-O-' || o, 'resolved', 'Gap was closed by the 29 Nov MAC pass; resolves_to verified on the host.', 'tester');
  IF NOT coalesce((r->>'ok')::boolean, false) THEN RAISE EXCEPTION 'closing INC-O-% failed: %', o, r; END IF;
  r := lab_case_close('INC-D-' || d, 'not_needed', 'Probe crosses a 200 ms path; the limit is mis-tuned, not the service.', 'tester');
  IF NOT coalesce((r->>'ok')::boolean, false) THEN RAISE EXCEPTION 'closing INC-D-% failed: %', d, r; END IF;

  IF (SELECT status FROM lab_incidents WHERE ticket = 'INC-O-' || o) <> 'resolved'
     OR (SELECT status FROM lab_incidents WHERE ticket = 'INC-D-' || d) <> 'resolved'
  THEN RAISE EXCEPTION 'a closed case must read resolved in the incident register'; END IF;

  -- the verdict is recorded beside the agent report, not instead of it
  IF (SELECT report->>'summary' FROM lab_overseer WHERE id = o) <> 'a gap nobody can act on'
     OR (SELECT report#>>'{operator_close,by}' FROM lab_overseer WHERE id = o) <> 'tester'
     OR (SELECT report->>'fix_status' FROM lab_dispatch WHERE id = d) <> 'not_needed'
  THEN RAISE EXCEPTION 'operator close must keep the agent report and add operator_close'; END IF;

  -- it shows up in the incident timeline
  ev := lab_incident_detail('INC-O-' || o)->'timeline';
  IF NOT EXISTS (SELECT 1 FROM jsonb_array_elements(ev) x WHERE x->>'kind' = 'resolved'
                   AND x->>'text' LIKE 'Closed by hand:%') THEN
    RAISE EXCEPTION 'the incident timeline does not show the operator close: %', ev; END IF;

  -- a second close is harmless and keeps the first actor
  r := lab_case_close('INC-O-' || o, 'resolved', 'Closing again after the export; same evidence as before.', 'tester2');
  IF NOT coalesce((r->>'ok')::boolean, false)
     OR (SELECT report#>>'{operator_close,by}' FROM lab_overseer WHERE id = o) <> 'tester2'
  THEN RAISE EXCEPTION 'closing an already closed case must succeed and record the latest actor'; END IF;
END $$;
ROLLBACK;
