BEGIN;
DO $$
DECLARE
  addr text := '198.51.100.26';
  first_change jsonb := '{"what":"mac","old_mac":"02:00:00:00:00:01","mac":"02:00:00:00:00:02","text":"First change"}';
  reverse_change jsonb := '{"what":"mac","old_mac":"02:00:00:00:00:02","mac":"02:00:00:00:00:01","text":"Reverse change"}';
  other_change jsonb := first_change || '{"mac":"02:00:00:00:00:03","text":"New MAC"}';
  finding_id int;
BEGIN
  IF NOT lab_scout_flag_changed(NULL, addr, 'MAC changed', first_change) THEN
    RAISE EXCEPTION 'First MAC change was not reported';
  END IF;
  SELECT id INTO STRICT finding_id FROM lab_scout_finding WHERE kind = 'changed' AND subject = addr AND status = 'open';
  IF lab_scout_flag_changed(NULL, addr, 'MAC changed', first_change) OR
     lab_scout_flag_changed(NULL, addr, 'MAC changed again', reverse_change) THEN
    RAISE EXCEPTION 'Repeated MAC pair was reported while the finding was open';
  END IF;
  IF (SELECT detail FROM lab_scout_finding WHERE id = finding_id) IS DISTINCT FROM first_change THEN
    RAISE EXCEPTION 'Repeated MAC pair changed the open finding';
  END IF;
  PERFORM lab_scout_decide(jsonb_build_object('id', finding_id, 'decision', 'approve'));
  IF (SELECT status FROM lab_scout_finding WHERE id = finding_id) <> 'done' THEN
    RAISE EXCEPTION 'Expected did not close the open finding';
  END IF;
  IF lab_scout_flag_changed(NULL, addr, 'MAC changed again', reverse_change) THEN
    RAISE EXCEPTION 'Repeated MAC pair reopened a closed finding';
  END IF;
  IF NOT lab_scout_flag_changed(NULL, addr, 'Different MAC', other_change) OR
     NOT lab_scout_flag_changed(NULL, '198.51.100.27', 'Same pair on another address', first_change) THEN
    RAISE EXCEPTION 'A new MAC pair or a change at another address was suppressed';
  END IF;
END $$;
ROLLBACK;
