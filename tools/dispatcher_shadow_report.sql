-- Run with psql against the Syndex database using a read-only account.
-- The recorded decision times show the observed lead, not measured production savings.
SELECT id,
       created_at,
       status,
       fast_assessment->>'reason' AS assessment,
       coalesce(fast_assessment->>'mode', 'unrecorded') AS mode,
       CASE
         WHEN fast_assessment->>'reason' <> 'matched_template' THEN 'no candidate'
         WHEN status <> 'done' THEN 'normal investigation incomplete'
         WHEN report->>'fix_status' IS NULL THEN 'no comparable outcome'
         WHEN report->>'fix_status' IN ('needs_fix', 'fixed') THEN 'repair indicated'
         WHEN report->>'fix_status' = 'not_needed' THEN 'repair not needed'
         ELSE 'review outcome'
       END AS outcome,
       CASE WHEN fast_assessment->>'reason' = 'matched_template'
                 AND status = 'done'
                 AND decision_at >= (fast_assessment->>'at')::timestamptz
            THEN round(extract(epoch FROM decision_at - (fast_assessment->>'at')::timestamptz))
       END AS candidate_lead_seconds,
       fast_assessment#>'{report,checks}' AS candidate_evidence,
       report->'checks' AS investigation_evidence,
       report->>'root_cause' AS investigation_diagnosis
FROM lab_dispatch
WHERE fast_assessment IS NOT NULL AND coalesce(fast_assessment->>'mode', 'unrecorded') <> 'on'
ORDER BY created_at DESC, id DESC
LIMIT 100;
