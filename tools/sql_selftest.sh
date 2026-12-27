#!/usr/bin/env bash
# Fresh-install test for sql/: apply every file to an EMPTY database the way `tools/deploy.sh init` does
# (a tolerant first pass, then a strict second pass), then once more to prove the files are idempotent.
#   PSQL="psql -h localhost -U postgres -d syndex_test" tools/sql_selftest.sh      (CI: .github/workflows/public-check.yml)
set -euo pipefail
cd "$(dirname "$0")/.."
PSQL=${PSQL:-psql}
FILES=$(sed -n 's/^SQL_FILES=(\(.*\))$/\1/p' tools/deploy.sh)
for f in $FILES; do PGOPTIONS='-c check_function_bodies=off' $PSQL -q -v ON_ERROR_STOP=0 -f "$f" >/dev/null 2>&1 || true; done
for pass in strict idempotent; do
  for f in $FILES; do PGOPTIONS="-c client_min_messages=warning" $PSQL -q -v ON_ERROR_STOP=1 -f "$f" >/dev/null || { echo "sql_selftest: $f failed on the $pass pass" >&2; exit 1; }; done
done
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_recovery_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_grouping_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_storm_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_node_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/scout_mac_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/scout_watch_worker_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/scout_nightly_selftest.sql
python3 tools/repair_templates_test.py --sql | $PSQL -q -v ON_ERROR_STOP=1
$PSQL -q -v ON_ERROR_STOP=1 -f tools/cmdb_bulk_review_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_suspension_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/mute_expiry_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/personal_device_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/patch_batch_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/health_monitoring_pause_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/dispatcher_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_dispatch_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_wazuh_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_wazuh_analysis_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_wazuh_followup_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/wazuh_restart_recover_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/vendor_cve_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/dispatch_grouping_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/run_stop_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/agent_waste_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/status_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_status_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/overseer_queue_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_overseer_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/wiki_shadow_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/wiki_native_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_assistant_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/replay_trace_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/key_commands_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_matrix_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/native_collector_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/status_dedupe_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/readiness_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/incident_detail_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/incident_timeline_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/case_close_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/notice_selftest.sql
$PSQL -q -v ON_ERROR_STOP=1 -f tools/check_fix_selftest.sql
echo "sql_selftest: $(echo $FILES | wc -w) files apply cleanly to an empty database"
