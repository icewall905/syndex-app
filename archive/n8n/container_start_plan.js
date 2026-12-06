// This function builds the entire executable plan. The model supplies findings only.
function permittedRepairTarget(host, name) {
  if (!/^(?:192\.0\.2|198\.51\.100)\.(?:[1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(host)) return false;
  const protectedHosts = ['192.0.2.7', '192.0.2.10', '192.0.2.12', '192.0.2.29', '192.0.2.41', '192.0.2.55', '192.0.2.60', '192.0.2.81', '192.0.2.150', '198.51.100.1', '198.51.100.16'];
  if (protectedHosts.includes(host)) return false;
  return !/(n8n|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd)/i.test(name);
}

function containerStartPlan({ host, name, id, service, evidence, verification, crashed = false }) {
  if (!permittedRepairTarget(host, name)) return null;
  if (!/^[a-f0-9]{64}$/.test(id) || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(name)) return null;
  const before = crashed ? 'false' : 'true';
  const failure = crashed ? 'a nonzero exit' : 'an OOM kill';
  const command = [
    "state=$(sudo -n docker inspect --type container --format '{{.Name}} {{.State.Status}} {{.State.OOMKilled}} {{.State.ExitCode}}' " + id + ') || exit 1',
    'case "$state" in "/' + name + ' exited ' + before + ' "*) ;; *) echo PLAN_STALE; exit 1 ;; esac',
    '[ "${state##* }" -gt 0 ] || { echo PLAN_STALE; exit 1; }',
    'sudo -n docker start ' + id + ' || exit 1',
    "sudo -n docker inspect --type container --format '{{if .State.Running}}PLAN_RUNNING{{else}}PLAN_NOT_RUNNING{{end}}' " + id,
  ].join('\n');
  return {
    host, service, command,
    force_approval: [
      'Repair plan',
      'Finding: ' + evidence,
      'Change: start the same stopped container once. Expect a short startup period.',
      'Before changing anything: require that the exact container still has the same name and is stopped after ' + failure + '.',
      'Verification: ' + verification,
      'If verification fails: report the result for review. No config changes or automatic retry.',
    ].join('\n'),
  };
}


function failedUnitStartPlan({ host, unit, service }) {
  if (!permittedRepairTarget(host, unit) || !/^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127}\.service$/.test(unit)) return null;
  const command = [
    '[ "$(systemctl show --property=ActiveState --value ' + unit + ')" = failed ] || { echo PLAN_STALE; exit 1; }',
    'sudo -n systemctl start ' + unit + ' || exit 1',
    'systemctl is-active --quiet ' + unit + ' && echo PLAN_RUNNING',
  ].join('\n');
  return {
    host, service, command,
    force_approval: [
      'Repair plan',
      'Finding: the monitor probe failed and its mapped systemd service is failed.',
      'Change: start ' + unit + ' once.',
      'Before changing anything: confirm the unit is still failed.',
      'Verification: require systemd to report active, then re-run the monitor probe from the jumphost.',
      'If verification fails: report it for review. No configuration changes or automatic retry.',
    ].join('\n'),
  };
}
