// Shared by the health Dispatcher and Wazuh. SQL rebuilds these scripts before granting auto-approval.
function restartPlan(fix, { service, issue }) {
  const host = String(fix?.host || '').trim();
  const template = String(fix?.template || '').trim();
  const id = String(fix?.restart_id || '').trim();
  const match = /^(container_restart|unit_restart):([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127})$/.exec(template);
  if (!match || !/^(?:192\.0\.2|198\.51\.100)\.(?:[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/.test(host)) return null;
  const [, kind, name] = match;
  if (/(n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync)/i.test(name)) return null;
  const container = kind === 'container_restart';
  const stale = ' || { echo PLAN_STALE; exit 1; }';
  let command, before, verify;
  if (container) {
    if (name.includes('@') || !/^[a-f0-9]{64}$/.test(id)) return null;
    const state = "sudo -n docker inspect --type container --format '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' ";
    command = [
      "s=$(sudo -n docker inspect --type container --format '{{.Name}} {{.Id}} {{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' " + name + ')' + stale,
      '[ "$s" = "/' + name + ' ' + id + ' running/unhealthy" ]' + stale,
      'sudo -n docker restart ' + id + ' || exit 1',
      'i=0; while [ $i -lt 24 ]; do s=$(' + state + id + '); [ "$s" = running/healthy ] && { echo PLAN_OK; exit 0; }; sleep 5; i=$((i+1)); done',
      'echo "$s"; exit 1',
    ];
    before = 'The same container must still be running and unhealthy.';
    verify = 'Docker must report the container healthy within 120 seconds.';
  } else {
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service$/.test(name) ||
        !/^[a-f0-9]{32}$/.test(id) || /^0+$/.test(id)) return null;
    const invocation = 'systemctl show --property=InvocationID --value ' + name;
    command = [
      'i=$(' + invocation + ')' + stale,
      '[ "$i" = "' + id + '" ] && [ "$(systemctl show --property=Id --value ' + name + ')" = "' + name + '" ] && systemctl is-active --quiet ' + name +
        ' && d=$(systemctl show --property=BoundBy,ConsistsOf,PropagatesStopTo,RequiredBy --value ' + name + ') && [ -z "$d" ]' + stale,
      'sudo -n systemctl restart ' + name + ' || exit 1',
      'sleep 5; n=$(' + invocation + ') && [ -n "$n" ] && [ "$n" != "$i" ] && systemctl is-active --quiet ' + name + ' && echo PLAN_OK',
    ];
    before = 'The canonical systemd unit must still be active with the observed invocation ID and no services tied to its stop.';
    verify = 'Systemd must report the unit active with a new invocation ID after 5 seconds.';
  }
  const finding = String(fix.summary || issue || '').replace(/\s+/g, ' ').trim().slice(0, 700);
  return {
    host, service, command: command.join('\n'), template,
    force_approval: [
      'Repair plan',
      ...(finding ? ['Issue: ' + finding] : []),
      'Change: restart ' + name + ' once.',
      'Before changing anything: ' + before,
      'Verification: ' + verify,
      'This standard restart can run automatically when Automatic service restarts is enabled and policy permits it.',
    ].join('\n'),
  };
}
