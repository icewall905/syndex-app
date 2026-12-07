"""Build the standard workload repair plans for human review and policy checks."""
from hashlib import sha256
from ipaddress import IPv4Address, ip_network
import re


TEMPLATE = re.compile(r'(container_start|unit_start|unit_start_inactive|container_restart|unit_restart):'
                      r'([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127})')
COMPOSE_RECOVERY = re.compile(r'compose_recover(?::[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){3}')
UNIT = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service')
PROTECTED = re.compile(r'n8n|hookshot|postgres|mariadb|mysql|redis|traefik|haproxy|synapse|qdrant|wazuh|'
                       r'authentik|ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync', re.I)
JS_SPACE = re.compile(r'[\t-\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+')
STALE = ' || { echo PLAN_STALE; exit 1; }'
DOCKER_INSPECT = 'sudo -n docker inspect --type container --format'
DOCKER_HEALTH = '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}'
SYSTEMCTL_ID = 'systemctl show --property=Id --value'


def _issue_text(value):
    value = JS_SPACE.sub(' ', value if isinstance(value, str) else '').strip(' ')
    return value.encode('utf-16-le', errors='surrogatepass')[:1400].decode('utf-16-le', errors='surrogatepass')


def _start_plan(kind, name, finding):
    if kind == 'container_start':
        inspect = DOCKER_INSPECT + " '{{.State.Status}}' " + name
        health = DOCKER_INSPECT + f" '{DOCKER_HEALTH}' {name}"
        command = [
            f's=$({inspect})' + STALE,
            '[ "$s" = exited ]' + STALE,
            f'sudo -n docker start {name} || exit 1',
            f'i=0; while [ $i -lt 30 ]; do s=$({health}); case "$s" in running/healthy|running/) '
            'echo PLAN_OK; exit 0;; esac; sleep 5; i=$((i+1)); done',
            'echo "$s"; exit 1',
        ]
        change = f'start the existing stopped container {name} once (no recreate, no image pull, no config change)'
        verification = 'the container is running (and healthy, if it has a healthcheck) within 150 s'
        state = 'exited'
    else:
        state = 'inactive' if kind == 'unit_start_inactive' else 'failed'
        precondition = f'[ "$(systemctl show --property=ActiveState --value {name})" = {state} ]'
        if state == 'inactive':
            precondition += f' && [ "$({SYSTEMCTL_ID} {name})" = "{name}" ]'
        command = [
            precondition + STALE,
            f'sudo -n systemctl start {name} || exit 1',
            f'sleep 5; systemctl is-active --quiet {name} && echo PLAN_OK || '
            f'{{ systemctl status --no-pager -n 20 {name}; exit 1; }}',
        ]
        change = f'start the {state} systemd unit {name} once (no config change)'
        verification = 'systemd reports the unit active 5 s after the start'
    approval = [
        'Repair plan',
        'Issue: ' + (finding or 'see the command'),
        'Change: ' + change + '.',
        f'Before changing anything: the script confirms the target is still {state}, otherwise PLAN_STALE.',
        'Verification: ' + verification + '.',
        'Risk: low',
        'Standard template: automatic execution depends on the repair policy and target permissions.',
    ]
    return command, approval


def _restart_plan(kind, name, target_id, finding):
    if kind == 'container_restart':
        if not re.fullmatch(r'[a-f0-9]{64}', target_id):
            return None
        state = DOCKER_INSPECT + f" '{DOCKER_HEALTH}' {target_id}"
        inspect = DOCKER_INSPECT + " '{{.Name}} {{.Id}} " + DOCKER_HEALTH + "' " + name
        command = [
            f's=$({inspect})' + STALE,
            f'[ "$s" = "/{name} {target_id} running/unhealthy" ]' + STALE,
            f'sudo -n docker restart {target_id} || exit 1',
            f'i=0; while [ $i -lt 24 ]; do s=$({state}); '
            '[ "$s" = running/healthy ] && { echo PLAN_OK; exit 0; }; sleep 5; i=$((i+1)); done',
            'echo "$s"; exit 1',
        ]
        before = 'The same container must still be running and unhealthy.'
        verification = 'Docker must report the container healthy within 120 seconds.'
    else:
        if not re.fullmatch(r'[a-f0-9]{32}', target_id) or target_id == '0' * 32:
            return None
        invocation = f'systemctl show --property=InvocationID --value {name}'
        command = [
            f'i=$({invocation})' + STALE,
            f'[ "$i" = "{target_id}" ] && [ "$({SYSTEMCTL_ID} {name})" = "{name}" ] && systemctl is-active --quiet {name}'
            f' && d=$(systemctl show --property=BoundBy,ConsistsOf,PropagatesStopTo,RequiredBy --value {name}) && [ -z "$d" ]'
            + STALE,
            f'sudo -n systemctl restart {name} || exit 1',
            f'sleep 5; n=$({invocation}) && [ -n "$n" ] && [ "$n" != "$i" ] '
            f'&& systemctl is-active --quiet {name} && echo PLAN_OK',
        ]
        before = 'The canonical systemd unit must still be active with the observed invocation ID and no services tied to its stop.'
        verification = 'Systemd must report the unit active with a new invocation ID after 5 seconds.'
    approval = ['Repair plan']
    if finding:
        approval.append('Issue: ' + finding)
    approval.extend([
        f'Change: restart {name} once.',
        'Before changing anything: ' + before,
        'Verification: ' + verification,
        'This standard restart can run automatically when Automatic service restarts is enabled and policy permits it.',
    ])
    return command, approval


def _compose_recovery_plan(template):
    _, project, engine, proxy = template.split(':')
    if engine == proxy or any(PROTECTED.search(part) for part in (project, engine, proxy)):
        return None
    command = [
        'set -f',
        'find_container() {',
        f'  ids=$(sudo -n docker ps -aq --no-trunc --filter label=com.docker.compose.project={project} '
        '--filter "label=com.docker.compose.service=$1" --filter label=com.docker.compose.oneoff=False) || return 1',
        '  set -- $ids',
        '  [ "$#" = 1 ] || return 1',
        '  printf "%s\\n" "$1"',
        '}',
        'state() { ' + DOCKER_INSPECT + """ '{{.State.Status}}/{{.State.ExitCode}}/{{.State.OOMKilled}}' "$1"; }""",
        'actionable() {',
        '  case "$1" in',
        '    exited/*/true) return 0;;',
        '    exited/0/*|exited/130/*|exited/137/*|exited/143/*) return 1;;',
        '    exited/*/false) return 0;;',
        '    *) return 1;;',
        '  esac',
        '}',
        f'engine=$(find_container {engine})' + STALE,
        f'proxy=$(find_container {proxy})' + STALE,
        'engine_state=$(state "$engine") && proxy_state=$(state "$proxy")' + STALE,
        'case "$engine_state" in running/*) ;; *) actionable "$engine_state"' + STALE + ';; esac',
        'case "$proxy_state" in running/*) ;; *) actionable "$proxy_state"' + STALE + ';; esac',
        '{ actionable "$engine_state" || actionable "$proxy_state"; }' + STALE,
        f'[ "$(find_container {engine})" = "$engine" ] && [ "$(state "$engine")" = "$engine_state" ]' + STALE,
        f'[ "$(find_container {proxy})" = "$proxy" ] && [ "$(state "$proxy")" = "$proxy_state" ]' + STALE,
        'if actionable "$engine_state"; then sudo -n docker start "$engine" || exit 1; fi',
        'if actionable "$proxy_state"; then',
        f'  [ "$(find_container {proxy})" = "$proxy" ] && [ "$(state "$proxy")" = "$proxy_state" ]' + STALE,
        '  sudo -n docker start "$proxy" || exit 1',
        'fi',
        'sleep 5',
        'case "$(state "$engine")" in running/*) ;; *) exit 1;; esac',
        'case "$(state "$proxy")" in running/*) echo PLAN_OK;; *) exit 1;; esac',
    ]
    return command, [
        'Repair plan',
        f'Start crashed {engine} and/or {proxy} containers in Compose project {project}.',
        'Both services must have a unique existing container. Clean stops and ambiguous selections are skipped.',
        'Verify both containers are running, then have the Dispatcher validate the monitored endpoint.',
    ]


def template_plan(template, *, host, networks, protected_hosts, service=None, issue='', restart_id=''):
    """Return a reviewable standard plan, or None for a target outside policy."""
    if not isinstance(host, str) or not isinstance(template, str):
        return None
    host = host.strip()
    template = template.strip()
    match = TEMPLATE.fullmatch(template)
    if host in protected_hosts or not (match or COMPOSE_RECOVERY.fullmatch(template)):
        return None
    try:
        address = IPv4Address(host)
    except ValueError:
        return None
    if not any(address in network and (network.prefixlen >= 31 or
                                       address not in (network.network_address, network.broadcast_address))
               for network in networks):
        return None
    if not match:
        plan = _compose_recovery_plan(template)
        if plan is None:
            return None
        command, approval = plan
        return {'host': host, 'service': service, 'template': template, 'command': '\n'.join(command),
                'force_approval': '\n'.join(approval)}
    kind, name = match.groups()
    if PROTECTED.search(name) or (kind.startswith('unit_') and not UNIT.fullmatch(name)):
        return None
    if kind.startswith('container_') and '@' in name:
        return None
    finding = _issue_text(issue)
    if kind.endswith('_restart'):
        if not isinstance(restart_id, str):
            return None
        plan = _restart_plan(kind, name, restart_id.strip(), finding)
        if plan is None:
            return None
    else:
        plan = _start_plan(kind, name, finding)
    command, approval = plan
    return {'host': host, 'service': service, 'template': f'{kind}:{name}', 'command': '\n'.join(command),
            'force_approval': '\n'.join(approval)}


def build_repair_preview(request, networks, protected_hosts):
    """Rebuild the plan from typed input. Unknown or invalid input yields no plan."""
    plan = template_plan(request.get('template'), host=request.get('host'),
                         networks=tuple(map(ip_network, networks)), protected_hosts=protected_hosts,
                         issue=request.get('issue'), restart_id=request.get('restart_id', ''))
    if plan is not None:
        payload = '\n'.join(plan[key] for key in ('host', 'template', 'command'))
        plan['preview_sha256'] = sha256(payload.encode()).hexdigest()
    return plan


def repair_target_allowed(targets, host, template):
    allowed = targets.get(host) if isinstance(targets, dict) else None
    return isinstance(allowed, list) and template in allowed
