"""Build the standard workload repair plans for human review and policy checks."""
from hashlib import sha256
from ipaddress import IPv4Address, ip_network
import re


TEMPLATE = re.compile(r'(container_start|unit_start|unit_start_inactive|container_restart|unit_restart):'
                      r'([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,127})'
                      r'|(cve_module_block|cve_sysctl|cve_pkg_remove|cve_unit_mask|cve_sshd_option|cve_setuid_strip):'
                      r'([^\s:]{1,127})')
HOUSEKEEPING = re.compile(r'(apt_cache_clean):(archives)|(journal_vacuum):(200M|500M|1G)'
                          r'|(compose_up_service):([a-z0-9][a-z0-9_-]{0,62}:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63})')
COMPOSE_RECOVERY = re.compile(r'compose_recover(?::[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}){3}')
UNIT = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service')
WAZUH_AGENT_RECOVERY = 'unit_recover:wazuh-agent.service'
WAZUH_AGENT_CLEAR_LOCK = 'unit_clear_stale_wazuh_lock:wazuh-agent.service'
CVE_KINDS = ('cve_module_block', 'cve_sysctl', 'cve_pkg_remove', 'cve_unit_mask', 'cve_sshd_option', 'cve_setuid_strip')
# Workload kinds that may be enrolled for a whole host with "<kind>:*" (ssh.native_repair_targets)
KIND_ENROLLMENT = frozenset({'container_start', 'container_restart', 'unit_start', 'unit_restart',
                             'apt_cache_clean', 'journal_vacuum', 'compose_up_service'})
CVE_ID = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)
MODULE_NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}')
PKG_NAME = re.compile(r'[a-z0-9][a-z0-9+.-]{0,63}')
SYSCTL_NAME = re.compile(r'[a-z][a-z0-9_.]{1,62}=[0-9]{1,5}')
SSHD_NAME = re.compile(r'[A-Za-z]{2,32}=[^\s=]{0,63}')
SETUID_NAME = re.compile(r'/[a-zA-Z0-9][a-zA-Z0-9_./-]{0,126}')
# allowlists for the CVE mitigation templates: only these keys / options / paths can ever be planned
SYSCTL_ALLOWLIST = {
    'kernel.unprivileged_bpf_disabled': frozenset({'1'}),
    'kernel.io_uring_disabled': frozenset({'2'}),
    'user.max_user_namespaces': frozenset({'0'}),
    'kernel.unprivileged_userns_clone': frozenset({'0'}),
    'net.ipv4.conf.all.accept_redirects': frozenset({'0'}),
}
USERNS_SYSCTLS = frozenset({'user.max_user_namespaces', 'kernel.unprivileged_userns_clone'})
SSHD_OPTIONS = {
    'AcceptEnv': frozenset({'-'}),           # '-' = remove every AcceptEnv entry
    'LoginGraceTime': frozenset({'0'}),
    'AllowAgentForwarding': frozenset({'no'}),
    'X11Forwarding': frozenset({'no'}),
}
SETUID_PATHS = frozenset({'/usr/bin/pkexec'})
# Workload names automatic repair leaves alone. The system part always applies. The application part is a default an
# installation can narrow with ssh.unprotected_names (SQL twin: lab_repair_name_protected in sql/kuma_agent.sql).
PROTECTED_APPS = ('n8n', 'hookshot', 'postgres', 'mariadb', 'mysql', 'redis', 'traefik', 'haproxy', 'synapse', 'qdrant',
                  'wazuh', 'authentik')
PROTECTED_SYSTEM = re.compile(r'ssh|network|docker\.service|containerd|systemd-|dbus|pve|ceph|corosync', re.I)
JS_SPACE = re.compile(r'[\t-\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]+')
STALE = ' || { echo PLAN_STALE; exit 1; }'
DOCKER_INSPECT = 'sudo -n docker inspect --type container --format'
DOCKER_HEALTH = '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}'
SYSTEMCTL_ID = 'systemctl show --property=Id --value'


def name_protected(name, unprotected=()):
    lowered = name.lower()
    return bool(PROTECTED_SYSTEM.search(name)) or any(app in lowered for app in PROTECTED_APPS if app not in (unprotected or ()))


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


def _housekeeping_plan(template, unprotected=()):
    """apt_cache_clean, journal_vacuum and compose_up_service (SQL twin: lab_housekeeping_command)."""
    kind, _, name = template.partition(':')
    if kind == 'apt_cache_clean':
        size = 'du -sk /var/cache/apt/archives 2>/dev/null | cut -f1'
        command = [
            f'before=$({size})',
            '[ "${before:-0}" -ge 51200 ]' + STALE,
            'sudo -n apt-get clean || exit 1',
            f'after=$({size})',
            '[ "${after:-0}" -lt "$before" ] && echo PLAN_OK || exit 1',
        ]
        change = 'delete the downloaded package files in /var/cache/apt/archives (apt-get clean); apt downloads them again when needed'
        before, verification = 'the cache must hold at least 50 MB.', 'the cache is smaller afterwards.'
    elif kind == 'journal_vacuum':
        limit = {'200M': 204800, '500M': 512000, '1G': 1048576}[name]
        size = 'du -sk /var/log/journal 2>/dev/null | cut -f1'
        command = [
            f'before=$({size})',
            f'[ "${{before:-0}}" -gt {limit} ]' + STALE,
            f'sudo -n journalctl --rotate --vacuum-size={name} || exit 1',
            f'after=$({size})',
            '[ "${after:-0}" -lt "$before" ] && echo PLAN_OK || exit 1',
        ]
        change = f'delete the oldest systemd journal files until {name} is left. Those log lines cannot be restored'
        before, verification = f'the journal must be larger than {name}.', 'the journal is smaller afterwards.'
    else:
        project, _, service = name.partition(':')
        if name_protected(project, unprotected) or name_protected(service, unprotected):
            return None
        label = '{{index .Config.Labels "com.docker.compose.project.%s"}}'
        command = [
            f'p=$(sudo -n docker ps -aq --filter label=com.docker.compose.project={project} | head -n 1)' + STALE,
            '[ -n "$p" ]' + STALE,
            f"d=$(sudo -n docker inspect --type container --format '{label % 'working_dir'}' \"$p\")" + STALE,
            f"f=$(sudo -n docker inspect --type container --format '{label % 'config_files'}' \"$p\")" + STALE,
            '[ -n "$f" ] && cd "$d"' + STALE,
            'dc() { sudo -n env COMPOSE_PATH_SEPARATOR=, COMPOSE_FILE="$f" '
            f'docker compose --project-directory "$d" -p {project} "$@"; }}',
            f'dc config --services | grep -qxF -- {service}' + STALE,
            f'[ -z "$(dc ps -q --status running {service})" ]' + STALE,
            f'dc up -d --no-deps --no-build --pull never {service} || exit 1',
            f'i=0; while [ $i -lt 12 ]; do sleep 5; [ -n "$(dc ps -q --status running {service})" ] && '
            '{ echo PLAN_OK; exit 0; }; i=$((i+1)); done',
            'exit 1',
        ]
        change = (f'create and start the service {service} of the Compose project {project} from its compose file as it is now '
                  '(no build, no image pull, no other service)')
        before = 'the service must be in the compose file and not running.'
        verification = 'the container is running within 60 s.'
    return command, ['Repair plan', 'Change: ' + change + '.', 'Before changing anything: ' + before,
                     'Verification: ' + verification,
                     'Apt cache cleaning can run automatically when its switch is on.' if kind == 'apt_cache_clean'
                     else 'This repair always waits for approval.']


def _compose_recovery_plan(template, unprotected=()):
    _, project, engine, proxy = template.split(':')
    if engine == proxy or any(name_protected(part, unprotected) for part in (project, engine, proxy)):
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


def _cve_name_valid(kind, name):
    """Per-kind name validation. Path traversal and non-allowlisted names are rejected outright."""
    if not isinstance(name, str) or '..' in name or name != name.strip():
        return False
    if kind == 'cve_module_block':
        return bool(MODULE_NAME.fullmatch(name))
    if kind == 'cve_sysctl':
        key, _, val = name.partition('=')
        return bool(SYSCTL_NAME.fullmatch(name)) and key in SYSCTL_ALLOWLIST and val in SYSCTL_ALLOWLIST[key]
    if kind == 'cve_pkg_remove':
        return bool(PKG_NAME.fullmatch(name))
    if kind == 'cve_unit_mask':
        return bool(UNIT.fullmatch(name))
    if kind == 'cve_sshd_option':
        option, _, val = name.partition('=')
        return bool(SSHD_NAME.fullmatch(name)) and option in SSHD_OPTIONS and val in SSHD_OPTIONS[option]
    if kind == 'cve_setuid_strip':
        return bool(SETUID_NAME.fullmatch(name)) and name in SETUID_PATHS
    return False


def _cve_covers(covers):
    """Validate the covers array (CVE ids the plan mitigates); None or [] -> [], invalid -> None."""
    if covers is None:
        return []
    if not isinstance(covers, list) or len(covers) > 64:
        return None
    out = []
    for cve in covers:
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
            return None
        out.append(cve.upper())
    return out


def _cve_module_block_plan(mod):
    conf = f'/etc/modprobe.d/syndex-cve-{mod}.conf'
    pmod = mod.replace('-', '_')   # /proc/modules and modules.builtin spell dashes as underscores
    command = [
        f'grep -qE "/({mod}|{pmod})[.]ko$" /lib/modules/$(uname -r)/modules.builtin 2>/dev/null && {{ echo PLAN_STALE; exit 1; }}',
        f'line=$(grep -E "^{pmod} " /proc/modules | head -n 1)',
        'if [ -n "$line" ]; then set -- $line; [ "$3" = "0" ] || { echo PLAN_STALE; exit 1; }; '
        '[ -z "$4" ] || [ "$4" = "-" ] || { echo PLAN_STALE; exit 1; }; '
        f'sudo -n rmmod {pmod} || {{ echo PLAN_STALE; exit 1; }}; fi',
        f'printf "install {mod} /bin/false\\n" | sudo -n tee {conf} >/dev/null' + STALE,
        f'modprobe -n -v {mod} 2>/dev/null | grep -q /bin/false' + STALE,
        f'grep -q "^{pmod} " /proc/modules && {{ echo PLAN_STALE; exit 1; }}',
        'echo PLAN_CVE_MITIGATED',
    ]
    verify = (f'modprobe -n -v {mod} 2>/dev/null | grep -q /bin/false && '
              f'! grep -q "^{pmod} " /proc/modules && echo CVE_MITIGATED')
    undo = [
        f'sudo -n rm -f {conf} || exit 1',
        f'sudo -n modprobe {mod} 2>/dev/null || true',
        'echo PLAN_UNDONE',
    ]
    change = (f'block kernel module {mod} with {conf} ("install {mod} /bin/false"); '
              f'rmmod {mod} only when its refcount is 0 and no module holds it')
    guard = ('PLAN_STALE when the module is built in (modules.builtin), in use (refcount or holders), '
             'or the block does not show up in modprobe -n -v')
    verification = f'modprobe -n -v {mod} shows /bin/false and {mod} is absent from /proc/modules'
    return command, verify, undo, change, guard, verification


def _cve_sysctl_plan(key, val):
    esc = key.replace('.', '[.]')
    conf = '/etc/sysctl.d/90-syndex-cve.conf'
    consumer = ''
    if key in USERNS_SYSCTLS:
        consumer = ('if command -v docker >/dev/null 2>&1 || command -v podman >/dev/null 2>&1 || '
                    'command -v lxc >/dev/null 2>&1 || command -v lxc-start >/dev/null 2>&1 || '
                    'pgrep -x dockerd >/dev/null 2>&1 || pgrep -x containerd >/dev/null 2>&1 || '
                    'pgrep -x podman >/dev/null 2>&1 || pgrep -x lxc-monitord >/dev/null 2>&1; then '
                    '{ echo PLAN_STALE; exit 1; }; fi')
    command = [
        f'cur=$(sysctl -n {key} 2>/dev/null)',
        f'[ "$cur" != "{val}" ]' + STALE,
        consumer,
        f'grep -q "^{esc}[[:space:]]*=" {conf} 2>/dev/null && {{ echo PLAN_STALE; exit 1; }}',
        f'printf "{key} = {val}\\n" | sudo -n tee -a {conf} >/dev/null' + STALE,
        f'sudo -n sysctl -w {key}={val}' + STALE,
        f'[ "$(sysctl -n {key})" = "{val}" ]' + STALE,
        'echo PLAN_CVE_MITIGATED',
    ]
    verify = f'[ "$(sysctl -n {key})" = "{val}" ] && echo CVE_MITIGATED'
    undo = [
        f'sudo -n sed -i "\\|^[[:space:]]*{esc}[[:space:]]*=|d" {conf} || exit 1',
        f'[ -s {conf} ] || sudo -n rm -f {conf}',
        'sudo -n sysctl --system >/dev/null 2>&1 || true',
        'echo PLAN_UNDONE',
    ]
    change = f'set {key}={val} persistently ({conf}) and live (sysctl -w)'
    guard = ('PLAN_STALE when the current value is already the target, the key is already managed in the drop-in, '
             + ('or a container runtime / rootless-userns consumer is detected (docker, podman, lxc, dockerd, '
                'containerd, lxc-monitord)' if key in USERNS_SYSCTLS else 'or the value does not stick'))
    verification = f'sysctl -n {key} prints {val}'
    return command, verify, undo, change, guard, verification


def _cve_pkg_remove_plan(pkg):
    log = '/var/log/syndex-cve-mitigations.log'
    command = [
        f'n=$(apt-get -s remove {pkg} 2>/dev/null | grep -c "^Remv ")',
        '[ -n "$n" ] && [ "$n" -le 1 ]' + STALE,
        f'mapped=$(for f in $(dpkg -L {pkg} 2>/dev/null | grep -E "^/(usr/)?(s?bin|lib)/" | head -n 40); do '
        f'grep -qs "$f" /proc/[0-9]*/maps 2>/dev/null && echo "$f"; done)',
        '[ -z "$mapped" ]' + STALE,
        f"ver=$(dpkg-query -W -f='${{Version}}' {pkg} 2>/dev/null)",
        f'sudo -n apt-get -y remove {pkg}' + STALE,
        f'printf "%s=%s\\n" {pkg} "$ver" | sudo -n tee -a {log} >/dev/null',
        f"[ \"$(dpkg-query -W -f='${{db:Status-Status}}' {pkg} 2>/dev/null)\" != \"installed\" ]" + STALE,
        'echo PLAN_CVE_MITIGATED',
    ]
    verify = (f"[ \"$(dpkg-query -W -f='${{db:Status-Status}}' {pkg} 2>/dev/null)\" != \"installed\" ] "
              "&& echo CVE_MITIGATED")
    undo = [
        f'v=$(grep -E "^{pkg}=" {log} 2>/dev/null | tail -n 1 | cut -d= -f2-)',
        f'[ -n "$v" ] || v=$(apt-cache policy {pkg} | sed -n "s/^ *Candidate: //p")',
        f'sudo -n apt-get -y install "{pkg}=$v" || exit 1',
        f"[ \"$(dpkg-query -W -f='${{db:Status-Status}}' {pkg} 2>/dev/null)\" = \"installed\" ] || exit 1",
        'echo PLAN_UNDONE',
    ]
    change = f'remove the unused package {pkg} (apt-get -y remove)'
    guard = ('PLAN_STALE when apt-get -s remove would remove more than the package itself (installed reverse deps, '
             'more than one Remv line) or a running process maps its files')
    verification = f'dpkg-query reports {pkg} as not installed'
    return command, verify, undo, change, guard, verification


def _cve_unit_mask_plan(unit):
    command = [
        f'systemctl is-enabled {unit} 2>/dev/null | grep -qx masked && {{ echo PLAN_STALE; exit 1; }}',
        f'sudo -n systemctl disable --now {unit}' + STALE,
        f'sudo -n systemctl mask {unit}' + STALE,
        f'[ "$(systemctl is-active {unit})" = "inactive" ]' + STALE,
        'echo PLAN_CVE_MITIGATED',
    ]
    verify = f'[ "$(systemctl is-active {unit})" = "inactive" ] && echo CVE_MITIGATED'
    undo = [
        f'sudo -n systemctl unmask {unit} || exit 1',
        f'sudo -n systemctl enable {unit} 2>/dev/null || true',
        'echo PLAN_UNDONE',
    ]
    change = f'disable --now and mask the systemd unit {unit}'
    guard = 'PLAN_STALE when the unit is already masked or does not end up inactive'
    verification = f'systemctl is-active {unit} reports inactive'
    return command, verify, undo, change, guard, verification


def _cve_sshd_option_plan(option, val):
    dropin = '/etc/ssh/sshd_config.d/90-syndex-cve.conf'
    if option == 'AcceptEnv':
        # drop-ins cannot remove AcceptEnv entries (they accumulate), so the fixed script comments them out
        command = [
            'found=0; for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do [ -f "$f" ] || continue; '
            'grep -q "^[[:space:]]*AcceptEnv" "$f" 2>/dev/null && { sudo -n sed -i -E '
            '"s/^([[:space:]]*)AcceptEnv/# syndex-cve: \\1AcceptEnv/" "$f" || { echo PLAN_STALE; exit 1; }; found=1; }; done',
            '[ "$found" = 1 ]' + STALE,
            'sudo -n sshd -t' + STALE,
            'sudo -n systemctl reload ssh' + STALE,
            '[ -z "$(sudo -n sshd -T 2>/dev/null | grep -i "^acceptenv ")" ]' + STALE,
            'echo PLAN_CVE_MITIGATED',
        ]
        verify = '[ -z "$(sshd -T 2>/dev/null | grep -i "^acceptenv ")" ] && echo CVE_MITIGATED'
        undo = [
            'for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do [ -f "$f" ] || continue; '
            'sudo -n sed -i -E "s/^# syndex-cve: ([[:space:]]*)AcceptEnv/\\1AcceptEnv/" "$f" 2>/dev/null; done',
            'sudo -n sshd -t || exit 1',
            'sudo -n systemctl reload ssh || exit 1',
            'echo PLAN_UNDONE',
        ]
        change = 'remove every AcceptEnv entry (comment them out in sshd_config and its drop-ins), sshd -t, reload'
        guard = 'PLAN_STALE when there is no AcceptEnv entry left to remove or sshd -t fails'
        verification = 'sshd -T lists no acceptenv line'
    else:
        command = [
            f'printf "{option} {val}\\n" | sudo -n tee {dropin} >/dev/null' + STALE,
            'sudo -n sshd -t' + STALE,
            'sudo -n systemctl reload ssh' + STALE,
            f'sudo -n sshd -T 2>/dev/null | grep -i "^{option} " | grep -qw "{val}"' + STALE,
            'echo PLAN_CVE_MITIGATED',
        ]
        verify = f'sshd -T 2>/dev/null | grep -i "^{option} " | grep -qw "{val}" && echo CVE_MITIGATED'
        undo = [
            f'sudo -n rm -f {dropin} || exit 1',
            'sudo -n sshd -t || exit 1',
            'sudo -n systemctl reload ssh || exit 1',
            'echo PLAN_UNDONE',
        ]
        change = f'set {option} {val} in the drop-in {dropin}, sshd -t, reload ssh'
        guard = 'PLAN_STALE when sshd -t fails or sshd -T does not show the target value'
        verification = f'sshd -T shows {option} {val}'
    return command, verify, undo, change, guard, verification


def _cve_setuid_strip_plan(path):
    command = [
        f'[ -u {path} ]' + STALE,
        f'sudo -n chmod u-s {path}' + STALE,
        f'[ ! -u {path} ]' + STALE,
        'echo PLAN_CVE_MITIGATED',
    ]
    verify = f'[ ! -u {path} ] && stat -c "%a %n" {path} && echo CVE_MITIGATED'
    undo = [
        f'sudo -n chmod u+s {path} || exit 1',
        f'[ -u {path} ] || exit 1',
        'echo PLAN_UNDONE',
    ]
    change = f'remove the setuid bit from {path} (chmod u-s)'
    guard = 'PLAN_STALE when the file is not setuid any more or the strip does not stick'
    verification = f'stat shows {path} without the setuid bit'
    return command, verify, undo, change, guard, verification


CVE_PLAN_BUILDERS = {
    'cve_module_block': lambda name: _cve_module_block_plan(name),
    'cve_sysctl': lambda name: _cve_sysctl_plan(*name.partition('=')[::2]),
    'cve_pkg_remove': lambda name: _cve_pkg_remove_plan(name),
    'cve_unit_mask': lambda name: _cve_unit_mask_plan(name),
    'cve_sshd_option': lambda name: _cve_sshd_option_plan(*name.partition('=')[::2]),
    'cve_setuid_strip': lambda name: _cve_setuid_strip_plan(name),
}


def _cve_template_plan(kind, name, host, service, finding, covers):
    if not _cve_name_valid(kind, name) or covers is None:
        return None
    command, verify, undo, change, guard, verification = CVE_PLAN_BUILDERS[kind](name)
    approval = ['Repair plan (CVE mitigation)']
    if finding:
        approval.append('Issue: ' + finding)
    approval.extend([
        'Change: ' + change + '.',
        'Before changing anything: ' + guard + '.',
        'Verification: ' + verification + '.',
        'Undo: a fixed reviewed script is attached (plan["undo"]).',
        'Risk: low; fixed standard template, needs operator approval and a kind enrolled in ssh.cve_mitigation_hosts.',
    ])
    if covers:
        approval.append('Covers: ' + ', '.join(covers) + '.')
    return {'host': host, 'service': service, 'template': f'{kind}:{name}', 'command': '\n'.join(command),
            'verify': verify, 'undo': '\n'.join(undo), 'covers': covers, 'force_approval': '\n'.join(approval)}


def template_plan(template, *, host, networks, protected_hosts, service=None, issue='', restart_id='', covers=None,
                  unprotected_names=()):
    """Return a reviewable standard plan, or None for a target outside policy. A protected host gets a plan too: it
    still needs enrollment, and it always waits for the operator (kuma_native_auto_policy, lab_recurring_candidate)."""
    if not isinstance(host, str) or not isinstance(template, str):
        return None
    host = host.strip()
    template = template.strip()
    match = TEMPLATE.fullmatch(template)
    wazuh_recovery = template in (WAZUH_AGENT_RECOVERY, WAZUH_AGENT_CLEAR_LOCK)
    housekeeping = HOUSEKEEPING.fullmatch(template)
    if not (match or wazuh_recovery or housekeeping or COMPOSE_RECOVERY.fullmatch(template)):
        return None
    try:
        address = IPv4Address(host)
    except ValueError:
        return None
    if not any(address in network and (network.prefixlen >= 31 or
                                       address not in (network.network_address, network.broadcast_address))
               for network in networks):
        return None
    if wazuh_recovery:
        command = [
            '[ "$(systemctl show --property=ActiveState --value wazuh-agent.service)" = failed ]'
            ' && [ "$(systemctl show --property=Id --value wazuh-agent.service)" = "wazuh-agent.service" ]' + STALE,
            'sudo -n systemctl restart wazuh-agent.service || exit 1',
            'sleep 5; systemctl is-active --quiet wazuh-agent.service && echo PLAN_OK || '
            '{ systemctl status --no-pager -n 20 wazuh-agent.service; exit 1; }',
        ]
        if template == WAZUH_AGENT_CLEAR_LOCK:
            command[0] = command[0].removesuffix(STALE) + (
                ' && [ "$(systemctl show --property=Result --value wazuh-agent.service)" = timeout ]'
                ' && [ "$(systemctl show --property=MainPID --value wazuh-agent.service)" = 0 ]'
                ' && [ "$(systemctl show --property=ControlPID --value wazuh-agent.service)" = 0 ]' + STALE
            )
            command[1:2] = [
                'sudo -n rmdir -- /var/ossec/var/start-script-lock' + STALE,
                'sudo -n systemctl start wazuh-agent.service || exit 1',
            ]
            return {'host': host, 'service': service, 'template': template, 'command': '\n'.join(command),
                    'force_approval': 'Remove the empty Wazuh startup lock and start the failed agent once. '
                                      'Stops if the unit has a process or the lock cannot be removed. '
                                      'Verify Wazuh manager check-in after startup.'}
        return {'host': host, 'service': service, 'template': template, 'command': '\n'.join(command),
                'force_approval': 'Restart the failed Wazuh agent once after approval. '
                                  'The plan stops if the unit has recovered. Verify manager check-in after restart.'}
    if not match:
        plan = (_housekeeping_plan if housekeeping else _compose_recovery_plan)(template, unprotected_names)
        if plan is None:
            return None
        command, approval = plan
        return {'host': host, 'service': service, 'template': template, 'command': '\n'.join(command),
                'force_approval': '\n'.join(approval)}
    if match.group(1):
        kind, name = match.group(1), match.group(2)
    else:
        kind, name = match.group(3), match.group(4)
    # a CVE mitigation disables or removes something, so ssh.unprotected_names never applies to it
    if name_protected(name, () if kind in CVE_KINDS else unprotected_names) or (kind.startswith('unit_') and not UNIT.fullmatch(name)):
        return None
    if kind.startswith('container_') and '@' in name:
        return None
    finding = _issue_text(issue)
    if kind in CVE_KINDS:
        return _cve_template_plan(kind, name, host, service, finding, _cve_covers(covers))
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


def build_repair_preview(request, networks, protected_hosts, unprotected_names=()):
    """Rebuild the plan from typed input. Unknown or invalid input yields no plan."""
    plan = template_plan(request.get('template'), host=request.get('host'),
                         networks=tuple(map(ip_network, networks)), protected_hosts=protected_hosts,
                         issue=request.get('issue'), restart_id=request.get('restart_id', ''),
                         covers=request.get('covers'), unprotected_names=unprotected_names)
    if plan is not None:
        payload = '\n'.join(plan[key] for key in ('host', 'template', 'command'))
        plan['preview_sha256'] = sha256(payload.encode()).hexdigest()
    return plan


def template_undo(template, *, host, networks, protected_hosts):
    """The fixed rollback script of a standard template (CVE mitigations carry one), or None."""
    plan = template_plan(template, host=host, networks=networks, protected_hosts=protected_hosts)
    if plan is None or not plan.get('undo'):
        return None
    return {'host': plan['host'], 'template': plan['template'], 'command': plan['undo']}


def _default_enrolled(default, host, template):
    """ssh.native_repair_default = {hosts, kinds, exclude}: standard repairs for many hosts at once. exclude holds
    workload names left out, with * as a wildcard (SQL twin: lab_repair_enrolled in sql/repair_native.sql)."""
    if not isinstance(default, dict) or not isinstance(template, str):
        return False
    hosts, kinds, exclude = (default.get(key) or [] for key in ('hosts', 'kinds', 'exclude'))
    if not all(isinstance(value, list) for value in (hosts, kinds, exclude)):
        return False
    kind, _, name = template.partition(':')
    if kind not in KIND_ENROLLMENT or kind not in kinds or host not in hosts or not name:
        return False
    return not any(re.fullmatch('.*'.join(map(re.escape, str(pattern).split('*'))), candidate)
                   for pattern in exclude for candidate in (name, name.removesuffix('.service'), *name.split(':')))


def repair_target_allowed(targets, host, template, cve_hosts=None, default=None):
    """Exact host -> [template] enrollment (ssh.native_repair_targets), plus kind enrollment for CVE
    mitigations: ssh.cve_mitigation_hosts = { "<ip>": ["cve_module_block", ...] } allows any
    "cve_module_block:*" template on that host. A workload entry "<kind>:*" (KIND_ENROLLMENT) enrolls every template of that kind on the host."""
    allowed = targets.get(host) if isinstance(targets, dict) else None
    if isinstance(allowed, list) and template in allowed:
        return True
    if isinstance(allowed, list) and isinstance(template, str):
        kind = template.partition(':')[0]
        if kind in KIND_ENROLLMENT and f'{kind}:*' in allowed:
            return True
    if _default_enrolled(default, host, template):
        return True
    if isinstance(template, str) and isinstance(cve_hosts, dict):
        kind = template.split(':', 1)[0]
        if kind in CVE_KINDS:
            enrolled = cve_hosts.get(host)
            if isinstance(enrolled, list) and kind in enrolled:
                return True
    return False


# ---- repair drafts: a script the Dispatcher wrote for one case. An admin approves the exact text, it runs once and
# never automatically. The hub and the jumphost gate both build it here and refuse the same things (docs/OPERATIONS.md).
DRAFT_SCRIPTS = {'precheck': 1200, 'script': 3000, 'verify': 1200, 'undo': 1500}
DRAFT_REFUSED = [(re.compile(pattern, re.I), why) for pattern, why in (
    (r'PLAN_', 'it uses a reserved result marker'),
    (r'(?:^|[\s;&|(`/])(?:ssh|scp|sftp|rsync|sshpass|nc|ncat|socat|telnet)\s', 'it reaches another host'),
    (r'(?:^|[\s;&|(`/])(?:eval|xxd|openssl|nohup|setsid|disown|crontab|systemd-run|screen|tmux)\s'
     r'|(?:^|[\n;&|(])\s*(?:sudo\s+(?:-\S+\s+)*)?(?:at|batch)\s|(?<![&>])&\s*(?:\n|$)', 'it hides or detaches a command'),
    (r'(?:^|[\n;&|({])\s*(?:sudo\s+(?:-\S+\s+)*)?\$[\w({]', 'it runs a command held in a variable'),
    (r'\b(?:python[\d.]*|perl|ruby|node|php)\s+(?:-\w+\s+)*(?:-\w*[cer]\b|-\s|<<)', 'it carries a program in another language'),
    (r'\bbase(?:32|64)\b|\\x[0-9a-f]{2}|\$\'', 'it decodes hidden text'),
    (r'(?:curl|wget)\b[\s\S]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*/)?(?:ba|da|z)?sh\b|<\(|(?:^|[\s;&|(])(?:source|\.)\s+/dev/', 'it runs downloaded code'),
    (r'(?:^|[\s;&|(){}/`])(?:reboot|poweroff|halt|shutdown|kexec|telinit|mkfs(?:\.\w+)?|wipefs|s?fdisk|sgdisk|parted|blkdiscard|dd)(?=[\s;&|)}`]|$)'
     r'|(?:>|of=|\btee\s)\s*/dev/(?!null\b|stdout\b|stderr\b|tty\b)', 'it can power off the host or overwrite a disk'),
    (r'\brm\b[^\n;&|]*\s-(?:[a-z]*r|-recursive)|\bfind\b[^\n]*\s-(?:delete|exec\S*\s+(?:\S*/)?rm)\b|\b(?:shred|truncate|unlink)\b', 'it deletes data'),
    (r'\b(?:docker|podman)\s+(?:\w+\s+)?(?:prune|rmi)\b|\b(?:docker|podman)\s+(?:volume|image|network|system)\s+(?:rm|remove|prune)\b'
     r'|\bcompose\b[^\n]*\bdown\b[^\n]*\s(?:-v|--volumes|--rmi)', 'it deletes container data'),
    (r'\b(?:zfs|zpool|lvremove|vgremove|pvremove|btrfs)\b[^\n]*\b(?:destroy|delete|rollback|remove|labelclear)\b|\b(?:lv|vg|pv)remove\b'
     r'|\b(?:pct|qm|pvesh|pvesm|ceph)\b[^\n]*\b(?:destroy|delete|purge|free|rollback)\b', 'it destroys storage or a guest'),
    (r'\b(?:DROP|TRUNCATE)\s+(?:TABLE|DATABASE|SCHEMA|ROLE|USER)\b|\bDELETE\s+FROM\b|\bdrop(?:db|user)\b', 'it deletes database data'),
    (r'\b(?:useradd|adduser|usermod|userdel|passwd|chpasswd|visudo|groupadd|gpasswd)\b|authorized_keys|sudoers|\.ssh\b|/etc/(?:shadow|gshadow|pam\.d)', 'it changes accounts or logins'),
    (r'\b(?:iptables|ip6tables|nft|ufw|firewall-cmd|pfctl)\b', 'it changes the firewall'),
    (r'\b(?:systemctl|service)\b[^\n]*\b(?:stop|disable|mask|kill)\b[^\n]*\b(?:ssh|sshd|networking|NetworkManager|systemd-networkd|pve[\w-]*|corosync)\b', 'it can cut off the host'),
)]
DRAFT_TEXT = '''# 1. Check. Nothing changes unless this succeeds.
precheck() {
<<precheck>>
}
# 2. The change.
change() {
<<script>>
}
# 3. Verify, for up to 60 seconds.
verify() {
<<verify>>
}
# 4. Roll back when the change or the verification fails.
undo() {
<<undo>>
}
( set -e; precheck ); [ $? = 0 ] || { echo PLAN_STALE; exit 1; }
( set -e; change ); if [ $? = 0 ]; then
  i=0; while [ $i -lt 12 ]; do sleep 5; ( set -e; verify ); [ $? = 0 ] && { echo PLAN_OK; exit 0; }; i=$((i+1)); done
fi
( set -e; undo ); [ $? = 0 ] && echo PLAN_UNDONE || echo PLAN_UNDO_FAILED
exit 1'''
DRAFT_FRAME = re.compile(re.sub('<<(\\w+)>>', r'(?P<\1>[\\s\\S]+?)', re.escape(DRAFT_TEXT)))
DRAFT_NOOP = re.compile(r'(?:\s*(?:#.*|true|:|exit 0|echo\b[^\n;&|`$]*)\s*(?:\n|$))+')


def draft_refusal(parts):
    """Why a draft's scripts may not be offered for approval, or None. Refusals are for what an approval should not
    cover at all; everything else is shown to the operator word for word."""
    import ssh_guard

    if not isinstance(parts, dict):
        return 'the draft has no scripts'
    for name, limit in DRAFT_SCRIPTS.items():
        value = parts.get(name)
        if not isinstance(value, str) or not value.strip():
            return f'the draft has no {name} script'
        if len(value) > limit:
            return f'the {name} script is longer than {limit} characters'
        # what cannot be seen on screen cannot be approved
        if any(not (char.isprintable() or char in '\n\t') for char in value):
            return f'the {name} script contains invisible characters'
        # a line continuation or quotes inside a word (r"m") would hide a command from the rules below
        joined = value.replace('\\\n', ' ')
        plain = re.sub(r'[\\"\']', '', joined)
        for text in (joined, plain, plain.replace('\n', ' ; ')):   # the shared guard reads one command line
            if ssh_guard.hard_denied(text):
                return 'it contains a hard-denied command'
            if ssh_guard.SECRET.search(text) or ssh_guard.prints_keys(text):
                return 'it touches a secret'
            if flagged := ssh_guard.dangerous(text):
                return flagged[0]
            for pattern, why in DRAFT_REFUSED:
                if pattern.search(text):
                    return why
    for name in ('precheck', 'script', 'verify'):
        if DRAFT_NOOP.fullmatch(parts[name]):
            return f'the {name} script does nothing'
    return None


def draft_syntax_error(text):
    """True when sh cannot parse the text. Parsing runs nothing (-n)."""
    import subprocess

    try:
        return subprocess.run(['sh', '-n'], input=text.encode(), capture_output=True, timeout=5).returncode != 0
    except (OSError, subprocess.SubprocessError):
        return True


def build_draft_preview(request, networks, draft_hosts, root_hosts=()):
    """(plan, None) or (None, reason). The plan's command is the whole script that runs and the approval shows."""
    host = request.get('host')
    try:
        address = IPv4Address(host if isinstance(host, str) else '')
    except ValueError:
        return None, 'the draft names no host address'
    if not any(address in network for network in map(ip_network, networks)):
        return None, 'the host is outside the configured networks'
    if not isinstance(draft_hosts, (list, tuple)) or host not in draft_hosts or host in (root_hosts or ()):
        return None, 'the host is not enrolled for repair drafts'
    if 'command' in request:   # an assembled draft: only the exact frame below is taken apart again
        match = DRAFT_FRAME.fullmatch(request['command']) if isinstance(request['command'], str) else None
        if match is None:
            return None, 'the script is not an assembled draft'
        parts = match.groupdict()
    else:
        parts = {name: request.get(name) for name in DRAFT_SCRIPTS}
    if why := draft_refusal(parts):
        return None, why
    parts = {name: value.strip('\n') for name, value in parts.items()}
    # inside a function, as in the frame: an unfinished here-document or quote would swallow the lines after it
    if any(draft_syntax_error('part() {\n' + value + '\n}') for value in parts.values()):
        return None, 'a script has a syntax error'
    command = DRAFT_TEXT
    for name in DRAFT_SCRIPTS:
        before, after = command.split(f'<<{name}>>')
        command = before + parts[name] + after
    if 'command' in request and command != request['command']:
        return None, 'the script is not an assembled draft'
    if draft_syntax_error(command):
        return None, 'the assembled script has a syntax error'
    template = 'draft:' + sha256(command.encode()).hexdigest()[:12]
    return {'host': host, 'template': template, 'command': command,
            'preview_sha256': sha256('\n'.join((host, template, command)).encode()).hexdigest()}, None


def draft_approval_text(draft, issue=''):
    """What the approval says above the script."""
    undo = draft.get('undo') or ''
    lines = ['Repair plan', 'Written by an agent for this case. Read the script: it runs once, exactly as shown, as root.']
    for label, key in (('Issue', None), ('Change', 'change'), ('Before changing anything', 'preconditions'),
                       ('Verification', 'verification'), ('Rollback', 'rollback')):
        value = _issue_text(issue if key is None else draft.get(key))[:600]
        if value:
            lines.append(f'{label}: {value}')
    lines.append('No automatic rollback: the undo step changes nothing.' if DRAFT_NOOP.fullmatch(undo)
                 else 'The rollback runs on its own if the change or its verification fails.')
    return '\n'.join(lines)
