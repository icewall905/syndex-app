"""Deterministic CVE mitigation catalog: the candidates the Wazuh agent can propose without an LLM.

Every entry is fixed and has five parts (see candidates()):
  match   when it applies, from intel (WP1 cve_intel), package facts (wazuh_native.package_snapshot) and host facts
  probe   one read-only ssh_check command (must pass hub/ssh_guard.py's read-only parser)
  plan    a fixed reviewed script with PLAN_STALE guards, ending in PLAN_CVE_MITIGATED (hub/repair_templates.py)
  verify  a read-only command that proves the mitigation on the host
  undo    a fixed script to roll the change back after patching

Executable mitigations are only these reviewed templates - never LLM-written scripts. A host may run a template
only when its KIND is enrolled for it in site ssh.cve_mitigation_hosts (repair_target_allowed).

Kernel path -> module mapping lives in kernel_modules(): one ssh_check running modinfo -n for the candidate
names derived from the fix commit's touched paths, plus modules.builtin and lsmod checks. module_proposals()
groups CVEs by module so one cve_module_block:<mod> proposal carries every CVE it mitigates in `covers`.
"""
import re
from ipaddress import ip_network

from repair_templates import CVE_ID, PKG_NAME, SYSCTL_ALLOWLIST, USERNS_SYSCTLS, template_plan


# ---------------------------------------------------------------- host policy

def kernel_in_container(host):
    """True when the host does NOT boot its own kernel package (LXC guest on a Proxmox node).

    Duplicated from the kernel_in_container shortcut (sql/wazuh_agent.sql wazuh_vuln_shortcut): a host whose
    running kernel is the node kernel (-pve) shares the hypervisor's kernel and never boots linux-image
    itself. `host` is the running-kernel string (package_snapshot facts["kernel"]) or a facts dict.
    """
    kernel = host.get('kernel') if isinstance(host, dict) else host
    return isinstance(kernel, str) and kernel.endswith('-pve')


# ---------------------------------------------------------------- kernel path -> module

# static table for common subsystems: source path prefix -> module name (None = fall through to the stem)
SUBSYSTEM_MODULES = {
    'net/sctp/': 'sctp',
    'fs/cifs/': 'cifs',
    'fs/smb/client/': 'cifs',
    'fs/smb/': 'cifs',
    'fs/nfs/': 'nfs',
    'fs/overlayfs/': 'overlay',
    'fs/9p/': '9p',
    'net/9p/': '9p',
    'net/ceph/': 'ceph',
    'net/netfilter/nf_tables': 'nf_tables',
    'net/netfilter/nf_conntrack': 'nf_conntrack',
    'net/netfilter/xt_': None,
    'drivers/block/nbd': 'nbd',
    'drivers/net/bonding/': 'bonding',
    'drivers/net/team/': 'team',
    'net/8021q/': '8021q',
    'security/apparmor/': 'apparmor',
    'fs/ext4/': 'ext4',
    'fs/xfs/': 'xfs',
    'fs/btrfs/': 'btrfs',
}


def path_candidates(path):
    """One kernel source path (from a fix commit's diff) -> candidate loadable module names.

    net/sctp/* -> sctp; fs/cifs and fs/smb/client -> cifs; drivers/net/wireless/<vendor>/... -> the vendor dir
    (iwlwifi); net/netfilter/nft_*.c -> the file stem; otherwise the file-name stem.
    """
    if not isinstance(path, str) or not path.strip():
        return []
    p = path.strip().strip('/')
    if p.startswith('drivers/net/wireless/'):
        parts = p.split('/')
        return [parts[-2]] if len(parts) >= 3 and parts[-2] else []
    for prefix, module in SUBSYSTEM_MODULES.items():
        if p.startswith(prefix) and module:
            return [module]
    out = []
    parts = p.split('/')
    if parts[0] == 'drivers' and len(parts) >= 3:   # drivers/gpu/drm/i915/x.c -> i915 (the driver's own dir)
        out.append(parts[-2].replace('-', '_'))
    stem = re.sub(r'\.(c|h|s|S)$', '', parts[-1]).replace('-', '_')
    out.append(stem)
    return [m for i, m in enumerate(out) if re.fullmatch(r'[A-Za-z0-9_]+', m) and m not in out[:i]]


def kernel_modules(kernel_paths, host, limit=12):
    """Map a fix commit's kernel paths to candidate modules and build ONE read-only ssh_check probe:
    modinfo -n per candidate, the modules.builtin check and lsmod. Returns
    {'host': ..., 'command': ..., 'candidates': [...]} or None."""
    if not isinstance(host, str) or not host.strip():
        return None
    candidates = []
    for path in kernel_paths or []:
        for candidate in path_candidates(path):
            if candidate not in candidates:
                candidates.append(candidate)
    candidates = candidates[:max(1, int(limit))]
    if not candidates:
        return None
    return module_probe(candidates, host)


def module_probe(candidates, host):
    """ONE read-only ssh_check probe for the given candidate module names (see kernel_modules)."""
    candidates = [c for c in candidates if isinstance(c, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', c)]
    if not candidates or not isinstance(host, str) or not host.strip():
        return None
    mods, alt = ' '.join(candidates), '|'.join(candidates)
    command = (
        f'for m in {mods}; do printf "%s: " "$m"; modinfo -n "$m" 2>/dev/null || echo none; done; '
        f'echo --builtin--; grep -E "/({alt})[.]ko$" /lib/modules/$(uname -r)/modules.builtin 2>/dev/null; '
        f'echo --lsmod--; lsmod | grep -E "^({alt}) "; '
        # blocked by an earlier cve_module_block (or by hand): loadable and unused, but nothing left to do
        f'echo --blocked--; grep -hoE "^install ({alt}) /bin/(false|true)" /etc/modprobe.d/*.conf 2>/dev/null; true'
    )   # no match is a normal answer, not a failed probe
    return {'host': host.strip(), 'command': command, 'candidates': candidates}


def parse_kernel_probe(output):
    """Interpret kernel_modules() probe output:
    {'loadable': {mod: path}, 'builtin': [...], 'loaded': [...], 'blocked': [...]}."""
    result = {'loadable': {}, 'builtin': [], 'loaded': [], 'blocked': []}
    if not isinstance(output, str):
        return result
    output, _, blocked = output.partition('\n--blocked--')
    for line in blocked.splitlines():
        words = line.split()
        if len(words) == 3 and words[0] == 'install' and words[1] not in result['blocked']:
            result['blocked'].append(words[1])
    parts = re.split(r'^--(builtin|lsmod)--$', output, flags=re.M)
    for line in (parts[0] if parts else '').splitlines():
        m = re.match(r'^([A-Za-z0-9_-]+): (\S.*)$', line.strip())
        if m and m.group(2) != 'none':
            result['loadable'][m.group(1)] = m.group(2)
    if len(parts) >= 3:
        for line in parts[2].splitlines():
            base = line.strip().rsplit('/', 1)[-1]
            if base.endswith('.ko'):
                result['builtin'].append(base[:-3])
    if len(parts) >= 5:
        for line in parts[4].splitlines():
            words = line.split()
            if words and words[0] != 'Module':      # lsmod header
                result['loaded'].append(words[0])
    return result


# ---------------------------------------------------------------- read-only probes (ssh_check)

def sysctl_probe(key):
    """Read-only probe for cve_sysctl:<key>=<val>: current value, plus consumer detection for userns keys."""
    if key not in SYSCTL_ALLOWLIST:
        return None
    command = f'sysctl -n {key} 2>/dev/null'
    if key in USERNS_SYSCTLS:
        command += ('; for c in docker podman lxc lxc-start lxc-monitord dockerd containerd; do '
                    'command -v "$c" >/dev/null 2>&1 && echo "consumer:$c"; '
                    'pgrep -x "$c" >/dev/null 2>&1 && echo "running:$c"; done')
    return command + '; true'


def package_probe(pkg):
    """Read-only probe for cve_pkg_remove:<pkg>: installed reverse deps, simulated Remv lines, mapped files."""
    if not isinstance(pkg, str) or not PKG_NAME.fullmatch(pkg):
        return None
    return (f'apt-cache rdepends --installed {pkg} 2>/dev/null; '
            f'apt-get -s remove {pkg} 2>/dev/null | grep "^Remv "; '
            f'for f in $(dpkg -L {pkg} 2>/dev/null | grep -E "^/(usr/)?(s?bin|lib)/" | head -n 40); do '
            f'grep -qs "$f" /proc/[0-9]*/maps 2>/dev/null && echo "mapped:$f"; done; true')


def unit_probe(unit):
    """Read-only probe for cve_unit_mask:<unit>: state, enabled state, listeners naming the unit."""
    if not isinstance(unit, str) or not unit.endswith('.service'):
        return None
    return (f'systemctl is-active {unit} 2>/dev/null; systemctl is-enabled {unit} 2>/dev/null; '
            f'ss -ltn 2>/dev/null | grep -i "{unit}"; true')


def sshd_probe():
    """Read-only probe for cve_sshd_option:*: the effective sshd config for the allowlisted options."""
    return 'sshd -T 2>/dev/null | grep -iE "^(acceptenv|logingracetime|allowagentforwarding|x11forwarding) "; true'


def setuid_probe(path):
    """Read-only probe for cve_setuid_strip:<path>: mode, owner and whether the setuid bit is set."""
    if not isinstance(path, str) or not path.startswith('/'):
        return None
    return f'stat -c "%a %U %n" {path} 2>/dev/null; [ -u {path} ] && echo setuid-present; true'


# ---------------------------------------------------------------- deterministic match tables

# well-known CVE -> mitigation hints (WP8 fixtures); the catalog only proposes what is listed here or derived
# from kernel_paths / package facts below
CVE_SYSCTL_HINTS = {
    'CVE-2024-1086': ('user.max_user_namespaces=0',),
    'CVE-2023-0386': ('user.max_user_namespaces=0',),
    'CVE-2022-0492': ('kernel.unprivileged_userns_clone=0',),
}
CVE_SSHD_HINTS = {
    'CVE-2024-6387': ('LoginGraceTime=0',),
    'CVE-2023-38408': ('AllowAgentForwarding=no',),
}
CVE_SETUID_HINTS = {
    'CVE-2021-4034': ('/usr/bin/pkexec',),
}
# kernel path fragment -> sysctl hint
PATH_SYSCTL_HINTS = (
    ('io_uring', 'kernel.io_uring_disabled=2'),
    ('bpf', 'kernel.unprivileged_bpf_disabled=1'),
    ('userns', 'user.max_user_namespaces=0'),
    ('overlay', 'user.max_user_namespaces=0'),
    ('redirect', 'net.ipv4.conf.all.accept_redirects=0'),
)


def _workaround_text(intel):
    text = []
    for key in ('workarounds', 'statements'):
        for item in intel.get(key) or []:
            if isinstance(item, dict) and isinstance(item.get('text'), str):
                text.append(item['text'])
    return ' '.join(text)


def _nets(networks):
    return tuple(ip_network(n) for n in networks)


def _entry(kind, name, host, networks, protected_hosts, covers, match, probe, service=None, issue=''):
    plan = template_plan(f'{kind}:{name}', host=host, networks=_nets(networks),
                         protected_hosts=protected_hosts or set(), service=service, issue=issue, covers=covers)
    if plan is None:
        return None
    return {'template': plan['template'], 'kind': kind, 'name': name, 'covers': plan['covers'], 'match': match,
            'probe': probe, 'plan': plan['command'], 'verify': plan['verify'], 'undo': plan['undo']}


def candidates(intel, facts, host, *, cve=None, networks=(), protected_hosts=()):
    """All deterministic catalog entries for one CVE on one host.

    intel: the WP1 cve_intel record (kernel_paths, workarounds, statements, ...); facts: package_snapshot
    facts for the affected package (package, installed, source, kernel, ...); host: the target address;
    cve: the CVE id (defaults to intel["cve"]). Each returned entry has the five parts match/probe/plan/
    verify/undo plus template/kind/name/covers. Empty when nothing matches or the plan is outside policy
    (protected host, wrong network, container for kernel templates).
    """
    intel = intel if isinstance(intel, dict) else {}
    facts = facts if isinstance(facts, dict) else {}
    raw_cve = cve if isinstance(cve, str) and cve else intel.get('cve')
    cve = raw_cve.upper() if isinstance(raw_cve, str) and CVE_ID.fullmatch(raw_cve) else ''
    covers = [cve] if cve else []
    paths = [p for p in (intel.get('kernel_paths') or []) if isinstance(p, str)]
    entries = []

    def add(kind, name, match, probe):
        entry = _entry(kind, name, host, networks, protected_hosts, covers, match, probe,
                       service=facts.get('package'),
                       issue=(f'{cve} mitigation candidate' if cve else 'CVE mitigation candidate'))
        if entry is not None:
            entries.append(entry)

    # 1 kernel module blocks (only on hosts that boot their own kernel, never LXC)
    kernel = facts.get('kernel')
    if paths and isinstance(host, str) and not kernel_in_container(kernel):
        probe = kernel_modules(paths, host)
        if probe:
            for module in probe['candidates']:
                add('cve_module_block', module,
                    {'kernel_paths': paths, 'kernel': kernel, 'boots_kernel': True}, probe['command'])
    # 2 sysctl hardening
    hints = set(CVE_SYSCTL_HINTS.get(cve, ()))
    for fragment, hint in PATH_SYSCTL_HINTS:
        if any(fragment in p for p in paths):
            hints.add(hint)
    for hint in sorted(hints):
        add('cve_sysctl', hint, {'cve': cve, 'kernel_paths': paths, 'hint': hint}, sysctl_probe(hint.partition('=')[0]))
    # 3 unused package removal (userland deb, not a kernel package)
    pkg = facts.get('package')
    if (isinstance(pkg, str) and pkg and facts.get('installed')
            and not str(facts.get('source') or '').startswith('linux')):
        add('cve_pkg_remove', pkg, {'package': pkg, 'installed': facts.get('installed')}, package_probe(pkg))
    # 4 sshd options
    text = _workaround_text(intel)
    sshd_hints = set(CVE_SSHD_HINTS.get(cve, ()))
    if facts.get('package') == 'libc6' and re.search(r'acceptenv', text, re.I):
        sshd_hints.add('AcceptEnv=-')
    for hint in sorted(sshd_hints):
        add('cve_sshd_option', hint, {'cve': cve, 'hint': hint}, sshd_probe())
    # 5 setuid helper strip
    for path in CVE_SETUID_HINTS.get(cve, ()):
        add('cve_setuid_strip', path, {'cve': cve, 'hint': path}, setuid_probe(path))
    # 6 unit mask for a systemd unit named in the intel text
    for unit in sorted(set(re.findall(r'\b([a-zA-Z0-9][a-zA-Z0-9_.@-]{0,119}\.service)\b', text))):
        add('cve_unit_mask', unit, {'cve': cve, 'unit_named_in_intel': unit}, unit_probe(unit))
    return entries


def module_matches_source(ko_path, source_path):
    """True when the module file modinfo found lives where the fixed source file does. A bare stem such as
    core or amd resolves to an unrelated module elsewhere in the tree (misc/c2port/core.ko for a
    drivers/net/.../core.c fix), and blocking that would mitigate nothing."""
    if not isinstance(ko_path, str) or '/kernel/' not in ko_path or not isinstance(source_path, str):
        return False
    ko_dir = ko_path.split('/kernel/', 1)[1].rsplit('/', 1)[0].split('/')
    src_dir = source_path.strip().strip('/').rsplit('/', 1)[0].split('/')
    common = 0
    for a, b in zip(ko_dir, src_dir):
        if a != b:
            break
        common += 1
    return common == min(len(ko_dir), len(src_dir)) or common >= 4


def module_proposals(cve_paths, host, *, networks=(), protected_hosts=(), probe_output=None):
    """Group kernel CVEs by loadable module: cve_paths = {cve: [kernel paths]} -> one cve_module_block:<mod>
    entry per module whose `covers` lists every CVE on that host the block mitigates. With probe_output (the
    kernel_modules() ssh_check result on the host) only loadable modules are proposed (builtin ones are
    skipped: they cannot be blocked)."""
    if not isinstance(cve_paths, dict) or not isinstance(host, str):
        return []
    parsed = parse_kernel_probe(probe_output) if probe_output else None
    groups = {}
    for cve, paths in cve_paths.items():
        if not isinstance(cve, str) or not CVE_ID.fullmatch(cve):
            continue
        probe = kernel_modules(paths, host)
        if not probe:
            continue
        for module in probe['candidates']:
            if parsed is not None and not any(module in path_candidates(p) and module_matches_source(parsed['loadable'].get(module), p)
                                              for p in paths if isinstance(p, str)):
                continue
            group = groups.setdefault(module, {'covers': [], 'probe': probe['command']})
            if cve.upper() not in group['covers']:
                group['covers'].append(cve.upper())
    entries = []
    for module, group in groups.items():
        entry = _entry('cve_module_block', module, host, networks, protected_hosts, group['covers'],
                       {'kernel_paths': {k: v for k, v in cve_paths.items()}, 'grouped_by_module': True},
                       group['probe'], issue='kernel CVE batch on this host')
        if entry is not None:
            entries.append(entry)
    return entries
