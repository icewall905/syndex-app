// This host can run only the explicitly mapped guest's memory repair.
function lxcMemoryCandidate(c) {
  const pid = c.alertLog.match(/\bMemory cgroup out of memory: Killed process ([1-9][0-9]{0,9}) \(/)?.[1];
  const timestamp = Date.parse(c.alertTimestamp);
  if (c.candidateHost !== '192.0.2.7' || !pid || !Number.isFinite(timestamp)) return null;
  const seconds = Math.floor(timestamp / 1000);
  return {
    command: [
      "journalctl -k --since '@" + (seconds - 90) + "' --until '@" + (seconds + 90) + "' --no-pager | grep -E 'constraint=CONSTRAINT_MEMCG,.*oom_memcg=/lxc/201,.*pid=" + pid + ",'",
      "pct status 201",
      "pct config 201 | grep -E '^(hostname|memory|rootfs|lock):'",
      "cat /sys/fs/cgroup/lxc/201/memory.max",
      "grep '^oom_kill ' /sys/fs/cgroup/lxc/201/memory.events",
      "grep '^MemAvailable:' /proc/meminfo",
    ].join('; '),
  };
}

function lxcMemoryPlan(c, output) {
  if (!lxcMemoryCandidate(c)) return null;
  const oom = output.match(/^.*constraint=CONSTRAINT_MEMCG,.*oom_memcg=\/lxc\/201,.*pid=[0-9]+,.*$/m);
  const available = Number(output.match(/^MemAvailable:\s+([0-9]+) kB$/m)?.[1]);
  if (!oom || !/^status: running$/m.test(output) || !/^hostname: flaresolverr$/m.test(output) ||
      !/^rootfs: nvme_thin:vm-201-disk-0(?:,.*)?$/m.test(output) || /^lock:/m.test(output) ||
      !/^memory: 512$/m.test(output) || !/^536870912$/m.test(output) ||
      !/^oom_kill [1-9][0-9]*$/m.test(output) || !(available >= 2097152)) return null;
  const command = [
    "stale() { echo PLAN_STALE; exit 1; }",
    "cfg=$(sudo -n pct config 201) || stale",
    "printf '%s\\n' \"$cfg\" | grep -qx 'hostname: flaresolverr' || stale",
    "printf '%s\\n' \"$cfg\" | grep -Eq '^rootfs: nvme_thin:vm-201-disk-0(,.*)?$' || stale",
    "printf '%s\\n' \"$cfg\" | grep -qx 'memory: 512' || stale",
    "if printf '%s\\n' \"$cfg\" | grep -q '^lock:'; then stale; fi",
    "[ \"$(sudo -n pct status 201)\" = 'status: running' ] || stale",
    "[ \"$(cat /sys/fs/cgroup/lxc/201/memory.max)\" = '536870912' ] || stale",
    "grep -Eq '^oom_kill [1-9][0-9]*$' /sys/fs/cgroup/lxc/201/memory.events || stale",
    "awk '/^MemAvailable:/ { ok = ($2 >= 2097152) } END { exit !ok }' /proc/meminfo || stale",
    "sudo -n pct set 201 --memory 1024 || exit 1",
    "sudo -n pct config 201 | grep -qx 'memory: 1024' || exit 1",
    "[ \"$(sudo -n pct status 201)\" = 'status: running' ] || exit 1",
    "[ \"$(cat /sys/fs/cgroup/lxc/201/memory.max)\" = '1073741824' ] || { echo PLAN_MEMORY_NOT_LIVE; exit 1; }",
    "echo PLAN_MEMORY_LIVE",
  ].join('\n');
  return {
    host: c.candidateHost,
    service: 'FlareSolverr LXC 201 · Wazuh group #' + c.group_id,
    command,
    force_approval: [
      'Repair plan',
      'Finding: the kernel matched this alert to an OOM kill inside FlareSolverr LXC 201.',
      'Change: raise the running guest’s RAM cap from 512 to 1024 MiB. No restart or swap change.',
      'Preconditions: verify guest identity, current cap, running state, OOM counter and 2 GiB of available host RAM.',
      'Verification: confirm the config and the live cgroup limit both report 1024 MiB and the guest is running.',
      'If verification fails: report which check failed. No automatic restart or retry.',
    ].join('\n'),
  };
}
