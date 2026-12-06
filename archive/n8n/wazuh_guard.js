const input = $('Start').first().json;
const host = String(input.host || '').trim();
const NMAP_NETS = ['192.0.2.', '198.51.100.'];   // /24 prefixes nmap may scan; wazuh_build.py fills in site.networks
let command = String(input.command || '').replace(/[  -​  　﻿]/g, ' ').trim();
// Write access: the global switch, or a "Take action" fix run granted to this very execution.
const granted = String($input.first().json.granted) === 'true';
// Write access only for a fix run whose plan Robin approved (wazuh_remediation running, this execution).
// Triage, checks and plan runs are always read-only, whatever the auto-fix switch says.
const autoRemediate = granted;
const calls = Number($input.first().json.calls || 0), maxCalls = Number($input.first().json.max_calls || 10);

// Settings › Repair approvals: read-only rules (sub-command prefixes, kuma_readonly_rules) and the safety judge mode.
let ALLOW = $input.first().json.allow || [];
if (typeof ALLOW === 'string') { try { ALLOW = JSON.parse(ALLOW); } catch (e) { ALLOW = []; } }
ALLOW = (Array.isArray(ALLOW) ? ALLOW : []).map(p => String(p).replace(/\s+/g, ' ').trim()).filter(Boolean);
const judgeOn = ['readonly', 'all'].includes(String($input.first().json.judge_mode || 'off'));
let piece = '';   // the sub-command the parser refused (shown in Rejected commands, where it can become a rule)
// judgeable: refused by the parser (not a limit or hard rule), so syndex-judge may take a look when it is switched on
const block = (reason, judgeable = false) => [{ json: { allowed: 'no', host, command, reason, piece, judge: judgeable && judgeOn ? 'yes' : 'no' } }];
if (!host) return block('missing host: call ssh_check again with host=<IP or hostname> and command=<the command>');
if (!/^[A-Za-z0-9._:-]{1,253}$/.test(host)) return block(`invalid host "${host}" - pass a bare IP or hostname`);
if (!command) return block('missing command: call ssh_check again with host=<IP or hostname> and command=<the command>');
if (calls > maxCalls) return block(`TOOL BUDGET USED (${maxCalls} commands). Stop investigating and output the final JSON now`);
// Wall time: the first ssh_check of this execution starts the clock (wazuh.max_run_minutes, default 20).
const elapsed = Number($input.first().json.elapsed_s || 0), maxMinutes = Number($input.first().json.max_minutes || 20);
if (!granted && maxMinutes > 0 && elapsed > maxMinutes * 60)
  return block(`TIME LIMIT (${maxMinutes} min since your first command). Stop calling ssh_check and output the final JSON now from what you have; list what you could not check in your recommendations`);
const blocked = Number($input.first().json.blocked || 0), maxBlocked = Number($input.first().json.max_blocked || 5);
if (!granted && blocked >= maxBlocked)
  return block(`${blocked} commands in this run were already BLOCKED. Stop calling ssh_check and output the final JSON now; list what you could not check, and any change that is needed, in your recommendations`);

// Only as a command word (start, after ; & | ( sudo, or as a systemctl verb) - not in paths like /var/run/reboot-required.
const CMDPOS = '(?:^|[;&|(`]\\s*|\\bsudo\\s+(?:-\\S+\\s+)*|\\bnohup\\s+|\\btimeout\\s+\\S+\\s+)';
const POWER = new RegExp(CMDPOS + '(?:\\S*/)?(?:reboot|shutdown|poweroff|halt|init\\s+[06])(?![\\w.-])|\\bsystemctl\\s+(?:[^\\s;&|]+\\s+)*(?:reboot|poweroff|halt|kexec)\\b', 'i');
const DISK = new RegExp(CMDPOS + '(?:\\S*/)?(?:mkfs(?:\\.\\w+)?|wipefs)(?![\\w-])|' + CMDPOS + '(?:\\S*/)?(?:fdisk|sfdisk|parted)\\s+(?!-l\\b)\\S|\\brm\\s+-[a-z]*r[a-z]*\\s+\\/(\\s|$)', 'i');
const HARD_DENY = { test: s => POWER.test(s) || DISK.test(s) };
if (autoRemediate) {
  // Approved-plan run: no per-command approvals. Disk wiping is never allowed; power only if the plan said so.
  if (DISK.test(command)) return block('disk-destroying command - never allowed');
  if (POWER.test(command) && String($input.first().json.allows_power) !== 'true') return block('reboot/shutdown is not in the approved plan - report it in follow_up');
  return [{ json: { allowed: 'yes', host, command, force: '', mode: 'approved-plan' } }];
}
if (HARD_DENY.test(command)) return block('hard-denied command');

// ---------------------------------------------------------------- read-only mode
// A small shell parser: pipes, ; && || and newlines split commands; for/while/until/if/case-free
// control flow, VAR=value, $( ) and <( ) are fine when every command inside is itself read-only.
// Commands already run as root: a leading sudo is ignored. Writes stay impossible: no > except
// to /dev/null, no tee/cp/mv/rm/apt install, no package or service changes.
// Public CA certificates (/etc/ssl/certs, /usr/share/ca-certificates, the Java cacerts store) are not secrets.
if (/(\/etc\/(g?shadow|sudoers)|id_rsa|id_ed25519|\.pem\b|\.key\b|private|\bapi[-_]?keys?\b)/i.test(command.replace(/\/(etc\/ssl\/certs|usr\/share\/ca-certificates(\/[\w-]+)?)\/[\w-][\w.-]*\.(pem|crt)(?![\w\/.-])/g, '')))
  return block('reading secrets is not allowed');
const SIMPLE = new Set(['ps','top','free','df','du','uptime','w','who','whoami','last','lastb','lastlog','id','hostname',
  'uname','dmesg','ss','netstat','cat','tail','head','grep','egrep','zgrep','zcat','wc','sort','uniq','cut','tr','ls','stat',
  'getent','lsof','vmstat','iostat','mpstat','pidstat','date','timedatectl','sha256sum','md5sum','file','lsblk','findmnt',
  'crontab','journalctl','systemctl','docker','ip','find','iptables','nft','ufw','fail2ban-client','pgrep','sar','free',
  'nproc','lscpu','users','faillog','pveversion','pct','qm','zpool','zfs','smartctl','sensors','awk','sed','xargs','column','basename','dirname','readlink','realpath','sleep',
  'pwd','nvme','pvs','lvs','vgdisplay','redis-cli',
  'echo','printf','true','hostnamectl','lsmod','apt-cache','dpkg','dpkg-query','timeout','nmap','arp','wg',
  'systemd-detect-virt','which','lsb_release','ping','apt']);
// nmap (Scout): discovery and connect scans as before; SYN/version/OS/UDP and the three safe name scripts only
// against ONE host with a --max-rate of at most 50 packets/s. Targets inside NMAP_NETS only (wazuh_build.py fills in site.networks).
function nmapBad(rest) {
  const t = rest.split(/\s+/).filter(Boolean), SCRIPTS = new Set(['nbstat', 'dns-service-discovery', 'upnp-info']);
  const FLAG = /^(-sn|-sT|-sS|-sU|-sV|-O|-Pn|-n|-R|-F|--open|--version-light|--osscan-limit|-T[2-4])$/;
  const targets = []; let deep = false, rate = null;
  for (let i = 0; i < t.length; i++) {
    const x = t[i], v = t[i + 1] || '';
    if (FLAG.test(x)) { if (/^(-sS|-sU|-sV|-O)$/.test(x)) deep = true; continue; }
    if (x === '-oX' || x === '-oG') { if (v !== '-') return 'nmap: output to stdout only (-oX -)'; i++; continue; }
    if (x === '-p') { if (!/^\d{1,5}([,-]\d{1,5})*$/.test(v)) return 'nmap: -p takes port numbers'; i++; continue; }
    if (x === '--top-ports') { if (!/^\d{1,4}$/.test(v) || +v > 1000) return 'nmap: --top-ports 1-1000'; i++; continue; }
    if (x === '--host-timeout') { if (!/^\d{1,4}[sm]?$/.test(v)) return 'nmap: --host-timeout like 150s'; i++; continue; }
    if (x === '--max-retries') { if (!/^[0-3]$/.test(v)) return 'nmap: --max-retries 0-3'; i++; continue; }
    if (x === '--max-rate') { if (!/^\d{1,2}$/.test(v) || +v < 1 || +v > 50) return 'nmap: --max-rate 1-50'; rate = +v; i++; continue; }
    if (x === '--script') { if (!v.split(',').every(s => SCRIPTS.has(s))) return 'nmap: scripts nbstat, dns-service-discovery, upnp-info only'; deep = true; i++; continue; }
    if (/^\d{1,3}(\.\d{1,3}){3}(\/(2[4-9]|3[0-2]))?$/.test(x)) { targets.push(x); continue; }
    return `nmap: "${x}" is not allowed`;
  }
  if (!targets.length) return 'nmap: give a target';
  if (!targets.every(a => NMAP_NETS.some(p => a.startsWith(p)))) return 'nmap: only ' + NMAP_NETS.map(p => p + '0/24').join(' and ');
  if (deep && (targets.length !== 1 || targets[0].includes('/'))) return 'nmap: SYN/version/OS/UDP/script scans take one host';
  if (deep && rate === null) return 'nmap: SYN/version/OS/UDP/script scans need --max-rate (at most 50)';
  return null;
}
['jq','tac','nl','seq','diff','cmp','comm','strings','od','xxd','hexdump','sha1sum','sha512sum','base64','getconf','groups',
 'paste','fold','rev','expr','dig','host','nslookup','resolvectl','lspci','lsusb','dmidecode','mount','keytool','openssl',
 'apt-get','needrestart','debsecan','pvesh','pvesm','ha-manager','curl','test','[','[[','read','cd','set','exit','return',
 'break','continue','false',':','command','type','export','shift','wait','sh','bash','printenv',
 'modinfo','sysctl','pip','pip3','snap','rfkill','blkid','gzip','gunzip','ldconfig','rpcinfo','virsh','apt-mark','nc','lxc-info',
 'tune2fs','dumpe2fs','nm','readelf','objdump','dpkg-parsechangelog','sshd','swapon','bluetoothctl','arch','loginctl','mokutil',
 'lsattr','dkms','modprobe','iscsiadm','exportfs','nvidia-smi','pfctl','pm2','canonical-livepatch','agent_control','pg_isready','.','source','java','node','nginx','gs','glances'].forEach(c => SIMPLE.add(c));
// /dev/tcp port probe to a lab address, only the empty-write forms (echo > ..., : > ..., cat < /dev/null > ...)
const TCP_PROBE = /(^|[;&|(]\s*|\bbash\s+-c\s+['"])(?:echo|:|cat\s+<\s*\/dev\/null)\s*>\s*\/dev\/tcp\/(?:198\.51\.100|192\.0\.2)\.\d{1,3}\/\d{1,5}(?=\s|;|\||&|['"]|\)|$)/g;
const BAD_ENV = /^(PATH|LD_\w*|IFS|BASH_ENV|ENV|PROMPT_COMMAND|PS4|SHELLOPTS|BASHOPTS|GCONV_PATH|PYTHON\w*|PERL\w*|NODE_OPTIONS)=/;
const LAB_URL = /^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|[\w.-]+\.(example\.net|lan|local|internal))(:\d+)?(\/\S*)?$/i;
const CVE_URL = /^https:\/\/(security-tracker\.debian\.org\/tracker\/|ubuntu\.com\/security\/(cves\/)?|cveawg\.mitre\.org\/api\/cve\/|nvd\.nist\.gov\/vuln\/detail\/|access\.redhat\.com\/security\/cve\/)CVE-\d{4}-\d{4,7}(\.json)?$/i;
const unq = s => s.replace(/^'([\s\S]*)'$/, '$1').replace(/^"([\s\S]*)"$/, '$1');
function curlBad(t) {
  const ARG = /^(-m|--max-time|--connect-timeout|-w|--write-out|-H|--header|-A|--user-agent|--retry|--max-redirs|--max-filesize|--cacert|--resolve|-X|--request|-o|--output|-D|--dump-header|--unix-socket|-r|--range|--url)$/;
  let urls = 0;
  if (t.length === 1 && /^(-V|--version)$/.test(t[0])) return null;
  for (let i = 0; i < t.length; i++) {
    const token = t[i];
    if (i === 0 && /^(?:-q|--disable)$/.test(token)) continue;
    const attached = /^(--(?:url|max-time|connect-timeout|max-redirs|max-filesize|output|dump-header|request))=([\s\S]*)$/.exec(token)
      || /^(-m)(\d+(?:\.\d+)?)$/.exec(token)
      || /^(-[oD])(\/dev\/null|-)$/.exec(token);
    const x = attached ? attached[1] : token;
    if (!attached && (/^-[sSfLkIivg46]+$/.test(x) || /^--(silent|show-error|fail|fail-with-body|location|insecure|head|include|compressed|verbose|globoff|no-progress-meter|http1\.[01]|http2|ipv4|ipv6)$/.test(x))) continue;
    let url = unq(token);
    if (ARG.test(x)) {
      if (!attached && i + 1 === t.length) return `curl: ${x} needs a value`;
      const value = attached ? attached[2] : t[++i];
      const v = unq(value);
      if (/^(-X|--request)$/.test(x) && !/^(GET|HEAD)$/i.test(v)) return 'curl: GET or HEAD only';
      if (/^(-o|--output)$/.test(x) && v !== '/dev/null') return 'curl: -o /dev/null only';
      if (/^(-D|--dump-header)$/.test(x) && v !== '-' && v !== '/dev/null') return 'curl: dump headers to stdout or /dev/null only';
      if (x === '--url' && /[$\\`]|__SUB__/.test(v)) return 'curl: --url needs a literal URL';
      if (/^--unix-socket$/.test(x) && v !== '/var/run/docker.sock') return 'curl: --unix-socket /var/run/docker.sock only';
      if (x !== '--url') continue;
      url = v;
    } else if (/^-/.test(token)) {
      return `curl: ${token} is not allowed (read-only GET/HEAD; no -d, -F, -T, -K, -O)`;
    }
    if (!LAB_URL.test(url) && !CVE_URL.test(url) && !(t.includes('--unix-socket') && /^https?:\/\/(localhost|docker)\//.test(url))) return 'curl: lab addresses (localhost, 10.x, 192.168.x, *.example.net, *.lan) or one CVE page (https://security-tracker.debian.org/tracker/CVE-..., https://ubuntu.com/security/CVE-....json, https://cveawg.mitre.org/api/cve/CVE-..., https://nvd.nist.gov/vuln/detail/CVE-...); use web_search for anything else';
    urls++;
  }
  return urls ? null : 'curl: give a URL';
}
// $( ... ), <( ... ) and $(( ... )): check what runs inside, replace it with a placeholder word.
function substitutions(cmd, depth) {
  let out = '', q = null;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (q === "'") { out += c; if (c === "'") q = null; continue; }
    if (c === '\\') { out += c + (cmd[i + 1] || ''); i++; continue; }
    if (c === '`') return { err: 'use $( ) instead of backticks' };
    if (c === '"') { q = q ? null : '"'; out += c; continue; }
    if (c === "'" && !q) { q = "'"; out += c; continue; }
    const arith = c === '$' && cmd[i + 1] === '(' && cmd[i + 2] === '(';
    if ((c === '$' || (c === '<' && !q)) && cmd[i + 1] === '(') {
      let d = 0, j = i + 1, qq = null;
      for (; j < cmd.length; j++) {
        const k = cmd[j];
        if (qq) { if (k === qq) qq = null; else if (k === '\\' && qq === '"') j++; continue; }
        if (k === "'" || k === '"') { qq = k; continue; }
        if (k === '(') d++;
        else if (k === ')' && --d === 0) break;
      }
      if (j >= cmd.length) return { err: 'unbalanced $( )' };
      const inner = cmd.slice(i + (arith ? 3 : 2), arith ? j - 1 : j);
      if (arith) { if (!/^[\w\s+\-*\/%()<>=!&|,$?:]*$/.test(inner)) return { err: 'arithmetic $(( )) with odd characters' }; out += '0'; }
      else { const r = check(inner, depth + 1); if (r) return { err: `inside ${c}( ): ${r}` }; out += c === '<' ? '/dev/null' : '__SUB__'; }
      i = j; continue;
    }
    out += c;
  }
  return q ? { err: 'unbalanced quotes' } : { cmd: out };
}
function split(cmd) {
  const segs = ['']; let bare = '', q = null;
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i];
    if (q) { if (c === q) q = null; else if (c === '\\' && q === '"') { segs[segs.length - 1] += c + (cmd[i + 1] || ''); i++; continue; } segs[segs.length - 1] += c; continue; }
    if (c === '\\') { segs[segs.length - 1] += c + (cmd[i + 1] || ''); i++; continue; }
    if (c === "'" || c === '"') { q = c; segs[segs.length - 1] += c; continue; }
    if ((c === '&' && cmd[i + 1] === '&') || (c === '|' && cmd[i + 1] === '|')) { segs.push(''); i++; continue; }
    if (c === '|' || c === ';' || c === '\n' || c === '\r') { segs.push(''); continue; }
    segs[segs.length - 1] += c; bare += c;
  }
  return q ? null : { segs: segs.map(s => s.trim()).filter(Boolean), bare };
}
// words of a segment, keeping quoted strings together
const words = s => (s.match(/(?:[^\s'"]+|'[^']*'|"(?:[^"\\]|\\.)*")+/g) || []);
function check(cmd, depth) {
  if (depth > 4) return 'nested too deeply';
  const sub = substitutions(cmd, depth);
  if (sub.err) return sub.err;
  // harmless redirects: to /dev/null, stderr to stdout, input from a file, here-strings
  const c2 = sub.cmd.replace(TCP_PROBE, '$1true').replace(/(^|\s)(?:[12&]?>>?\s*\/dev\/null|2>&1|>&2)(?=\s|;|\||&|\)|$)/g, '$1');
  if (/<<(?!<)/.test(c2.replace(/'[^']*'|"(?:[^"\\]|\\.)*"/g, ''))) return 'no here-documents (<<); use a here-string <<< or a pipe';
  const sc = split(c2);
  if (!sc) return 'unbalanced quotes';
  if (/>/.test(sc.bare)) return 'no > redirection except to /dev/null (2>/dev/null, >/dev/null, 2>&1) - the shell is read-only';
  if (/&/.test(sc.bare)) return 'no background & - run commands one after another with ; or &&';
  for (const seg of sc.segs) { const r = segment(seg, depth); if (r) return r; }
  return null;
}
// awk: no system(), getline, close/fflush or print/printf output to a file or command. Comparisons, || and
// regex alternation are fine. Strings and /regex/ literals are blanked before looking.
function awkBad(rest) {
  if (/system\s*\(|getline|\|&|\bclose\s*\(|\bfflush\b|ENVIRON|\bPROCINFO\b/.test(rest)) return true;
  const prog = rest.replace(/"(?:[^"\\]|\\.)*"/g, '""').replace(/(^|[\s{(,!~&|;'])\/(?:[^\/\\\n]|\\.)+\//g, '$1//');
  return /\bprintf?\b[^;}\n]*?(>|\|(?!\|))/.test(prog.replace(/\|\|/g, ' OR '));
}
const HINT = {
  ssh: 'to look at another host call ssh_check again with host=<that host>',
  scp: 'to look at another host call ssh_check again with host=<that host>',
  ldd: 'use readelf -d <binary> (or objdump -p) to see linked libraries',
  python3: 'no interpreters; use grep/awk/jq', python: 'no interpreters; use grep/awk/jq', perl: 'no interpreters; use grep/awk/jq',
  sqlite3: 'no database clients', psql: 'no database clients', mysql: 'no database clients',
  wget: 'use curl -s to a lab address or a CVE page, or web_search', eval: 'write the command out',
  'lxc-attach': 'on Proxmox use pct exec <vmid> -- <command>, or ssh_check the container IP directly',
};
// A word that changes things: a read-only rule never covers a command that has one (kuma_changing_word in sql/kuma_agent.sql).
const CHANGING = /^(rm|rmi|kill|stop|restart|start|down|up|prune|delete|destroy|remove|purge|install|uninstall|upgrade|update|reset|reload|enable|disable|mask|unmask|create|set|set-[a-z0-9-]+|apply|push|exec|run|flushall|flushdb|drop|truncate|vacuum[a-z0-9-]*|rotate|-i|--in-place|--delete|--remove|--vacuum[a-z0-9=-]*|--rotate)$/i;
function segment(seg, depth) {
  let w = words(seg);
  for (;;) {
    while (w.length && /^[({]+$/.test(w[0])) w.shift();
    while (w.length && /^[)}]+$/.test(w[w.length - 1])) w.pop();
    if (w.length && /^\(+./.test(w[0])) w[0] = w[0].replace(/^\(+/, '');
    if (w.length && /.\)+$/.test(w[w.length - 1]) && !/^\$?\(/.test(w[w.length - 1])) w[w.length - 1] = w[w.length - 1].replace(/\)+$/, '');
    if (!w.length) return null;
    const k = w[0];
    if (['do', 'then', 'else', 'elif', 'if', 'while', 'until', '!', 'time'].includes(k)) { w.shift(); continue; }
    if (['done', 'fi', '}', 'esac'].includes(k)) return w.slice(1).every(x => /^(<|\/\S*|[\w.\/-]+)$/.test(x)) ? null : `unexpected words after ${k}`;
    if (k === 'for' || k === 'select') return null;   // the word list was already checked
    if (k === 'case') return 'case is not supported - use if/elif';
    if (/^[A-Za-z_]\w*(\[\w*\])?\+?=/.test(k)) { if (BAD_ENV.test(k)) return `setting ${k.split('=')[0]} is not allowed`; w.shift(); continue; }
    if (k === 'sudo' || /\/sudo$/.test(k)) { w.shift(); for (;;) { if (/^-[nHE]+$/.test(w[0] || '')) w.shift(); else if (/^-u$/.test(w[0] || '') && /^[\w.-]+$/.test(w[1] || '')) w.splice(0, 2); else break; } continue; }   // already root
    if (k === 'timeout') { w.shift(); while (w.length && /^-/.test(w[0])) w.shift(); w.shift(); if (!w.length) return 'timeout needs a command'; continue; }
    if (k === 'export' || k === 'local' || k === 'declare') { const bad = w.slice(1).find(x => BAD_ENV.test(x)); return bad ? `setting ${bad.split('=')[0]} is not allowed` : null; }
    break;
  }
  const line = w.join(' ');
  if (ALLOW.some(p => line === p || line.startsWith(p + ' ')) && !w.some(x => CHANGING.test(unq(x))) && !line.includes('__SUB__')) return null;
  const r = rules(w, depth);
  if (r && !piece) piece = line;
  return r;
}
function rules(w, depth) {
  const w0 = w[0].replace(/^.*\//, ''), t = w.slice(1), rest = t.join(' ');
  if (w0 === '__SUB__' || /^\$/.test(w0) || /^["']?\$/.test(w[0])) return 'cannot run a command from a variable or $( ) - name the command';
  if (!SIMPLE.has(w0)) return `"${w0}" is not on the read-only allowlist (read-only mode)` + (HINT[w0] ? ' - ' + HINT[w0] : '');
  if (['pwd', 'nvme', 'pvs', 'lvs', 'vgdisplay', 'redis-cli'].includes(w0) && (w[0] !== w0 || rest.includes('__SUB__')))
    return `${w0}: use the bare command name and literal arguments`;
  if (w0 === 'sh' || w0 === 'bash') {
    const i = t.indexOf('-c');
    if (i < 0 || !t[i + 1] || t.slice(0, i).some(x => !/^-[eu]+$/.test(x))) return 'sh/bash: only sh -c \'read-only commands\'';
    return check(unq(t[i + 1]), depth + 1);
  }
  if (w0 === 'docker' && t[0] === 'exec') {
    let i = 1;
    while (i < t.length && /^-/.test(t[i])) { if (/^(-e|--env|--env-file|--privileged)$/.test(t[i])) return 'docker exec: no -e/--env/--privileged'; i += /^(-u|--user|-w|--workdir)$/.test(t[i]) ? 2 : 1; }
    if (!/^[\w.-]+$/.test(t[i] || '') || !t[i + 1]) return 'docker exec <container> <read-only command>';
    const r = check(t.slice(i + 1).join(' '), depth + 1); return r ? 'inside docker exec: ' + r : null;
  }
  if (w0 === 'pct' && t[0] === 'exec') {
    if (!/^\d+$/.test(t[1] || '')) return 'pct exec <vmid> -- <read-only command>';
    const inner = t.slice(t[2] === '--' ? 3 : 2); if (!inner.length) return 'pct exec needs a command';
    const r = check(inner.join(' '), depth + 1); return r ? 'inside pct exec: ' + r : null;
  }
  if (w0 === 'curl') return curlBad(t);
  const extra =
    (w0 === 'nvme' && rest !== 'list') ? 'nvme: list only' :
    (['pvs', 'lvs', 'vgdisplay'].includes(w0) && !/^(?:\w[\w.-]*)?$/.test(rest)) ? 'LVM: report all or pass one bare name' :
    (w0 === 'redis-cli' && !/^(?:info (?:clients|memory)|(?:llen|xinfo groups) [\w:.-]+)$/i.test(rest)) ? 'redis-cli: INFO clients/memory, LLEN, or XINFO GROUPS only' :
    (w0 === 'printenv' && !t.length) ? 'printenv: name the variable (environments can hold secrets)' :
    (w0 === 'mount' && rest && !/^(-l|-t\s+\S+|-l\s+-t\s+\S+)$/.test(rest)) ? 'mount: list only (no arguments, -l or -t TYPE)' :
    (w0 === 'keytool' && (!/(^|\s)-(list|printcert)\b/.test(rest) || /(^|\s)-(delete|import\w*|genkey\w*|changealias|storepasswd|keypasswd|exportcert|gencert|certreq)\b/.test(rest))) ? 'keytool: -list or -printcert only' :
    (w0 === 'openssl' && (!/^(version|x509|crl|req|verify|ciphers|s_client|dgst|asn1parse|pkcs12\s+-info|list|crl2pkcs7|pkcs7)\b/.test(rest) || /(^|\s)-(out|keyout|writerand|passin)\b/.test(rest) || (/^(x509|crl|req)\b/.test(rest) && !/-noout\b/.test(rest)))) ? 'openssl: read-only subcommands (x509/crl/req with -noout, s_client, verify, version)' :
    (w0 === 'apt-get' && !/^changelog\s+[\w.+:=-]+$/.test(rest) && (!/(^|\s)(-s|--simulate|--dry-run|--just-print|--no-act|--recon)\b/.test(rest) || /(^|\s)-o\b/.test(rest))) ? 'apt-get: simulate only (-s)' :
    (w0 === 'needrestart' && !/(^|\s)-r\s*l\b/.test(rest)) ? 'needrestart: list mode only (-r l)' :
    (w0 === 'pvesh' && !/^get\s/.test(rest)) ? 'pvesh: get only' :
    (w0 === 'pvesm' && !/^(status|list)\b/.test(rest)) ? 'pvesm: status or list only' :
    (w0 === 'ha-manager' && !/^status\b/.test(rest)) ? 'ha-manager: status only' :
    (w0 === 'set' && rest && !/^([-+][euxo]+(\s+pipefail)?\s*)+$/.test(rest)) ? 'set: -e, -u, -x, -o pipefail only' :
    (w0 === 'cd' && t.length > 1) ? 'cd: one directory' :
    (w0 === 'command' && !/^-[vV]\s/.test(rest)) ? 'command: -v only' :
    (w0 === 'sysctl' && (/=/.test(rest) || /(^|\s)(-w|--write|-p|--load|--system|-f)\b/.test(rest))) ? 'sysctl: read only (no -w, -p, key=value)' :
    (['pip', 'pip3'].includes(w0) && !/^(list|show|freeze|--version|-V)\b/.test(rest)) ? 'pip: list, show or freeze only' :
    (w0 === 'snap' && !/^(list|info|version|services|changes)\b/.test(rest)) ? 'snap: list/info/version/services only' :
    (w0 === 'rfkill' && rest && !/^(list|-J|--json|-o)\b/.test(rest)) ? 'rfkill: list only' :
    (w0 === 'blkid' && /(^|\s)(-g|--garbage-collect|-c)\b/.test(rest)) ? 'blkid: no cache changes' :
    (['gzip', 'gunzip'].includes(w0) && !/(^|\s)-[a-z]*[clt]/.test(rest)) ? 'gzip: -dc, -c, -l or -t only (output to stdout)' :
    (w0 === 'ldconfig' && !/^(-p|--print-cache|-v\s+-N\s+-X|-N\s+-X\s+-v)$/.test(rest)) ? 'ldconfig: -p only' :
    (w0 === 'rpcinfo' && !/^(-p|-s|-m)\b/.test(rest)) ? 'rpcinfo: -p, -s or -m only' :
    (w0 === 'virsh' && !/^(-c\s+\S+\s+)?(list|dominfo|domstate|domblklist|domiflist|dumpxml|version|nodeinfo|net-list|pool-list|vol-list)\b/.test(rest)) ? 'virsh: list/dominfo/domstate/dumpxml/version only' :
    (w0 === 'apt-mark' && !/^show(manual|auto|hold)\b/.test(rest)) ? 'apt-mark: showmanual/showauto/showhold only' :
    (w0 === 'nc' && (!/(^|\s)-[a-z]*z/.test(rest) || /(^|\s)-[a-z]*[lecp]\b/.test(rest))) ? 'nc: port probe only (nc -zv -w5 HOST PORT)' :
    (['tune2fs', 'dumpe2fs'].includes(w0) && !/^(-l|-h)\s+\/dev\/\S+$/.test(rest)) ? 'tune2fs -l DEVICE / dumpe2fs -h DEVICE only' :
    (w0 === 'objdump' && /(^|\s)-[a-zA-Z]*[D]|--disassemble-all/.test(rest)) ? 'objdump: headers (-p, -x, -T), not full disassembly' :
    (w0 === 'sshd' && !/^-T\b/.test(rest)) ? 'sshd: -T only (print effective config)' :
    (w0 === 'swapon' && rest && !/^(--show|-s|--summary|--show=\S+)(\s+--noheadings|\s+--bytes)*$/.test(rest)) ? 'swapon: --show only' :
    (w0 === 'bluetoothctl' && !/^(show|list|devices|info|version)\b/.test(rest)) ? 'bluetoothctl: show/list/devices/info only' :
    (w0 === 'loginctl' && !/^(list-\w+|show-\w+|session-status|user-status|seat-status)\b/.test(rest)) ? 'loginctl: list/show/status only' :
    (w0 === 'mokutil' && !/^(--sb-state|--list-enrolled|--pk|--kek|--db|--dbx|-l)\b/.test(rest)) ? 'mokutil: --sb-state or list only' :
    (w0 === 'modprobe' && !/^(--show-depends|-D|--show-config|-c|--dry-run\s+-v|-n\s+-v|-nv)\b/.test(rest)) ? 'modprobe: --show-depends / -c / -n -v only' :
    (w0 === 'iscsiadm' && (!/^-m\s+(session|node|discoverydb|iface)\b/.test(rest) || /(^|\s)(-o|--op|-l|--login|-u|--logout|-I\s+\S+\s+-o)\b/.test(rest))) ? 'iscsiadm: -m session/node listing only' :
    (w0 === 'exportfs' && rest && !/^-s?v?$|^-v$|^-s$/.test(rest)) ? 'exportfs: -v or -s only' :
    (w0 === 'nvidia-smi' && !/^((-L|-q|--query-[\w-]+=\S+|--format=\S+|-d\s+\w+|-i\s+\d+)(\s+|$))*$/.test(rest)) ? 'nvidia-smi: -L, -q or --query-...=... --format=csv only' :
    (w0 === 'pm2' && !/^(list|ls|jlist|status|describe|show|info|-v|--version)\b/.test(rest)) ? 'pm2: list/jlist/describe only' :
    (w0 === 'pfctl' && !/^-s\s*\w+(\s+-v+)?$|^-v+\s+-s\s*\w+$/.test(rest)) ? 'pfctl: -s <rules|info|states|...> only' :
    (w0 === 'dkms' && !/^status\b/.test(rest)) ? 'dkms: status only' :
    (w0 === 'canonical-livepatch' && !/^status\b/.test(rest)) ? 'canonical-livepatch: status only' :
    (w0 === 'agent_control' && !/^(-l|-lc|-ln|-ls|-s|-i\s+\d+)(\s|$)/.test(rest)) ? 'agent_control: -l, -lc, -ln, -i ID only' :
    (['.', 'source'].includes(w0) && !/^\/(etc|usr\/lib)\/(os-release|lsb-release)$/.test(rest)) ? '. / source: /etc/os-release or /etc/lsb-release only' :
    (['java', 'node', 'gs', 'glances'].includes(w0) && !/^(-version|--version|-v|-V)$/.test(rest)) ? `${w0}: version only` :
    (w0 === 'nginx' && !/^-(v|V|t|T)$/.test(rest)) ? 'nginx: -v, -V, -t or -T only' :
    (w0 === 'dpkg-parsechangelog' && /(^|\s)--?[a-z]*\s*>/.test(rest)) ? 'dpkg-parsechangelog: read only' :
    (w0 === 'resolvectl' && rest && !/^(status|query|dns|domain|statistics)\b/.test(rest)) ? 'resolvectl: read subcommands only' :
    null;
  if (extra) return extra;
  const bad =
    (w0 === 'ping' && !/(^|\s)-c\s*[1-5](\s|$)/.test(rest)) ? 'ping needs -c 1..5' :
    (w0 === 'ping' && /(^|\s)-(f|l|i)\b/.test(rest)) ? 'ping: no flood, preload or interval flags' :
    (w0 === 'apt' && !/^(list|policy|show)(\s|$)/.test(rest)) ? 'apt: only list, policy or show (read-only)' :
    (w0 === 'top' && !/-b/.test(rest)) ? 'top needs -b -n1' :
    (w0 === 'awk' && awkBad(rest)) ? 'awk: no system()/getline/redirection' :
    (w0 === 'sed' && /(^|\s)(-i|--in-place|-[a-z]*i)|[\/;}]\s*[we](\s|$|')|^'?\s*[we]\s/.test(rest)) ? 'sed: no -i, w or e' :
    (w0 === 'xargs' && !/^(-[a-zA-Z0-9]+\s+)*(-I\s*\S+\s+)?(ls|stat|cat|head|tail|grep|wc|file|basename|dirname|readlink|realpath|sha256sum|md5sum|du)\b/.test(rest)) ? 'xargs: read commands only' :
    (w0 === 'sleep' && !/^\d{1,2}$/.test(rest)) ? 'sleep: max 99 s' :
    (['tail','journalctl'].includes(w0) && /(^|\s)(-f|-F|--follow)\b/.test(rest)) ? 'no follow mode' :
    (w0 === 'journalctl' && /--(vacuum|rotate|flush|sync|relinquish)/.test(rest)) ? 'journalctl maintenance flags' :
    (w0 === 'systemctl' && !/^(status|list-units|list-unit-files|list-timers|list-sockets|list-dependencies|is-active|is-failed|is-enabled|is-system-running|show|cat|--failed)\b/.test(rest)) ? 'systemctl: read subcommands only' :
    (w0 === 'docker' && !/^(ps|logs|stats\s+--no-stream|inspect|top|images|info|version|system\s+df|(network|volume|image|container)\s+(ls|inspect)|events\s+.*--until|compose\s+(ps|logs|config|ls|images))\b/.test(rest)
      && !(w[0] === 'docker' && !rest.includes('__SUB__') && /^compose -f \/[\w./-]+\.ya?ml ps(?: --format '[\w .{}\\-]+')?$/.test(rest))) ? 'docker: read subcommands only (events needs --until)' :
    (w0 === 'docker' && /^logs\b/.test(rest) && /(-f|--follow)\b/.test(rest)) ? 'no follow mode' :
    (w0 === 'ip' && !/^(-[a-z0-9]+\s+)*(a|addr|address|r|route|link|neigh|rule)(\s+(show|list|ls))?(\s|$)/.test(rest)) ? 'ip: show only' :
    (w0 === 'ip' && /\b(add|del|delete|flush|set|change|replace)\b/.test(rest)) ? 'ip: show only' :
    (w0 === 'find' && /-(exec|execdir|ok|delete|fprint|fls)\b/.test(rest)) ? 'find: no -exec/-delete' :
    (w0 === 'iptables' && (!/(^|\s)(-[a-z]*[LS][a-z]*|--list)\b/.test(rest) || /(^|\s)(-[a-zA-Z]*[ADIRFXPNZE]|--(append|delete|insert|replace|flush|zero|policy|new|rename))/.test(rest.replace(/-t\s+\w+/, '')))) ? 'iptables: list only' :
    (w0 === 'nft' && !/^(-[a-z]+\s+)*list\b/.test(rest)) ? 'nft: list only' :
    (w0 === 'ufw' && !/^status\b/.test(rest)) ? 'ufw: status only' :
    (w0 === 'fail2ban-client' && !/^(status|ping|get|banned)\b/.test(rest)) ? 'fail2ban-client: read only' :
    (w0 === 'crontab' && !/^-l\b/.test(rest)) ? 'crontab: -l only' :
    (['pct','qm'].includes(w0) && !/^(list|status|config)\b/.test(rest)) ? 'pct/qm: list/status/config only' :
    (['zpool','zfs'].includes(w0) && !/^(status|list|get|iostat)\b/.test(rest)) ? 'zfs: read only' :
    (w0 === 'dpkg' && !/^(-l|-s|-L|-S|-V|-p|--compare-versions|--list|--status|--listfiles|--search|--verify|--print-avail|--get-selections|--print-architecture)\b/.test(rest)) ? 'dpkg: query only' :
    (w0 === 'apt-cache' && !/^(policy|show|showsrc|search|depends|rdepends|madison|showpkg|pkgnames|stats|unmet|dependents)\b/.test(rest)) ? 'apt-cache: query only' :
    (w0 === 'nmap') ? nmapBad(rest) :
    // router (OPNsense, Scout watch): ARP table and WireGuard peers/handshakes; never "wg show ... dump" or private keys
    (w0 === 'arp' && !/^(-an|-na|-a -n|-n -a)$/.test(rest)) ? 'arp: -an only' :
    (w0 === 'wg' && !/^show\s+wg\d\s+(latest-handshakes|allowed-ips|endpoints|peers)$/.test(rest)) ? 'wg: show <if> latest-handshakes|allowed-ips|endpoints|peers only' :
    (w0 === 'hostnamectl' && rest && !/^(status|show)\b/.test(rest)) ? 'hostnamectl: status only' :
    (w0 === 'timedatectl' && rest && !/^(status|show)\b/.test(rest)) ? 'timedatectl: status only' :
    null;
  return bad;
}
const why = check(command, 0);
if (why) return block(why, true);
return [{ json: { allowed: 'yes', host, command, mode: 'read-only' } }];
