"""Read-only SSH guard: the Python port of n8n/wazuh_guard.js (the Guard node of wazuh-ssh-guard).

The hub checks every agent command with it before it sends the command to the jumphost, and the jumphost
gate (tools/ssh_gate.py) checks it again before it runs anything. Both implementations run the cases in
n8n/guard_vectors.json (python3 tools/ssh_guard_test.py, node n8n/wazuh_guard_test.js) until n8n is gone;
tools/guard_shadow.py compares them on logged commands.

decide(host, command, ctx, nmap_nets) returns the same dict the JS Guard node returns.
"""
import re

__all__ = ["decide", "readonly", "hard_denied", "dangerous", "prints_keys", "nmap_prefixes", "LAB_DOMAINS"]


def J(src, flags=0):
    """Compile a JavaScript regex source: JS `$` (no m flag) is the end of the string, Python's is \\Z."""
    out, i, cls = [], 0, False
    while i < len(src):
        c = src[i]
        if c == "\\":
            out.append(src[i:i + 2]); i += 2; continue
        if cls:
            cls = c != "]"
        elif c == "[":
            cls = True
            if src[i + 1:i + 2] == "]":     # JS allows a leading ] only after ^; none of the patterns use it
                raise ValueError(src)
        elif c == "$":
            c = r"\Z"
        out.append(c); i += 1
    return re.compile("".join(out), re.ASCII | flags)


I = re.IGNORECASE
SPACES = re.compile("[  -​  　﻿]")
HOST = J(r"^[A-Za-z0-9._:-]{1,253}$")
CMDPOS = r"(?:^|[;&|(`]\s*|\bsudo\s+(?:-\S+\s+)*|\bnohup\s+|\btimeout\s+\S+\s+)"
POWER = J(CMDPOS + r"(?:\S*/)?(?:reboot|shutdown|poweroff|halt|init\s+[06])(?![\w.-])|\bsystemctl\s+(?:[^\s;&|]+\s+)*(?:reboot|poweroff|halt|kexec)\b", I)
DISK = J(CMDPOS + r"(?:\S*/)?(?:mkfs(?:\.\w+)?|wipefs)(?![\w-])|" + CMDPOS + r"(?:\S*/)?(?:fdisk|sfdisk|parted)\s+(?!-l\b)\S|\brm\s+-[a-z]*r[a-z]*\s+\/(\s|$)", I)
SECRET = J(r"(\/etc\/(g?shadow|sudoers)|id_rsa|id_ed25519|\.pem\b|\.key\b|private|\bapi[-_]?keys?\b)", I)
# Commands that only read, but print encryption keys to root: IPsec state, WireGuard, NetworkManager, disk encryption, GnuPG.
# Never run for an investigation, whatever a rule or the safety judge says (SQL: kuma_prints_keys).
KEY_OUTPUT = J(r"\bip\s+(?:-\S+\s+(?:(?!x)[\w.-]+\s+)?)*x[frm]*\s+(?:s(?!\w*\s+c(?:o(?:u(?:nt?)?)?)?(?![\w-]))|m)\w*|\bsetkey\b[^;|&]*\s-\w*[DPcfx]"
               r"|\bwg\s+(?:showconf\b|show\b[^;|&]*\s(?:dump|private-key|preshared-keys)\b)|\bwg-quick\s+strip\b"
               r"|\/etc\/(?:wireguard|swanctl|ipsec\.secrets|ipsec\.d|NetworkManager\/system-connections)(?![\w-])|\/wg[\w-]*\.conf\b|\/conf\/config\.xml\b"
               r"|\bnmcli\b[^;|&]*\s(?:--show-secrets|-\w*s\w*)(?=\s)|\bdmsetup\b[^;|&]*--showkeys|\bcryptsetup\b[^;|&]*--dump-(?:master|volume)-key"
               r"|\bgpg2?\b[^;|&]*--export-secret", I)
KEY_REASON = "this command prints encryption keys or reads a file that holds them - never allowed; use ip xfrm state count, or wg show <if> allowed-ips"
PUBLIC_CERT = J(r"\/(etc\/ssl\/certs|usr\/share\/ca-certificates(\/[\w-]+)?)\/[\w-][\w.-]*\.(pem|crt)(?![\w\/.-])"
                r"|\/usr\/(lib|share|local\/lib)\/[\w.+\/-]*\/(cacert|ca-bundle|ca-certificates)\.(pem|crt)(?![\w\/.-])")   # packaged public CA bundles (certifi)

SIMPLE = set("""ps top free df du uptime w who whoami last lastb lastlog id hostname uname dmesg ss netstat cat tail head
grep egrep zgrep zcat wc sort uniq cut tr ls stat getent lsof vmstat iostat mpstat pidstat date timedatectl sha256sum
md5sum file lsblk findmnt crontab journalctl systemctl docker ip find iptables nft ufw fail2ban-client pgrep sar nproc
lscpu users faillog pveversion pct qm zpool zfs smartctl sensors awk sed xargs column basename dirname readlink realpath
sleep pwd nvme pvs lvs vgdisplay redis-cli echo printf true hostnamectl lsmod apt-cache dpkg dpkg-query timeout nmap arp
wg systemd-detect-virt which lsb_release ping apt
jq tac nl seq diff cmp comm strings od xxd hexdump sha1sum sha512sum base64 getconf groups paste fold rev expr dig host
nslookup resolvectl lspci lsusb dmidecode mount keytool openssl apt-get needrestart debsecan pvesh pvesm ha-manager curl
test [ [[ read cd set exit return break continue false : command type export shift wait sh bash printenv modinfo sysctl
pip pip3 snap rfkill blkid gzip gunzip ldconfig rpcinfo virsh apt-mark nc lxc-info tune2fs dumpe2fs nm readelf objdump
dpkg-parsechangelog sshd swapon bluetoothctl arch loginctl mokutil lsattr dkms modprobe iscsiadm exportfs nvidia-smi
pfctl pm2 canonical-livepatch agent_control pg_isready . source java node nginx gs glances magick convert pro""".split())
BARE = ("pwd", "nvme", "pvs", "lvs", "vgdisplay", "redis-cli")
HINT = {
    "ssh": "to look at another host call ssh_check again with host=<that host>",
    "scp": "to look at another host call ssh_check again with host=<that host>",
    "ldd": "use readelf -d <binary> (or objdump -p) to see linked libraries",
    "python3": "no interpreters; use grep/awk/jq", "python": "no interpreters; use grep/awk/jq", "perl": "no interpreters; use grep/awk/jq",
    "sqlite3": "no database clients", "psql": "no database clients", "mysql": "no database clients",
    "wget": "use curl -s to a lab address or a CVE page, or web_search", "eval": "write the command out",
    "lxc-attach": "on Proxmox use pct exec <vmid> -- <command>, or ssh_check the container IP directly",
}
CHANGING = J(r"^(rm|rmi|kill|stop|restart|start|down|up|prune|delete|destroy|remove|purge|install|uninstall|upgrade|update|reset|reload|enable|disable|mask|unmask|create|set|set-[a-z0-9-]+|apply|push|exec|run|flushall|flushdb|drop|truncate|vacuum[a-z0-9-]*|rotate|-i|--in-place|--delete|--remove|--vacuum[a-z0-9=-]*|--rotate)$", I)
BAD_ENV = J(r"^(PATH|LD_\w*|IFS|BASH_ENV|ENV|PROMPT_COMMAND|PS4|SHELLOPTS|BASHOPTS|GCONV_PATH|PYTHON\w*|PERL\w*|NODE_OPTIONS)=")
LAB_DOMAINS = ("example.net",)   # site.domains: *.<domain> URLs count as lab addresses for curl


def lab_url(domains):
    names = "|".join(re.escape(d.strip(".")) for d in domains if d) or "(?!)"
    return J(r"^https?:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|[\w.-]+\.("
             + names + r"|lan|local|internal))(:\d+)?(\/\S*)?$", I)
CVE_URL = J(r"^https:\/\/(security-tracker\.debian\.org\/tracker\/|ubuntu\.com\/security\/(cves\/)?|cveawg\.mitre\.org\/api\/cve\/|nvd\.nist\.gov\/vuln\/detail\/|access\.redhat\.com\/security\/cve\/)CVE-\d{4}-\d{4,7}(\.json)?$", I)
WORDS = J(r"""(?:[^\s'"]+|'[^']*'|"(?:[^"\\]|\\.)*")+""")
REDIRECT = J(r"(^|\s)(?:[12&]?>>?\s*\/dev\/null|2>&1|>&2)(?=\s|;|\||&|\)|$)")
QUOTED = J(r"""'[^']*'|"(?:[^"\\]|\\.)*\"""")
HEREDOC = J(r"<<(?!<)")


def unq(s):
    s = J(r"^'([\s\S]*)'$").sub(r"\1", s, count=1)
    return J(r'^"([\s\S]*)"$').sub(r"\1", s, count=1)


def t(pattern, s, flags=0):
    return bool(J(pattern, flags).search(s))


def nmap_prefixes(networks):
    """site.networks ("192.0.2.0/24", ...) -> the /24 prefixes nmap may scan, as wazuh_build.py makes them"""
    return [".".join(n.split("/")[0].split(".")[:3]) + "." for n in networks]


def hard_denied(command):
    return bool(POWER.search(command) or DISK.search(command))


def prints_keys(command):
    """also with quotes or backslashes inside a word"""
    return bool(KEY_OUTPUT.search(command) or KEY_OUTPUT.search(re.sub(r"[\\\"']", "", command)))


class _Check:
    def __init__(self, allow, nmap_nets, domains=LAB_DOMAINS):
        self.allow, self.nets, self.piece = allow, nmap_nets, ""
        self.lab_url = lab_url(domains)
        probe_nets = "|".join(re.escape(p.rstrip(".")) for p in nmap_nets) or "(?!)"
        self.tcp_probe = J(r"""(^|[;&|(]\s*|\bbash\s+-c\s+['"])(?:echo|:|cat\s+<\s*\/dev\/null)\s*>\s*\/dev\/tcp\/(?:""" + probe_nets
                           + r""")\.\d{1,3}\/\d{1,5}(?=\s|;|\||&|['"]|\)|$)""")

    # $( ... ), <( ... ) and $(( ... )): check what runs inside, replace it with a placeholder word.
    def substitutions(self, cmd, depth):
        out, q, i, n = [], None, 0, len(cmd)
        while i < n:
            c = cmd[i]
            if q == "'":
                out.append(c)
                if c == "'":
                    q = None
                i += 1; continue
            if c == "\\":
                out.append(c + (cmd[i + 1] if i + 1 < n else "")); i += 2; continue
            if c == "`":
                return None, "use $( ) instead of backticks"
            if c == '"':
                q = None if q else '"'; out.append(c); i += 1; continue
            if c == "'" and not q:
                q = "'"; out.append(c); i += 1; continue
            nxt = cmd[i + 1] if i + 1 < n else ""
            arith = c == "$" and nxt == "(" and (cmd[i + 2] if i + 2 < n else "") == "("
            if (c == "$" or (c == "<" and not q)) and nxt == "(":
                d, j, qq = 0, i + 1, None
                while j < n:
                    k = cmd[j]
                    if qq:
                        if k == qq:
                            qq = None
                        elif k == "\\" and qq == '"':
                            j += 1
                        j += 1; continue
                    if k in "'\"":
                        qq = k; j += 1; continue
                    if k == "(":
                        d += 1
                    elif k == ")":
                        d -= 1
                        if d == 0:
                            break
                    j += 1
                if j >= n:
                    return None, "unbalanced $( )"
                inner = cmd[i + (3 if arith else 2):(j - 1 if arith else j)]
                if arith:
                    if not t(r"^[\w\s+\-*\/%()<>=!&|,$?:]*$", inner):
                        return None, "arithmetic $(( )) with odd characters"
                    out.append("0")
                else:
                    r = self.check(inner, depth + 1)
                    if r:
                        return None, f"inside {c}( ): {r}"
                    out.append("/dev/null" if c == "<" else "__SUB__")
                i = j + 1; continue
            out.append(c); i += 1
        return (None, "unbalanced quotes") if q else ("".join(out), None)

    @staticmethod
    def split(cmd):
        segs, bare, q, i, n = [""], [], None, 0, len(cmd)
        while i < n:
            c = cmd[i]
            if q:
                if c == q:
                    q = None
                elif c == "\\" and q == '"':
                    segs[-1] += c + (cmd[i + 1] if i + 1 < n else ""); i += 2; continue
                segs[-1] += c; i += 1; continue
            if c == "\\":
                segs[-1] += c + (cmd[i + 1] if i + 1 < n else ""); i += 2; continue
            if c in "'\"":
                q = c; segs[-1] += c; i += 1; continue
            nxt = cmd[i + 1] if i + 1 < n else ""
            if (c == "&" and nxt == "&") or (c == "|" and nxt == "|"):
                segs.append(""); i += 2; continue
            if c in "|;\n\r":
                segs.append(""); i += 1; continue
            segs[-1] += c; bare.append(c); i += 1
        if q:
            return None
        return [s.strip() for s in segs if s.strip()], "".join(bare)

    def check(self, cmd, depth):
        if depth > 4:
            return "nested too deeply"
        sub, err = self.substitutions(cmd, depth)
        if err:
            return err
        c2 = REDIRECT.sub(r"\1", self.tcp_probe.sub(r"\1true", sub))
        if HEREDOC.search(QUOTED.sub("", c2)):
            return "no here-documents (<<); use a here-string <<< or a pipe"
        sc = self.split(c2)
        if not sc:
            return "unbalanced quotes"
        segs, bare = sc
        if ">" in bare:
            return "no > redirection except to /dev/null (2>/dev/null, >/dev/null, 2>&1) - the shell is read-only"
        if "&" in bare:
            return "no background & - run commands one after another with ; or &&"
        for seg in segs:
            r = self.segment(seg, depth)
            if r:
                return r
        return None

    def segment(self, seg, depth):
        w = WORDS.findall(seg)
        while True:
            while w and t(r"^[({]+$", w[0]):
                w.pop(0)
            while w and t(r"^[)}]+$", w[-1]):
                w.pop()
            if w and t(r"^\(+.", w[0]):
                w[0] = J(r"^\(+").sub("", w[0], count=1)
            if w and t(r".\)+$", w[-1]) and not t(r"^\$?\(", w[-1]):
                w[-1] = J(r"\)+$").sub("", w[-1], count=1)
            if not w:
                return None
            k = w[0]
            if k in ("do", "then", "else", "elif", "if", "while", "until", "!", "time"):
                w.pop(0); continue
            if k in ("done", "fi", "}", "esac"):
                return None if all(t(r"^(<|\/\S*|[\w.\/-]+)$", x) for x in w[1:]) else f"unexpected words after {k}"
            if k in ("for", "select"):
                return None   # the word list was already checked
            if k == "case":
                return "case is not supported - use if/elif"
            if t(r"^[A-Za-z_]\w*(\[\w*\])?\+?=", k):
                if BAD_ENV.search(k):
                    return f"setting {k.split('=')[0]} is not allowed"
                w.pop(0); continue
            if k == "sudo" or k.endswith("/sudo"):   # already root
                w.pop(0)
                while True:
                    if w and t(r"^-[nHE]+$", w[0]):
                        w.pop(0)
                    elif w and w[0] == "-u" and len(w) > 1 and t(r"^[\w.-]+$", w[1]):
                        del w[:2]
                    else:
                        break
                continue
            if k == "timeout":
                w.pop(0)
                while w and w[0].startswith("-"):
                    w.pop(0)
                if w:
                    w.pop(0)
                if not w:
                    return "timeout needs a command"
                continue
            if k in ("export", "local", "declare"):
                bad = next((x for x in w[1:] if BAD_ENV.search(x)), None)
                return f"setting {bad.split('=')[0]} is not allowed" if bad else None
            break
        line = " ".join(w)
        if any(line == p or line.startswith(p + " ") for p in self.allow) and not any(CHANGING.search(unq(x)) for x in w) \
                and "__SUB__" not in line:
            return None
        r = self.rules(w, depth)
        if r and not self.piece:
            self.piece = line
        return r

    def nmap_bad(self, rest):
        tk, scripts = rest.split(), {"nbstat", "dns-service-discovery", "upnp-info"}
        flag = J(r"^(-sn|-sT|-sS|-sU|-sV|-O|-Pn|-n|-R|-F|--open|--version-light|--osscan-limit|-T[2-4])$")
        targets, deep, rate, i = [], False, None, 0
        while i < len(tk):
            x, v = tk[i], tk[i + 1] if i + 1 < len(tk) else ""
            if flag.search(x):
                if x in ("-sS", "-sU", "-sV", "-O"):
                    deep = True
                i += 1; continue
            if x in ("-oX", "-oG"):
                if v != "-":
                    return "nmap: output to stdout only (-oX -)"
                i += 2; continue
            if x == "-p":
                if not t(r"^\d{1,5}([,-]\d{1,5})*$", v):
                    return "nmap: -p takes port numbers"
                i += 2; continue
            if x == "--top-ports":
                if not t(r"^\d{1,4}$", v) or int(v) > 1000:
                    return "nmap: --top-ports 1-1000"
                i += 2; continue
            if x == "--host-timeout":
                if not t(r"^\d{1,4}[sm]?$", v):
                    return "nmap: --host-timeout like 150s"
                i += 2; continue
            if x == "--max-retries":
                if not t(r"^[0-3]$", v):
                    return "nmap: --max-retries 0-3"
                i += 2; continue
            if x == "--max-rate":
                if not t(r"^\d{1,2}$", v) or not 1 <= int(v) <= 50:
                    return "nmap: --max-rate 1-50"
                rate = int(v); i += 2; continue
            if x == "--script":
                if not all(s in scripts for s in v.split(",")):
                    return "nmap: scripts nbstat, dns-service-discovery, upnp-info only"
                deep = True; i += 2; continue
            if t(r"^\d{1,3}(\.\d{1,3}){3}(\/(2[4-9]|3[0-2]))?$", x):
                targets.append(x); i += 1; continue
            return f'nmap: "{x}" is not allowed'
        if not targets:
            return "nmap: give a target"
        if not all(any(a.startswith(p) for p in self.nets) for a in targets):
            return "nmap: only " + " and ".join(p + "0/24" for p in self.nets)
        if deep and (len(targets) != 1 or "/" in targets[0]):
            return "nmap: SYN/version/OS/UDP/script scans take one host"
        if deep and rate is None:
            return "nmap: SYN/version/OS/UDP/script scans need --max-rate (at most 50)"
        return None

    def curl_bad(self, tk):
        arg = J(r"^(-m|--max-time|--connect-timeout|-w|--write-out|-H|--header|-A|--user-agent|--retry|--max-redirs|--max-filesize|--cacert|--resolve|-X|--request|-o|--output|-D|--dump-header|--unix-socket|-r|--range|--url)$")
        urls, i = 0, 0
        if len(tk) == 1 and tk[0] in ("-V", "--version"):
            return None
        while i < len(tk):
            token = tk[i]
            if i == 0 and token in ("-q", "--disable"):
                i += 1; continue
            m = (J(r"^(--(?:url|max-time|connect-timeout|max-redirs|max-filesize|output|dump-header|request))=([\s\S]*)$").search(token)
                 or J(r"^(-m)(\d+(?:\.\d+)?)$").search(token) or J(r"^(-[oD])(\/dev\/null|-)$").search(token))
            x = m.group(1) if m else token
            if not m and (t(r"^-[sSfLkIivg46]+$", x) or t(r"^--(silent|show-error|fail|fail-with-body|location|insecure|head|include|compressed|verbose|globoff|no-progress-meter|http1\.[01]|http2|ipv4|ipv6)$", x)):
                i += 1; continue
            url = unq(token)
            if arg.search(x):
                if not m and i + 1 == len(tk):
                    return f"curl: {x} needs a value"
                if m:
                    value = m.group(2)
                else:
                    i += 1; value = tk[i]
                v = unq(value)
                if x in ("-X", "--request") and not t(r"^(GET|HEAD)$", v, I):
                    return "curl: GET or HEAD only"
                if x in ("-o", "--output") and v != "/dev/null":
                    return "curl: -o /dev/null only"
                if x in ("-D", "--dump-header") and v not in ("-", "/dev/null"):
                    return "curl: dump headers to stdout or /dev/null only"
                if x == "--url" and t(r"[$\\`]|__SUB__", v):
                    return "curl: --url needs a literal URL"
                if x == "--unix-socket" and v != "/var/run/docker.sock":
                    return "curl: --unix-socket /var/run/docker.sock only"
                if x != "--url":
                    i += 1; continue
                url = v
            elif token.startswith("-"):
                return f"curl: {token} is not allowed (read-only GET/HEAD; no -d, -F, -T, -K, -O)"
            if not self.lab_url.search(url) and not CVE_URL.search(url) and not ("--unix-socket" in tk and t(r"^https?:\/\/(localhost|docker)\/", url)):
                return ("curl: lab addresses (localhost, 10.x, 192.168.x, *.example.net, *.lan) or one CVE page "
                        "(https://security-tracker.debian.org/tracker/CVE-..., https://ubuntu.com/security/cves/CVE-....json, "
                        "https://cveawg.mitre.org/api/cve/CVE-..., https://nvd.nist.gov/vuln/detail/CVE-...); use web_search for anything else")
            urls += 1; i += 1
        return None if urls else "curl: give a URL"

    @staticmethod
    def awk_bad(rest):
        if t(r"system\s*\(|getline|\|&|\bclose\s*\(|\bfflush\b|ENVIRON|\bPROCINFO\b", rest):
            return True
        prog = J(r'"(?:[^"\\]|\\.)*"').sub('""', rest)
        prog = J(r"(^|[\s{(,!~&|;'])\/(?:[^\/\\\n]|\\.)+\/").sub(r"\1//", prog)
        return t(r"\bprintf?\b[^;}\n]*?(>|\|(?!\|))", prog.replace("||", " OR "))

    def rules(self, w, depth):
        w0 = J(r"^.*\/").sub("", w[0], count=1)
        tk = w[1:]
        rest = " ".join(tk)
        if w0 == "__SUB__" or w0.startswith("$") or t(r"""^["']?\$""", w[0]):
            return "cannot run a command from a variable or $( ) - name the command"
        if w0 not in SIMPLE:
            return f'"{w0}" is not on the read-only allowlist (read-only mode)' + (" - " + HINT[w0] if w0 in HINT else "")
        if w0 in BARE and (w[0] != w0 or "__SUB__" in rest):
            return f"{w0}: use the bare command name and literal arguments"
        if w0 in ("sh", "bash"):
            i = tk.index("-c") if "-c" in tk else -1
            if i < 0 or i + 1 >= len(tk) or not tk[i + 1] or any(not t(r"^-[eu]+$", x) for x in tk[:i]):
                return "sh/bash: only sh -c 'read-only commands'"
            return self.check(unq(tk[i + 1]), depth + 1)
        if w0 == "docker" and tk[:1] == ["exec"]:
            i = 1
            while i < len(tk) and tk[i].startswith("-"):
                if tk[i] in ("-e", "--env", "--env-file", "--privileged"):
                    return "docker exec: no -e/--env/--privileged"
                i += 2 if tk[i] in ("-u", "--user", "-w", "--workdir") else 1
            if not t(r"^[\w.-]+$", tk[i] if i < len(tk) else "") or i + 1 >= len(tk) or not tk[i + 1]:
                return "docker exec <container> <read-only command>"
            r = self.check(" ".join(tk[i + 1:]), depth + 1)
            return "inside docker exec: " + r if r else None
        if w0 == "pct" and tk[:1] == ["exec"]:
            if not t(r"^\d+$", tk[1] if len(tk) > 1 else ""):
                return "pct exec <vmid> -- <read-only command>"
            inner = tk[3:] if tk[2:3] == ["--"] else tk[2:]
            if not inner:
                return "pct exec needs a command"
            r = self.check(" ".join(inner), depth + 1)
            return "inside pct exec: " + r if r else None
        if w0 == "curl":
            return self.curl_bad(tk)
        extra = self.extra(w0, tk, rest)
        if extra:
            return extra
        return self.bad(w0, w, rest)

    @staticmethod
    def extra(w0, tk, rest):
        if w0 == "nvme" and rest != "list": return "nvme: list only"
        if w0 in ("pvs", "lvs", "vgdisplay") and not t(r"^(?:\w[\w.-]*)?$", rest): return "LVM: report all or pass one bare name"
        if w0 == "redis-cli" and not t(r"^(?:info (?:clients|memory)|(?:llen|xinfo groups) [\w:.-]+)$", rest, I): return "redis-cli: INFO clients/memory, LLEN, or XINFO GROUPS only"
        if w0 == "printenv" and not tk: return "printenv: name the variable (environments can hold secrets)"
        if w0 == "mount" and rest and not t(r"^(-l|-t\s+\S+|-l\s+-t\s+\S+)$", rest): return "mount: list only (no arguments, -l or -t TYPE)"
        if w0 == "keytool" and (not t(r"(^|\s)-(list|printcert)\b", rest) or t(r"(^|\s)-(delete|import\w*|genkey\w*|changealias|storepasswd|keypasswd|exportcert|gencert|certreq)\b", rest)): return "keytool: -list or -printcert only"
        if w0 == "openssl" and (not t(r"^(version|x509|crl|req|verify|ciphers|s_client|dgst|asn1parse|pkcs12\s+-info|list|crl2pkcs7|pkcs7)\b", rest) or t(r"(^|\s)-(out|keyout|writerand|passin)\b", rest) or (t(r"^(x509|crl|req)\b", rest) and not t(r"-noout\b", rest))): return "openssl: read-only subcommands (x509/crl/req with -noout, s_client, verify, version)"
        if w0 == "apt-get" and not t(r"^changelog\s+[\w.+:=-]+$", rest) and (not t(r"(^|\s)(-s|--simulate|--dry-run|--just-print|--no-act|--recon)\b", rest) or t(r"(^|\s)-o\b", rest)): return "apt-get: simulate only (-s)"
        if w0 == "needrestart" and not t(r"(^|\s)-r\s*l\b", rest): return "needrestart: list mode only (-r l)"
        if w0 == "pvesh" and not t(r"^get\s", rest): return "pvesh: get only"
        if w0 == "pvesm" and not t(r"^(status|list)\b", rest): return "pvesm: status or list only"
        if w0 == "ha-manager" and not t(r"^status\b", rest): return "ha-manager: status only"
        if w0 == "set" and rest and not t(r"^([-+][euxo]+(\s+pipefail)?\s*)+$", rest): return "set: -e, -u, -x, -o pipefail only"
        if w0 == "cd" and len(tk) > 1: return "cd: one directory"
        if w0 == "command" and not t(r"^-[vV]\s", rest): return "command: -v only"
        if w0 == "sysctl" and ("=" in rest or t(r"(^|\s)(-w|--write|-p|--load|--system|-f)\b", rest)): return "sysctl: read only (no -w, -p, key=value)"
        if w0 in ("pip", "pip3") and not t(r"^(list|show|freeze|--version|-V)\b", rest): return "pip: list, show or freeze only"
        if w0 == "snap" and not t(r"^(list|info|version|services|changes)\b", rest): return "snap: list/info/version/services only"
        if w0 == "rfkill" and rest and not t(r"^(list|-J|--json|-o)\b", rest): return "rfkill: list only"
        if w0 == "blkid" and t(r"(^|\s)(-g|--garbage-collect|-c)\b", rest): return "blkid: no cache changes"
        if w0 in ("gzip", "gunzip") and not t(r"(^|\s)-[a-z]*[clt]", rest): return "gzip: -dc, -c, -l or -t only (output to stdout)"
        if w0 == "ldconfig" and not t(r"^(-p|--print-cache|-v\s+-N\s+-X|-N\s+-X\s+-v)$", rest): return "ldconfig: -p only"
        if w0 == "rpcinfo" and not t(r"^(-p|-s|-m)\b", rest): return "rpcinfo: -p, -s or -m only"
        if w0 == "virsh" and not t(r"^(-c\s+\S+\s+)?(list|dominfo|domstate|domblklist|domiflist|dumpxml|version|nodeinfo|net-list|pool-list|vol-list)\b", rest): return "virsh: list/dominfo/domstate/dumpxml/version only"
        if w0 == "apt-mark" and not t(r"^show(manual|auto|hold)\b", rest): return "apt-mark: showmanual/showauto/showhold only"
        if w0 == "nc" and (not t(r"(^|\s)-[a-z]*z", rest) or t(r"(^|\s)-[a-z]*[lecp]\b", rest)): return "nc: port probe only (nc -zv -w5 HOST PORT)"
        if w0 in ("tune2fs", "dumpe2fs") and not t(r"^(-l|-h)\s+\/dev\/\S+$", rest): return "tune2fs -l DEVICE / dumpe2fs -h DEVICE only"
        if w0 == "objdump" and t(r"(^|\s)-[a-zA-Z]*[D]|--disassemble-all", rest): return "objdump: headers (-p, -x, -T), not full disassembly"
        if w0 == "sshd" and not t(r"^-T\b", rest): return "sshd: -T only (print effective config)"
        if w0 == "swapon" and rest and not t(r"^(--show|-s|--summary|--show=\S+)(\s+--noheadings|\s+--bytes)*$", rest): return "swapon: --show only"
        if w0 == "bluetoothctl" and not t(r"^(show|list|devices|info|version)\b", rest): return "bluetoothctl: show/list/devices/info only"
        if w0 == "loginctl" and not t(r"^(list-\w+|show-\w+|session-status|user-status|seat-status)\b", rest): return "loginctl: list/show/status only"
        if w0 == "mokutil" and not t(r"^(--sb-state|--list-enrolled|--pk|--kek|--db|--dbx|-l)\b", rest): return "mokutil: --sb-state or list only"
        if w0 == "modprobe" and not t(r"^(--show-depends|-D|--show-config|-c|--dry-run\s+-v|-n\s+-v|-nv)\b", rest): return "modprobe: --show-depends / -c / -n -v only"
        if w0 == "iscsiadm" and (not t(r"^-m\s+(session|node|discoverydb|iface)\b", rest) or t(r"(^|\s)(-o|--op|-l|--login|-u|--logout|-I\s+\S+\s+-o)\b", rest)): return "iscsiadm: -m session/node listing only"
        if w0 == "exportfs" and rest and not t(r"^-s?v?$|^-v$|^-s$", rest): return "exportfs: -v or -s only"
        if w0 == "nvidia-smi" and not t(r"^((-L|-q|--query-[\w-]+=\S+|--format=\S+|-d\s+\w+|-i\s+\d+)(\s+|$))*$", rest): return "nvidia-smi: -L, -q or --query-...=... --format=csv only"
        if w0 == "pm2" and not t(r"^(list|ls|jlist|status|describe|show|info|-v|--version)\b", rest): return "pm2: list/jlist/describe only"
        if w0 == "pfctl" and not t(r"^-s\s*\w+(\s+-v+)?$|^-v+\s+-s\s*\w+$", rest): return "pfctl: -s <rules|info|states|...> only"
        if w0 == "dkms" and not t(r"^status\b", rest): return "dkms: status only"
        if w0 == "canonical-livepatch" and not t(r"^status\b", rest): return "canonical-livepatch: status only"
        if w0 == "agent_control" and not t(r"^(-l|-lc|-ln|-ls|-s|-i\s+\d+)(\s|$)", rest): return "agent_control: -l, -lc, -ln, -i ID only"
        if w0 in (".", "source") and not t(r"^\/(etc|usr\/lib)\/(os-release|lsb-release)$", rest): return ". / source: /etc/os-release or /etc/lsb-release only"
        if w0 in ("java", "node", "gs", "glances") and not t(r"^(-version|--version|-v|-V)$", rest): return f"{w0}: version only"
        if w0 == "nginx" and not t(r"^-(v|V|t|T)$", rest): return "nginx: -v, -V, -t or -T only"
        if w0 in ("magick", "convert") and not t(r"^(-version|--version|-list\s+(policy|format|delegate|resource|configure|coder|module))$", rest):
            return f"{w0}: -version or -list policy|format|delegate|resource|configure only"
        if w0 == "pro" and not t(r"^(status(\s+--all)?(\s+--format\s+(json|yaml|tabular))?|security-status(\s+--format\s+(json|yaml|text))?|version|--version)$", rest):
            return "pro: status, security-status or version only"
        if w0 == "dpkg-parsechangelog" and t(r"(^|\s)--?[a-z]*\s*>", rest): return "dpkg-parsechangelog: read only"
        if w0 == "resolvectl" and rest and not t(r"^(status|query|dns|domain|statistics)\b", rest): return "resolvectl: read subcommands only"
        return None

    def bad(self, w0, w, rest):
        if w0 == "ping" and not t(r"(^|\s)-c\s*[1-5](\s|$)", rest): return "ping needs -c 1..5"
        if w0 == "ping" and t(r"(^|\s)-(f|l|i)\b", rest): return "ping: no flood, preload or interval flags"
        if w0 == "apt" and not t(r"^(list|policy|show)(\s|$)", rest): return "apt: only list, policy or show (read-only)"
        if w0 == "top" and "-b" not in rest: return "top needs -b -n1"
        if w0 == "awk" and self.awk_bad(rest): return "awk: no system()/getline/redirection"
        if w0 == "sed" and t(r"(^|\s)(-i|--in-place|-[a-z]*i)|[\/;}]\s*[we](\s|$|')|^'?\s*[we]\s", rest): return "sed: no -i, w or e"
        if w0 == "xargs" and not t(r"^(-[a-zA-Z0-9]+\s+)*(-I\s*\S+\s+)?(ls|stat|cat|head|tail|grep|wc|file|basename|dirname|readlink|realpath|sha256sum|md5sum|du)\b", rest): return "xargs: read commands only"
        if w0 == "sleep" and not t(r"^\d{1,2}$", rest): return "sleep: max 99 s"
        if w0 in ("tail", "journalctl") and t(r"(^|\s)(-f|-F|--follow)\b", rest): return "no follow mode"
        if w0 == "journalctl" and t(r"--(vacuum|rotate|flush|sync|relinquish)", rest): return "journalctl maintenance flags"
        if w0 == "systemctl" and not t(r"^(status|list-units|list-unit-files|list-timers|list-sockets|list-dependencies|is-active|is-failed|is-enabled|is-system-running|show|cat|--failed)\b", rest): return "systemctl: read subcommands only"
        if w0 == "docker" and not t(r"^(ps|logs|stats\s+--no-stream|inspect|top|images|info|version|system\s+df|(network|volume|image|container)\s+(ls|inspect)|events\s+.*--until|compose\s+(ps|logs|config|ls|images))\b", rest) \
                and not (w[0] == "docker" and "__SUB__" not in rest and t(r"^compose -f \/[\w./-]+\.ya?ml ps(?: --format '[\w .{}\\-]+')?$", rest)):
            return "docker: read subcommands only (events needs --until)"
        if w0 == "docker" and t(r"^logs\b", rest) and t(r"(-f|--follow)\b", rest): return "no follow mode"
        if w0 == "ip" and t(r"^(-[a-z0-9]+\s+)*xfrm\s+state\s+count$", rest): return None
        if w0 == "ip" and not t(r"^(-[a-z0-9]+\s+)*(a|addr|address|r|route|link|neigh|rule)(\s+(show|list|ls))?(\s|$)", rest): return "ip: show only"
        if w0 == "ip" and t(r"\b(add|del|delete|flush|set|change|replace)\b", rest): return "ip: show only"
        if w0 == "find" and t(r"-(exec|execdir|ok|delete|fprint|fls)\b", rest): return "find: no -exec/-delete"
        if w0 == "iptables" and (not t(r"(^|\s)(-[a-z]*[LS][a-z]*|--list)\b", rest) or t(r"(^|\s)(-[a-zA-Z]*[ADIRFXPNZE]|--(append|delete|insert|replace|flush|zero|policy|new|rename))", J(r"-t\s+\w+").sub("", rest, count=1))): return "iptables: list only"
        if w0 == "nft" and not t(r"^(-[a-z]+\s+)*list\b", rest): return "nft: list only"
        if w0 == "ufw" and not t(r"^status\b", rest): return "ufw: status only"
        if w0 == "fail2ban-client" and not t(r"^(status|ping|get|banned)\b", rest): return "fail2ban-client: read only"
        if w0 == "crontab" and not t(r"^-l\b", rest): return "crontab: -l only"
        if w0 in ("pct", "qm") and not t(r"^(list|status|config)\b", rest): return "pct/qm: list/status/config only"
        if w0 in ("zpool", "zfs") and not t(r"^(status|list|get|iostat)\b", rest): return "zfs: read only"
        if w0 == "dpkg" and not t(r"^(-l|-s|-L|-S|-V|-p|--compare-versions|--list|--status|--listfiles|--search|--verify|--print-avail|--get-selections|--print-architecture)\b", rest): return "dpkg: query only"
        if w0 == "apt-cache" and not t(r"^(policy|show|showsrc|search|depends|rdepends|madison|showpkg|pkgnames|stats|unmet|dependents)\b", rest): return "apt-cache: query only"
        if w0 == "nmap": return self.nmap_bad(rest)
        # router (OPNsense, Scout watch): ARP table and WireGuard peers/handshakes; never "wg show ... dump" or private keys
        if w0 == "arp" and rest not in ("-an", "-na", "-a -n", "-n -a"): return "arp: -an only"
        if w0 == "wg" and not t(r"^show\s+wg\d\s+(latest-handshakes|allowed-ips|endpoints|peers)$", rest): return "wg: show <if> latest-handshakes|allowed-ips|endpoints|peers only"
        if w0 == "hostnamectl" and rest and not t(r"^(status|show)\b", rest): return "hostnamectl: status only"
        if w0 == "timedatectl" and rest and not t(r"^(status|show)\b", rest): return "timedatectl: status only"
        return None


def clean_command(command):
    return SPACES.sub(" ", str(command or "")).strip()


def clean_rules(allow):
    if isinstance(allow, str):
        import json
        try:
            allow = json.loads(allow)
        except ValueError:
            allow = []
    if not isinstance(allow, list):
        return []
    return [r for r in (re.sub(r"\s+", " ", str(p)).strip() for p in allow) if r]


def readonly(command, allow=(), nmap_nets=(), domains=LAB_DOMAINS):
    """(reason or None, piece): the read-only parser and the secrets rule, without limits or hard rules"""
    command = clean_command(command)
    if SECRET.search(PUBLIC_CERT.sub("", command)):
        return "reading secrets is not allowed", ""
    if prints_keys(command):
        return KEY_REASON, ""
    c = _Check(clean_rules(list(allow)), list(nmap_nets), domains)
    return c.check(command, 0), c.piece


def _num(v, default):
    try:
        return float(v) if v not in (None, "", 0, False) else float(default)
    except (TypeError, ValueError):
        return float("nan")


def decide(host, command, ctx, nmap_nets, domains=LAB_DOMAINS):
    """The JS Guard node: ctx holds granted, allows_power, calls, max_calls, elapsed_s, max_minutes, blocked,
    max_blocked, allow and judge_mode (the Read Switch row)."""
    host = str(host or "").strip()
    command = clean_command(command)
    granted = str(ctx.get("granted")).lower() == "true"
    calls, max_calls = _num(ctx.get("calls"), 0), _num(ctx.get("max_calls"), 10)
    judge_on = str(ctx.get("judge_mode") or "off") in ("readonly", "all")
    state = {"piece": ""}

    def block(reason, judgeable=False):
        return {"allowed": "no", "host": host, "command": command, "reason": reason, "piece": state["piece"],
                "judge": "yes" if judgeable and judge_on else "no"}

    if not host:
        return block("missing host: call ssh_check again with host=<IP or hostname> and command=<the command>")
    if not HOST.search(host):
        return block(f'invalid host "{host}" - pass a bare IP or hostname')
    if not command:
        return block("missing command: call ssh_check again with host=<IP or hostname> and command=<the command>")
    if calls > max_calls:
        return block(f"TOOL BUDGET USED ({max_calls:g} commands). Stop investigating and output the final JSON now")
    elapsed, max_minutes = _num(ctx.get("elapsed_s"), 0), _num(ctx.get("max_minutes"), 20)
    if not granted and max_minutes > 0 and elapsed > max_minutes * 60:
        return block(f"TIME LIMIT ({max_minutes:g} min since your first command). Stop calling ssh_check and output the final JSON now "
                     "from what you have; list what you could not check in your recommendations")
    blocked, max_blocked = _num(ctx.get("blocked"), 0), _num(ctx.get("max_blocked"), 5)
    if not granted and blocked >= max_blocked:
        return block(f"{blocked:g} commands in this run were already BLOCKED. Stop calling ssh_check and output the final JSON now; "
                     "list what you could not check, and any change that is needed, in your recommendations")
    if granted:
        if DISK.search(command):
            return block("disk-destroying command - never allowed")
        if POWER.search(command) and str(ctx.get("allows_power")).lower() != "true":
            return block("reboot/shutdown is not in the approved plan - report it in follow_up")
        return {"allowed": "yes", "host": host, "command": command, "force": "", "mode": "approved-plan"}
    if hard_denied(command):
        return block("hard-denied command")
    if SECRET.search(PUBLIC_CERT.sub("", command)):
        return block("reading secrets is not allowed")
    if prints_keys(command):
        return block(KEY_REASON)
    c = _Check(clean_rules(ctx.get("allow") or []), list(nmap_nets), domains)
    why = c.check(command, 0)
    state["piece"] = c.piece
    if why:
        return block(why, True)
    return {"allowed": "yes", "host": host, "command": command, "mode": "read-only"}


# ---------------------------------------------------------------- lab-ssh-guard safety filter
# The "Safety Check" of lab-ssh-guard (n8n/inputs/sshtool.json): catastrophic patterns only. It is the second check
# for a command the safety judge allowed, as in n8n, and later for approved changes.
CRITICAL = ["/", "/etc", "/var", "/usr", "/home", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/root", "/srv",
            "/mnt", "/media", "/proc", "/sys", "/dev", "/run"]
DANGER = [(J(p, f), why) for p, f, why in [
    (r"dd\s+.*of=\/dev\/[a-z]", I, "dd write to block device"),
    (r"mkfs(\.\w+)?\s+\/dev\/", I, "Filesystem format on device"),
    (r">\s*\/dev\/[sh]d[a-z]", I, "Redirect to block device"),
    (r"shred\s+.*\/dev\/", I, "Shred on device"),
    (r"wipefs\s+", I, "Wipefs command"),
    (r"blkdiscard\s+", I, "Block discard command"),
    (r"hdparm\s+.*--security-erase", I, "Secure erase via hdparm"),
    (r":\(\)\s*\{.*:\|.*\}|\.\s*\/dev\/urandom", 0, "Fork bomb or resource exhaustion pattern"),
    (r"docker\s+system\s+prune\s+(-a|--all)", I, "Docker system prune --all removes everything"),
    (r"docker\s+volume\s+prune", I, "Docker volume prune causes mass data loss"),
    (r"docker\s+network\s+prune", I, "Docker network prune can break connectivity"),
    (r"docker\s+volume\s+rm\s+\$\(docker\s+volume\s+ls", I, "Mass docker volume removal"),
    (r"DROP\s+(DATABASE|SCHEMA)\s+", I, "DROP DATABASE/SCHEMA"),
    (r"DROP\s+ALL\s+TABLES", I, "DROP ALL TABLES"),
    (r"TRUNCATE\s+(TABLE\s+)?\w*(user|account|data|backup|config)", I, "TRUNCATE on critical table"),
    (r"DELETE\s+FROM\s+\w+\s*;", I, "DELETE without WHERE clause"),
    (r"iptables\s+(-F|--flush)(?!\s+\w)", I, "Firewall flush (could lock out)"),
    (r"ufw\s+(disable|reset)", I, "UFW disable/reset"),
    (r"nft\s+(flush|delete)\s+ruleset", I, "nftables ruleset flush"),
    (r"ip\s+(link|addr)\s+(del|flush)", I, "Network interface deletion"),
    (r"systemctl\s+(mask|disable)\s+(sshd|ssh|networking|network|systemd-resolved|dbus)", I, "Mask/disable of critical system service"),
    (r"(curl|wget).*\|\s*(sudo\s+)?(ba)?sh", I, "Piping remote content to shell"),
    (r"chmod\s+(-R|--recursive)\s+[0-7]{3,4}\s+\/(?!opt|srv|home\/\w)", I, "Recursive chmod on system directory"),
    (r"chown\s+(-R|--recursive)\s+\S+\s+\/(?!opt|srv|home\/\w)", I, "Recursive chown on system directory"),
]]


def _critical(target):
    n = J(r"\/+$").sub("", target, count=1)
    if n in CRITICAL:
        return True
    for c in CRITICAL[1:]:
        if n == c or n.startswith(c + "/"):
            if t(r"\/(cache|tmp|temp|logs?|build|\.cache)(\/|$)", n, I) or t(r"\/var\/lib\/(docker|containerd)\/overlay", n, I):
                return False
            return True
    return False


def dangerous(command):
    """the reasons lab-ssh-guard's safety filter flags a command for (empty list = it would run straight away)"""
    command = clean_command(command)
    reasons = []
    for deletion in J(r"\brm[ \t]+((?:(?:--[a-zA-Z-]*|-[a-zA-Z]+)[ \t]+)+)([^;&|\n]+)").finditer(command):
        flags = deletion[1].split()
        if not any(flag == "--recursive" or t(r"^-[a-zA-Z]*[rR]", flag) for flag in flags):
            continue
        for target in [re.sub(r"[\"']", "", word) for word in deletion[2].split() if not word.startswith("-")]:
            if target in ("/", "/*"):
                reasons.append("Recursive delete on root filesystem")
            elif target in ("*", "./*"):
                pass
            elif _critical(target):
                reasons.append(f"Recursive delete on critical path: {target}")
        if "--no-preserve-root" in flags:
            reasons.append("Use of --no-preserve-root flag")
    reasons += [why for rx, why in DANGER if rx.search(command)]
    return reasons
