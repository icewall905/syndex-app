#!/usr/bin/env python3
"""Jumphost gate for the hub's read-only SSH executor (forced command of the hub's key).

The hub's key on the jumphost can only start this script:
  restrict,from="<hub address>",command="/usr/bin/python3 /usr/local/lib/agents-cmdb/ssh_gate.py" ssh-ed25519 ... syndex-hub-gate
It reads one JSON request on stdin, {"host", "command", "allow": [read-only rules]}, checks the command again with
the read-only guard (ssh_guard.py next to this file; limits are the hub's job), runs it on the host the way the n8n
lab-ssh-guard does (agent@host with sudo -n -H sh, root@host for ssh.root_hosts, base64 wrapper, 170 s timeout) and
prints {"code", "stdout", "stderr"} or {"refused": reason}. With "mode": "judged" (the hub's safety judge allowed a
command the parser refused) the check is lab-ssh-guard's safety filter and the hard rules instead. Every request is logged to syslog (tag syndex-ssh-gate).

Config /etc/syndex-ssh-gate.json (tools/deploy.sh gate): {"networks": [...], "domains": [...], "root_hosts": [...],
"protected_hosts": [...], "native_repair_targets": {...}, "cve_mitigation_hosts": {"<ip>": ["cve_module_block", ...]}}.
Self-test: python3 ssh_gate.py --selftest
"""
import base64
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "hub")]   # installed: ssh_guard.py next to this file; checkout: hub/
import ssh_guard  # noqa: E402

CONF = os.environ.get("SYNDEX_SSH_GATE_CONF", "/etc/syndex-ssh-gate.json")
MAX_IN, MAX_OUT = 262144, 2 * 1024 * 1024
# Host keys are pinned on first use in their own file; a changed key is refused (see KEY_CHANGED below).
KNOWN_HOSTS = os.path.expanduser("~/.ssh/known_hosts_syndex_gate")
SSH = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=" + KNOWN_HOSTS,
       "-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
       "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
       "-i", os.path.expanduser("~/.ssh/agent_key"), "-i", os.path.expanduser("~/.ssh/id_rsa")]


def log(msg):
    try:
        import syslog
        syslog.openlog("syndex-ssh-gate", 0, syslog.LOG_AUTH)
        syslog.syslog(syslog.LOG_INFO, msg)
    except Exception:
        pass


def wrapper(command):
    """the remote script lab-ssh-guard sends: PATH, $HOME, bash when present, no stdin, 170 s cap"""
    b64 = base64.b64encode(command.encode()).decode()
    return ('PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH\n'
            'cd "$HOME" 2>/dev/null\n'
            f'c=$(echo {b64} | base64 -d)\n'
            'if command -v bash >/dev/null 2>&1; then sh_=bash; else sh_=sh; fi\n'
            'if command -v timeout >/dev/null 2>&1; then exec timeout 170 $sh_ -c "$c" </dev/null; else exec $sh_ -c "$c" </dev/null; fi\n')


def remote(host, command, root_hosts, ssh_options=SSH):
    as_root = host in root_hosts
    user, shell = ("root", "sh") if as_root else ("agent", "sudo -n -H sh")
    wrapped = base64.b64encode(wrapper(command).encode()).decode()
    return ssh_options + [f"{user}@{host}", f"echo {wrapped} | base64 -d | {shell}"]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def repair_claim_url(value):
    """The one direct, private hub route allowed to receive a claim capability."""
    try:
        url = urlsplit(value or "")
        address = ipaddress.IPv4Address(url.hostname or "")
        valid = url.port is not None and address.is_private and not address.is_loopback
    except ValueError:
        return None
    if valid and url.scheme in ("https", "http") and url.username is None and not (
        url.query or url.fragment
    ) and url.path == "/internal/repair-claim":
        return url.geturl()
    return None


def native_repair_options(conf):
    known_hosts = conf.get("native_repair_known_hosts")
    if not isinstance(known_hosts, str) or not os.path.isabs(known_hosts) or not os.path.isfile(known_hosts):
        return None
    return ["ssh", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + known_hosts,
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes", "-i", os.path.expanduser("~/.ssh/agent_key"),
            "-i", os.path.expanduser("~/.ssh/id_rsa")]


def claim_repair(url, req, verdict):
    fields = {"id": req.get("id"), "capability": req.get("capability"),
              "host": verdict["host"], "preview_sha256": verdict["preview_sha256"]}
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", str(fields["capability"] or "")):
        return False
    request = Request(url, json.dumps(fields).encode(), {"Content-Type": "application/json"})
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=8) as reply:
            result = json.loads(reply.read(4096))
        return isinstance(result, dict) and result.get("status") == "running" and result.get("ok") is True
    except (OSError, ValueError):
        return False


def decide(req, conf):
    host, command = str(req.get("host") or "").strip(), req.get("command")
    allow = req.get("allow") if isinstance(req.get("allow"), list) else []
    mode = req.get("mode")
    if mode == "scout_nightly":
        return scout_nightly_request(req, conf)
    if mode in ("repair_shadow", "repair_native_preview", "repair_execute"):
        from repair_templates import build_repair_preview, repair_target_allowed

        protected = conf.get("protected_hosts")
        if not isinstance(protected, list):
            return None, "repair dry run target policy is missing"
        plan = build_repair_preview(req, conf.get("networks", []), protected, conf.get("unprotected_names") or ())
        if plan is None or plan["preview_sha256"] != req.get("preview_sha256"):
            return None, "repair dry run differs from the gate template or target policy"
        result = {"mode": mode, "host": plan["host"], "preview_sha256": plan["preview_sha256"]}
        if mode != "repair_shadow":
            claim_url = repair_claim_url(conf.get("native_repair_claim_url"))
            ssh_options = native_repair_options(conf)
            if not claim_url or not ssh_options or plan["host"] in conf.get("root_hosts", []) or not repair_target_allowed(
                conf.get("native_repair_targets"), plan["host"], plan["template"], conf.get("cve_mitigation_hosts"),
                conf.get("native_repair_default")
            ):
                return None, "native repair target is not enrolled"
            if mode == "repair_execute":
                if "command" in req:
                    return None, "native repair takes a standard template only"
                result.update(command=plan["command"], claim_url=claim_url, ssh_options=ssh_options)
        return result, None
    if mode in ("draft_preview", "draft_execute"):
        # A script an agent wrote for one case. The gate takes it apart, checks and rebuilds it itself, and runs it only after the hub's
        # database confirms that an admin approved this exact hash (claim_repair).
        from repair_templates import build_draft_preview

        plan, why = build_draft_preview(req, conf.get("networks", []), conf.get("repair_draft_hosts"),
                                        conf.get("root_hosts", []))
        if plan is None:
            return None, "repair draft refused: " + why
        if plan["preview_sha256"] != req.get("preview_sha256"):
            return None, "repair draft differs from the approved script"
        claim_url = repair_claim_url(conf.get("native_repair_claim_url"))
        ssh_options = native_repair_options(conf)
        if not claim_url or not ssh_options:
            return None, "native repair is not configured"
        result = {"mode": mode, "host": plan["host"], "preview_sha256": plan["preview_sha256"]}
        if mode == "draft_execute":
            result.update(command=plan["command"], claim_url=claim_url, ssh_options=ssh_options)
        return result, None
    if req.get("mode") == "judged":
        # the hub's safety judge allowed a command the read-only parser refused: as in n8n, the second check is
        # lab-ssh-guard's safety filter (catastrophic patterns) plus the hard rules
        command = ssh_guard.clean_command(command)
        if not ssh_guard.HOST.search(host) or not command:
            return None, "invalid host or empty command"
        if ssh_guard.hard_denied(command):
            return None, "hard-denied command"
        if ssh_guard.prints_keys(command):
            return None, ssh_guard.KEY_REASON
        flagged = ssh_guard.dangerous(command)
        if flagged:
            return None, "; ".join(flagged)
        return {"host": host, "command": command, "mode": "judged"}, None
    verdict = ssh_guard.decide(host, command, {"allow": allow, "calls": 0, "max_calls": 1},
                               ssh_guard.nmap_prefixes(conf.get("networks", [])), conf.get("domains", []))
    if verdict["allowed"] != "yes" or verdict.get("mode") != "read-only":
        return None, verdict.get("reason") or "read-only commands only"
    return verdict, None


def scout_nightly_request(req, conf):
    from scout_watch import ROUTER_READS

    source = req.get("source")
    if set(req) - {"mode", "source", "network", "exec"}:
        return None, "Scout takes a fixed evidence source only"
    try:
        overlays = [ipaddress.IPv4Network(value) for value in conf["scout_overlay"]]
        if source == "lan":
            host = str(ipaddress.IPv4Address(conf["scout_jumphost"]))
            network = ipaddress.IPv4Network(req["network"])
            allowed = [ipaddress.ip_network(value) for value in conf["networks"]]
            if network.prefixlen < 24 or not any(network.subnet_of(scope) for scope in allowed if scope.version == 4):
                return None, "Scout LAN range exceeds the gate scope"
            if any(network.overlaps(overlay) for overlay in overlays):
                return None, "Scout overlay evidence is passive only"
            command = f"nmap -sn -T3 --max-rate 50 {network} -oX -"
        else:
            host = str(ipaddress.IPv4Address(conf["scout_router"]))
            command = next(script for name, _, script in ROUTER_READS if name == source)
            if "network" in req or (source == "wireguard" and not overlays):
                return None, "Scout router source is outside the configured plan"
    except (KeyError, ValueError, TypeError, StopIteration):
        return None, "Invalid Scout source or gate configuration"
    return {"host": host, "command": command, "mode": "scout_nightly"}, None


def main():
    conf = json.load(open(CONF))
    raw = sys.stdin.buffer.read(MAX_IN + 1)
    try:
        req = json.loads(raw) if len(raw) <= MAX_IN else None
    except ValueError:
        req = None
    if not isinstance(req, dict):
        print(json.dumps({"refused": "bad request"})); return 2
    verdict, why = decide(req, conf)
    digest = hashlib.sha256(str(req.get("command", "")).encode()).hexdigest()[:12]
    client = (os.environ.get("SSH_CLIENT") or "?").split(" ")[0]
    if why:
        log(f"refused from={client} host={str(req.get('host'))[:64]!r} cmd={digest} reason={why[:200]!r}")
        print(json.dumps({"refused": why})); return 0
    if verdict["mode"] in ("repair_shadow", "repair_native_preview", "draft_preview"):
        log(f"repair dry run from={client} host={verdict['host']} sha256={verdict['preview_sha256']}")
        print(json.dumps(verdict))
        return 0
    ssh_options = SSH
    if verdict["mode"] in ("repair_execute", "draft_execute"):
        digest = verdict["preview_sha256"][:12]
        if not claim_repair(verdict["claim_url"], req, verdict):
            print(json.dumps({"refused": "native repair claim was not accepted"}))
            return 0
        ssh_options = verdict["ssh_options"]
    log(f"run from={client} mode={verdict.get('mode', 'read-only')} host={verdict['host']} cmd={digest} exec={str(req.get('exec', ''))[:40]!r} agent={str(req.get('agent', ''))[:40]!r}")
    try:
        p = subprocess.run(remote(verdict["host"], verdict["command"], set(conf.get("root_hosts", [])), ssh_options),
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=200)
        out = {"code": p.returncode, "stdout": p.stdout[:MAX_OUT].decode("utf-8", "replace"),
               "stderr": p.stderr[:MAX_OUT].decode("utf-8", "replace")}
    except subprocess.TimeoutExpired:
        out = {"code": 124, "stdout": "", "stderr": "ssh did not finish within 200 s"}
    if out["code"] == 255 and "IDENTIFICATION HAS CHANGED" in out["stderr"]:
        log(f"host key changed host={verdict['host']}")
        out["stderr"] = (f"REFUSED: the SSH host key of {verdict['host']} changed since it was pinned. If the host was "
                         f"reinstalled, verify its key, then on the jumphost run: ssh-keygen -R {verdict['host']} -f "
                         f"{KNOWN_HOSTS}\n" + out["stderr"][-1500:])
    print(json.dumps(out))
    return 0


def selftest():
    conf = {"networks": ["192.0.2.0/24"], "domains": ["example.net"], "root_hosts": ["192.0.2.1"]}
    assert decide({"host": "192.0.2.5", "command": "uptime"}, conf)[0]
    assert decide({"host": "192.0.2.5", "command": "systemctl restart nginx"}, conf)[1]
    assert decide({"host": "192.0.2.5", "command": "reboot"}, conf)[1]
    assert decide({"host": "x;rm", "command": "uptime"}, conf)[1]
    assert decide({"host": "192.0.2.5", "command": "systemd-analyze blame", "allow": ["systemd-analyze"]}, conf)[0]
    assert decide({"host": "192.0.2.5", "command": "systemd-analyze set-log-level x", "allow": ["systemd-analyze"]}, conf)[1]
    assert decide({"host": "192.0.2.5", "command": "python3 -V", "mode": "judged"}, conf)[0]
    assert decide({"host": "192.0.2.5", "command": "rm -rf /etc", "mode": "judged"}, conf)[1]
    assert decide({"host": "192.0.2.5", "command": "reboot", "mode": "judged"}, conf)[1]
    assert decide({"host": "192.0.2.5", "command": "python3 -V"}, conf)[1]
    scout = dict(conf, networks=["192.0.2.0/24", "198.51.100.0/24"], scout_jumphost="192.0.2.29",
                 scout_router="192.0.2.1", scout_overlay=["198.51.100.0/24"])
    lan = {"mode": "scout_nightly", "source": "lan", "network": "192.0.2.0/24"}
    assert decide(lan, scout)[0]["host"] == "192.0.2.29"
    assert decide(dict(lan, network="198.51.100.0/24"), scout)[1]
    assert decide(dict(lan, network="203.0.113.0/24"), scout)[1]
    assert decide(dict(lan, command="uptime"), scout)[1]
    assert decide(dict(lan, host="192.0.2.5"), scout)[1]
    assert decide(lan, conf)[1]
    assert decide({"mode": "scout_nightly", "source": "wireguard"}, scout)[0]["host"] == "192.0.2.1"
    # CVE mitigation kinds are enrolled per host in cve_mitigation_hosts: a kind allows any "kind:*" template
    from repair_templates import build_repair_preview
    cve_conf = {**conf, "protected_hosts": [], "native_repair_claim_url": "http://192.0.2.164:9457/internal/repair-claim",
                "native_repair_known_hosts": os.path.abspath(__file__), "native_repair_targets": {},
                "cve_mitigation_hosts": {"192.0.2.5": ["cve_sysctl"]}}
    cve_preview = build_repair_preview({"host": "192.0.2.5", "template": "cve_sysctl:kernel.unprivileged_bpf_disabled=1"},
                                       conf["networks"], [])
    cve_attempt = {"mode": "repair_execute", "host": cve_preview["host"], "template": cve_preview["template"],
                   "preview_sha256": cve_preview["preview_sha256"], "capability": "a" * 43, "id": 7}
    assert decide(cve_attempt, cve_conf)[0]
    assert decide(cve_attempt, {**cve_conf, "cve_mitigation_hosts": {"192.0.2.5": ["cve_module_block"]}})[1]
    assert decide(cve_attempt, {**cve_conf, "cve_mitigation_hosts": {}})[1]
    assert decide(cve_attempt, {**cve_conf, "cve_mitigation_hosts": None})[1]
    # repair drafts: the gate rebuilds the script, compares the hash and applies the refusals itself
    from repair_templates import build_draft_preview
    parts = {"host": "192.0.2.5", "precheck": "test -f /etc/sample.conf", "script": "cp -a /etc/sample.conf /etc/sample.conf.bak",
             "verify": "test -f /etc/sample.conf.bak", "undo": "mv /etc/sample.conf.bak /etc/sample.conf"}
    draft_conf = {**cve_conf, "repair_draft_hosts": ["192.0.2.5"]}
    plan, _ = build_draft_preview(parts, conf["networks"], ["192.0.2.5"])
    draft = {"host": "192.0.2.5", "command": plan["command"], "mode": "draft_execute", "preview_sha256": plan["preview_sha256"], "capability": "a" * 43, "id": 8}
    assert decide(draft, draft_conf)[0]["command"] == plan["command"]
    assert decide({**draft, "command": plan["command"].replace("sample", "other")}, draft_conf)[1] == "repair draft differs from the approved script"
    for command in (plan["command"].replace("cp -a", "rm -rf"), plan["command"] + "\nid", "id", None):
        assert decide({**draft, "command": command}, draft_conf)[1].startswith("repair draft refused"), command
    assert decide(draft, cve_conf)[1] and decide(draft, {**draft_conf, "root_hosts": ["192.0.2.5"]})[1]
    assert decide(draft, {**draft_conf, "native_repair_claim_url": ""})[1]
    cmd = remote("192.0.2.5", "echo 'a b' | wc -c", set(conf["root_hosts"]))
    assert "StrictHostKeyChecking=accept-new" in cmd and "UserKnownHostsFile=" + KNOWN_HOSTS in cmd and "StrictHostKeyChecking=no" not in cmd
    assert cmd[-2] == "agent@192.0.2.5" and cmd[-1].endswith("| sudo -n -H sh")
    assert remote("192.0.2.1", "uptime", set(conf["root_hosts"]))[-2] == "root@192.0.2.1"
    script = base64.b64decode(cmd[-1].split()[1]).decode()
    inner = script.split("c=$(echo ")[1].split(" |")[0]
    assert base64.b64decode(inner).decode() == "echo 'a b' | wc -c"
    print("ssh_gate self-test ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        sys.exit(main())
