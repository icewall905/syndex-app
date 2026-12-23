"""Shadow check: run commands through both read-only guards (archive/n8n/wazuh_guard.js under node and hub/ssh_guard.py)
and report every command where their answers differ (allowed, reason, piece, judge). The same commands also go
through lab-ssh-guard's safety filter (archive/n8n/inputs/sshtool.json "Safety Check") and ssh_guard.dangerous().

  python3 tools/guard_shadow.py                    the shared cases (archive/n8n/guard_vectors.json), example networks
  python3 tools/guard_shadow.py --site corpus.json  logged commands with this site's networks and lab domain

corpus.json: a JSON list of commands, or of {"command", "host", "allow"} objects (rejected commands, judge log,
approved plans...). Every command also runs with the shared read-only rules.

The n8n guard is archived and frozen. Where the native guard was changed on purpose since, the vectors list the exact
commands: native_allow (only the native guard allows it) and native_reason (both block it, in other words). Exit 1 on
any other difference, and in the shared cases also on a listed command that no longer differs.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "hub"), str(ROOT / "tools")]
import ssh_guard  # noqa: E402

RUNNER = r"""
const fs = require('fs');
const code = fs.readFileSync(0, 'utf8').split('\n---CASES---\n');
const fn = new Function('$', '$input', code[0]);
const out = JSON.parse(code[1]).map(c => {
  const $ = () => ({ first: () => ({ json: { host: c.host, command: c.command } }) });
  const $input = { first: () => ({ json: c.ctx }) };
  return fn($, $input)[0].json;
});
process.stdout.write(JSON.stringify(out));
"""


def js_source(nets, domains):
    src = (ROOT / "archive" / "n8n" / "wazuh_guard.js").read_text()
    a = "const NMAP_NETS = ['192.0.2.', '198.51.100.'];"
    b = r"\/dev\/tcp\/(?:198\.51\.100|192\.0\.2)\."
    c = r"[\w.-]+\.(example\.net|lan|local|internal)"
    for x in (a, b, c):
        assert src.count(x) == 1, x
    src = src.replace(a, "const NMAP_NETS = " + json.dumps(nets) + ";")
    src = src.replace(b, r"\/dev\/tcp\/(?:" + "|".join(p.rstrip(".").replace(".", r"\.") for p in nets) + r")\.")
    return src.replace(c, r"[\w.-]+\.(" + "|".join(d.replace(".", r"\.") for d in domains) + "|lan|local|internal)")


def expected(command, js, py, vectors):
    """A listed change of the native guard, and nothing more than what is listed."""
    if command in vectors["native_allow"]:
        return js["allowed"] == "no" and py["allowed"] == "yes"
    return command in vectors["native_reason"] and {**js, "reason": ""} == {**py, "reason": ""} and py["allowed"] == "no"


def main(argv):
    vectors = json.loads((ROOT / "archive" / "n8n" / "guard_vectors.json").read_text())
    if argv[:1] == ["--site"]:
        from siteconf import get
        nets, domains = ssh_guard.nmap_prefixes(get("site.networks")), get("site.domains")[:1]
        corpus = [x for f in argv[1:] for x in json.loads(Path(f).read_text())]
    else:
        nets, domains = ["192.0.2.", "198.51.100."], ["example.net"]
        corpus = vectors["allow"] + vectors["block"] + [c for c, _ in vectors["rule_cases"]] + vectors["dangerous"] + vectors["not_dangerous"]
    cases = []
    for item in corpus:
        item = item if isinstance(item, dict) else {"command": item}
        for allow in ([], item.get("allow") or vectors["rules"]):
            ctx = {"granted": False, "calls": 1, "max_calls": 40, "blocked": 0, "max_blocked": 5, "elapsed_s": 0,
                   "max_minutes": 20, "allow": allow, "judge_mode": "readonly"}
            cases.append({"host": item.get("host") or nets[0] + "73", "command": item["command"], "ctx": ctx})
    run = subprocess.run(["node", "-e", RUNNER], input=js_source(nets, domains) + "\n---CASES---\n" + json.dumps(cases),
                         capture_output=True, text=True, check=True)
    diffs, known = 0, set()
    for case, js in zip(cases, json.loads(run.stdout)):
        py = ssh_guard.decide(case["host"], case["command"], case["ctx"], nets, domains)
        if py != js and expected(case["command"], js, py, vectors):
            known.add(case["command"])
        elif py != js:
            diffs += 1
            print(json.dumps({"command": case["command"][:300], "allow": bool(case["ctx"]["allow"]), "js": js, "py": py})[:1500])
    if argv[:1] != ["--site"]:
        for command in sorted(set(vectors["native_allow"] + vectors["native_reason"]) - known):
            diffs += 1
            print(json.dumps({"command": command, "stale": "listed as a native change, but both guards agree"}))
    # lab-ssh-guard's safety filter: the gate's check for commands the safety judge allowed
    tool = json.loads((ROOT / "archive" / "n8n" / "inputs" / "sshtool.json").read_text())
    safety = next(n for n in tool["nodes"] if n["name"] == "Safety Check")["parameters"]["jsCode"]
    filt = r"""
const fs = require('fs');
const parts = fs.readFileSync(0, 'utf8').split('\n---CASES---\n');
const fn = new Function('$input', parts[0]);
process.stdout.write(JSON.stringify(JSON.parse(parts[1]).map(c => fn({ first: () => ({ json: { command: c, host: 'h1' } }) })[0].json.reason)));
"""
    commands = sorted({c["command"] for c in cases if str(c["command"]).strip()})
    run = subprocess.run(["node", "-e", filt], input=safety + "\n---CASES---\n" + json.dumps(commands),
                         capture_output=True, text=True, check=True)
    flagged = 0
    for command, js in zip(commands, json.loads(run.stdout)):
        py = "; ".join(ssh_guard.dangerous(command)) or None
        flagged += bool(py)
        if py != js:
            diffs += 1
            print(json.dumps({"filter": command[:300], "js": js, "py": py})[:1500])
    print(f"{len(commands)} commands through the safety filter ({flagged} flagged)")
    allowed = sum(1 for c in cases if ssh_guard.decide(c["host"], c["command"], c["ctx"], nets, domains)["allowed"] == "yes")
    print(f"{len(cases)} checks ({allowed} allowed, {len(cases) - allowed} blocked): {diffs} differences, {len(known)} known native changes")
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
