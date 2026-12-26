"""The Python read-only guard (hub/ssh_guard.py) on the cases it shares with archive/n8n/wazuh_guard_test.js.

Run: python3 tools/ssh_guard_test.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "hub"))
import ssh_guard  # noqa: E402

V = json.loads((ROOT / "archive" / "n8n" / "guard_vectors.json").read_text())
V_KEYS = json.loads((ROOT / "tools" / "key_commands.json").read_text())
NETS = ["192.0.2.", "198.51.100."]


def run(command, granted=False, blocked=0, elapsed_s=0, allow=(), judge_mode="off"):
    ctx = {"granted": granted, "calls": 1, "max_calls": 40, "blocked": blocked, "max_blocked": 5, "elapsed_s": elapsed_s,
           "max_minutes": 20, "allow": list(allow), "judge_mode": judge_mode}
    return ssh_guard.decide("192.0.2.73", command, ctx, NETS)


fail = []
fail += [f"SHOULD ALLOW: {c} -> {run(c)['reason']}" for c in V["allow"] if run(c)["allowed"] != "yes"]
fail += [f"SHOULD BLOCK: {c}" for c in V["block"] if run(c)["allowed"] == "yes"]
fail += [f"RULE {want}: {c}" for c, want in V["rule_cases"] if run(c, allow=V["rules"])["allowed"] != want]
checks = [
    (run("uptime", blocked=4)["allowed"] == "yes", "below the blocked limit"),
    ("already BLOCKED" in run("uptime", blocked=5)["reason"], "stop after 5 blocked"),
    (run("uptime", elapsed_s=1199)["allowed"] == "yes", "inside the time limit"),
    ("TIME LIMIT" in run("uptime", elapsed_s=1201)["reason"], "stop after 20 min"),
    (run("systemctl restart nginx", True, 0, 5000)["allowed"] == "yes", "approved fix run ignores the time limit"),
    (run("systemctl restart nginx", True, 9)["allowed"] == "yes", "approved fix run ignores the blocked count"),
    (run("mkfs.ext4 /dev/sdb", True)["allowed"] == "no", "approved fix run never wipes disks"),
    (run("systemd-analyze blame")["allowed"] == "no", "rules come from the input"),
    (run("cat /etc/shadow", allow=["cat"], judge_mode="all")["allowed"] == "no", "rules never open secrets"),
    (run("python3 -V", judge_mode="off")["judge"] == "no", "judge off"),
    (run("reboot", judge_mode="all")["judge"] == "no", "hard deny is never judged"),
    (run("uptime", blocked=5, judge_mode="all")["judge"] == "no", "limits are never judged"),
    (ssh_guard.decide("bad host", "uptime", {}, NETS)["allowed"] == "no", "host must be bare"),
]
r = run("echo x; docker exec c sh -c 'python3 -V'", judge_mode="readonly")
checks.append((r["piece"] == "python3 -V" and r["judge"] == "yes", f"piece/judge: {r['piece']} {r['judge']}"))
# read-only, but the output holds keys: no rule and no judge lets it through; the SQL twin has the same cases
for c in V_KEYS["block"]:
    r = run(c, allow=["ip", "wg", "cat", "nmcli", "gpg"], judge_mode="all")
    checks.append((r["allowed"] == "no" and r["judge"] == "no" and ssh_guard.prints_keys(c), f"prints keys: {c} -> {r['reason']}"))
checks += [(not ssh_guard.prints_keys(c), f"prints no keys: {c}") for c in V_KEYS["pass"]]
checks.append((run("ip -s xfrm state count")["allowed"] == "yes", "counting IPsec states is fine"))
fail += [why for good, why in checks if not good]
fail += [f"SHOULD FLAG: {c}" for c in V["dangerous"] if not ssh_guard.dangerous(c)]
fail += [f"SHOULD NOT FLAG: {c} -> {ssh_guard.dangerous(c)}" for c in V["not_dangerous"] if ssh_guard.dangerous(c)]
print("\n".join(fail) or f"all {len(V['allow']) + len(V['block']) + len(V['rule_cases']) + len(checks) + len(V['dangerous']) + len(V['not_dangerous'])} cases pass")
sys.exit(1 if fail else 0)
